//! Packet capture: one AF_PACKET socket on every interface (packet(7)), started and stopped on
//! demand. A one-instruction classic BPF filter (`ret #SNAP`) makes the kernel copy only the
//! first SNAP bytes of each packet, so the ring holds headers, not payloads. PACKET_AUXDATA gives
//! each packet's length on the wire and where its network header starts; SO_TIMESTAMPNS gives
//! the kernel's receive time. The ring is bounded: the oldest packets go first.
//!
//! The decoder prints packets the way `tcpdump -i any -S` does, and `write_pcap` saves them as
//! LINKTYPE_LINUX_SLL2, which tcpdump and Wireshark read.

use std::{
    collections::VecDeque,
    io::{self, Write},
    mem::{size_of, zeroed},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::JoinHandle,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use tracing::{debug, error, info, info_span, instrument, warn};

use crate::conntrack::Tuple;

/// Bytes kept per packet: Ethernet (14) + IPv6 (40) + TCP with options (60) + room for a DNS
/// question.
pub const SNAP: usize = 192;
pub const DEFAULT_RING: usize = 50_000;
const BATCH: usize = 64;

const SOL_PACKET: libc::c_int = 263;
const PACKET_STATISTICS: libc::c_int = 6;
const PACKET_AUXDATA: libc::c_int = 8;
const TP_STATUS_VLAN_VALID: u32 = 0x10;

pub const ARPHRD_ETHER: u16 = 1;
pub const ARPHRD_LOOPBACK: u16 = 772;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_ARP: u16 = 0x0806;
const ETH_P_IPV6: u16 = 0x86dd;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88a8;

#[derive(Clone, Debug)]
pub struct Packet {
    /// Capture order, from 1; survives the ring dropping older packets.
    pub n: u64,
    pub at: SystemTime,
    pub ifindex: u32,
    /// PACKET_HOST, _BROADCAST, _MULTICAST, _OTHERHOST or _OUTGOING (linux/if_packet.h).
    pub pkttype: u8,
    /// ARPHRD_* of the device.
    pub hatype: u16,
    /// The EtherType the kernel gave the packet (skb->protocol).
    pub protocol: u16,
    /// Length on the wire.
    pub len: u32,
    /// Where the network header starts in `data`.
    pub net_off: u16,
    /// A VLAN tag the NIC stripped, from auxdata.
    pub vlan: Option<u16>,
    pub data: Vec<u8>,
    /// The connection it belongs to: its own tuple, or for an ICMP error the tuple it quotes.
    pub tuple: Option<Tuple>,
}

pub fn pkttype_name(t: u8) -> &'static str {
    match t {
        0 => "In",
        1 => "B",
        2 => "M",
        3 => "P",
        4 => "Out",
        _ => "?",
    }
}

pub fn pkttype_long(t: u8) -> &'static str {
    match t {
        0 => "PACKET_HOST (to this host)",
        1 => "PACKET_BROADCAST",
        2 => "PACKET_MULTICAST",
        3 => "PACKET_OTHERHOST (to another host, seen in promiscuous mode)",
        4 => "PACKET_OUTGOING (sent by this host)",
        _ => "unknown",
    }
}

#[derive(Debug, Default)]
pub struct Ring {
    pub packets: VecDeque<Packet>,
    pub cap: usize,
    /// Packets received since the capture started.
    pub seen: u64,
    /// Packets the kernel dropped because the socket's buffer was full (PACKET_STATISTICS).
    pub kernel_drops: u64,
    /// Pushed out of the ring by newer ones.
    pub evicted: u64,
    pub running: bool,
    pub started: Option<SystemTime>,
    pub error: Option<String>,
    next: u64,
}

impl Ring {
    fn push(&mut self, mut p: Packet) {
        self.next += 1;
        p.n = self.next;
        self.seen += 1;
        if self.packets.len() >= self.cap {
            self.packets.pop_front();
            self.evicted += 1;
        }
        self.packets.push_back(p);
    }

    pub fn clear(&mut self) {
        self.packets.clear();
        self.seen = 0;
        self.kernel_drops = 0;
        self.evicted = 0;
    }
}

pub struct Capture {
    pub ring: Arc<Mutex<Ring>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

#[repr(C)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TpacketStats {
    packets: u32,
    drops: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TpacketAuxdata {
    status: u32,
    len: u32,
    snaplen: u32,
    mac: u16,
    net: u16,
    vlan_tci: u16,
    vlan_tpid: u16,
}

fn setsockopt<T>(fd: &OwnedFd, level: libc::c_int, name: libc::c_int, v: &T) -> io::Result<()> {
    let r = unsafe { libc::setsockopt(fd.as_raw_fd(), level, name, v as *const T as *const libc::c_void, size_of::<T>() as libc::socklen_t) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// The capture socket, with the snap filter, timestamps, auxdata and a 200 ms receive timeout
/// (so a stop is noticed without a packet arriving).
#[instrument(level = "debug", fields(peer = "af_packet"), err(level = "debug"))]
fn open() -> Result<OwnedFd, String> {
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, ((libc::ETH_P_ALL as u16).to_be()) as libc::c_int) };
    if fd < 0 {
        let e = io::Error::last_os_error();
        return Err(match e.raw_os_error() {
            Some(libc::EPERM) => "AF_PACKET refused: EPERM (capture needs cap_net_raw; /run/wrappers/bin/netpath has it)".into(),
            _ => format!("AF_PACKET socket: {e}"),
        });
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let filter = [SockFilter { code: 0x06, jt: 0, jf: 0, k: SNAP as u32 }];
    let prog = SockFprog { len: 1, filter: filter.as_ptr() };
    setsockopt(&fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &prog).map_err(|e| format!("SO_ATTACH_FILTER: {e}"))?;
    setsockopt(&fd, libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, &1i32).map_err(|e| format!("SO_TIMESTAMPNS: {e}"))?;
    setsockopt(&fd, SOL_PACKET, PACKET_AUXDATA, &1i32).map_err(|e| format!("PACKET_AUXDATA: {e}"))?;
    setsockopt(&fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &libc::timeval { tv_sec: 0, tv_usec: 200_000 }).map_err(|e| format!("SO_RCVTIMEO: {e}"))?;
    if let Err(e) = setsockopt(&fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &(8i32 << 20)) {
        warn!(error = %e, "could not raise the capture receive buffer; bursts may drop packets");
    }
    Ok(fd)
}

impl Capture {
    pub fn new(cap: usize) -> Self {
        Self { ring: Arc::new(Mutex::new(Ring { cap, ..Ring::default() })), stop: Arc::new(AtomicBool::new(false)), thread: None }
    }

    pub fn running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// Open the socket here, so a refusal comes back at once, then read it on a thread.
    // A refusal goes to the user as a notice and is logged at info here.
    #[instrument(level = "info", skip(self), err(level = "info"))]
    pub fn start(&mut self) -> Result<(), String> {
        if self.running() {
            return Ok(());
        }
        let fd = match open() {
            Ok(fd) => fd,
            Err(e) => {
                if let Ok(mut r) = self.ring.lock() {
                    r.error = Some(e.clone());
                }
                return Err(e);
            }
        };
        self.stop.store(false, Ordering::SeqCst);
        if let Ok(mut r) = self.ring.lock() {
            r.running = true;
            r.error = None;
            r.started = Some(SystemTime::now());
        }
        let (ring, stop) = (self.ring.clone(), self.stop.clone());
        let parent = tracing::Span::current();
        let t = std::thread::Builder::new()
            .name("capture".into())
            .spawn(move || {
                let span = info_span!(parent: &parent, "capture", peer = "af_packet");
                let _e = span.enter();
                let r = read_loop(&fd, &ring, &stop);
                if let Ok(mut g) = ring.lock() {
                    g.running = false;
                    if let Err(e) = &r {
                        g.error = Some(e.clone());
                    }
                }
                match r {
                    Ok(()) => info!("capture stopped"),
                    Err(e) => error!(error = %e, "capture failed"),
                }
            })
            .map_err(|e| format!("capture thread: {e}"))?;
        self.thread = Some(t);
        info!(snap = SNAP, "capture started on every interface; the kernel copies only the first SNAP bytes of each packet");
        Ok(())
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.stop();
    }
}

fn read_loop(fd: &OwnedFd, ring: &Mutex<Ring>, stop: &AtomicBool) -> Result<(), String> {
    let mut bufs = vec![[0u8; SNAP]; BATCH];
    let mut addrs: Vec<libc::sockaddr_ll> = vec![unsafe { zeroed() }; BATCH];
    let mut ctrl = vec![[0u64; 16]; BATCH];
    let mut iov: Vec<libc::iovec> = vec![unsafe { zeroed() }; BATCH];
    let mut hdrs: Vec<libc::mmsghdr> = vec![unsafe { zeroed() }; BATCH];
    let mut stats_at = Instant::now();
    let mut batch = Vec::with_capacity(BATCH);
    while !stop.load(Ordering::SeqCst) {
        for i in 0..BATCH {
            iov[i] = libc::iovec { iov_base: bufs[i].as_mut_ptr() as *mut libc::c_void, iov_len: SNAP };
            let h = &mut hdrs[i].msg_hdr;
            h.msg_name = &mut addrs[i] as *mut _ as *mut libc::c_void;
            h.msg_namelen = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            h.msg_iov = &mut iov[i];
            h.msg_iovlen = 1;
            h.msg_control = ctrl[i].as_mut_ptr() as *mut libc::c_void;
            h.msg_controllen = size_of::<[u64; 16]>();
            h.msg_flags = 0;
            hdrs[i].msg_len = 0;
        }
        let n = unsafe { libc::recvmmsg(fd.as_raw_fd(), hdrs.as_mut_ptr(), BATCH as libc::c_uint, libc::MSG_WAITFORONE, std::ptr::null_mut()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EAGAIN | libc::EINTR) => {}
                _ => return Err(format!("recvmmsg: {e}")),
            }
        }
        let now = SystemTime::now();
        for i in 0..n.max(0) as usize {
            let got = hdrs[i].msg_len as usize;
            let a = &addrs[i];
            let (mut at, mut len, mut net_off, mut vlan) = (now, got as u32, None, None);
            unsafe {
                let mut c = libc::CMSG_FIRSTHDR(&hdrs[i].msg_hdr);
                while !c.is_null() {
                    let data = libc::CMSG_DATA(c);
                    match ((*c).cmsg_level, (*c).cmsg_type) {
                        (libc::SOL_SOCKET, libc::SCM_TIMESTAMPNS) => {
                            let ts: libc::timespec = std::ptr::read_unaligned(data as *const libc::timespec);
                            at = UNIX_EPOCH + Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32);
                        }
                        (SOL_PACKET, PACKET_AUXDATA) => {
                            let aux: TpacketAuxdata = std::ptr::read_unaligned(data as *const TpacketAuxdata);
                            len = aux.len;
                            net_off = Some(aux.net);
                            if aux.status & TP_STATUS_VLAN_VALID != 0 {
                                vlan = Some(aux.vlan_tci);
                            }
                        }
                        _ => {}
                    }
                    c = libc::CMSG_NXTHDR(&hdrs[i].msg_hdr, c);
                }
            }
            let data = bufs[i][..got.min(SNAP)].to_vec();
            let hatype = a.sll_hatype;
            let protocol = u16::from_be(a.sll_protocol);
            let net_off = net_off.unwrap_or(if matches!(hatype, ARPHRD_ETHER | ARPHRD_LOOPBACK) { 14 } else { 0 });
            let tuple = tuple_of(protocol, &data, net_off as usize);
            batch.push(Packet { n: 0, at, ifindex: a.sll_ifindex as u32, pkttype: a.sll_pkttype, hatype, protocol, len, net_off, vlan, data, tuple });
        }
        let stats = (stats_at.elapsed() >= Duration::from_secs(1)).then(|| {
            stats_at = Instant::now();
            let mut st = TpacketStats::default();
            let mut sl = size_of::<TpacketStats>() as libc::socklen_t;
            // Reading the statistics resets them, so they add up.
            let r = unsafe { libc::getsockopt(fd.as_raw_fd(), SOL_PACKET, PACKET_STATISTICS, &mut st as *mut _ as *mut libc::c_void, &mut sl) };
            (r == 0).then_some(st)
        });
        if batch.is_empty() && stats.is_none() {
            continue;
        }
        let Ok(mut g) = ring.lock() else { return Err("the capture ring's lock was poisoned".into()) };
        for p in batch.drain(..) {
            g.push(p);
        }
        if let Some(Some(st)) = stats {
            if st.drops > 0 {
                warn!(drops = st.drops, packets = st.packets, "the kernel dropped packets: the capture socket's buffer was full");
            }
            g.kernel_drops += st.drops as u64;
            debug!(seen = g.seen, held = g.packets.len(), evicted = g.evicted, kernel_drops = g.kernel_drops, "capture counters");
        }
    }
    Ok(())
}

// ---- Decoding ----------------------------------------------------------------------------------

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn v4(b: &[u8], at: usize) -> Option<IpAddr> {
    Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(b.get(at..at + 4)?).ok()?)))
}
fn v6(b: &[u8], at: usize) -> Option<IpAddr> {
    Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(b.get(at..at + 16)?).ok()?)))
}

/// The EtherType to decode the network header as: the kernel's, or the IP version nibble when
/// the kernel gave none (a tun device without packet info).
fn ethertype(protocol: u16, net: &[u8]) -> u16 {
    match protocol {
        ETH_P_IP | ETH_P_IPV6 | ETH_P_ARP => protocol,
        _ => match net.first().map(|b| b >> 4) {
            Some(4) => ETH_P_IP,
            Some(6) => ETH_P_IPV6,
            _ => protocol,
        },
    }
}

/// An IP header's facts: (protocol, src, dst, header length, payload length on the wire,
/// fragment offset).
struct Ip {
    proto: u8,
    src: IpAddr,
    dst: IpAddr,
    hlen: usize,
    payload: usize,
    frag_off: u16,
}

fn ip(et: u16, b: &[u8]) -> Option<Ip> {
    match et {
        ETH_P_IP => {
            let ihl = (*b.first()? & 0x0f) as usize * 4;
            let total = be16(b, 2)? as usize;
            Some(Ip { proto: *b.get(9)?, src: v4(b, 12)?, dst: v4(b, 16)?, hlen: ihl, payload: total.saturating_sub(ihl), frag_off: be16(b, 6)? & 0x1fff })
        }
        ETH_P_IPV6 => {
            let (mut next, mut off) = (*b.get(6)?, 40usize);
            let plen = be16(b, 4)? as usize;
            let mut frag_off = 0;
            // Hop-by-hop, routing, fragment and destination options come before the transport.
            loop {
                match next {
                    0 | 43 | 60 => {
                        next = *b.get(off)?;
                        off += (*b.get(off + 1)? as usize + 1) * 8;
                    }
                    44 => {
                        next = *b.get(off)?;
                        frag_off = be16(b, off + 2)? >> 3;
                        off += 8;
                    }
                    _ => break,
                }
            }
            Some(Ip { proto: next, src: v6(b, 8)?, dst: v6(b, 24)?, hlen: off, payload: (plen + 40).saturating_sub(off), frag_off })
        }
        _ => None,
    }
}

/// The connection a packet belongs to. An ICMP error quotes the header of the packet that
/// caused it, so it belongs to that packet's connection.
pub fn tuple_of(protocol: u16, data: &[u8], net_off: usize) -> Option<Tuple> {
    let net = data.get(net_off..)?;
    let et = ethertype(protocol, net);
    let h = ip(et, net)?;
    if h.frag_off != 0 {
        return None;
    }
    let l4 = net.get(h.hlen..)?;
    match h.proto {
        6 | 17 => Some(Tuple::ports(h.proto, h.src, be16(l4, 0)?, h.dst, be16(l4, 2)?)),
        1 if matches!(l4.first(), Some(3 | 11 | 12)) => quoted(ETH_P_IP, l4.get(8..)?),
        58 if matches!(l4.first(), Some(1..=4)) => quoted(ETH_P_IPV6, l4.get(8..)?),
        _ => None,
    }
}

fn quoted(et: u16, inner: &[u8]) -> Option<Tuple> {
    let h = ip(et, inner)?;
    let l4 = inner.get(h.hlen..)?;
    matches!(h.proto, 6 | 17).then_some(())?;
    Some(Tuple::ports(h.proto, h.src, be16(l4, 0)?, h.dst, be16(l4, 2)?))
}

/// One protocol layer: its name, its fields, and the bytes it spans in `data`.
#[derive(Clone, Debug)]
pub struct Layer {
    pub name: String,
    pub fields: Vec<(String, String)>,
    pub span: (usize, usize),
}

#[derive(Clone, Debug)]
pub struct Decoded {
    /// tcpdump's one-line summary, without the time and interface.
    pub summary: String,
    pub layers: Vec<Layer>,
}

fn kv(k: &str, v: impl ToString) -> (String, String) {
    (k.to_string(), v.to_string())
}

fn ethertype_name(t: u16) -> &'static str {
    match t {
        ETH_P_IP => "IPv4",
        ETH_P_IPV6 => "IPv6",
        ETH_P_ARP => "ARP",
        ETH_P_8021Q => "802.1Q",
        ETH_P_8021AD => "802.1ad",
        0x88cc => "LLDP",
        0x888e => "EAPOL",
        _ => "?",
    }
}

fn hatype_name(t: u16) -> String {
    match t {
        ARPHRD_ETHER => "ARPHRD_ETHER".into(),
        ARPHRD_LOOPBACK => "ARPHRD_LOOPBACK".into(),
        65534 => "ARPHRD_NONE (no link-layer header: tun)".into(),
        776 => "ARPHRD_SIT".into(),
        778 => "ARPHRD_IPGRE".into(),
        519 => "ARPHRD_RAWIP".into(),
        n => format!("ARPHRD {n}"),
    }
}

pub fn decode(p: &Packet) -> Decoded {
    let d = &p.data;
    let mut layers = vec![];
    let no = p.net_off as usize;
    let mut summary = String::new();
    if no >= 14 && d.len() >= 14 && matches!(p.hatype, ARPHRD_ETHER | ARPHRD_LOOPBACK) {
        let mut f = vec![kv("dst", crate::model::mac(&d[0..6])), kv("src", crate::model::mac(&d[6..12]))];
        let mut off = 12;
        while let Some(t) = be16(d, off) {
            if matches!(t, ETH_P_8021Q | ETH_P_8021AD) {
                f.push(kv("vlan", format!("{} (tci {:#06x}, tpid {t:#06x})", be16(d, off + 2).unwrap_or(0) & 0x0fff, be16(d, off + 2).unwrap_or(0))));
                off += 4;
                continue;
            }
            f.push(kv("ethertype", format!("{t:#06x} {}", ethertype_name(t))));
            break;
        }
        if let Some(v) = p.vlan {
            f.push(kv("vlan (stripped by the NIC)", format!("{} (tci {v:#06x})", v & 0x0fff)));
        }
        f.push(kv("device type", hatype_name(p.hatype)));
        layers.push(Layer { name: "Ethernet".into(), fields: f, span: (0, no.min(d.len())) });
    } else {
        let mut f = vec![kv("device type", hatype_name(p.hatype)), kv("protocol", format!("{:#06x} {}", p.protocol, ethertype_name(p.protocol)))];
        if no > 0 {
            f.push(kv("link header", format!("{no} bytes, not decoded")));
        }
        layers.push(Layer { name: "Link".into(), fields: f, span: (0, no.min(d.len())) });
    }
    let net = d.get(no..).unwrap_or_default();
    let et = ethertype(p.protocol, net);
    match et {
        ETH_P_ARP => summary = arp(net, no, &mut layers),
        ETH_P_IP | ETH_P_IPV6 => summary = ipl(et, net, no, &mut layers),
        o => summary += &format!("ethertype {} ({o:#06x}), length {}", ethertype_name(o), p.len),
    }
    Decoded { summary, layers }
}

fn arp(b: &[u8], base: usize, layers: &mut Vec<Layer>) -> String {
    let (Some(op), Some(hl), Some(pl)) = (be16(b, 6), b.get(4), b.get(5)) else { return "ARP, truncated".into() };
    let (hl, pl) = (*hl as usize, *pl as usize);
    let at = |o: usize, n: usize| b.get(o..o + n);
    let ip = |o: usize| at(o, pl).and_then(|x| <[u8; 4]>::try_from(x).ok()).map(|x| Ipv4Addr::from(x).to_string()).unwrap_or_else(|| "?".into());
    let hw = |o: usize| at(o, hl).map(crate::model::mac).unwrap_or_else(|| "?".into());
    let (sha, spa, tha, tpa) = (hw(8), ip(8 + hl), hw(8 + hl + pl), ip(8 + 2 * hl + pl));
    let len = 8 + 2 * (hl + pl);
    layers.push(Layer {
        name: "ARP".into(),
        fields: vec![
            kv("operation", format!("{op} {}", match op { 1 => "request", 2 => "reply", _ => "?" })),
            kv("sender mac", &sha),
            kv("sender ip", &spa),
            kv("target mac", &tha),
            kv("target ip", &tpa),
        ],
        span: (base, base + len.min(b.len())),
    });
    match op {
        1 => format!("ARP, Request who-has {tpa} tell {spa}, length {len}"),
        2 => format!("ARP, Reply {spa} is-at {sha}, length {len}"),
        o => format!("ARP, op {o}, length {len}"),
    }
}

fn ipl(et: u16, b: &[u8], base: usize, layers: &mut Vec<Layer>) -> String {
    let Some(h) = ip(et, b) else { return format!("{}, truncated", if et == ETH_P_IP { "IP" } else { "IP6" }) };
    let tag = if et == ETH_P_IP { "IP" } else { "IP6" };
    let mut f = vec![kv("src", h.src), kv("dst", h.dst)];
    if et == ETH_P_IP {
        let tos = b[1];
        let flags = be16(b, 6).unwrap_or(0);
        f.extend([
            kv("ttl", b.get(8).copied().unwrap_or(0)),
            kv("protocol", format!("{} ({})", crate::model::ipproto_name(h.proto), h.proto)),
            kv("total length", be16(b, 2).unwrap_or(0)),
            kv("id", format!("{:#06x}", be16(b, 4).unwrap_or(0))),
            kv("flags", [(0x4000, "DF"), (0x2000, "MF")].iter().filter(|(m, _)| flags & m != 0).map(|(_, n)| *n).collect::<Vec<_>>().join(" ")),
            kv("fragment offset", h.frag_off * 8),
            kv("dscp", tos >> 2),
            kv("ecn", tos & 3),
            kv("header length", h.hlen),
            kv("checksum", format!("{:#06x}", be16(b, 10).unwrap_or(0))),
        ]);
    } else {
        let w = be32(b, 0).unwrap_or(0);
        f.extend([
            kv("hop limit", b.get(7).copied().unwrap_or(0)),
            kv("next header", format!("{} ({})", crate::model::ipproto_name(h.proto), h.proto)),
            kv("payload length", be16(b, 4).unwrap_or(0)),
            kv("traffic class", (w >> 20) & 0xff),
            kv("flow label", format!("{:#07x}", w & 0xfffff)),
            kv("headers", format!("{} bytes (40 fixed + {} extension)", h.hlen, h.hlen - 40)),
        ]);
    }
    layers.push(Layer { name: if et == ETH_P_IP { "IPv4".into() } else { "IPv6".into() }, fields: f, span: (base, base + h.hlen.min(b.len())) });
    if h.frag_off != 0 {
        return format!("{tag} {} > {}: fragment at offset {}, length {}", h.src, h.dst, h.frag_off * 8, h.payload);
    }
    let l4 = b.get(h.hlen..).unwrap_or_default();
    let lb = base + h.hlen;
    match h.proto {
        6 => tcp(tag, &h, l4, lb, layers),
        17 => udp(tag, &h, l4, lb, layers),
        1 | 58 => icmp(tag, &h, l4, lb, layers),
        p => format!("{tag} {} > {}: {}, length {}", h.src, h.dst, crate::model::ipproto_name(p), h.payload),
    }
}

fn tcp(tag: &str, h: &Ip, b: &[u8], base: usize, layers: &mut Vec<Layer>) -> String {
    let (Some(sp), Some(dp), Some(seq), Some(ack)) = (be16(b, 0), be16(b, 2), be32(b, 4), be32(b, 8)) else {
        return format!("{tag} {} > {}: tcp, truncated", h.src, h.dst);
    };
    let doff = (b.get(12).copied().unwrap_or(0) >> 4) as usize * 4;
    let fl = b.get(13).copied().unwrap_or(0);
    let win = be16(b, 14).unwrap_or(0);
    let len = h.payload.saturating_sub(doff);
    // tcpdump's letters, in bit order: FIN SYN RST PSH ACK URG ECE CWR.
    let letters: String = [(1, 'F'), (2, 'S'), (4, 'R'), (8, 'P'), (16, '.'), (32, 'U'), (64, 'E'), (128, 'W')].iter().filter(|(m, _)| fl & m != 0).map(|(_, c)| *c).collect();
    let names: Vec<&str> = [(1, "FIN"), (2, "SYN"), (4, "RST"), (8, "PSH"), (16, "ACK"), (32, "URG"), (64, "ECE"), (128, "CWR")].iter().filter(|(m, _)| fl & m != 0).map(|(_, n)| *n).collect();
    let opts = tcp_options(b.get(20..doff.min(b.len())).unwrap_or_default());
    let mut s = format!("{tag} {}.{sp} > {}.{dp}: Flags [{letters}]", h.src, h.dst);
    if len > 0 {
        s += &format!(", seq {seq}:{}", seq.wrapping_add(len as u32));
    } else if fl & 0x07 != 0 || fl & 0x10 == 0 {
        s += &format!(", seq {seq}");
    }
    if fl & 0x10 != 0 {
        s += &format!(", ack {ack}");
    }
    s += &format!(", win {win}");
    if !opts.is_empty() {
        s += &format!(", options [{}]", opts.join(","));
    }
    s += &format!(", length {len}");
    layers.push(Layer {
        name: "TCP".into(),
        fields: vec![
            kv("sport", sp),
            kv("dport", dp),
            kv("seq", seq),
            kv("ack", if fl & 0x10 != 0 { ack.to_string() } else { format!("{ack} (ACK not set)") }),
            kv("flags", format!("{fl:#04x} {}", names.join(" "))),
            kv("window", format!("{win} (unscaled)")),
            kv("header length", doff),
            kv("options", if opts.is_empty() { "-".into() } else { opts.join(", ") }),
            kv("payload", format!("{len} bytes")),
            kv("checksum", format!("{:#06x}", be16(b, 16).unwrap_or(0))),
        ],
        span: (base, base + doff.min(b.len())),
    });
    s
}

fn tcp_options(mut b: &[u8]) -> Vec<String> {
    let mut out = vec![];
    while let Some(&kind) = b.first() {
        match kind {
            0 => {
                out.push("eol".into());
                break;
            }
            1 => {
                out.push("nop".into());
                b = &b[1..];
                continue;
            }
            _ => {}
        }
        let Some(&len) = b.get(1) else { break };
        let len = len as usize;
        if len < 2 || len > b.len() {
            out.push(format!("opt-{kind} truncated"));
            break;
        }
        let v = &b[2..len];
        out.push(match kind {
            2 if v.len() == 2 => format!("mss {}", u16::from_be_bytes([v[0], v[1]])),
            3 if v.len() == 1 => format!("wscale {}", v[0]),
            4 => "sackOK".into(),
            5 => format!("sack {}", v.len() / 8),
            8 if v.len() == 8 => format!("TS val {} ecr {}", u32::from_be_bytes(v[0..4].try_into().unwrap_or_default()), u32::from_be_bytes(v[4..8].try_into().unwrap_or_default())),
            30 => "mptcp".into(),
            34 => "tfo".into(),
            k => format!("opt-{k}"),
        });
        b = &b[len..];
    }
    out
}

fn udp(tag: &str, h: &Ip, b: &[u8], base: usize, layers: &mut Vec<Layer>) -> String {
    let (Some(sp), Some(dp), Some(ulen)) = (be16(b, 0), be16(b, 2), be16(b, 4)) else {
        return format!("{tag} {} > {}: udp, truncated", h.src, h.dst);
    };
    let len = (ulen as usize).saturating_sub(8);
    layers.push(Layer {
        name: "UDP".into(),
        fields: vec![kv("sport", sp), kv("dport", dp), kv("length", ulen), kv("checksum", format!("{:#06x}", be16(b, 6).unwrap_or(0))), kv("payload", format!("{len} bytes"))],
        span: (base, base + 8.min(b.len())),
    });
    let head = format!("{tag} {}.{sp} > {}.{dp}: ", h.src, h.dst);
    if (sp == 53 || dp == 53 || sp == 5353 || dp == 5353)
        && let Some(s) = dns(b.get(8..).unwrap_or_default(), base + 8, len, layers)
    {
        return head + &s;
    }
    head + &format!("UDP, length {len}")
}

fn dns_type(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        n => format!("TYPE{n}"),
    }
}

/// A DNS header and its first question, as far as the capture holds them.
fn dns(b: &[u8], base: usize, len: usize, layers: &mut Vec<Layer>) -> Option<String> {
    let (id, flags, qd, an, ns, ar) = (be16(b, 0)?, be16(b, 2)?, be16(b, 4)?, be16(b, 6)?, be16(b, 8)?, be16(b, 10)?);
    let response = flags & 0x8000 != 0;
    let rcode = flags & 0x0f;
    let mut name = String::new();
    let mut off = 12;
    let mut q = None;
    if qd > 0 {
        loop {
            let l = *b.get(off)? as usize;
            if l == 0 {
                off += 1;
                break;
            }
            if l & 0xc0 != 0 {
                name += "…";
                off += 2;
                break;
            }
            name += &String::from_utf8_lossy(b.get(off + 1..off + 1 + l)?);
            name.push('.');
            off += 1 + l;
        }
        q = be16(b, off).map(dns_type);
    }
    let rc = ["NoError", "FormErr", "ServFail", "NXDomain", "NotImp", "Refused"].get(rcode as usize).copied().unwrap_or("rcode?");
    let qtext = q.as_ref().map(|t| format!("{t}? {}", if name.is_empty() { "." } else { &name })).unwrap_or_default();
    layers.push(Layer {
        name: "DNS".into(),
        fields: vec![
            kv("id", id),
            kv("kind", if response { "response" } else { "query" }),
            kv("flags", format!("{flags:#06x}{}{}", if flags & 0x0100 != 0 { " RD" } else { "" }, if flags & 0x0080 != 0 { " RA" } else { "" })),
            kv("rcode", rc),
            kv("question", if qtext.is_empty() { "-".into() } else { qtext.clone() }),
            kv("counts", format!("qd {qd}, an {an}, ns {ns}, ar {ar}")),
        ],
        span: (base, base + off.min(b.len())),
    });
    Some(if response {
        let rc = if rcode == 0 { String::new() } else { format!(" {rc}") };
        format!("{id}{rc} {an}/{ns}/{ar} {qtext} ({len})")
    } else {
        format!("{id}{} {qtext} ({len})", if flags & 0x0100 != 0 { "+" } else { "" })
    })
}

fn icmp(tag: &str, h: &Ip, b: &[u8], base: usize, layers: &mut Vec<Layer>) -> String {
    let (Some(&t), Some(&c)) = (b.first(), b.get(1)) else { return format!("{tag} {} > {}: icmp, truncated", h.src, h.dst) };
    let v6 = h.proto == 58;
    let echo = |kind: &str| format!("{kind}, id {}, seq {}, length {}", be16(b, 4).unwrap_or(0), be16(b, 6).unwrap_or(0), h.payload);
    let quoted_text = || {
        let et = if v6 { ETH_P_IPV6 } else { ETH_P_IP };
        quoted(et, b.get(8..).unwrap_or_default()).map(|q| format!(" for {} {}.{} > {}.{}", crate::model::ipproto_name(q.proto), q.src, q.sport.unwrap_or(0), q.dst, q.dport.unwrap_or(0))).unwrap_or_default()
    };
    let text = match (v6, t) {
        (false, 8) => echo("echo request"),
        (false, 0) => echo("echo reply"),
        (false, 3) => {
            let what = match c {
                0 => "net unreachable".to_string(),
                1 => "host unreachable".into(),
                2 => "protocol unreachable".into(),
                3 => "port unreachable".into(),
                4 => format!("unreachable - need to frag (mtu {})", be16(b, 6).unwrap_or(0)),
                9 | 10 | 13 => "unreachable - admin prohibited".into(),
                c => format!("unreachable code {c}"),
            };
            format!("{what}{}", quoted_text())
        }
        (false, 11) => format!("time exceeded in-transit{}", quoted_text()),
        (false, 5) => format!("redirect to {}", v4(b, 4).map(|a| a.to_string()).unwrap_or_default()),
        (true, 128) => echo("echo request"),
        (true, 129) => echo("echo reply"),
        (true, 1) => format!("destination unreachable code {c}{}", quoted_text()),
        (true, 2) => format!("packet too big, mtu {}{}", be32(b, 4).unwrap_or(0), quoted_text()),
        (true, 3) => format!("time exceeded in-transit{}", quoted_text()),
        (true, 133) => "router solicitation".into(),
        (true, 134) => "router advertisement".into(),
        (true, 135) => format!("neighbor solicitation, who has {}", v6_at(b, 8)),
        (true, 136) => format!("neighbor advertisement, tgt is {}", v6_at(b, 8)),
        (true, 143) => "multicast listener report v2".into(),
        (_, t) => format!("type {t}, code {c}"),
    };
    layers.push(Layer {
        name: if v6 { "ICMPv6".into() } else { "ICMP".into() },
        fields: vec![kv("type", t), kv("code", c), kv("meaning", &text), kv("checksum", format!("{:#06x}", be16(b, 2).unwrap_or(0)))],
        span: (base, base + 8.min(b.len())),
    });
    if v6 {
        format!("{tag} {} > {}: ICMP6, {text}, length {}", h.src, h.dst, h.payload)
    } else {
        format!("{tag} {} > {}: ICMP {text}", h.src, h.dst)
    }
}

fn v6_at(b: &[u8], at: usize) -> String {
    v6(b, at).map(|a| a.to_string()).unwrap_or_else(|| "?".into())
}

// ---- pcap ------------------------------------------------------------------------------------

const LINKTYPE_LINUX_SLL2: u32 = 276;

/// Write packets as a nanosecond pcap (pcap-savefile(5)) with SLL2 headers, which keep each
/// packet's interface index and direction.
#[instrument(level = "info", skip(packets), fields(packets = packets.len()), err)]
pub fn write_pcap(path: &Path, packets: &[&Packet]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut w = io::BufWriter::new(std::fs::File::create(path)?);
    w.write_all(&0xa1b2_3c4du32.to_le_bytes())?;
    w.write_all(&2u16.to_le_bytes())?;
    w.write_all(&4u16.to_le_bytes())?;
    w.write_all(&0i32.to_le_bytes())?;
    w.write_all(&0u32.to_le_bytes())?;
    w.write_all(&(SNAP as u32 + 20).to_le_bytes())?;
    w.write_all(&LINKTYPE_LINUX_SLL2.to_le_bytes())?;
    for p in packets {
        let no = (p.net_off as usize).min(p.data.len());
        let payload = &p.data[no..];
        let ts = p.at.duration_since(UNIX_EPOCH).unwrap_or_default();
        let mut sll = [0u8; 20];
        sll[0..2].copy_from_slice(&p.protocol.to_be_bytes());
        sll[4..8].copy_from_slice(&p.ifindex.to_be_bytes());
        sll[8..10].copy_from_slice(&p.hatype.to_be_bytes());
        sll[10] = p.pkttype;
        if no >= 12 && matches!(p.hatype, ARPHRD_ETHER | ARPHRD_LOOPBACK) {
            sll[11] = 6;
            sll[12..18].copy_from_slice(&p.data[6..12]);
        }
        let orig = 20 + (p.len as usize).saturating_sub(p.net_off as usize);
        w.write_all(&(ts.as_secs() as u32).to_le_bytes())?;
        w.write_all(&ts.subsec_nanos().to_le_bytes())?;
        w.write_all(&((20 + payload.len()) as u32).to_le_bytes())?;
        w.write_all(&(orig as u32).to_le_bytes())?;
        w.write_all(&sll)?;
        w.write_all(payload)?;
    }
    w.flush()?;
    info!(path = %path.display(), "pcap written");
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn eth(src: [u8; 6], dst: [u8; 6], et: u16) -> Vec<u8> {
        [dst.to_vec(), src.to_vec(), et.to_be_bytes().to_vec()].concat()
    }

    fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], payload_len: usize) -> Vec<u8> {
        let mut b = vec![0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0, 64, proto, 0, 0];
        b[2..4].copy_from_slice(&((20 + payload_len) as u16).to_be_bytes());
        b.extend(src);
        b.extend(dst);
        b
    }

    /// A SYN from 192.168.1.5:51234 to 1.1.1.1:443, as an Ethernet frame.
    pub fn syn() -> Packet {
        let mut tcp = vec![0xc8, 0x22, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0xa0, 0x02, 0xfa, 0xf0, 0, 0, 0, 0];
        tcp.extend([2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 7, 0, 0, 0, 0, 1, 3, 3, 7]);
        let data = [eth([2, 0, 0, 0, 0, 5], [2, 0, 0, 0, 0, 1], ETH_P_IP), ipv4(6, [192, 168, 1, 5], [1, 1, 1, 1], tcp.len()), tcp].concat();
        let len = data.len() as u32;
        let tuple = tuple_of(ETH_P_IP, &data, 14);
        Packet { n: 1, at: UNIX_EPOCH + Duration::new(1_800_000_000, 123_456_789), ifindex: 2, pkttype: 4, hatype: ARPHRD_ETHER, protocol: ETH_P_IP, len, net_off: 14, vlan: None, data, tuple }
    }

    /// A DNS query on a tun device (no link-layer header).
    fn dns_query() -> Packet {
        let mut q = vec![0x30, 0x39, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in ["example", "com"] {
            q.push(l.len() as u8);
            q.extend(l.as_bytes());
        }
        q.extend([0, 0, 1, 0, 1]);
        let mut udp = vec![0xd4, 0x31, 0, 53, 0, 0, 0, 0];
        udp[4..6].copy_from_slice(&((8 + q.len()) as u16).to_be_bytes());
        let data = [ipv4(17, [100, 64, 0, 2], [100, 100, 100, 100], udp.len() + q.len()), udp, q].concat();
        Packet { n: 2, at: UNIX_EPOCH, ifindex: 5, pkttype: 4, hatype: 65534, protocol: ETH_P_IP, len: data.len() as u32, net_off: 0, vlan: None, tuple: tuple_of(ETH_P_IP, &data, 0), data }
    }

    #[test]
    fn a_syn_reads_like_tcpdump() {
        let p = syn();
        let d = decode(&p);
        assert_eq!(d.summary, "IP 192.168.1.5.51234 > 1.1.1.1.443: Flags [S], seq 1, win 64240, options [mss 1460,sackOK,TS val 7 ecr 0,nop,wscale 7], length 0");
        assert_eq!(d.layers.iter().map(|l| l.name.as_str()).collect::<Vec<_>>(), ["Ethernet", "IPv4", "TCP"]);
        assert_eq!(d.layers[0].fields[1], kv("src", "02:00:00:00:00:05"));
        assert_eq!(p.tuple, Some(Tuple::ports(6, "192.168.1.5".parse().unwrap(), 51234, "1.1.1.1".parse().unwrap(), 443)));
    }

    #[test]
    fn a_dns_query_on_tun_names_its_question() {
        let d = decode(&dns_query());
        assert_eq!(d.summary, "IP 100.64.0.2.54321 > 100.100.100.100.53: 12345+ A? example.com. (29)");
        assert_eq!(d.layers[0].name, "Link");
    }

    #[test]
    fn an_icmp_error_belongs_to_the_connection_it_quotes() {
        let s = syn();
        let quoted = &s.data[14..14 + 28];
        let mut icmp = vec![3, 3, 0, 0, 0, 0, 0, 0];
        icmp.extend(quoted);
        let data = [ipv4(1, [1, 1, 1, 1], [192, 168, 1, 5], icmp.len()), icmp].concat();
        let t = tuple_of(ETH_P_IP, &data, 0);
        assert_eq!(t, s.tuple);
        let p = Packet { data, net_off: 0, hatype: 65534, tuple: t, ..syn() };
        assert_eq!(decode(&p).summary, "IP 1.1.1.1 > 192.168.1.5: ICMP port unreachable for tcp 192.168.1.5.51234 > 1.1.1.1.443");
    }

    #[test]
    fn truncated_packets_decode_without_panicking() {
        let p = syn();
        for cut in 0..p.data.len() {
            let q = Packet { data: p.data[..cut].to_vec(), ..p.clone() };
            let _ = decode(&q);
            let _ = tuple_of(q.protocol, &q.data, 14);
        }
    }

    #[test]
    fn the_ring_keeps_the_newest() {
        let mut r = Ring { cap: 2, ..Ring::default() };
        for _ in 0..3 {
            r.push(syn());
        }
        assert_eq!(r.packets.iter().map(|p| p.n).collect::<Vec<_>>(), [2, 3]);
        assert_eq!((r.seen, r.evicted), (3, 1));
    }

    #[test]
    fn pcap_has_a_header_and_sll2_records() {
        let dir = std::env::temp_dir().join(format!("netpath-test-{}", std::process::id()));
        let path = dir.join("t.pcap");
        let (a, b) = (syn(), dns_query());
        write_pcap(&path, &[&a, &b]).unwrap();
        let f = std::fs::read(&path).unwrap();
        assert_eq!(&f[0..4], &[0x4d, 0x3c, 0xb2, 0xa1]);
        assert_eq!(u32::from_le_bytes(f[20..24].try_into().unwrap()), 276);
        let incl = u32::from_le_bytes(f[32..36].try_into().unwrap()) as usize;
        assert_eq!(incl, 20 + a.data.len() - 14);
        // SLL2: protocol, ifindex, hatype, pkttype, address length, then the source MAC.
        let sll = &f[40..60];
        assert_eq!(&sll[0..2], &[0x08, 0x00]);
        assert_eq!(&sll[4..8], &[0, 0, 0, 2]);
        assert_eq!((sll[10], sll[11]), (4, 6));
        assert_eq!(f[60] >> 4, 4, "the IP header follows");
        if std::env::var("NETPATH_KEEP_PCAP").is_err() {
            let _ = std::fs::remove_dir_all(&dir);
        } else {
            eprintln!("kept {}", path.display());
        }
    }
}
