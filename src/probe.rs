//! TTL probes, traceroute style: send packets with TTL 1, 2, 3, … and read the ICMP time
//! exceeded each router returns (RFC 792, RFC 4443). Three methods:
//!
//! - ICMP echo, with a constant checksum (the padding word cancels the sequence number), so
//!   routers that hash the ICMP header see one flow.
//! - UDP: to the flow's port with a fixed source port, or classic traceroute's 33434 + n.
//! - TCP SYN: to the flow's port with a fixed source port, half-open (the kernel resets the
//!   SYN-ACK, since no socket is connected on that port).
//!
//! With a fixed 5-tuple every probe hashes to the same path through ECMP routers, as Paris
//! traceroute does (Augustin et al., IMC 2006). Sending raw needs CAP_NET_RAW.
//!
//! IPv4 probes are written whole (IP_HDRINCL) and numbered by IP ID. IPv6 has no IP ID, and raw
//! IPv6 sockets don't take a header, so IPv6 probes are numbered in the transport header or the
//! payload, and the IPv6 headers shown are rebuilt from the socket options.

use std::{
    net::{IpAddr, SocketAddr},
    os::fd::OwnedFd,
    time::{Duration, Instant},
};

use tracing::{debug, info, info_span, instrument, warn};

use crate::{
    active::{Active, Form, Method, Pkt, Try},
    raw,
};

const TRIES: u8 = 3;
const GAP: Duration = Duration::from_millis(15);
const LINGER: Duration = Duration::from_millis(2500);
const PAYLOAD: &[u8] = b"netpath probe";
const BASE_PORT: u16 = 33434;

fn be16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn ip_of(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(b).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(b).ok()?)),
        _ => None,
    }
}

pub fn icmp4_name(t: u8, c: u8) -> String {
    match (t, c) {
        (0, _) => "echo reply".into(),
        (11, 0) => "time exceeded in transit".into(),
        (11, 1) => "fragment reassembly time exceeded".into(),
        (3, 0) => "net unreachable !N".into(),
        (3, 1) => "host unreachable !H".into(),
        (3, 2) => "protocol unreachable !P".into(),
        (3, 3) => "port unreachable".into(),
        (3, 4) => "fragmentation needed !F".into(),
        (3, 9) | (3, 10) | (3, 13) => format!("administratively prohibited (code {c}) !X"),
        (3, c) => format!("destination unreachable code {c} !<{c}>"),
        (12, _) => "parameter problem".into(),
        (t, c) => format!("icmp type {t} code {c}"),
    }
}

pub fn icmp6_name(t: u8, c: u8) -> String {
    match (t, c) {
        (129, _) => "echo reply".into(),
        (3, 0) => "hop limit exceeded in transit".into(),
        (3, 1) => "fragment reassembly time exceeded".into(),
        (1, 0) => "no route to destination !N".into(),
        (1, 1) => "administratively prohibited !X".into(),
        (1, 2) => "beyond scope of source address !S".into(),
        (1, 3) => "address unreachable !H".into(),
        (1, 4) => "port unreachable".into(),
        (1, 5) => "source address failed policy !X".into(),
        (1, 6) => "reject route !X".into(),
        (2, _) => "packet too big !F".into(),
        (4, _) => "parameter problem".into(),
        (t, c) => format!("icmp6 type {t} code {c}"),
    }
}

pub fn tcp_flags(f: u8) -> String {
    match f & 0x17 {
        0x12 => "SYN-ACK".into(),
        0x14 => "RST-ACK".into(),
        0x04 => "RST".into(),
        o => format!("tcp flags {o:#04x}"),
    }
}

/// One probe run's fixed parameters.
pub struct Plan {
    pub dst: IpAddr,
    pub src: IpAddr,
    pub method: Method,
    /// The fixed source port (TCP and UDP), or the ICMP echo identifier.
    pub sport: u16,
    pub ip_id_base: u16,
    pub seq_base: u32,
}

/// What a received packet says about the run.
#[derive(Debug, PartialEq)]
pub struct Answer {
    pub from: IpAddr,
    /// The probe number it answers, when the reply quotes or echoes enough to tell.
    pub seq: Option<u16>,
    pub summary: String,
    /// The destination itself answered.
    pub reached: bool,
    pub ttl: Option<u8>,
}

impl Plan {
    fn v6(&self) -> bool {
        self.dst.is_ipv6()
    }

    pub fn dport(&self, seq: u16) -> u16 {
        match self.method {
            Method::Icmp => 0,
            Method::Udp(None) => BASE_PORT.wrapping_add(seq),
            Method::Udp(Some(p)) | Method::Tcp(p) => p,
        }
    }

    fn pseudo(&self, proto: u8, len: usize) -> u32 {
        match (self.src, self.dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => raw::pseudo_v4(s, d, proto, len),
            (IpAddr::V6(s), IpAddr::V6(d)) => raw::pseudo_v6(s, d, proto, len),
            _ => 0,
        }
    }

    /// The transport header and payload of probe `seq`, checksummed.
    pub fn l4(&self, seq: u16) -> Vec<u8> {
        match self.method {
            Method::Icmp => {
                let mut b = vec![if self.v6() { 128 } else { 8 }, 0, 0, 0];
                b.extend(self.sport.to_be_bytes());
                b.extend(seq.to_be_bytes());
                // seq + !seq is 0xffff whatever seq is, so the checksum never changes.
                b.extend((!seq).to_be_bytes());
                b.extend(PAYLOAD);
                let c = if self.v6() { raw::checksum(&b, self.pseudo(58, b.len())) } else { raw::checksum(&b, 0) };
                b[2..4].copy_from_slice(&c.to_be_bytes());
                b
            }
            Method::Udp(_) => {
                let mut payload = vec![];
                if self.v6() {
                    payload.extend(seq.to_be_bytes());
                }
                payload.extend(PAYLOAD);
                let len = 8 + payload.len();
                let mut b = vec![];
                b.extend(self.sport.to_be_bytes());
                b.extend(self.dport(seq).to_be_bytes());
                b.extend((len as u16).to_be_bytes());
                b.extend([0, 0]);
                b.extend(payload);
                let c = match raw::checksum(&b, self.pseudo(17, len)) {
                    0 => 0xffff,
                    c => c,
                };
                b[6..8].copy_from_slice(&c.to_be_bytes());
                b
            }
            Method::Tcp(_) => {
                let mut b = vec![];
                b.extend(self.sport.to_be_bytes());
                b.extend(self.dport(seq).to_be_bytes());
                b.extend(self.seq_base.wrapping_add(seq as u32).to_be_bytes());
                b.extend([0, 0, 0, 0]);
                // Data offset 6 words (one option), SYN, a common initial window.
                b.extend([0x60, 0x02]);
                b.extend(64240u16.to_be_bytes());
                b.extend([0, 0, 0, 0]);
                let mss: u16 = if self.v6() { 1440 } else { 1460 };
                b.extend([2, 4]);
                b.extend(mss.to_be_bytes());
                let c = raw::checksum(&b, self.pseudo(6, b.len()));
                b[16..18].copy_from_slice(&c.to_be_bytes());
                b
            }
        }
    }

    /// Probe `seq` as it goes on the wire: for IPv4 the whole packet, for IPv6 the payload the
    /// socket takes plus the header the kernel will write (for showing).
    pub fn packet(&self, seq: u16, ttl: u8) -> (Vec<u8>, Vec<u8>) {
        let l4 = self.l4(seq);
        match (self.src, self.dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                let total = 20 + l4.len();
                let mut h = vec![0x45, 0];
                h.extend((total as u16).to_be_bytes());
                h.extend(self.ip_id_base.wrapping_add(seq).to_be_bytes());
                h.extend([0, 0, ttl, self.method.proto(), 0, 0]);
                h.extend(s.octets());
                h.extend(d.octets());
                let c = raw::checksum(&h, 0);
                h[10..12].copy_from_slice(&c.to_be_bytes());
                h.extend(&l4);
                (h.clone(), h)
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                let mut shown = raw::ipv6_header(s, d, if self.method == Method::Icmp { 58 } else { self.method.proto() }, ttl, l4.len());
                shown.extend(&l4);
                (l4, shown)
            }
            _ => (vec![], vec![]),
        }
    }

    /// Which probe a quoted packet (the start of an ICMP error's payload) was.
    fn quoted_seq(&self, q: &[u8]) -> Option<u16> {
        let (proto, dst, l4, ip_id) = match q.first()? >> 4 {
            4 => {
                let ihl = (q[0] & 0x0f) as usize * 4;
                (*q.get(9)?, ip_of(q.get(16..20)?)?, ihl, Some(be16(q, 4)?))
            }
            6 => (*q.get(6)?, ip_of(q.get(24..40)?)?, 40, None),
            _ => return None,
        };
        let want = if self.method == Method::Icmp && self.v6() { 58 } else { self.method.proto() };
        if dst != self.dst || proto != want {
            return None;
        }
        match self.method {
            Method::Icmp => (be16(q, l4 + 4)? == self.sport).then(|| be16(q, l4 + 6))?,
            Method::Tcp(_) => (be16(q, l4)? == self.sport).then(|| be32(q, l4 + 4).map(|s| s.wrapping_sub(self.seq_base) as u16))?,
            Method::Udp(None) => (be16(q, l4)? == self.sport).then(|| be16(q, l4 + 2).map(|p| p.wrapping_sub(BASE_PORT)))?,
            Method::Udp(Some(_)) => {
                if be16(q, l4)? != self.sport {
                    return None;
                }
                match ip_id {
                    Some(id) => Some(id.wrapping_sub(self.ip_id_base)),
                    None => be16(q, l4 + 8),
                }
            }
        }
    }

    /// An IPv4 ICMP packet, IP header included (raw IPv4 sockets return it).
    pub fn icmp4(&self, b: &[u8]) -> Option<Answer> {
        let ihl = (b.first()? & 0x0f) as usize * 4;
        let from = ip_of(b.get(12..16)?)?;
        let (t, c) = (*b.get(ihl)?, *b.get(ihl + 1)?);
        let ttl = Some(*b.get(8)?);
        let summary = icmp4_name(t, c);
        match t {
            0 if self.method == Method::Icmp && be16(b, ihl + 4)? == self.sport => Some(Answer { from, seq: be16(b, ihl + 6), summary, reached: from == self.dst, ttl }),
            3 | 4 | 5 | 11 | 12 => {
                let seq = self.quoted_seq(b.get(ihl + 8..)?)?;
                Some(Answer { from, seq: Some(seq), summary, reached: from == self.dst, ttl })
            }
            _ => None,
        }
    }

    /// An ICMPv6 message, without its IPv6 header (raw IPv6 sockets strip it).
    pub fn icmp6(&self, from: IpAddr, b: &[u8]) -> Option<Answer> {
        let (t, c) = (*b.first()?, *b.get(1)?);
        let summary = icmp6_name(t, c);
        match t {
            129 if self.method == Method::Icmp && be16(b, 4)? == self.sport => Some(Answer { from, seq: be16(b, 6), summary, reached: from == self.dst, ttl: None }),
            1..=4 => Some(Answer { from, seq: Some(self.quoted_seq(b.get(8..)?)?), summary, reached: from == self.dst, ttl: None }),
            _ => None,
        }
    }

    /// A TCP segment from the destination (`seg` starts at the TCP header).
    pub fn tcp(&self, from: IpAddr, seg: &[u8], ttl: Option<u8>) -> Option<Answer> {
        let Method::Tcp(port) = self.method else { return None };
        if from != self.dst || be16(seg, 0)? != port || be16(seg, 2)? != self.sport {
            return None;
        }
        let flags = *seg.get(13)?;
        let seq = (flags & 0x10 != 0).then(|| be32(seg, 8).map(|a| a.wrapping_sub(1).wrapping_sub(self.seq_base) as u16)).flatten();
        Some(Answer { from, seq, summary: tcp_flags(flags), reached: true, ttl })
    }

    /// A UDP datagram from the destination's probed port back to ours.
    pub fn udp(&self, from: IpAddr, dgram: &[u8], ttl: Option<u8>) -> Option<Answer> {
        if !matches!(self.method, Method::Udp(_)) || from != self.dst || be16(dgram, 2)? != self.sport {
            return None;
        }
        Some(Answer { from, seq: None, summary: format!("UDP reply from port {}", be16(dgram, 0)?), reached: true, ttl })
    }
}

/// Pick the source the kernel would use: connect(2) on a UDP socket does the route lookup and
/// sends nothing.
fn pick_source(dst: IpAddr, port: u16, mark: u32) -> Result<IpAddr, String> {
    let fam = if dst.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    let s = raw::socket(fam, libc::SOCK_DGRAM, 0).map_err(|e| format!("socket: {e}"))?;
    if mark != 0 {
        let _ = raw::setsockopt(&s, libc::SOL_SOCKET, libc::SO_MARK, &(mark as libc::c_int));
    }
    raw::connect(&s, SocketAddr::new(dst, port.max(1))).map_err(|e| format!("connect(2) to {dst} for the source address: {e}"))?;
    raw::local_addr(&s).map(|a| a.ip()).map_err(|e| format!("getsockname: {e}"))
}

fn raw_socket(fam: libc::c_int, proto: libc::c_int, what: &str) -> Result<OwnedFd, String> {
    raw::socket(fam, libc::SOCK_RAW, proto).map_err(|e| match e.raw_os_error() {
        Some(libc::EPERM) => format!("probes need cap_net_raw: socket(SOCK_RAW) for {what} answered EPERM (the netpath wrapper grants it)"),
        _ => format!("socket(SOCK_RAW) for {what}: {e}"),
    })
}

/// The name for an address from the system resolver (getnameinfo(3), NI_NAMEREQD).
#[instrument(level = "debug", fields(peer = "resolver"), ret)]
pub fn ptr(ip: IpAddr) -> Result<String, String> {
    let (s, len) = raw::to_storage(SocketAddr::new(ip, 0));
    let mut host = [0 as libc::c_char; 1025];
    let r = unsafe { libc::getnameinfo(&s as *const _ as *const libc::sockaddr, len, host.as_mut_ptr(), host.len() as libc::socklen_t, std::ptr::null_mut(), 0, libc::NI_NAMEREQD) };
    if r != 0 {
        let msg = unsafe { std::ffi::CStr::from_ptr(libc::gai_strerror(r)) };
        return Err(msg.to_string_lossy().into_owned());
    }
    Ok(unsafe { std::ffi::CStr::from_ptr(host.as_ptr()) }.to_string_lossy().into_owned())
}

/// Run one probe to completion, recording into the run `id`.
#[instrument(level = "info", skip(active), fields(peer = "network", method = %method.name()), err(level = "info"))]
pub fn run(active: &Active, id: u32, dst: IpAddr, method: Method, max_ttl: u8, mark: u32, src: Option<IpAddr>) -> Result<(), String> {
    let started = Instant::now();
    let v6 = dst.is_ipv6();
    let fam = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    let mut facts: Vec<(String, String)> = vec![];
    let src = match src.filter(|s| !s.is_unspecified()) {
        Some(s) => {
            facts.push(("source".into(), format!("{s}, the flow's own local address")));
            s
        }
        None => {
            let s = pick_source(dst, match method {
                Method::Icmp => 1,
                m => Plan { dst, src: dst, method: m, sport: 0, ip_id_base: 0, seq_base: 0 }.dport(0),
            }, mark)?;
            facts.push(("source".into(), format!("{s}, from connect(2) on a UDP socket (the kernel's route lookup; nothing sent)")));
            s
        }
    };
    // Hold the source port with a bound socket for the run, so nothing else takes it.
    let (_hold, sport) = match method {
        Method::Icmp => (None, (std::process::id() as u16) ^ (id as u16).wrapping_mul(7919)),
        Method::Udp(_) | Method::Tcp(_) => {
            let ty = if matches!(method, Method::Tcp(_)) { libc::SOCK_STREAM } else { libc::SOCK_DGRAM };
            let s = raw::socket(fam, ty, 0).map_err(|e| format!("socket for the source port: {e}"))?;
            raw::bind(&s, SocketAddr::new(src, 0)).map_err(|e| format!("bind(2) for the source port: {e}"))?;
            let p = raw::local_addr(&s).map_err(|e| format!("getsockname: {e}"))?.port();
            (Some(s), p)
        }
    };
    let nonce = uuid::Uuid::new_v4().as_u128();
    let plan = Plan { dst, src, method, sport, ip_id_base: nonce as u16, seq_base: (nonce >> 32) as u32 };
    match method {
        Method::Icmp => facts.push(("echo identifier".into(), format!("{sport}; the padding word keeps the checksum constant"))),
        Method::Tcp(_) => facts.push(("source port".into(), format!("{sport}, fixed for every probe, held by a bound socket; the kernel resets the SYN-ACK"))),
        Method::Udp(_) => facts.push(("source port".into(), format!("{sport}, fixed for every probe, held by a bound socket"))),
    }
    facts.push(("numbered by".into(), match (method, v6) {
        (Method::Icmp, _) => "ICMP echo sequence".into(),
        (Method::Tcp(_), _) => format!("TCP sequence number (base {})", plan.seq_base),
        (Method::Udp(None), _) => format!("destination port ({BASE_PORT} + probe)"),
        (Method::Udp(Some(_)), false) => format!("IP ID (base {:#06x})", plan.ip_id_base),
        (Method::Udp(Some(_)), true) => "the first two payload bytes".into(),
    }));
    facts.push(("schedule".into(), format!("{TRIES} probes per TTL, 1 to {max_ttl}, {} ms apart; replies wait {} s after the last", GAP.as_millis(), LINGER.as_secs_f32())));

    let send = if v6 { raw_socket(fam, if method == Method::Icmp { libc::IPPROTO_ICMPV6 } else { method.proto() as libc::c_int }, "sending")? } else { raw_socket(fam, libc::IPPROTO_RAW, "sending")? };
    if v6 {
        if method != Method::Icmp {
            let off: libc::c_int = if matches!(method, Method::Tcp(_)) { 16 } else { 6 };
            raw::setsockopt(&send, libc::IPPROTO_IPV6, libc::IPV6_CHECKSUM, &off).map_err(|e| format!("IPV6_CHECKSUM: {e}"))?;
        }
        raw::bind(&send, SocketAddr::new(src, 0)).map_err(|e| format!("bind(2) to {src}: {e}"))?;
        facts.push(("ipv6 headers".into(), "rebuilt for display from the socket options; raw IPv6 sockets never return them, and the kernel may set a flow label".into()));
    }
    facts.push(("mark".into(), if mark == 0 {
        "none".into()
    } else {
        match raw::setsockopt(&send, libc::SOL_SOCKET, libc::SO_MARK, &(mark as libc::c_int)) {
            Ok(()) => format!("{mark:#x} (SO_MARK), the flow's socket mark, so policy routing matches it"),
            Err(e) => {
                warn!(mark, error = %e, "SO_MARK refused; probing unmarked");
                format!("{mark:#x} wanted, SO_MARK refused ({e}); probes went unmarked")
            }
        }
    }));
    let icmp = raw_socket(fam, if v6 { libc::IPPROTO_ICMPV6 } else { libc::IPPROTO_ICMP }, "ICMP replies")?;
    let l4 = match method {
        Method::Icmp => None,
        m => Some(raw_socket(fam, m.proto() as libc::c_int, "replies from the destination")?),
    };
    active.update(id, |r| r.facts = facts);
    info!(%src, sport, mark, max_ttl, "probe sockets open; sending");

    let fds: Vec<&OwnedFd> = std::iter::once(&icmp).chain(l4.as_ref()).collect();
    let mut buf = vec![0u8; 2048];
    let mut sent = 0u16;
    let mut dest: Option<u8> = None;
    let mut sent_at: Vec<Instant> = vec![];
    let mut last_send = Instant::now();
    let mut answered: Vec<bool> = vec![];
    let mut drain = |sent_at: &[Instant], answered: &mut Vec<bool>, dest: &mut Option<u8>| {
        let mut socks: Vec<(&OwnedFd, bool)> = vec![(&icmp, true)];
        if let Some(s) = &l4 {
            socks.push((s, false));
        }
        for (s, is_icmp) in socks {
            while let Ok(Some((n, from))) = raw::recv_from(s, &mut buf) {
                let b = &buf[..n];
                let at = Instant::now();
                // IPv4 raw sockets hand over the IP header; IPv6 raw sockets don't.
                let (ans, shown) = if v6 {
                    let a = if is_icmp { plan.icmp6(from.ip(), b) } else if matches!(method, Method::Tcp(_)) { plan.tcp(from.ip(), b, None) } else { plan.udp(from.ip(), b, None) };
                    let IpAddr::V6(me) = src else { continue };
                    let IpAddr::V6(f) = from.ip() else { continue };
                    let nh = if is_icmp { 58 } else { method.proto() };
                    let mut shown = raw::ipv6_header(f, me, nh, 0, b.len());
                    shown.extend(b);
                    (a, shown)
                } else {
                    let ihl = (b.first().copied().unwrap_or(0x45) & 0x0f) as usize * 4;
                    let from_ip = ip_of(b.get(12..16).unwrap_or_default()).unwrap_or(from.ip());
                    let ttl = b.get(8).copied();
                    let a = if is_icmp {
                        plan.icmp4(b)
                    } else if matches!(method, Method::Tcp(_)) {
                        plan.tcp(from_ip, b.get(ihl..).unwrap_or_default(), ttl)
                    } else {
                        plan.udp(from_ip, b.get(ihl..).unwrap_or_default(), ttl)
                    };
                    (a, b.to_vec())
                };
                let Some(a) = ans else { continue };
                let idx = a.seq.map(|s| s as usize).filter(|s| *s < sent_at.len());
                let rtt = idx.map(|i| at.duration_since(sent_at[i]));
                let ttl_sent = idx.map(|i| (i / TRIES as usize) as u8 + 1);
                debug!(from = %a.from, seq = ?a.seq, summary = %a.summary, reached = a.reached, rtt_ms = rtt.map(|r| r.as_secs_f64() * 1000.0), "probe reply");
                if a.reached
                    && let Some(t) = ttl_sent
                    && dest.is_none_or(|d| t < d)
                {
                    *dest = Some(t);
                }
                if let Some(i) = idx {
                    answered[i] = true;
                }
                let mut p = Pkt::new(a.from, a.summary.clone(), shown, Form::Ip);
                p.answers = idx;
                p.rtt = rtt;
                p.ttl = a.ttl;
                let d = *dest;
                active.update(id, |r| {
                    r.got.push(p);
                    let g = r.got.len() - 1;
                    if let Some(i) = idx
                        && let Some(t) = r.tries.get_mut(i)
                        && t.reply.is_none()
                    {
                        t.reply = Some(g);
                    }
                    r.dest_ttl = d;
                });
            }
        }
    };
    'ttl: for ttl in 1..=max_ttl {
        for _ in 0..TRIES {
            let seq = sent;
            let (wire, shown) = plan.packet(seq, ttl);
            if v6 {
                let _ = raw::setsockopt(&send, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, &(ttl as libc::c_int));
            }
            let to = SocketAddr::new(dst, 0);
            match raw::send_to(&send, &wire, to) {
                Ok(_) => {}
                Err(e) => {
                    warn!(ttl, error = %e, "probe send failed; stopping");
                    return Err(format!("sendto(2) at TTL {ttl}: {e}"));
                }
            }
            let now = Instant::now();
            sent_at.push(now);
            answered.push(false);
            last_send = now;
            let summary = format!("{} ttl {ttl} to {dst}", method.name());
            active.update(id, |r| {
                r.sent.push(Pkt::new(dst, summary, shown, Form::Ip));
                r.tries.push(Try { ttl, sent: seq as usize, reply: None });
            });
            sent += 1;
            raw::wait(&fds, GAP);
            drain(&sent_at, &mut answered, &mut dest);
        }
        if dest.is_some_and(|d| d <= ttl) {
            debug!(ttl, dest = ?dest, "destination answered; no higher TTLs sent");
            break 'ttl;
        }
    }
    while last_send.elapsed() < LINGER {
        let done = dest.is_some_and(|d| answered.iter().take(d as usize * TRIES as usize).all(|a| *a));
        if done {
            debug!("every probe up to the destination answered; not waiting longer");
            break;
        }
        raw::wait(&fds, Duration::from_millis(50));
        drain(&sent_at, &mut answered, &mut dest);
    }
    // Names for every responder, looked up in parallel.
    let responders: std::collections::BTreeSet<IpAddr> = active.with(id, |r| r.got.iter().map(|p| p.peer).collect()).unwrap_or_default();
    let parent = tracing::Span::current();
    let names: Vec<(IpAddr, Result<String, String>)> = std::thread::scope(|s| {
        let hs: Vec<_> = responders
            .iter()
            .map(|ip| {
                let parent = parent.clone();
                s.spawn(move || {
                    let _e = info_span!(parent: &parent, "ptr").entered();
                    (*ip, ptr(*ip))
                })
            })
            .collect();
        hs.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let named = names.iter().filter(|(_, r)| r.is_ok()).count();
    active.update(id, |r| r.names.extend(names));
    let replies = answered.iter().filter(|a| **a).count();
    info!(sent, replies, dest_ttl = ?dest, responders = responders.len(), named, ms = started.elapsed().as_millis() as u64, "probe finished");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(method: Method, dst: &str, src: &str) -> Plan {
        Plan { dst: dst.parse().unwrap(), src: src.parse().unwrap(), method, sport: 40000, ip_id_base: 0x1000, seq_base: 1_000_000 }
    }

    /// An ICMP time exceeded from `router` quoting the first 28 bytes of `probe`.
    fn time_exceeded_v4(router: [u8; 4], probe: &[u8]) -> Vec<u8> {
        let mut b = vec![0x45, 0, 0, 56, 0, 0, 0, 0, 250, 1, 0, 0];
        b.extend(router);
        b.extend([192, 168, 1, 161]);
        b.extend([11, 0, 0, 0, 0, 0, 0, 0]);
        b.extend(&probe[..28]);
        b
    }

    #[test]
    fn ipv4_probes_checksum_and_match_their_errors() {
        for m in [Method::Icmp, Method::Udp(None), Method::Udp(Some(443)), Method::Tcp(443)] {
            let p = plan(m, "1.1.1.1", "192.168.1.161");
            let (wire, shown) = p.packet(7, 3);
            assert_eq!(wire, shown);
            assert_eq!(raw::checksum(&wire[..20], 0), 0, "{m:?}: IP header checksum");
            assert_eq!(wire[8], 3, "TTL");
            let l4 = &wire[20..];
            let start = if m == Method::Icmp { 0 } else { raw::pseudo_v4("192.168.1.161".parse().unwrap(), "1.1.1.1".parse().unwrap(), m.proto(), l4.len()) };
            assert_eq!(raw::checksum(l4, start), 0, "{m:?}: transport checksum");
            let a = p.icmp4(&time_exceeded_v4([10, 0, 0, 1], &wire)).expect("matched");
            assert_eq!((a.from.to_string(), a.seq, a.reached, a.ttl), ("10.0.0.1".into(), Some(7), false, Some(250)), "{m:?}");
            assert_eq!(a.summary, "time exceeded in transit");
            // Another flow's error doesn't match.
            let other = plan(m, "8.8.8.8", "192.168.1.161").packet(7, 3).0;
            assert!(p.icmp4(&time_exceeded_v4([10, 0, 0, 1], &other)).is_none(), "{m:?}");
        }
    }

    #[test]
    fn icmp_checksum_is_constant_across_probes() {
        let p = plan(Method::Icmp, "1.1.1.1", "192.168.1.161");
        let c: std::collections::BTreeSet<u16> = (0..90).map(|s| be16(&p.l4(s), 2).unwrap()).collect();
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn destination_replies() {
        let p = plan(Method::Tcp(443), "1.1.1.1", "192.168.1.161");
        // SYN-ACK acking probe 4's sequence number.
        let mut seg = vec![0x01, 0xbb, 0x9c, 0x40, 0, 0, 0, 1];
        seg.extend((1_000_000u32 + 4 + 1).to_be_bytes());
        seg.extend([0x50, 0x12, 0xff, 0xff, 0, 0, 0, 0]);
        let a = p.tcp("1.1.1.1".parse().unwrap(), &seg, Some(57)).unwrap();
        assert_eq!((a.seq, a.summary.as_str(), a.reached), (Some(4), "SYN-ACK", true));
        assert!(p.tcp("1.0.0.1".parse().unwrap(), &seg, None).is_none(), "from someone else");

        let p = plan(Method::Icmp, "2001:db8::1", "2001:db8::2");
        let mut reply = p.l4(9);
        reply[0] = 129;
        let a = p.icmp6("2001:db8::1".parse().unwrap(), &reply).unwrap();
        assert_eq!((a.seq, a.reached), (Some(9), true));

        // An IPv6 hop limit exceeded quoting a UDP probe numbered in its payload.
        let p = plan(Method::Udp(Some(53)), "2001:db8::1", "2001:db8::2");
        let (_, shown) = p.packet(5, 2);
        let mut err = vec![3, 0, 0, 0, 0, 0, 0, 0];
        err.extend(&shown);
        let a = p.icmp6("2001:db8:ffff::1".parse().unwrap(), &err).unwrap();
        assert_eq!((a.seq, a.reached, a.summary.as_str()), (Some(5), false, "hop limit exceeded in transit"));
        let l4 = &shown[40..];
        assert_eq!(raw::checksum(l4, raw::pseudo_v6("2001:db8::2".parse().unwrap(), "2001:db8::1".parse().unwrap(), 17, l4.len())), 0);
    }
}
