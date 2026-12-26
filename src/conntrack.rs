//! Connection tracking from ctnetlink: NETLINK_NETFILTER, subsystem NFNL_SUBSYS_CTNETLINK, the
//! interface `conntrack -L` reads (conntrack(8), include/uapi/linux/netfilter/nfnetlink_conntrack.h).
//! The kernel answers only a caller with CAP_NET_ADMIN.
//!
//! Every entry holds two tuples: the original direction as the first packet had it, and the
//! reply direction the kernel expects back. NAT shows as a reply tuple that is not the original
//! reversed, with the SRC_NAT or DST_NAT status bit set.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    time::Instant,
};

use netlink_sys::{protocols::NETLINK_NETFILTER, Socket, SocketAddr};
use tracing::{debug, info, instrument, warn};

use crate::rtnl::{errno_desc, NlError};

const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_GET: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_DUMP_INTR: u16 = 0x10;

// enum ctattr_type
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_STATUS: u16 = 3;
const CTA_PROTOINFO: u16 = 4;
const CTA_HELP: u16 = 5;
const CTA_TIMEOUT: u16 = 7;
const CTA_MARK: u16 = 8;
const CTA_COUNTERS_ORIG: u16 = 9;
const CTA_COUNTERS_REPLY: u16 = 10;
const CTA_USE: u16 = 11;
const CTA_ID: u16 = 12;
const CTA_ZONE: u16 = 18;
const CTA_TIMESTAMP: u16 = 20;
// enum ctattr_tuple, ctattr_ip, ctattr_l4proto
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_PROTO_ICMP_ID: u16 = 4;
const CTA_PROTO_ICMP_TYPE: u16 = 5;
const CTA_PROTO_ICMP_CODE: u16 = 6;
const CTA_PROTO_ICMPV6_ID: u16 = 7;
const CTA_PROTO_ICMPV6_TYPE: u16 = 8;
const CTA_PROTO_ICMPV6_CODE: u16 = 9;
const CTA_PROTOINFO_TCP: u16 = 1;
const CTA_PROTOINFO_TCP_STATE: u16 = 1;
const CTA_COUNTERS_PACKETS: u16 = 1;
const CTA_COUNTERS_BYTES: u16 = 2;
const CTA_HELP_NAME: u16 = 1;
const CTA_TIMESTAMP_START: u16 = 1;

/// enum ip_conntrack_status bits, in bit order, as conntrack(8) and the kernel name them.
const STATUS: [&str; 16] = [
    "EXPECTED", "SEEN_REPLY", "ASSURED", "CONFIRMED", "SRC_NAT", "DST_NAT", "SEQ_ADJUST", "SRC_NAT_DONE",
    "DST_NAT_DONE", "DYING", "FIXED_TIMEOUT", "TEMPLATE", "UNTRACKED", "HELPER", "OFFLOAD", "HW_OFFLOAD",
];
pub const SEEN_REPLY: u32 = 1 << 1;
pub const ASSURED: u32 = 1 << 2;
#[cfg(test)]
const SRC_NAT: u32 = 1 << 4;
const OFFLOAD: u32 = 1 << 14;

/// enum tcp_conntrack, as /proc/net/nf_conntrack prints it.
const TCP_STATES: [&str; 10] =
    ["NONE", "SYN_SENT", "SYN_RECV", "ESTABLISHED", "FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE", "SYN_SENT2"];

/// One direction of a connection, as conntrack keys it. Ports are None for protocols without
/// them; ICMP carries its type, code and identifier instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Tuple {
    pub proto: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    pub icmp: Option<(u8, u8, u16)>,
}

impl Tuple {
    pub fn ports(proto: u8, src: IpAddr, sport: u16, dst: IpAddr, dport: u16) -> Self {
        Self { proto, src: src.to_canonical(), dst: dst.to_canonical(), sport: Some(sport), dport: Some(dport), icmp: None }
    }

    /// The same connection seen from the other end.
    pub fn reversed(&self) -> Self {
        Self { proto: self.proto, src: self.dst, dst: self.src, sport: self.dport, dport: self.sport, icmp: self.icmp }
    }

    /// `src=… dst=… sport=… dport=…`, the way conntrack(8) prints a tuple.
    pub fn line(&self) -> String {
        let mut s = format!("src={} dst={}", self.src, self.dst);
        if let (Some(a), Some(b)) = (self.sport, self.dport) {
            s += &format!(" sport={a} dport={b}");
        }
        if let Some((t, c, id)) = self.icmp {
            s += &format!(" type={t} code={c} id={id}");
        }
        s
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: Option<u32>,
    /// AF_INET or AF_INET6.
    pub family: u8,
    pub orig: Tuple,
    pub reply: Tuple,
    pub status: u32,
    /// Seconds until the entry expires without traffic.
    pub timeout: Option<u32>,
    pub mark: Option<u32>,
    pub zone: Option<u16>,
    pub use_: Option<u32>,
    pub tcp_state: Option<u8>,
    /// (packets, bytes); only with net.netfilter.nf_conntrack_acct = 1.
    pub counters_orig: Option<(u64, u64)>,
    pub counters_reply: Option<(u64, u64)>,
    pub helper: Option<String>,
    /// CLOCK_REALTIME ns; only with net.netfilter.nf_conntrack_timestamp = 1.
    pub start_ns: Option<u64>,
}

impl Entry {
    pub fn status_names(&self) -> Vec<&'static str> {
        STATUS.iter().enumerate().filter(|(i, _)| self.status & (1 << i) != 0).map(|(_, n)| *n).collect()
    }

    pub fn tcp_state_name(&self) -> Option<&'static str> {
        self.tcp_state.map(|s| TCP_STATES.get(s as usize).copied().unwrap_or("?"))
    }

    /// One line in conntrack(8)'s `-L` format.
    pub fn line(&self) -> String {
        let mut s = format!("{:<8} {} {}", crate::model::ipproto_name(self.orig.proto), self.orig.proto, self.timeout.map(|t| t.to_string()).unwrap_or_default());
        if let Some(st) = self.tcp_state_name() {
            s += &format!(" {st}");
        }
        s += &format!(" {}", self.orig.line());
        if let Some((p, b)) = self.counters_orig {
            s += &format!(" packets={p} bytes={b}");
        }
        if self.status & SEEN_REPLY == 0 {
            s += " [UNREPLIED]";
        }
        s += &format!(" {}", self.reply.line());
        if let Some((p, b)) = self.counters_reply {
            s += &format!(" packets={p} bytes={b}");
        }
        if self.status & OFFLOAD != 0 {
            s += " [OFFLOAD]";
        } else if self.status & ASSURED != 0 {
            s += " [ASSURED]";
        }
        if let Some(m) = self.mark {
            s += &format!(" mark={m}");
        }
        if let Some(z) = self.zone {
            s += &format!(" zone={z}");
        }
        if let Some(h) = &self.helper {
            s += &format!(" helper={h}");
        }
        if let Some(u) = self.use_ {
            s += &format!(" use={u}");
        }
        s
    }

    pub fn fields(&self) -> Vec<(String, String)> {
        let mut f = vec![];
        if let Some(id) = self.id {
            f.push(("id".into(), id.to_string()));
        }
        f.push(("family".into(), if self.family == libc::AF_INET as u8 { "ipv4".into() } else { "ipv6".into() }));
        f.push(("protocol".into(), format!("{} ({})", crate::model::ipproto_name(self.orig.proto), self.orig.proto)));
        if let Some(st) = self.tcp_state_name() {
            f.push(("tcp state".into(), st.into()));
        }
        f.push(("original".into(), self.orig.line()));
        f.push(("reply".into(), self.reply.line()));
        f.push(("original reversed".into(), if self.orig.reversed() == self.reply { "= reply".into() } else { "≠ reply".into() }));
        f.push(("status".into(), format!("{:#x} {}", self.status, self.status_names().join(" "))));
        f.push(("timeout".into(), self.timeout.map(|t| format!("{t} s")).unwrap_or_else(|| "-".into())));
        let counters = |c: Option<(u64, u64)>| c.map(|(p, b)| format!("{p} packets, {}", crate::ui::human_bytes(b)));
        f.push(("counters orig".into(), counters(self.counters_orig).unwrap_or_else(|| "absent (net.netfilter.nf_conntrack_acct = 0)".into())));
        f.push(("counters reply".into(), counters(self.counters_reply).unwrap_or_else(|| "absent".into())));
        if let Some(m) = self.mark {
            f.push(("mark".into(), format!("{m:#x}")));
        }
        if let Some(z) = self.zone {
            f.push(("zone".into(), z.to_string()));
        }
        if let Some(h) = &self.helper {
            f.push(("helper".into(), h.clone()));
        }
        if let Some(u) = self.use_ {
            f.push(("use".into(), u.to_string()));
        }
        f.push((
            "started".into(),
            match self.start_ns {
                Some(ns) => chrono::DateTime::from_timestamp_nanos(ns as i64).with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                None => "absent (net.netfilter.nf_conntrack_timestamp = 0)".into(),
            },
        ));
        f
    }
}

/// The table, with both tuples of every entry indexed to it.
#[derive(Clone, Debug, Default)]
pub struct Table {
    pub entries: Vec<Entry>,
    by_tuple: HashMap<Tuple, usize>,
}

impl Table {
    pub fn new(entries: Vec<Entry>) -> Self {
        let mut by_tuple = HashMap::with_capacity(entries.len() * 2);
        for (i, e) in entries.iter().enumerate() {
            by_tuple.entry(e.orig).or_insert(i);
            by_tuple.entry(e.reply).or_insert(i);
        }
        Self { entries, by_tuple }
    }

    /// The entry a packet with this tuple belongs to, in either direction.
    pub fn find(&self, t: &Tuple) -> Option<usize> {
        self.by_tuple.get(t).or_else(|| self.by_tuple.get(&t.reversed())).copied()
    }
}

/// Why there is no table: conntrack isn't loaded, or the kernel refused.
pub fn unavailable_reason(e: &NlError) -> String {
    match e {
        NlError::Kernel { errno, .. } if *errno == libc::EPERM => "ctnetlink refused: EPERM (it needs cap_net_admin)".into(),
        o => o.to_string(),
    }
}

pub struct Conntrack {
    sock: Socket,
    seq: u32,
}

/// Netlink attributes: (type without the NESTED and BYTEORDER flags, payload).
fn attrs(b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = vec![];
    let mut off = 0;
    while off + 4 <= b.len() {
        let len = u16::from_ne_bytes([b[off], b[off + 1]]) as usize;
        let ty = u16::from_ne_bytes([b[off + 2], b[off + 3]]) & 0x3fff;
        if len < 4 || off + len > b.len() {
            break;
        }
        out.push((ty, &b[off + 4..off + len]));
        off += (len + 3) & !3;
    }
    out
}

fn be16(b: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(..2)?.try_into().ok()?))
}
fn be32(b: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(..4)?.try_into().ok()?))
}
fn be64(b: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(..8)?.try_into().ok()?))
}

fn tuple(b: &[u8]) -> Option<Tuple> {
    let (mut src, mut dst, mut proto) = (None, None, None);
    let (mut sport, mut dport, mut it, mut ic, mut iid) = (None, None, None, None, None);
    for (ty, v) in attrs(b) {
        match ty {
            CTA_TUPLE_IP => {
                for (t, a) in attrs(v) {
                    let ip = match (t, a.len()) {
                        (CTA_IP_V4_SRC | CTA_IP_V4_DST, 4) => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(a).ok()?)),
                        (CTA_IP_V6_SRC | CTA_IP_V6_DST, 16) => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(a).ok()?)),
                        _ => continue,
                    };
                    if matches!(t, CTA_IP_V4_SRC | CTA_IP_V6_SRC) {
                        src = Some(ip);
                    } else {
                        dst = Some(ip);
                    }
                }
            }
            CTA_TUPLE_PROTO => {
                for (t, a) in attrs(v) {
                    match t {
                        CTA_PROTO_NUM => proto = a.first().copied(),
                        CTA_PROTO_SRC_PORT => sport = be16(a),
                        CTA_PROTO_DST_PORT => dport = be16(a),
                        CTA_PROTO_ICMP_ID | CTA_PROTO_ICMPV6_ID => iid = be16(a),
                        CTA_PROTO_ICMP_TYPE | CTA_PROTO_ICMPV6_TYPE => it = a.first().copied(),
                        CTA_PROTO_ICMP_CODE | CTA_PROTO_ICMPV6_CODE => ic = a.first().copied(),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    let icmp = match (it, ic, iid) {
        (Some(t), Some(c), Some(id)) => Some((t, c, id)),
        _ => None,
    };
    Some(Tuple { proto: proto?, src: src?, dst: dst?, sport, dport, icmp })
}

fn counters(b: &[u8]) -> Option<(u64, u64)> {
    let (mut p, mut by) = (None, None);
    for (t, v) in attrs(b) {
        match t {
            CTA_COUNTERS_PACKETS => p = be64(v),
            CTA_COUNTERS_BYTES => by = be64(v),
            _ => {}
        }
    }
    Some((p?, by?))
}

/// One IPCTNL_MSG_CT_NEW message's body: nfgenmsg, then attributes.
pub fn parse_entry(body: &[u8]) -> Option<Entry> {
    let family = *body.first()?;
    let (mut orig, mut reply) = (None, None);
    let mut e = Entry {
        id: None,
        family,
        orig: Tuple { proto: 0, src: IpAddr::V4(Ipv4Addr::UNSPECIFIED), dst: IpAddr::V4(Ipv4Addr::UNSPECIFIED), sport: None, dport: None, icmp: None },
        reply: Tuple { proto: 0, src: IpAddr::V4(Ipv4Addr::UNSPECIFIED), dst: IpAddr::V4(Ipv4Addr::UNSPECIFIED), sport: None, dport: None, icmp: None },
        status: 0,
        timeout: None,
        mark: None,
        zone: None,
        use_: None,
        tcp_state: None,
        counters_orig: None,
        counters_reply: None,
        helper: None,
        start_ns: None,
    };
    for (ty, v) in attrs(body.get(4..)?) {
        match ty {
            CTA_TUPLE_ORIG => orig = tuple(v),
            CTA_TUPLE_REPLY => reply = tuple(v),
            CTA_STATUS => e.status = be32(v).unwrap_or(0),
            CTA_TIMEOUT => e.timeout = be32(v),
            CTA_MARK => e.mark = be32(v),
            CTA_USE => e.use_ = be32(v),
            CTA_ID => e.id = be32(v),
            CTA_ZONE => e.zone = be16(v),
            CTA_COUNTERS_ORIG => e.counters_orig = counters(v),
            CTA_COUNTERS_REPLY => e.counters_reply = counters(v),
            CTA_PROTOINFO => {
                for (t, a) in attrs(v) {
                    if t == CTA_PROTOINFO_TCP {
                        e.tcp_state = attrs(a).into_iter().find(|(t, _)| *t == CTA_PROTOINFO_TCP_STATE).and_then(|(_, s)| s.first().copied());
                    }
                }
            }
            CTA_HELP => {
                e.helper = attrs(v).into_iter().find(|(t, _)| *t == CTA_HELP_NAME).map(|(_, n)| String::from_utf8_lossy(n).trim_end_matches('\0').to_string());
            }
            CTA_TIMESTAMP => e.start_ns = attrs(v).into_iter().find(|(t, _)| *t == CTA_TIMESTAMP_START).and_then(|(_, n)| be64(n)),
            _ => {}
        }
    }
    e.orig = orig?;
    e.reply = reply?;
    Some(e)
}

impl Conntrack {
    /// Open ctnetlink. A host with no conntrack module loaded has nothing to read, and asking
    /// would make the kernel load nf_conntrack_netlink and nf_conntrack, so that is refused here.
    #[instrument(level = "debug", fields(peer = "ctnetlink"), err(level = "debug"))]
    pub fn open() -> Result<Self, String> {
        if !Path::new("/sys/module/nf_conntrack").exists() {
            return Err("nf_conntrack is not loaded (/sys/module/nf_conntrack is absent): nothing is tracked".into());
        }
        if !Path::new("/sys/module/nf_conntrack_netlink").exists() {
            info!("nf_conntrack_netlink is not loaded; the first dump makes the kernel load it (nfnetlink requests subsystem modules on demand)");
        }
        let mut sock = Socket::new(NETLINK_NETFILTER).map_err(|e| format!("netlink socket: {e}"))?;
        sock.bind_auto().map_err(|e| format!("netlink bind: {e}"))?;
        sock.connect(&SocketAddr::new(0, 0)).map_err(|e| format!("netlink connect: {e}"))?;
        // A busy NAT box has tens of thousands of entries; each is about 300 bytes.
        if let Err(e) = sock.set_rx_buf_sz(8 << 20) {
            warn!(error = %e, "could not raise the ctnetlink receive buffer; keeping the default");
        }
        Ok(Self { sock, seq: 0 })
    }

    /// Every entry, IPv4 and IPv6 (nfgen_family AF_UNSPEC dumps both).
    // The collector logs a failure once, with what it means for the screen.
    #[instrument(level = "debug", skip(self), fields(peer = "ctnetlink", seq = tracing::field::Empty, entries = tracing::field::Empty, ms = tracing::field::Empty), err(level = "debug"))]
    pub fn dump(&mut self) -> Result<Vec<Entry>, NlError> {
        let what = "ctnetlink dump";
        for attempt in 0..2 {
            let started = Instant::now();
            self.seq = self.seq.wrapping_add(1);
            let seq = self.seq;
            tracing::Span::current().record("seq", seq);
            let mut req = Vec::with_capacity(20);
            req.extend_from_slice(&20u32.to_ne_bytes());
            req.extend_from_slice(&((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET).to_ne_bytes());
            req.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
            req.extend_from_slice(&seq.to_ne_bytes());
            req.extend_from_slice(&0u32.to_ne_bytes());
            req.extend_from_slice(&[libc::AF_UNSPEC as u8, 0, 0, 0]);
            self.sock.send(&req, 0)?;

            let mut out = vec![];
            let mut interrupted = false;
            let mut undecoded = 0usize;
            let mut rx = vec![0u8; 1 << 16];
            'recv: loop {
                let n = self.sock.recv(&mut &mut rx[..], 0)?;
                let mut off = 0;
                while off + 16 <= n {
                    let len = u32::from_ne_bytes(rx[off..off + 4].try_into().expect("4 bytes")) as usize;
                    if len < 16 || off + len > n {
                        return Err(NlError::Decode { what, msg: format!("message length {len} at offset {off} of {n}") });
                    }
                    let ty = u16::from_ne_bytes([rx[off + 4], rx[off + 5]]);
                    let flags = u16::from_ne_bytes([rx[off + 6], rx[off + 7]]);
                    let mseq = u32::from_ne_bytes(rx[off + 8..off + 12].try_into().expect("4 bytes"));
                    let body = &rx[off + 16..off + len];
                    off += (len + 3) & !3;
                    if mseq != seq {
                        debug!(got = mseq, want = seq, "skipping a reply to another request");
                        continue;
                    }
                    if flags & NLM_F_DUMP_INTR != 0 {
                        interrupted = true;
                    }
                    match ty {
                        NLMSG_DONE => break 'recv,
                        NLMSG_ERROR => {
                            let errno = -i32::from_ne_bytes(body.get(..4).and_then(|b| b.try_into().ok()).unwrap_or([0; 4]));
                            if errno == 0 {
                                break 'recv;
                            }
                            return Err(NlError::Kernel { what, errno, desc: errno_desc(errno) });
                        }
                        _ => match parse_entry(body) {
                            Some(e) => out.push(e),
                            None => undecoded += 1,
                        },
                    }
                }
            }
            if undecoded > 0 {
                warn!(undecoded, "ctnetlink entries without both tuples were skipped");
            }
            if interrupted && attempt == 0 {
                debug!("ctnetlink dump interrupted by concurrent changes; retrying once");
                continue;
            }
            let span = tracing::Span::current();
            span.record("entries", out.len());
            span.record("ms", started.elapsed().as_secs_f64() * 1000.0);
            return Ok(out);
        }
        Err(NlError::Interrupted { what })
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn nla(ty: u16, v: &[u8]) -> Vec<u8> {
        let mut b = ((4 + v.len()) as u16).to_ne_bytes().to_vec();
        b.extend_from_slice(&ty.to_ne_bytes());
        b.extend_from_slice(v);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b
    }
    fn nest(ty: u16, parts: &[Vec<u8>]) -> Vec<u8> {
        nla(ty | 0x8000, &parts.concat())
    }
    fn tuple_attr(ty: u16, src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        nest(
            ty,
            &[
                nest(CTA_TUPLE_IP, &[nla(CTA_IP_V4_SRC, &src), nla(CTA_IP_V4_DST, &dst)]),
                nest(CTA_TUPLE_PROTO, &[nla(CTA_PROTO_NUM, &[6]), nla(CTA_PROTO_SRC_PORT, &sport.to_be_bytes()), nla(CTA_PROTO_DST_PORT, &dport.to_be_bytes())]),
            ],
        )
    }

    /// A masqueraded TCP connection, as ctnetlink sends it.
    pub fn masqueraded() -> Vec<u8> {
        let mut b = vec![libc::AF_INET as u8, 0, 0, 0];
        b.extend(tuple_attr(CTA_TUPLE_ORIG, [10, 0, 0, 2], [1, 1, 1, 1], 40000, 443));
        b.extend(tuple_attr(CTA_TUPLE_REPLY, [1, 1, 1, 1], [192, 168, 1, 5], 443, 40000));
        b.extend(nla(CTA_STATUS, &(SEEN_REPLY | ASSURED | 1 << 3 | SRC_NAT | 1 << 7).to_be_bytes()));
        b.extend(nla(CTA_TIMEOUT, &431999u32.to_be_bytes()));
        b.extend(nla(CTA_MARK, &0u32.to_be_bytes()));
        b.extend(nest(CTA_PROTOINFO, &[nest(CTA_PROTOINFO_TCP, &[nla(CTA_PROTOINFO_TCP_STATE, &[3])])]));
        b.extend(nest(CTA_COUNTERS_ORIG, &[nla(CTA_COUNTERS_PACKETS, &12u64.to_be_bytes()), nla(CTA_COUNTERS_BYTES, &3400u64.to_be_bytes())]));
        b.extend(nla(CTA_USE, &1u32.to_be_bytes()));
        b.extend(nla(CTA_ID, &77u32.to_be_bytes()));
        b
    }

    #[test]
    fn an_entry_prints_like_conntrack_l() {
        let e = parse_entry(&masqueraded()).expect("parses");
        assert_eq!(
            e.line(),
            "tcp      6 431999 ESTABLISHED src=10.0.0.2 dst=1.1.1.1 sport=40000 dport=443 packets=12 bytes=3400 src=1.1.1.1 dst=192.168.1.5 sport=443 dport=40000 [ASSURED] mark=0 use=1"
        );
        assert_eq!(e.status_names(), ["SEEN_REPLY", "ASSURED", "CONFIRMED", "SRC_NAT", "SRC_NAT_DONE"]);
        let f = e.fields();
        let get = |k: &str| f.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap();
        assert_eq!(get("original reversed"), "≠ reply");
        assert!(get("counters reply").starts_with("absent"));
    }

    #[test]
    fn the_table_finds_either_direction_and_the_nat_side() {
        let e = parse_entry(&masqueraded()).unwrap();
        let t = Table::new(vec![e]);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // The socket's own view, the packet on the wire after SNAT, and the reply to it.
        assert_eq!(t.find(&Tuple::ports(6, ip("10.0.0.2"), 40000, ip("1.1.1.1"), 443)), Some(0));
        assert_eq!(t.find(&Tuple::ports(6, ip("192.168.1.5"), 40000, ip("1.1.1.1"), 443)), Some(0));
        assert_eq!(t.find(&Tuple::ports(6, ip("1.1.1.1"), 443, ip("192.168.1.5"), 40000)), Some(0));
        assert_eq!(t.find(&Tuple::ports(6, ip("10.0.0.2"), 40001, ip("1.1.1.1"), 443)), None);
        // An IPv4-mapped socket address is the same IPv4 tuple.
        assert_eq!(t.find(&Tuple::ports(6, ip("::ffff:10.0.0.2"), 40000, ip("1.1.1.1"), 443)), Some(0));
    }

    #[test]
    fn truncated_attributes_stop_cleanly() {
        let b = masqueraded();
        for cut in [0, 3, 4, 10, b.len() / 2] {
            let _ = parse_entry(&b[..cut]);
        }
    }
}
