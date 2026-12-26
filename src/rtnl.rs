//! A blocking rtnetlink client (see rtnetlink(7)): dumps of every table netpath shows, and
//! `RTM_GETROUTE` for the kernel's own answer to a route lookup. Each request is a span with the
//! netlink sequence number and `peer = "rtnetlink"`, so the flow view puts the kernel at the edge.

use std::{
    collections::BTreeMap,
    net::IpAddr,
    time::{Instant, SystemTime},
};

use netlink_packet_core::{
    NetlinkBuffer, NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST,
};
use netlink_packet_route::{
    address::{AddressAttribute, AddressMessage},
    link::{LinkAttribute, LinkFlags, LinkInfo, LinkMessage},
    neighbour::{NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState},
    nsid::{NsidAttribute, NsidMessage},
    route::{
        RouteAddress, RouteAttribute, RouteFlags, RouteHeader, RouteMessage, RouteMetric,
        RoutePreference, RouteType, RouteVia,
    },
    rule::{RuleAction as NlRuleAction, RuleAttribute, RuleFlags, RuleMessage},
    tc::{TcAttribute, TcHandle, TcMessage, TcStats2},
    AddressFamily, RouteNetlinkMessage,
};
use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};
use tracing::{debug, instrument, warn};

use crate::model::*;

#[derive(Debug, thiserror::Error)]
pub enum NlError {
    #[error("netlink socket: {0}")]
    Io(#[from] std::io::Error),
    #[error("decoding a reply to {what}: {msg}")]
    Decode { what: &'static str, msg: String },
    #[error("kernel answered {what} with errno {errno} ({desc})")]
    Kernel { what: &'static str, errno: i32, desc: String },
    #[error("{what}: the dump was interrupted twice by concurrent changes")]
    Interrupted { what: &'static str },
}

pub fn errno_desc(errno: i32) -> String {
    std::io::Error::from_raw_os_error(errno).to_string()
}

pub struct Rtnl {
    sock: Socket,
    seq: u32,
}

impl Rtnl {
    #[instrument(level = "debug", fields(peer = "rtnetlink"), err)]
    pub fn open() -> Result<Self, NlError> {
        let mut sock = Socket::new(NETLINK_ROUTE)?;
        let addr = sock.bind_auto()?;
        sock.connect(&SocketAddr::new(0, 0))?;
        // Route dumps on a busy host run to megabytes; a small buffer gets ENOBUFS.
        if let Err(e) = sock.set_rx_buf_sz(4 << 20) {
            warn!(error = %e, "could not raise the netlink receive buffer; keeping the default");
        }
        debug!(port = addr.port_number(), "rtnetlink socket bound");
        Ok(Self { sock, seq: 0 })
    }

    /// Send one request and collect every reply message that carries its sequence number.
    #[instrument(level = "debug", skip(self, msg), fields(peer = "rtnetlink", seq = tracing::field::Empty, replies = tracing::field::Empty, ms = tracing::field::Empty), err)]
    fn request(&mut self, msg: RouteNetlinkMessage, flags: u16, what: &'static str) -> Result<Vec<RouteNetlinkMessage>, NlError> {
        for attempt in 0..2 {
            let started = Instant::now();
            self.seq = self.seq.wrapping_add(1);
            let seq = self.seq;
            tracing::Span::current().record("seq", seq);
            let mut hdr = NetlinkHeader::default();
            hdr.flags = flags;
            hdr.sequence_number = seq;
            let mut packet = NetlinkMessage::new(hdr, NetlinkPayload::from(msg.clone()));
            packet.finalize();
            let mut buf = vec![0u8; packet.buffer_len()];
            packet.serialize(&mut buf);
            self.sock.send(&buf, 0)?;

            let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
            let mut out = Vec::new();
            let mut interrupted = false;
            let mut rx = vec![0u8; 1 << 16];
            'recv: loop {
                let n = self.sock.recv(&mut &mut rx[..], 0)?;
                let mut off = 0;
                while off < n {
                    let nb = NetlinkBuffer::new_checked(&rx[off..n]).map_err(|e| NlError::Decode { what, msg: e.to_string() })?;
                    let len = nb.length() as usize;
                    if len == 0 {
                        break;
                    }
                    let m = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&rx[off..off + len])
                        .map_err(|e| NlError::Decode { what, msg: e.to_string() })?;
                    off += (len + 3) & !3;
                    if m.header.sequence_number != seq {
                        debug!(got = m.header.sequence_number, want = seq, "skipping a reply to another request");
                        continue;
                    }
                    if m.header.flags & NLM_F_DUMP_INTR != 0 {
                        interrupted = true;
                    }
                    match m.payload {
                        NetlinkPayload::InnerMessage(inner) => {
                            out.push(inner);
                            if !dump {
                                break 'recv;
                            }
                        }
                        NetlinkPayload::Done(_) => break 'recv,
                        NetlinkPayload::Error(e) if e.code.is_some() => {
                            let errno = -e.code.map_or(0, |c| c.get());
                            return Err(NlError::Kernel { what, errno, desc: errno_desc(errno) });
                        }
                        NetlinkPayload::Error(_) => break 'recv,
                        NetlinkPayload::Noop | NetlinkPayload::Overrun(_) => {}
                        _ => {}
                    }
                }
            }
            let span = tracing::Span::current();
            span.record("replies", out.len());
            span.record("ms", started.elapsed().as_secs_f64() * 1000.0);
            if interrupted {
                warn!(what, attempt, "dump interrupted by a concurrent change (NLM_F_DUMP_INTR); retrying once");
                continue;
            }
            return Ok(out);
        }
        Err(NlError::Interrupted { what })
    }

    /// The id this namespace has given the network namespace a process is in (RTM_GETNSID by
    /// pid, what `ip netns list-id` shows). A veth's `link-netnsid` names its peer's namespace
    /// by this id. None when no id is assigned; asking never assigns one.
    #[instrument(level = "debug", skip(self), fields(peer = "rtnetlink"), err(level = "debug"))]
    pub fn nsid_of_pid(&mut self, pid: u32) -> Result<Option<i32>, NlError> {
        let mut m = NsidMessage::default();
        m.attributes.push(NsidAttribute::Pid(pid));
        let replies = self.request(RouteNetlinkMessage::GetNsId(m), NLM_F_REQUEST, "RTM_GETNSID")?;
        Ok(replies.iter().find_map(|r| match r {
            RouteNetlinkMessage::NewNsId(m) => m.attributes.iter().find_map(|a| match a {
                NsidAttribute::Id(i) if *i >= 0 => Some(*i),
                _ => None,
            }),
            _ => None,
        }))
    }

    fn dump(&mut self, msg: RouteNetlinkMessage, what: &'static str) -> Result<Vec<RouteNetlinkMessage>, NlError> {
        self.request(msg, NLM_F_REQUEST | NLM_F_DUMP, what)
    }

    #[instrument(level = "debug", skip(self), fields(peer = "rtnetlink"), err)]
    pub fn links(&mut self) -> Result<BTreeMap<u32, Link>, NlError> {
        let msgs = self.dump(RouteNetlinkMessage::GetLink(LinkMessage::default()), "link dump")?;
        let mut out = BTreeMap::new();
        for m in msgs {
            if let RouteNetlinkMessage::NewLink(l) = m {
                let link = convert_link(l);
                out.insert(link.index, link);
            }
        }
        debug!(links = out.len(), "links read");
        Ok(out)
    }

    #[instrument(level = "debug", skip(self), fields(peer = "rtnetlink"), err)]
    pub fn addrs(&mut self) -> Result<Vec<Addr>, NlError> {
        let msgs = self.dump(RouteNetlinkMessage::GetAddress(AddressMessage::default()), "address dump")?;
        let out: Vec<Addr> = msgs
            .into_iter()
            .filter_map(|m| match m {
                RouteNetlinkMessage::NewAddress(a) => convert_addr(a),
                _ => None,
            })
            .collect();
        debug!(addrs = out.len(), "addresses read");
        Ok(out)
    }

    #[instrument(level = "debug", skip(self), fields(peer = "rtnetlink"), err)]
    pub fn rules(&mut self, family: Family) -> Result<Vec<Rule>, NlError> {
        let mut req = RuleMessage::default();
        req.header.family = af(family);
        let msgs = self.dump(RouteNetlinkMessage::GetRule(req), "rule dump")?;
        let mut out: Vec<Rule> = msgs
            .into_iter()
            .filter_map(|m| match m {
                RouteNetlinkMessage::NewRule(r) => Some(convert_rule(r, family)),
                _ => None,
            })
            .collect();
        out.sort_by_key(|r| r.priority);
        debug!(family = ?family, rules = out.len(), "rules read");
        Ok(out)
    }

    #[instrument(level = "debug", skip(self), fields(peer = "rtnetlink"), err)]
    pub fn routes(&mut self, family: Family) -> Result<Vec<Route>, NlError> {
        let mut req = RouteMessage::default();
        req.header.address_family = af(family);
        // Table 0 (RT_TABLE_UNSPEC) with strict checking off dumps every table.
        let msgs = self.dump(RouteNetlinkMessage::GetRoute(req), "route dump")?;
        let all: Vec<Route> = msgs
            .into_iter()
            .filter_map(|m| match m {
                RouteNetlinkMessage::NewRoute(r) => Some(convert_route(r, family)),
                _ => None,
            })
            .collect();
        let cloned = all.iter().filter(|r| r.cloned).count();
        let out: Vec<Route> = all.into_iter().filter(|r| !r.cloned).collect();
        debug!(family = ?family, routes = out.len(), cloned_skipped = cloned, "routes read; cloned (cache) entries dropped because they are not FIB entries");
        Ok(out)
    }

    #[instrument(level = "debug", skip(self), fields(peer = "rtnetlink"), err)]
    pub fn neighs(&mut self, family: Family) -> Result<Vec<Neigh>, NlError> {
        let mut req = NeighbourMessage::default();
        req.header.family = af(family);
        let msgs = self.dump(RouteNetlinkMessage::GetNeighbour(req), "neighbour dump")?;
        let out: Vec<Neigh> = msgs
            .into_iter()
            .filter_map(|m| match m {
                RouteNetlinkMessage::NewNeighbour(n) => convert_neigh(n),
                _ => None,
            })
            .collect();
        debug!(family = ?family, neighbours = out.len(), "neighbours read");
        Ok(out)
    }

    #[instrument(level = "debug", skip(self), fields(peer = "rtnetlink"), err)]
    pub fn qdiscs(&mut self) -> Result<Vec<Qdisc>, NlError> {
        let msgs = self.dump(RouteNetlinkMessage::GetQueueDiscipline(TcMessage::default()), "qdisc dump")?;
        let out: Vec<Qdisc> = msgs
            .into_iter()
            .filter_map(|m| match m {
                RouteNetlinkMessage::NewQueueDiscipline(q) => Some(convert_qdisc(q)),
                _ => None,
            })
            .collect();
        debug!(qdiscs = out.len(), "qdiscs read");
        Ok(out)
    }

    /// Every table, as one snapshot. A table that fails to read is logged and left empty, so one
    /// refused dump doesn't blank the whole screen.
    #[instrument(level = "debug", skip(self), fields(generation), err)]
    pub fn snapshot(&mut self, generation: u64) -> Result<Snapshot, NlError> {
        let links = self.links()?;
        let addrs = self.addrs()?;
        let mut rules = Vec::new();
        let mut routes = Vec::new();
        let mut neighs = Vec::new();
        for f in [Family::V4, Family::V6] {
            match self.rules(f) {
                Ok(r) => rules.extend(r),
                Err(e) => warn!(family = ?f, error = %e, "rule dump failed; showing none for this family"),
            }
            match self.routes(f) {
                Ok(r) => routes.extend(r),
                Err(e) => warn!(family = ?f, error = %e, "route dump failed; showing none for this family"),
            }
            match self.neighs(f) {
                Ok(n) => neighs.extend(n),
                Err(e) => warn!(family = ?f, error = %e, "neighbour dump failed; showing none for this family"),
            }
        }
        let qdiscs = self.qdiscs().unwrap_or_else(|e| {
            warn!(error = %e, "qdisc dump failed; showing none");
            vec![]
        });
        Ok(Snapshot {
            links,
            addrs,
            rules,
            routes,
            neighs,
            qdiscs,
            tables: TableNames::load(),
            taken: SystemTime::now(),
            generation,
        })
    }

    /// `ip route get`: the kernel's answer for one flow. With `fib_match` the kernel returns the
    /// FIB entry that matched (`ip route get fibmatch`) rather than the resolved result.
    #[instrument(level = "debug", skip(self), fields(peer = "rtnetlink"), err)]
    pub fn route_get(&mut self, q: &RouteQuery, fib_match: bool) -> Result<Route, NlError> {
        let family = Family::of(q.dst);
        let mut req = RouteMessage::default();
        req.header = RouteHeader {
            address_family: af(family),
            destination_prefix_length: family.bits(),
            source_prefix_length: if q.src.is_some() { family.bits() } else { 0 },
            // Without RTM_F_LOOKUP_TABLE the kernel reports every answer as table main
            // (inet_rtm_getroute in net/ipv4/route.c); iproute2 always sets it.
            flags: RouteFlags::LookupTable | if fib_match { RouteFlags::FibMatch } else { RouteFlags::empty() },
            ..RouteHeader::default()
        };
        let a = &mut req.attributes;
        a.push(RouteAttribute::Destination(RouteAddress::from(q.dst)));
        if let Some(s) = q.src {
            a.push(RouteAttribute::Source(RouteAddress::from(s)));
        }
        if let Some(i) = q.iif {
            a.push(RouteAttribute::Iif(i));
        }
        if q.mark != 0 {
            a.push(RouteAttribute::Mark(q.mark));
        }
        if let Some(u) = q.uid {
            a.push(RouteAttribute::Uid(u));
        }
        if let Some(p) = q.proto {
            a.push(RouteAttribute::IpProto(p));
            if let Some(s) = q.sport {
                a.push(RouteAttribute::Sport(s));
            }
            if let Some(d) = q.dport {
                a.push(RouteAttribute::Dport(d));
            }
        }
        let what = if fib_match { "route get fibmatch" } else { "route get" };
        let msgs = self.request(RouteNetlinkMessage::GetRoute(req), NLM_F_REQUEST, what)?;
        msgs.into_iter()
            .find_map(|m| match m {
                RouteNetlinkMessage::NewRoute(r) => {
                    debug!(header = ?r.header, attributes = ?r.attributes, "route get reply");
                    Some(convert_route(r, family))
                }
                _ => None,
            })
            .ok_or(NlError::Decode { what, msg: "no RTM_NEWROUTE in the reply".into() })
    }
}

/// The selectors `RTM_GETROUTE` takes: the same inputs the kernel's FIB lookup sees.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RouteQuery {
    pub dst: IpAddr,
    pub src: Option<IpAddr>,
    /// Input interface; None means a locally generated packet (the kernel then uses `lo`).
    pub iif: Option<u32>,
    pub mark: u32,
    pub uid: Option<u32>,
    pub proto: Option<u8>,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
}

fn af(f: Family) -> AddressFamily {
    match f {
        Family::V4 => AddressFamily::Inet,
        Family::V6 => AddressFamily::Inet6,
    }
}

fn ip_of(a: &RouteAddress) -> Option<IpAddr> {
    match a {
        RouteAddress::Inet(v) => Some(IpAddr::V4(*v)),
        RouteAddress::Inet6(v) => Some(IpAddr::V6(*v)),
        _ => None,
    }
}

fn link_flags(f: LinkFlags) -> Vec<&'static str> {
    let table: [(LinkFlags, &str); 10] = [
        (LinkFlags::Loopback, "LOOPBACK"),
        (LinkFlags::Broadcast, "BROADCAST"),
        (LinkFlags::Pointopoint, "POINTOPOINT"),
        (LinkFlags::Multicast, "MULTICAST"),
        (LinkFlags::Noarp, "NOARP"),
        (LinkFlags::Promisc, "PROMISC"),
        (LinkFlags::Allmulti, "ALLMULTI"),
        (LinkFlags::Up, "UP"),
        (LinkFlags::LowerUp, "LOWER_UP"),
        (LinkFlags::Dormant, "DORMANT"),
    ];
    table.iter().filter(|(b, _)| f.contains(*b)).map(|(_, n)| *n).collect()
}

pub(crate) fn convert_link(m: LinkMessage) -> Link {
    let mut l = Link {
        index: m.header.index,
        name: String::new(),
        kind: None,
        link_type: m.header.link_layer_type.to_string().to_lowercase(),
        mac: None,
        mtu: 0,
        flags: link_flags(m.header.flags),
        oper: "UNKNOWN".into(),
        master: None,
        link: None,
        link_netnsid: None,
        qdisc: None,
        group: 0,
        txqlen: 0,
        stats: None,
    };
    if m.header.flags.contains(LinkFlags::Up) && !m.header.flags.contains(LinkFlags::LowerUp) {
        l.flags.insert(0, "NO-CARRIER");
    }
    for a in m.attributes {
        match a {
            LinkAttribute::IfName(n) => l.name = n,
            LinkAttribute::Address(b) if !b.is_empty() => l.mac = Some(mac(&b)),
            LinkAttribute::Mtu(v) => l.mtu = v,
            LinkAttribute::OperState(s) => l.oper = format!("{s:?}").to_uppercase(),
            LinkAttribute::Controller(m) => l.master = Some(m),
            LinkAttribute::Link(i) => l.link = Some(i),
            LinkAttribute::LinkNetNsId(n) => l.link_netnsid = Some(n),
            LinkAttribute::Qdisc(q) => l.qdisc = Some(q),
            LinkAttribute::Group(g) => l.group = g,
            LinkAttribute::TxQueueLen(q) => l.txqlen = q,
            LinkAttribute::Stats64(s) => {
                l.stats = Some(LinkStats {
                    rx_bytes: s.rx_bytes,
                    tx_bytes: s.tx_bytes,
                    rx_packets: s.rx_packets,
                    tx_packets: s.tx_packets,
                    rx_errors: s.rx_errors,
                    tx_errors: s.tx_errors,
                    rx_dropped: s.rx_dropped,
                    tx_dropped: s.tx_dropped,
                })
            }
            LinkAttribute::LinkInfo(infos) => {
                for i in infos {
                    if let LinkInfo::Kind(k) = i {
                        l.kind = Some(k.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    l
}

pub(crate) fn convert_addr(m: AddressMessage) -> Option<Addr> {
    let mut address = None;
    let mut local = None;
    let mut label = None;
    let mut flags32 = None;
    let mut lft = (None, None);
    for a in m.attributes {
        match a {
            AddressAttribute::Address(ip) => address = Some(ip),
            AddressAttribute::Local(ip) => local = Some(ip),
            AddressAttribute::Label(s) => label = Some(s),
            AddressAttribute::Flags(f) => flags32 = Some(f.bits()),
            AddressAttribute::CacheInfo(c) => lft = (Some(c.ifa_valid), Some(c.ifa_preferred)),
            _ => {}
        }
    }
    // IPv4: IFA_LOCAL is the interface's address and IFA_ADDRESS the peer on point-to-point
    // links. IPv6 only sends IFA_ADDRESS (or both, equal).
    let (addr, peer) = match (local, address) {
        (Some(l), Some(a)) if l != a => (l, Some(a)),
        (Some(l), _) => (l, None),
        (None, Some(a)) => (a, None),
        (None, None) => return None,
    };
    let bits = flags32.unwrap_or(u32::from(m.header.flags.bits()));
    let names: [(u32, &str); 9] = [
        (0x01, "secondary"),
        (0x02, "nodad"),
        (0x04, "optimistic"),
        (0x08, "dadfailed"),
        (0x20, "deprecated"),
        (0x40, "tentative"),
        (0x80, "permanent"),
        (0x100, "mngtmpaddr"),
        (0x200, "noprefixroute"),
    ];
    let mut flags: Vec<&'static str> = names.iter().filter(|(b, _)| bits & b != 0).map(|(_, n)| *n).collect();
    if bits & 0x80 == 0 && addr.is_ipv6() {
        flags.push("dynamic");
    }
    Some(Addr {
        ifindex: m.header.index,
        prefix: Prefix::new(addr, m.header.prefix_len),
        peer,
        scope: u8::from(m.header.scope),
        flags,
        label: label.filter(|_| addr.is_ipv4()),
        valid_lft: lft.0,
        preferred_lft: lft.1,
    })
}

pub(crate) fn convert_rule(m: RuleMessage, family: Family) -> Rule {
    let h = &m.header;
    let mut r = Rule {
        family,
        priority: 0,
        invert: h.flags.contains(RuleFlags::Invert),
        src: None,
        dst: None,
        tos: h.tos,
        fwmark: None,
        fwmask: None,
        iif: None,
        oif: None,
        uid: None,
        ipproto: None,
        sport: None,
        dport: None,
        l3mdev: false,
        action: RuleAction::Other(0),
        suppress_prefixlen: None,
        suppress_ifgroup: None,
        protocol: 0,
        iif_detached: h.flags.bits() & 0x08 != 0,
        oif_detached: h.flags.bits() & 0x10 != 0,
    };
    let mut table = u32::from(h.table);
    let mut goto = None;
    for a in &m.attributes {
        match a {
            RuleAttribute::Priority(p) => r.priority = *p,
            RuleAttribute::Source(ip) => r.src = Some(Prefix::new(*ip, h.src_len)),
            RuleAttribute::Destination(ip) => r.dst = Some(Prefix::new(*ip, h.dst_len)),
            RuleAttribute::FwMark(v) => r.fwmark = Some(*v),
            RuleAttribute::FwMask(v) => r.fwmask = Some(*v),
            RuleAttribute::Iifname(s) => r.iif = Some(s.clone()),
            RuleAttribute::Oifname(s) => r.oif = Some(s.clone()),
            RuleAttribute::UidRange(u) => r.uid = Some((u.start, u.end)),
            RuleAttribute::IpProtocol(p) => r.ipproto = Some(i32::from(*p) as u8),
            RuleAttribute::SourcePortRange(p) => r.sport = Some((p.start, p.end)),
            RuleAttribute::DestinationPortRange(p) => r.dport = Some((p.start, p.end)),
            RuleAttribute::L3MDev(b) => r.l3mdev = *b,
            RuleAttribute::Table(t) => table = *t,
            RuleAttribute::Goto(g) => goto = Some(*g),
            RuleAttribute::SuppressPrefixLen(v) if *v != u32::MAX => r.suppress_prefixlen = Some(*v),
            RuleAttribute::SuppressIfGroup(v) if *v != u32::MAX => r.suppress_ifgroup = Some(*v),
            RuleAttribute::Protocol(p) => r.protocol = u8::from(*p),
            _ => {}
        }
    }
    // A full uid range is what the kernel reports for "no uid selector".
    if r.uid == Some((0, u32::MAX)) {
        r.uid = None;
    }
    r.action = match h.action {
        NlRuleAction::ToTable => RuleAction::Table(table),
        NlRuleAction::Goto => RuleAction::Goto(goto.unwrap_or(0)),
        NlRuleAction::Nop => RuleAction::Nop,
        NlRuleAction::Blackhole => RuleAction::Blackhole,
        NlRuleAction::Unreachable => RuleAction::Unreachable,
        NlRuleAction::Prohibit => RuleAction::Prohibit,
        NlRuleAction::Unspec => RuleAction::Other(0),
        NlRuleAction::Other(n) => RuleAction::Other(n),
        _ => RuleAction::Other(255),
    };
    r
}

fn route_kind(t: RouteType) -> RouteKind {
    match u8::from(t) {
        1 => RouteKind::Unicast,
        2 => RouteKind::Local,
        3 => RouteKind::Broadcast,
        4 => RouteKind::Anycast,
        5 => RouteKind::Multicast,
        6 => RouteKind::Blackhole,
        7 => RouteKind::Unreachable,
        8 => RouteKind::Prohibit,
        9 => RouteKind::Throw,
        10 => RouteKind::Nat,
        n => RouteKind::Other(n),
    }
}

fn nh_flags(bits: u32) -> Vec<&'static str> {
    let mut v = vec![];
    if bits & 0x01 != 0 {
        v.push("dead");
    }
    if bits & 0x04 != 0 {
        v.push("onlink");
    }
    if bits & 0x10 != 0 {
        v.push("linkdown");
    }
    v
}

pub(crate) fn convert_route(m: RouteMessage, family: Family) -> Route {
    let h = &m.header;
    let mut r = Route {
        family,
        table: u32::from(h.table),
        dst: Prefix::any(family),
        src: None,
        tos: h.tos,
        protocol: u8::from(h.protocol),
        scope: u8::from(h.scope),
        kind: route_kind(h.kind),
        metric: 0,
        prefsrc: None,
        nexthops: vec![],
        nh_id: None,
        pref: None,
        mtu: None,
        uid: None,
        cloned: h.flags.contains(RouteFlags::Cloned),
    };
    let mut single = NextHop { gateway: None, oif: None, weight: 1, flags: nh_flags(h.flags.bits()) };
    for a in &m.attributes {
        match a {
            RouteAttribute::Destination(d) => {
                if let Some(ip) = ip_of(d) {
                    r.dst = Prefix::new(ip, h.destination_prefix_length)
                }
            }
            RouteAttribute::Source(s) => {
                if let Some(ip) = ip_of(s) {
                    r.src = Some(Prefix::new(ip, h.source_prefix_length))
                }
            }
            RouteAttribute::Gateway(g) => single.gateway = ip_of(g),
            RouteAttribute::Via(RouteVia::Inet(v)) => single.gateway = Some(IpAddr::V4(*v)),
            RouteAttribute::Via(RouteVia::Inet6(v)) => single.gateway = Some(IpAddr::V6(*v)),
            RouteAttribute::Oif(o) => single.oif = Some(*o),
            RouteAttribute::PrefSource(p) => r.prefsrc = ip_of(p),
            RouteAttribute::Priority(p) => r.metric = *p,
            RouteAttribute::Table(t) => r.table = *t,
            RouteAttribute::NhId(id) => r.nh_id = Some(*id),
            RouteAttribute::Uid(u) => r.uid = Some(*u),
            RouteAttribute::Preference(p) => {
                r.pref = match p {
                    RoutePreference::Low => Some("low"),
                    RoutePreference::Medium => Some("medium"),
                    RoutePreference::High => Some("high"),
                    _ => None,
                }
            }
            RouteAttribute::Metrics(ms) => {
                for mm in ms {
                    if let RouteMetric::Mtu(v) = mm {
                        r.mtu = Some(*v);
                    }
                }
            }
            RouteAttribute::MultiPath(hops) => {
                for nh in hops {
                    let mut gw = None;
                    for na in &nh.attributes {
                        match na {
                            RouteAttribute::Gateway(g) => gw = ip_of(g),
                            RouteAttribute::Via(RouteVia::Inet(v)) => gw = Some(IpAddr::V4(*v)),
                            RouteAttribute::Via(RouteVia::Inet6(v)) => gw = Some(IpAddr::V6(*v)),
                            _ => {}
                        }
                    }
                    r.nexthops.push(NextHop {
                        gateway: gw,
                        oif: Some(nh.interface_index),
                        weight: u16::from(nh.hops) + 1,
                        flags: nh_flags(u32::from(nh.flags.bits())),
                    });
                }
            }
            _ => {}
        }
    }
    if r.nexthops.is_empty() && (single.gateway.is_some() || single.oif.is_some()) {
        r.nexthops.push(single);
    }
    r
}

fn neigh_state(s: NeighbourState) -> &'static str {
    match s {
        NeighbourState::Incomplete => "INCOMPLETE",
        NeighbourState::Reachable => "REACHABLE",
        NeighbourState::Stale => "STALE",
        NeighbourState::Delay => "DELAY",
        NeighbourState::Probe => "PROBE",
        NeighbourState::Failed => "FAILED",
        NeighbourState::Noarp => "NOARP",
        NeighbourState::Permanent => "PERMANENT",
        NeighbourState::None => "NONE",
        _ => "OTHER",
    }
}

pub(crate) fn convert_neigh(m: NeighbourMessage) -> Option<Neigh> {
    let mut dst = None;
    let mut lladdr = None;
    let mut probes = None;
    let mut ages = None;
    for a in m.attributes {
        match a {
            NeighbourAttribute::Destination(NeighbourAddress::Inet(v)) => dst = Some(IpAddr::V4(v)),
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(v)) => dst = Some(IpAddr::V6(v)),
            NeighbourAttribute::LinkLayerAddress(b) if !b.is_empty() => lladdr = Some(mac(&b)),
            NeighbourAttribute::Probes(p) => probes = Some(p),
            // Ages arrive in clock ticks (USER_HZ, 100 on Linux).
            NeighbourAttribute::CacheInfo(c) => ages = Some((c.confirmed / 100, c.used / 100, c.updated / 100)),
            _ => {}
        }
    }
    Some(Neigh {
        ifindex: m.header.ifindex,
        dst: dst?,
        lladdr,
        state: neigh_state(m.header.state),
        router: m.header.flags.contains(NeighbourFlags::Router),
        proxy: m.header.flags.contains(NeighbourFlags::Proxy),
        probes,
        ages,
    })
}

fn handle(h: TcHandle) -> String {
    match (h.major, h.minor) {
        (0, 0) => "0:".into(),
        (maj, 0) => format!("{maj:x}:"),
        (maj, min) => format!("{maj:x}:{min:x}"),
    }
}

pub(crate) fn convert_qdisc(m: TcMessage) -> Qdisc {
    let p = m.header.parent;
    let mut q = Qdisc {
        ifindex: m.header.index as u32,
        handle: handle(m.header.handle),
        parent: handle(p),
        kind: String::new(),
        root: p.major == 0xffff && p.minor == 0xffff,
        bytes: None,
        packets: None,
        drops: None,
        overlimits: None,
        backlog: None,
        qlen: None,
    };
    if p.major == 0xffff && p.minor == 0xfff1 {
        q.parent = "ingress".into();
    }
    for a in m.attributes {
        match a {
            TcAttribute::Kind(k) => q.kind = k,
            TcAttribute::Stats2(st) => {
                for s in st {
                    match s {
                        TcStats2::Basic(b) => {
                            q.bytes = Some(b.bytes);
                            q.packets = Some(b.packets);
                        }
                        TcStats2::Queue(qq) => {
                            q.drops = Some(qq.drops);
                            q.overlimits = Some(qq.overlimits);
                            q.backlog = Some(qq.backlog);
                            q.qlen = Some(qq.qlen);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    q
}
