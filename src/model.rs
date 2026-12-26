//! The kernel's networking state as netpath holds it: one struct per table entry, converted from
//! rtnetlink messages in `rtnl`. Every entry renders two ways: one line in the format
//! `ip(8)` prints, and a list of fields for the detail pane.

use std::{
    collections::BTreeMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::SystemTime,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn of(ip: IpAddr) -> Self {
        if ip.is_ipv4() { Self::V4 } else { Self::V6 }
    }
    pub fn bits(self) -> u8 {
        match self {
            Self::V4 => 32,
            Self::V6 => 128,
        }
    }
    pub fn unspecified(self) -> IpAddr {
        match self {
            Self::V4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            Self::V6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::V4 => "inet",
            Self::V6 => "inet6",
        }
    }
}

/// An address and prefix length, `192.168.1.0/24`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Prefix {
    pub addr: IpAddr,
    pub len: u8,
}

impl Prefix {
    pub fn new(addr: IpAddr, len: u8) -> Self {
        Self { addr, len: len.min(Family::of(addr).bits()) }
    }
    pub fn any(f: Family) -> Self {
        Self { addr: f.unspecified(), len: 0 }
    }
    #[cfg(test)]
    pub fn host(addr: IpAddr) -> Self {
        Self { addr, len: Family::of(addr).bits() }
    }
    pub fn family(&self) -> Family {
        Family::of(self.addr)
    }
    /// The address with the host bits cleared.
    pub fn network(&self) -> IpAddr {
        match self.addr {
            IpAddr::V4(a) => IpAddr::V4((u32::from(a) & mask32(self.len)).into()),
            IpAddr::V6(a) => IpAddr::V6((u128::from(a) & mask128(self.len)).into()),
        }
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let m = mask32(self.len);
                (u32::from(a) & m) == (u32::from(b) & m)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let m = mask128(self.len);
                (u128::from(a) & m) == (u128::from(b) & m)
            }
            _ => false,
        }
    }
}

fn mask32(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len.min(32))) }
}

fn mask128(len: u8) -> u128 {
    if len == 0 { 0 } else { u128::MAX << (128 - u32::from(len.min(128))) }
}

impl fmt::Display for Prefix {
    /// As `ip` prints destinations: `default` for /0, a bare address for a host route.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.len == 0 {
            write!(f, "default")
        } else if self.len == self.family().bits() {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.len)
        }
    }
}

/// Interface index → name, for rendering.
pub type Names = BTreeMap<u32, String>;

pub fn ifname(names: &Names, idx: u32) -> String {
    names.get(&idx).cloned().unwrap_or_else(|| format!("if{idx}"))
}

pub fn mac(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

#[derive(Clone, Debug)]
pub struct Link {
    pub index: u32,
    pub name: String,
    /// `IFLA_INFO_KIND`: bridge, veth, tun, wireguard, … None for physical devices.
    pub kind: Option<String>,
    /// ARPHRD_* link-layer type, as `ip` names it (ether, loopback, none).
    pub link_type: String,
    pub mac: Option<String>,
    pub mtu: u32,
    pub flags: Vec<&'static str>,
    pub oper: String,
    pub master: Option<u32>,
    /// `IFLA_LINK`: the peer or lower device (a veth's other end, a VLAN's parent).
    pub link: Option<u32>,
    pub link_netnsid: Option<i32>,
    pub qdisc: Option<String>,
    pub group: u32,
    pub txqlen: u32,
    pub stats: Option<LinkStats>,
}

impl Link {
    pub fn is_up(&self) -> bool {
        self.flags.contains(&"UP")
    }
    pub fn noarp(&self) -> bool {
        self.flags.contains(&"NOARP")
    }

    /// Like `ip link show`.
    pub fn ip_line(&self, names: &Names) -> String {
        let mut s = format!("{}: {}: <{}> mtu {}", self.index, self.name, self.flags.join(","), self.mtu);
        if let Some(q) = &self.qdisc {
            s += &format!(" qdisc {q}");
        }
        if let Some(m) = self.master {
            s += &format!(" master {}", ifname(names, m));
        }
        s += &format!(" state {}", self.oper);
        if self.group != 0 {
            s += &format!(" group {}", self.group);
        }
        s += &format!(" qlen {}", self.txqlen);
        s += &format!(" link/{}", self.link_type);
        if let Some(m) = &self.mac {
            s += &format!(" {m}");
        }
        if let Some(k) = &self.kind {
            s += &format!(" ({k})");
        }
        s
    }

    pub fn fields(&self, names: &Names) -> Vec<(String, String)> {
        let mut f = vec![
            ("index".into(), self.index.to_string()),
            ("name".into(), self.name.clone()),
            ("kind (IFLA_INFO_KIND)".into(), self.kind.clone().unwrap_or_else(|| "none (physical or loopback)".into())),
            ("link type (ARPHRD)".into(), self.link_type.clone()),
            ("flags".into(), self.flags.join(" ")),
            ("operstate".into(), self.oper.clone()),
            ("mtu".into(), self.mtu.to_string()),
            ("txqueuelen".into(), self.txqlen.to_string()),
            ("group".into(), self.group.to_string()),
        ];
        if let Some(m) = &self.mac {
            f.push(("address".into(), m.clone()));
        }
        if let Some(q) = &self.qdisc {
            f.push(("qdisc".into(), q.clone()));
        }
        if let Some(m) = self.master {
            f.push(("master".into(), format!("{} (index {m})", ifname(names, m))));
        }
        if let Some(l) = self.link {
            let ns = self.link_netnsid.map(|n| format!(", in netns id {n}")).unwrap_or_default();
            f.push(("link (IFLA_LINK)".into(), format!("index {l}{ns}")));
        }
        if let Some(s) = &self.stats {
            f.push(("rx bytes / packets".into(), format!("{} / {}", s.rx_bytes, s.rx_packets)));
            f.push(("tx bytes / packets".into(), format!("{} / {}", s.tx_bytes, s.tx_packets)));
            f.push(("rx errors / dropped".into(), format!("{} / {}", s.rx_errors, s.rx_dropped)));
            f.push(("tx errors / dropped".into(), format!("{} / {}", s.tx_errors, s.tx_dropped)));
        }
        f
    }
}

#[derive(Clone, Debug)]
pub struct Addr {
    pub ifindex: u32,
    pub prefix: Prefix,
    /// The peer of a point-to-point address (`IFA_ADDRESS` when it differs from `IFA_LOCAL`).
    pub peer: Option<IpAddr>,
    pub scope: u8,
    pub flags: Vec<&'static str>,
    pub label: Option<String>,
    pub valid_lft: Option<u32>,
    pub preferred_lft: Option<u32>,
}

impl Addr {
    pub fn ip_line(&self, names: &Names) -> String {
        let mut s = format!("{}: {} {}/{}", ifname(names, self.ifindex), self.prefix.family().name(), self.prefix.addr, self.prefix.len);
        if let Some(p) = self.peer {
            s += &format!(" peer {p}");
        }
        s += &format!(" scope {}", scope_name(self.scope));
        if !self.flags.is_empty() {
            s += &format!(" {}", self.flags.join(" "));
        }
        if let Some(l) = &self.label {
            s += &format!(" {l}");
        }
        if let (Some(v), Some(p)) = (self.valid_lft, self.preferred_lft) {
            s += &format!(" valid_lft {} preferred_lft {}", lft(v), lft(p));
        }
        s
    }

    pub fn fields(&self, names: &Names) -> Vec<(String, String)> {
        let mut f = vec![
            ("interface".into(), ifname(names, self.ifindex)),
            ("family".into(), self.prefix.family().name().into()),
            ("address".into(), self.prefix.addr.to_string()),
            ("prefix length".into(), self.prefix.len.to_string()),
            ("scope".into(), format!("{} ({})", scope_name(self.scope), self.scope)),
            ("flags".into(), if self.flags.is_empty() { "none".into() } else { self.flags.join(" ") }),
        ];
        if let Some(p) = self.peer {
            f.push(("peer".into(), p.to_string()));
        }
        if let Some(v) = self.valid_lft {
            f.push(("valid_lft".into(), lft(v)));
        }
        if let Some(p) = self.preferred_lft {
            f.push(("preferred_lft".into(), lft(p)));
        }
        f
    }
}

fn lft(v: u32) -> String {
    if v == u32::MAX { "forever".into() } else { format!("{v}sec") }
}

pub fn scope_name(s: u8) -> String {
    match s {
        0 => "global".into(),
        200 => "site".into(),
        253 => "link".into(),
        254 => "host".into(),
        255 => "nowhere".into(),
        n => n.to_string(),
    }
}

pub fn proto_name(p: u8) -> String {
    match p {
        0 => "unspec".into(),
        1 => "redirect".into(),
        2 => "kernel".into(),
        3 => "boot".into(),
        4 => "static".into(),
        9 => "ra".into(),
        11 => "zebra".into(),
        12 => "bird".into(),
        16 => "dhcp".into(),
        42 => "babel".into(),
        186 => "bgp".into(),
        187 => "isis".into(),
        188 => "ospf".into(),
        n => n.to_string(),
    }
}

pub fn ipproto_name(p: u8) -> String {
    match p {
        1 => "icmp".into(),
        6 => "tcp".into(),
        17 => "udp".into(),
        58 => "ipv6-icmp".into(),
        132 => "sctp".into(),
        n => n.to_string(),
    }
}

/// Routing table names: the kernel's reserved IDs plus `/etc/iproute2/rt_tables` if present.
#[derive(Clone, Debug)]
pub struct TableNames(BTreeMap<u32, String>);

impl TableNames {
    pub fn load() -> Self {
        let mut m = BTreeMap::from([
            (0, "unspec".to_string()),
            (253, "default".to_string()),
            (254, "main".to_string()),
            (255, "local".to_string()),
        ]);
        for path in ["/etc/iproute2/rt_tables", "/usr/share/iproute2/rt_tables"] {
            if let Ok(s) = std::fs::read_to_string(path) {
                for line in s.lines() {
                    let line = line.split('#').next().unwrap_or("").trim();
                    let mut it = line.split_whitespace();
                    if let (Some(id), Some(name)) = (it.next(), it.next())
                        && let Ok(id) = id.parse() {
                            m.insert(id, name.to_string());
                        }
                }
                tracing::debug!(path, tables = m.len(), "read routing table names");
            }
        }
        Self(m)
    }
    pub fn name(&self, id: u32) -> String {
        self.0.get(&id).cloned().unwrap_or_else(|| id.to_string())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleAction {
    Table(u32),
    Goto(u32),
    Nop,
    Blackhole,
    Unreachable,
    Prohibit,
    Other(u8),
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub family: Family,
    pub priority: u32,
    pub invert: bool,
    pub src: Option<Prefix>,
    pub dst: Option<Prefix>,
    pub tos: u8,
    pub fwmark: Option<u32>,
    pub fwmask: Option<u32>,
    pub iif: Option<String>,
    pub oif: Option<String>,
    pub uid: Option<(u32, u32)>,
    pub ipproto: Option<u8>,
    pub sport: Option<(u16, u16)>,
    pub dport: Option<(u16, u16)>,
    pub l3mdev: bool,
    pub action: RuleAction,
    pub suppress_prefixlen: Option<u32>,
    pub suppress_ifgroup: Option<u32>,
    pub protocol: u8,
    /// `FIB_RULE_IIF_DETACHED` / `OIF_DETACHED`: the named device doesn't exist, so the
    /// selector never matches.
    pub iif_detached: bool,
    pub oif_detached: bool,
}

impl Rule {
    /// The mask the kernel applies: an explicit fwmask, else all ones when a mark is set.
    pub fn effective_mask(&self) -> u32 {
        match (self.fwmark, self.fwmask) {
            (_, Some(m)) => m,
            (Some(_), None) => u32::MAX,
            (None, None) => 0,
        }
    }

    /// Like `ip rule show`.
    pub fn ip_line(&self, tables: &TableNames) -> String {
        let mut s = format!("{}:\t", self.priority);
        if self.invert {
            s += "not ";
        }
        s += &format!("from {}", self.src.map(|p| p.to_string()).map(|p| if p == "default" { "all".into() } else { p }).unwrap_or_else(|| "all".into()));
        if let Some(d) = self.dst {
            s += &format!(" to {d}");
        }
        if self.tos != 0 {
            s += &format!(" tos {:#x}", self.tos);
        }
        if let Some(m) = self.fwmark {
            s += &format!(" fwmark {m:#x}");
            if let Some(mask) = self.fwmask {
                s += &format!("/{mask:#x}");
            }
        } else if let Some(mask) = self.fwmask {
            s += &format!(" fwmark 0/{mask:#x}");
        }
        if let Some(i) = &self.iif {
            s += &format!(" iif {i}{}", if self.iif_detached { " [detached]" } else { "" });
        }
        if let Some(o) = &self.oif {
            s += &format!(" oif {o}{}", if self.oif_detached { " [detached]" } else { "" });
        }
        if let Some((a, b)) = self.uid {
            s += &format!(" uidrange {a}-{b}");
        }
        if let Some(p) = self.ipproto {
            s += &format!(" ipproto {}", ipproto_name(p));
        }
        if let Some((a, b)) = self.sport {
            s += &if a == b { format!(" sport {a}") } else { format!(" sport {a}-{b}") };
        }
        if let Some((a, b)) = self.dport {
            s += &if a == b { format!(" dport {a}") } else { format!(" dport {a}-{b}") };
        }
        if self.l3mdev {
            s += " lookup [l3mdev-table]";
        }
        s += &match self.action {
            RuleAction::Table(t) => format!(" lookup {}", tables.name(t)),
            RuleAction::Goto(t) => format!(" goto {t}"),
            RuleAction::Nop => " nop".into(),
            RuleAction::Blackhole => " blackhole".into(),
            RuleAction::Unreachable => " unreachable".into(),
            RuleAction::Prohibit => " prohibit".into(),
            RuleAction::Other(n) => format!(" action {n}"),
        };
        if let Some(p) = self.suppress_prefixlen {
            s += &format!(" suppress_prefixlength {p}");
        }
        if let Some(g) = self.suppress_ifgroup {
            s += &format!(" suppress_ifgroup {g}");
        }
        if self.protocol != 0 {
            s += &format!(" proto {}", proto_name(self.protocol));
        }
        s
    }

    pub fn fields(&self, tables: &TableNames) -> Vec<(String, String)> {
        let opt = |o: Option<String>| o.unwrap_or_else(|| "any".into());
        vec![
            ("family".into(), self.family.name().into()),
            ("priority".into(), self.priority.to_string()),
            ("invert (not)".into(), self.invert.to_string()),
            ("from".into(), opt(self.src.map(|p| format!("{}/{}", p.addr, p.len)))),
            ("to".into(), opt(self.dst.map(|p| format!("{}/{}", p.addr, p.len)))),
            ("tos".into(), format!("{:#x}", self.tos)),
            ("fwmark".into(), opt(self.fwmark.map(|m| format!("{m:#x}")))),
            ("fwmask (effective)".into(), format!("{:#x}", self.effective_mask())),
            ("iif".into(), opt(self.iif.clone())),
            ("oif".into(), opt(self.oif.clone())),
            ("uidrange".into(), opt(self.uid.map(|(a, b)| format!("{a}-{b}")))),
            ("ipproto".into(), opt(self.ipproto.map(ipproto_name))),
            ("sport".into(), opt(self.sport.map(|(a, b)| format!("{a}-{b}")))),
            ("dport".into(), opt(self.dport.map(|(a, b)| format!("{a}-{b}")))),
            ("action".into(), match self.action {
                RuleAction::Table(t) => format!("lookup table {} ({t})", tables.name(t)),
                a => format!("{a:?}"),
            }),
            ("suppress_prefixlength".into(), opt(self.suppress_prefixlen.map(|p| p.to_string()))),
            ("suppress_ifgroup".into(), opt(self.suppress_ifgroup.map(|g| g.to_string()))),
            ("protocol".into(), proto_name(self.protocol)),
        ]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKind {
    Unicast,
    Local,
    Broadcast,
    Anycast,
    Multicast,
    Blackhole,
    Unreachable,
    Prohibit,
    Throw,
    Nat,
    Other(u8),
}

impl RouteKind {
    pub fn name(self) -> String {
        match self {
            Self::Unicast => "unicast".into(),
            Self::Local => "local".into(),
            Self::Broadcast => "broadcast".into(),
            Self::Anycast => "anycast".into(),
            Self::Multicast => "multicast".into(),
            Self::Blackhole => "blackhole".into(),
            Self::Unreachable => "unreachable".into(),
            Self::Prohibit => "prohibit".into(),
            Self::Throw => "throw".into(),
            Self::Nat => "nat".into(),
            Self::Other(n) => format!("type {n}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NextHop {
    pub gateway: Option<IpAddr>,
    pub oif: Option<u32>,
    pub weight: u16,
    pub flags: Vec<&'static str>,
}

impl NextHop {
    pub fn dead(&self) -> bool {
        self.flags.contains(&"dead")
    }
}

#[derive(Clone, Debug)]
pub struct Route {
    pub family: Family,
    pub table: u32,
    pub dst: Prefix,
    /// IPv6 source-specific routing (`from` in `ip -6 route`).
    pub src: Option<Prefix>,
    pub tos: u8,
    pub protocol: u8,
    pub scope: u8,
    pub kind: RouteKind,
    pub metric: u32,
    pub prefsrc: Option<IpAddr>,
    pub nexthops: Vec<NextHop>,
    pub nh_id: Option<u32>,
    pub pref: Option<&'static str>,
    pub mtu: Option<u32>,
    pub uid: Option<u32>,
    pub cloned: bool,
}

impl Route {
    /// Like `ip route show table all`.
    pub fn ip_line(&self, names: &Names, tables: &TableNames) -> String {
        let mut s = String::new();
        if self.kind != RouteKind::Unicast {
            s += &format!("{} ", self.kind.name());
        }
        s += &self.dst.to_string();
        if let Some(src) = self.src
            && src.len != 0 {
                s += &format!(" from {src}");
            }
        if self.tos != 0 {
            s += &format!(" tos {:#x}", self.tos);
        }
        if let Some(id) = self.nh_id {
            s += &format!(" nhid {id}");
        }
        if self.nexthops.len() == 1 {
            s += &nh_text(&self.nexthops[0], names);
        }
        if self.table != 254 {
            s += &format!(" table {}", tables.name(self.table));
        }
        if self.protocol != 0 {
            s += &format!(" proto {}", proto_name(self.protocol));
        }
        if self.scope != 0 {
            s += &format!(" scope {}", scope_name(self.scope));
        }
        if let Some(p) = self.prefsrc {
            s += &format!(" src {p}");
        }
        if self.metric != 0 {
            s += &format!(" metric {}", self.metric);
        }
        if let Some(m) = self.mtu {
            s += &format!(" mtu {m}");
        }
        if let Some(p) = self.pref {
            s += &format!(" pref {p}");
        }
        if self.nexthops.len() > 1 {
            for nh in &self.nexthops {
                s += &format!(" nexthop{} weight {}", nh_text(nh, names), nh.weight);
            }
        }
        s
    }

    pub fn fields(&self, names: &Names, tables: &TableNames) -> Vec<(String, String)> {
        let mut f = vec![
            ("family".into(), self.family.name().into()),
            ("table".into(), format!("{} ({})", tables.name(self.table), self.table)),
            ("type".into(), self.kind.name()),
            ("destination".into(), format!("{}/{}", self.dst.addr, self.dst.len)),
            ("tos".into(), format!("{:#x}", self.tos)),
            ("protocol".into(), format!("{} ({})", proto_name(self.protocol), self.protocol)),
            ("scope".into(), format!("{} ({})", scope_name(self.scope), self.scope)),
            ("metric (priority)".into(), self.metric.to_string()),
            ("prefsrc".into(), self.prefsrc.map(|p| p.to_string()).unwrap_or_else(|| "none".into())),
        ];
        if let Some(s) = self.src {
            f.push(("source prefix".into(), format!("{}/{}", s.addr, s.len)));
        }
        if let Some(id) = self.nh_id {
            f.push(("nexthop object".into(), id.to_string()));
        }
        for (i, nh) in self.nexthops.iter().enumerate() {
            f.push((format!("nexthop {i}"), nh_text(nh, names).trim().to_string()));
        }
        if let Some(m) = self.mtu {
            f.push(("mtu".into(), m.to_string()));
        }
        if let Some(p) = self.pref {
            f.push(("pref".into(), p.into()));
        }
        f
    }
}

fn nh_text(nh: &NextHop, names: &Names) -> String {
    let mut s = String::new();
    if let Some(g) = nh.gateway {
        s += &format!(" via {g}");
    }
    if let Some(o) = nh.oif {
        s += &format!(" dev {}", ifname(names, o));
    }
    for fl in &nh.flags {
        s += &format!(" {fl}");
    }
    s
}

#[derive(Clone, Debug)]
pub struct Neigh {
    pub ifindex: u32,
    pub dst: IpAddr,
    pub lladdr: Option<String>,
    pub state: &'static str,
    pub router: bool,
    pub proxy: bool,
    pub probes: Option<u32>,
    /// Seconds since last confirmed / used / updated, from `NDA_CACHEINFO`.
    pub ages: Option<(u32, u32, u32)>,
}

impl Neigh {
    /// Like `ip neigh show`.
    pub fn ip_line(&self, names: &Names) -> String {
        let mut s = format!("{} dev {}", self.dst, ifname(names, self.ifindex));
        if let Some(l) = &self.lladdr {
            s += &format!(" lladdr {l}");
        }
        if self.router {
            s += " router";
        }
        if self.proxy {
            s += " proxy";
        }
        s += &format!(" {}", self.state);
        s
    }

    pub fn fields(&self, names: &Names) -> Vec<(String, String)> {
        let mut f = vec![
            ("address".into(), self.dst.to_string()),
            ("interface".into(), ifname(names, self.ifindex)),
            ("lladdr".into(), self.lladdr.clone().unwrap_or_else(|| "none".into())),
            ("state (NUD)".into(), self.state.into()),
            ("router flag".into(), self.router.to_string()),
        ];
        if let Some(p) = self.probes {
            f.push(("probes".into(), p.to_string()));
        }
        if let Some((c, u, up)) = self.ages {
            f.push(("confirmed / used / updated".into(), format!("{c}s / {u}s / {up}s ago")));
        }
        f
    }
}

#[derive(Clone, Debug)]
pub struct Qdisc {
    pub ifindex: u32,
    pub handle: String,
    pub parent: String,
    pub kind: String,
    pub root: bool,
    pub bytes: Option<u64>,
    pub packets: Option<u32>,
    pub drops: Option<u32>,
    pub overlimits: Option<u32>,
    pub backlog: Option<u32>,
    pub qlen: Option<u32>,
}

impl Qdisc {
    /// Like `tc qdisc show`.
    pub fn ip_line(&self, names: &Names) -> String {
        let parent = if self.root { "root".to_string() } else { format!("parent {}", self.parent) };
        format!("qdisc {} {} dev {} {}", self.kind, self.handle, ifname(names, self.ifindex), parent)
    }

    pub fn fields(&self, names: &Names) -> Vec<(String, String)> {
        let n = |o: Option<u64>| o.map(|v| v.to_string()).unwrap_or_else(|| "n/a".into());
        vec![
            ("kind".into(), self.kind.clone()),
            ("interface".into(), ifname(names, self.ifindex)),
            ("handle".into(), self.handle.clone()),
            ("parent".into(), if self.root { "root".into() } else { self.parent.clone() }),
            ("sent bytes".into(), n(self.bytes)),
            ("sent packets".into(), n(self.packets.map(u64::from))),
            ("dropped".into(), n(self.drops.map(u64::from))),
            ("overlimits".into(), n(self.overlimits.map(u64::from))),
            ("backlog bytes".into(), n(self.backlog.map(u64::from))),
            ("qlen".into(), n(self.qlen.map(u64::from))),
        ]
    }
}

/// One full read of the kernel tables.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub links: BTreeMap<u32, Link>,
    pub addrs: Vec<Addr>,
    pub rules: Vec<Rule>,
    pub routes: Vec<Route>,
    pub neighs: Vec<Neigh>,
    pub qdiscs: Vec<Qdisc>,
    pub tables: TableNames,
    pub taken: SystemTime,
    /// Bumped on every full read, so caches keyed on it go stale together.
    pub generation: u64,
}

impl Snapshot {
    #[cfg(test)]
    pub fn empty() -> Self {
        Self {
            links: BTreeMap::new(),
            addrs: vec![],
            rules: vec![],
            routes: vec![],
            neighs: vec![],
            qdiscs: vec![],
            tables: TableNames::load(),
            taken: SystemTime::UNIX_EPOCH,
            generation: 0,
        }
    }

    pub fn names(&self) -> Names {
        self.links.iter().map(|(i, l)| (*i, l.name.clone())).collect()
    }

    pub fn link_by_name(&self, name: &str) -> Option<&Link> {
        self.links.values().find(|l| l.name == name)
    }

    pub fn is_local(&self, ip: IpAddr) -> bool {
        self.addrs.iter().any(|a| a.prefix.addr == ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_contains_and_display() {
        let p = Prefix::new("192.168.1.0".parse().unwrap(), 24);
        assert!(p.contains("192.168.1.254".parse().unwrap()));
        assert!(!p.contains("192.168.2.1".parse().unwrap()));
        assert!(!p.contains("::1".parse().unwrap()));
        assert_eq!(p.to_string(), "192.168.1.0/24");
        assert_eq!(Prefix::any(Family::V4).to_string(), "default");
        assert!(Prefix::any(Family::V6).contains("2600::1".parse().unwrap()));
        assert_eq!(Prefix::host("10.0.0.1".parse().unwrap()).to_string(), "10.0.0.1");
        let v6 = Prefix::new("2001:db8:0:9bb0::".parse().unwrap(), 60);
        assert!(v6.contains("2001:db8:0:9bbf::1".parse().unwrap()));
        assert!(!v6.contains("2001:db8:0:9bc0::1".parse().unwrap()));
    }
}
