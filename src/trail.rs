//! The trail: every decision the kernel makes for one flow, as stages, each holding the entry it
//! matched (or skipped) and why.
//!
//! The rule walk follows `fib_rules_lookup` and `fib_rule_match` in net/core/fib_rules.c: rules in
//! priority order; iif, oif, fwmark/mask, uid range, then the family's own selectors (from, to,
//! tos, ipproto, ports); `not` inverts; goto jumps to the rule with exactly that priority; nop
//! continues; a table lookup that finds nothing, or finds a `throw` route, continues; a
//! suppress_prefixlength or suppress_ifgroup hit continues. Within a table the longest prefix
//! wins, then the lowest metric, skipping dead nexthops.
//!
//! The kernel's own answer (`RTM_GETROUTE`) is attached as the last stage, so any place this
//! model and the kernel disagree shows as a mismatch rather than a silent error.

use std::net::IpAddr;

use tracing::{debug, instrument};

use crate::{
    model::*,
    rtnl::{NlError, RouteQuery, Rtnl},
};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Query {
    pub dst: IpAddr,
    pub src: Option<IpAddr>,
    /// Input interface for a received packet; None for one this host sends.
    pub iif: Option<u32>,
    /// Output device the socket is bound to (`SO_BINDTODEVICE`), if any.
    pub oif: Option<u32>,
    pub mark: u32,
    pub uid: u32,
    pub proto: Option<u8>,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    pub tos: u8,
}

impl Query {
    pub fn to(dst: IpAddr) -> Self {
        Self { dst, src: None, iif: None, oif: None, mark: 0, uid: 0, proto: None, sport: None, dport: None, tos: 0 }
    }

    pub fn describe(&self, names: &Names) -> String {
        let mut s = String::new();
        if let Some(p) = self.proto {
            s += &format!("{} ", ipproto_name(p));
        }
        s += &self.src.map(|a| a.to_string()).unwrap_or_else(|| "(unspecified)".into());
        if let Some(p) = self.sport {
            s += &format!(":{p}");
        }
        s += &format!(" → {}", self.dst);
        if let Some(p) = self.dport {
            s += &format!(":{p}");
        }
        if let Some(i) = self.iif {
            s += &format!(" iif {}", ifname(names, i));
        }
        if let Some(o) = self.oif {
            s += &format!(" oif {}", ifname(names, o));
        }
        if self.mark != 0 {
            s += &format!(" mark {:#x}", self.mark);
        }
        s += &format!(" uid {}", self.uid);
        s
    }

    fn route_query(&self) -> RouteQuery {
        RouteQuery {
            dst: self.dst,
            src: self.src,
            iif: self.iif,
            mark: self.mark,
            uid: Some(self.uid),
            proto: self.proto,
            sport: self.sport,
            dport: self.dport,
        }
    }
}

fn parse_num(s: &str) -> Result<u32, String> {
    match s.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16).map_err(|_| format!("{s:?} is not a hex number")),
        None => s.parse().map_err(|_| format!("{s:?} is not a number")),
    }
}

/// A query in the words `ip route get` takes: `DST [from SRC] [iif DEV] [oif DEV] [mark N]
/// [uid N] [tcp|udp|icmp] [sport N] [dport N] [tos N]`. uid defaults to 0; callers set their own.
pub fn parse_query(words: &[&str], snap: &Snapshot) -> Result<Query, String> {
    let mut it = words.iter();
    let dst: IpAddr = it.next().ok_or("needs a destination address")?.parse().map_err(|e| format!("destination: {e}"))?;
    let mut q = Query::to(dst);
    let dev = |name: &str| snap.link_by_name(name).map(|l| l.index).ok_or_else(|| format!("no device named {name:?}"));
    while let Some(k) = it.next() {
        let mut val = || it.next().copied().ok_or_else(|| format!("{k} needs a value"));
        match *k {
            "from" => q.src = Some(val()?.parse().map_err(|e| format!("from: {e}"))?),
            "iif" => q.iif = Some(dev(val()?)?),
            "oif" => q.oif = Some(dev(val()?)?),
            "mark" => q.mark = parse_num(val()?)?,
            "uid" => q.uid = parse_num(val()?)?,
            "tos" => q.tos = parse_num(val()?)? as u8,
            "sport" => q.sport = Some(parse_num(val()?)? as u16),
            "dport" => q.dport = Some(parse_num(val()?)? as u16),
            "tcp" => q.proto = Some(6),
            "udp" => q.proto = Some(17),
            "icmp" => q.proto = Some(if dst.is_ipv4() { 1 } else { 58 }),
            o => return Err(format!("unknown word {o:?}")),
        }
    }
    Ok(q)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    /// The entry that decided this step.
    Match,
    /// Looked at and passed over.
    Skip,
    /// A fact along the way.
    Info,
    /// The packet stops here (unreachable, blackhole, prohibit).
    Stop,
    /// netpath and the kernel disagree.
    Mismatch,
    /// Something the trail needs is absent (no neighbour entry yet).
    Missing,
}

/// What a stage points at, so the Tables screen can jump to the same entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    None,
    Rule(usize),
    Route(usize),
    Neigh(usize),
    Link(u32),
    Socket(u64),
    /// A conntrack entry, by its original tuple.
    Conntrack(crate::conntrack::Tuple),
    /// A probe hop: the run and the TTL.
    Hop(u32, u8),
    /// A kernel trace's event: the trace and the event's number.
    Kernel(u8, u64),
}

#[derive(Clone, Debug)]
pub struct Stage {
    /// What the stage is (rule, table, route, neighbour, device, …), for matching in code.
    #[cfg_attr(not(test), allow(dead_code))]
    pub kind: &'static str,
    pub title: String,
    pub result: String,
    pub mark: Mark,
    /// Entries in `ip` format. `→` marks the one chosen, `×` one skipped.
    pub raw: Vec<String>,
    pub fields: Vec<(String, String)>,
    /// Where to read more: man pages, kernel source, RFCs.
    pub refs: Vec<&'static str>,
    pub subject: Subject,
}

impl Stage {
    fn new(kind: &'static str, title: impl Into<String>, result: impl Into<String>, mark: Mark) -> Self {
        Self { kind, title: title.into(), result: result.into(), mark, raw: vec![], fields: vec![], refs: vec![], subject: Subject::None }
    }
}

/// Where the trail ends.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub kind: Option<RouteKind>,
    pub table: Option<u32>,
    pub oif: Option<u32>,
    pub gateway: Option<IpAddr>,
    /// The address the link layer resolves: the gateway, or the destination when on-link.
    pub nexthop: Option<IpAddr>,
    pub prefsrc: Option<IpAddr>,
    pub errno: Option<i32>,
}

#[derive(Clone, Debug)]
pub struct Trail {
    pub query: Query,
    pub stages: Vec<Stage>,
    pub outcome: Outcome,
    /// The kernel's answer agreed with the model's (None when the kernel was not asked).
    pub agrees: Option<bool>,
}

enum Lookup {
    Found(usize),
    Throw,
    Error(usize),
    NoMatch,
}

fn lo_index(s: &Snapshot) -> u32 {
    s.links.values().find(|l| l.flags.contains(&"LOOPBACK")).map(|l| l.index).unwrap_or(1)
}

/// Does `r` select `q`? The reason names the selector that decided it.
fn rule_matches(s: &Snapshot, r: &Rule, q: &Query) -> (bool, String) {
    let names = s.names();
    let fam = Family::of(q.dst);
    let check = || -> Result<String, String> {
        let mut hits = vec![];
        if let Some(i) = &r.iif {
            if r.iif_detached {
                return Err(format!("iif {i}: no such device, so the selector never matches"));
            }
            let flow_iif = ifname(&names, q.iif.unwrap_or_else(|| lo_index(s)));
            if *i != flow_iif {
                let note = if q.iif.is_none() { " (locally generated packets carry iif lo)" } else { "" };
                return Err(format!("iif {i} ≠ {flow_iif}{note}"));
            }
            hits.push(format!("iif {i}"));
        }
        if let Some(o) = &r.oif {
            if r.oif_detached {
                return Err(format!("oif {o}: no such device"));
            }
            match q.oif.map(|i| ifname(&names, i)) {
                Some(fo) if fo == *o => hits.push(format!("oif {o}")),
                Some(fo) => return Err(format!("oif {o} ≠ {fo}")),
                None => return Err(format!("oif {o}: the flow has no output device at lookup time")),
            }
        }
        let mask = r.effective_mask();
        if mask != 0 {
            let want = r.fwmark.unwrap_or(0);
            if (want ^ q.mark) & mask != 0 {
                return Err(format!("fwmark: {:#x} & {mask:#x} = {:#x}, rule wants {:#x}", q.mark, q.mark & mask, want & mask));
            }
            hits.push(format!("fwmark {:#x} & {mask:#x} = {:#x}", q.mark, q.mark & mask));
        }
        if let Some((a, b)) = r.uid {
            if q.uid < a || q.uid > b {
                return Err(format!("uid {} outside {a}-{b}", q.uid));
            }
            hits.push(format!("uid {} in {a}-{b}", q.uid));
        }
        if r.l3mdev {
            return Err("l3mdev: the flow is not in a VRF".into());
        }
        if let Some(p) = r.ipproto {
            if q.proto != Some(p) {
                return Err(format!("ipproto {} ≠ {}", ipproto_name(p), q.proto.map(ipproto_name).unwrap_or_else(|| "none".into())));
            }
            hits.push(format!("ipproto {}", ipproto_name(p)));
        }
        for (name, range, port) in [("sport", r.sport, q.sport), ("dport", r.dport, q.dport)] {
            if let Some((a, b)) = range {
                match port {
                    Some(p) if p >= a && p <= b => hits.push(format!("{name} {p} in {a}-{b}")),
                    Some(p) => return Err(format!("{name} {p} outside {a}-{b}")),
                    None => return Err(format!("{name} {a}-{b}: the flow has no port")),
                }
            }
        }
        if let Some(p) = r.src.filter(|p| p.len > 0) {
            let src = q.src.unwrap_or_else(|| fam.unspecified());
            if !p.contains(src) {
                let note = if q.src.is_none() { " (the source is still unspecified at this lookup)" } else { "" };
                return Err(format!("from {p}: {src} is outside{note}"));
            }
            hits.push(format!("from {p} contains {src}"));
        }
        if let Some(p) = r.dst.filter(|p| p.len > 0) {
            if !p.contains(q.dst) {
                return Err(format!("to {p}: {} is outside", q.dst));
            }
            hits.push(format!("to {p} contains {}", q.dst));
        }
        if r.tos != 0 && r.tos != q.tos {
            return Err(format!("tos {:#x} ≠ {:#x}", r.tos, q.tos));
        }
        if hits.is_empty() {
            hits.push("no selectors: matches every packet".into());
        }
        Ok(hits.join(", "))
    };
    match (check(), r.invert) {
        (Ok(h), false) => (true, h),
        (Err(e), false) => (false, e),
        (Ok(h), true) => (false, format!("not: selectors match ({h}), inverted")),
        (Err(e), true) => (true, format!("not: selectors fail ({e}), inverted")),
    }
}

fn sysctl(path: &str) -> Option<String> {
    std::fs::read_to_string(format!("/proc/sys/{path}")).ok().map(|s| s.trim().to_string())
}

/// Longest-prefix match in one table. Returns the decision and the stage describing it.
fn table_lookup(s: &Snapshot, table: u32, q: &Query) -> (Lookup, Stage) {
    let names = s.names();
    let fam = Family::of(q.dst);
    let in_table: Vec<(usize, &Route)> = s.routes.iter().enumerate().filter(|(_, r)| r.family == fam && r.table == table).collect();
    let mut cands: Vec<(usize, &Route)> = in_table
        .iter()
        .copied()
        .filter(|(_, r)| r.dst.contains(q.dst))
        .filter(|(_, r)| match (r.src, q.src) {
            (Some(p), Some(src)) if p.len > 0 => p.contains(src),
            (Some(p), None) if p.len > 0 => false,
            _ => true,
        })
        .collect();
    cands.sort_by(|(_, a), (_, b)| b.dst.len.cmp(&a.dst.len).then(a.metric.cmp(&b.metric)));
    let tname = s.tables.name(table);
    let mut stage = Stage::new("table", format!("table {tname}"), "", Mark::Info);
    stage.refs = vec!["ip-route(8)", "net/ipv4/fib_trie.c (fib_table_lookup)"];
    let mut chosen = None;
    for (i, r) in &cands {
        let mut why = None;
        if r.tos != 0 && r.tos != q.tos {
            why = Some(format!("tos {:#x} ≠ {:#x}", r.tos, q.tos));
        } else if r.kind == RouteKind::Unicast && !r.nexthops.is_empty() && r.nexthops.iter().all(NextHop::dead) {
            why = Some("every nexthop is dead".into());
        } else if let (Some(oif), false) = (q.oif, r.nexthops.is_empty()) {
            if !r.nexthops.iter().any(|n| n.oif == Some(oif)) {
                why = Some(format!("not via the bound device {}", ifname(&names, oif)));
            }
        } else if r.nexthops.iter().any(|n| n.flags.contains(&"linkdown")) {
            let dev = r.nexthops.iter().find_map(|n| n.oif).map(|o| ifname(&names, o)).unwrap_or_default();
            let fam_dir = if fam == Family::V4 { "ipv4" } else { "ipv6" };
            if sysctl(&format!("net/{fam_dir}/conf/{dev}/ignore_routes_with_linkdown")).as_deref() == Some("1") {
                why = Some(format!("linkdown and {dev} has ignore_routes_with_linkdown=1"));
            }
        }
        let line = r.ip_line(&names, &s.tables);
        match (why, chosen) {
            (Some(w), _) => stage.raw.push(format!("× {line}   [{w}]")),
            (None, None) => {
                chosen = Some(*i);
                stage.raw.push(format!("→ {line}"));
            }
            (None, Some(_)) => stage.raw.push(format!("  {line}")),
        }
    }
    stage.fields = vec![
        ("table".into(), format!("{tname} ({table})")),
        ("routes in table".into(), in_table.len().to_string()),
        (format!("routes containing {}", q.dst), cands.len().to_string()),
    ];
    let Some(idx) = chosen else {
        stage.result = format!("no route contains {} ({} routes in table)", q.dst, in_table.len());
        return (Lookup::NoMatch, stage);
    };
    let r = &s.routes[idx];
    stage.subject = Subject::Route(idx);
    let lookup = match r.kind {
        RouteKind::Throw => {
            stage.result = format!("throw {}: continue with the next rule", r.dst);
            Lookup::Throw
        }
        RouteKind::Unreachable | RouteKind::Blackhole | RouteKind::Prohibit => {
            stage.result = format!("{} {}", r.kind.name(), r.dst);
            stage.mark = Mark::Stop;
            Lookup::Error(idx)
        }
        _ => {
            stage.result = format!("{} wins: longest prefix (/{}) of {} candidates", r.dst, r.dst.len, cands.len());
            stage.mark = Mark::Match;
            Lookup::Found(idx)
        }
    };
    (lookup, stage)
}

fn route_errno(k: RouteKind) -> i32 {
    match k {
        RouteKind::Blackhole => libc::EINVAL,
        RouteKind::Prohibit => libc::EACCES,
        _ => libc::EHOSTUNREACH,
    }
}

/// Walk rules and tables for `q` against `s`, without asking the kernel.
#[instrument(level = "debug", skip(s), fields(generation = s.generation, dst = %q.dst, stages = tracing::field::Empty))]
pub fn evaluate(s: &Snapshot, q: &Query) -> Trail {
    let names = s.names();
    let fam = Family::of(q.dst);
    let rules: Vec<(usize, &Rule)> = s.rules.iter().enumerate().filter(|(_, r)| r.family == fam).collect();
    let mut stages = vec![];
    let mut outcome = Outcome::default();
    let mut route_idx = None;
    if let Some(iif) = q.iif {
        stages.extend(device_stages(s, iif, true));
    }
    let mut i = 0;
    let mut jumps = 0;
    while i < rules.len() {
        let (ri, r) = rules[i];
        let (hit, why) = rule_matches(s, r, q);
        let mut st = Stage::new("rule", format!("rule {}", r.priority), "", Mark::Skip);
        st.raw = vec![r.ip_line(&s.tables)];
        st.fields = r.fields(&s.tables);
        st.refs = vec!["ip-rule(8)", "net/core/fib_rules.c (fib_rule_match)"];
        st.subject = Subject::Rule(ri);
        if !hit {
            st.result = format!("skip: {why}");
            stages.push(st);
            i += 1;
            continue;
        }
        match r.action {
            RuleAction::Goto(t) => {
                if let (Some(j), true) = (rules.iter().position(|(_, x)| x.priority == t), jumps < 32) {
                    jumps += 1;
                    st.mark = Mark::Info;
                    st.result = format!("match ({why}): goto {t}");
                    stages.push(st);
                    i = j;
                } else {
                    st.mark = Mark::Info;
                    st.result = format!("match ({why}): goto {t}, but no rule has priority {t}; continue");
                    stages.push(st);
                    i += 1;
                }
            }
            RuleAction::Nop => {
                st.mark = Mark::Info;
                st.result = format!("match ({why}): nop, continue");
                stages.push(st);
                i += 1;
            }
            RuleAction::Blackhole | RuleAction::Unreachable | RuleAction::Prohibit | RuleAction::Other(_) => {
                let (name, errno) = match r.action {
                    RuleAction::Blackhole => ("blackhole", libc::EINVAL),
                    RuleAction::Prohibit => ("prohibit", libc::EACCES),
                    RuleAction::Unreachable => ("unreachable", libc::ENETUNREACH),
                    _ => ("unknown action", libc::EINVAL),
                };
                st.mark = Mark::Stop;
                st.result = format!("match ({why}): {name}, errno {errno} ({})", crate::rtnl::errno_desc(errno));
                stages.push(st);
                outcome.errno = Some(errno);
                break;
            }
            RuleAction::Table(t) => {
                st.mark = Mark::Match;
                st.result = format!("match ({why}): lookup {}", s.tables.name(t));
                stages.push(st);
                let (lk, mut ts) = table_lookup(s, t, q);
                match lk {
                    Lookup::NoMatch | Lookup::Throw => {
                        ts.result += "; continue with the next rule";
                        stages.push(ts);
                        i += 1;
                    }
                    Lookup::Error(idx) => {
                        let k = s.routes[idx].kind;
                        let errno = route_errno(k);
                        ts.result += &format!(", errno {errno} ({})", crate::rtnl::errno_desc(errno));
                        stages.push(ts);
                        outcome.errno = Some(errno);
                        outcome.table = Some(t);
                        outcome.kind = Some(k);
                        route_idx = Some(idx);
                        break;
                    }
                    Lookup::Found(idx) => {
                        let route = &s.routes[idx];
                        let dev_group = route.nexthops.first().and_then(|n| n.oif).and_then(|o| s.links.get(&o)).map(|l| l.group);
                        let suppressed = if let Some(pl) = r.suppress_prefixlen.filter(|pl| u32::from(route.dst.len) <= *pl) {
                            Some(format!("suppress_prefixlength {pl}: /{} ≤ {pl}", route.dst.len))
                        } else if let (Some(g), Some(dg)) = (r.suppress_ifgroup, dev_group) {
                            (g == dg).then(|| format!("suppress_ifgroup {g}: the device is in group {dg}"))
                        } else {
                            None
                        };
                        if let Some(why) = suppressed {
                            ts.mark = Mark::Info;
                            ts.result = format!("{} found but suppressed by rule {} ({why}); continue", route.dst, r.priority);
                            stages.push(ts);
                            i += 1;
                            continue;
                        }
                        stages.push(ts);
                        outcome.table = Some(t);
                        route_idx = Some(idx);
                        break;
                    }
                }
            }
        }
    }
    if route_idx.is_none() && outcome.errno.is_none() {
        let errno = libc::ENETUNREACH;
        let mut st = Stage::new("rule", "no route", format!("no rule produced a route: errno {errno} ({})", crate::rtnl::errno_desc(errno)), Mark::Stop);
        st.refs = vec!["ip-rule(8)"];
        stages.push(st);
        outcome.errno = Some(errno);
    }

    if let (Some(idx), None) = (route_idx, outcome.errno) {
        let r = &s.routes[idx];
        outcome.kind = Some(r.kind);
        let nh = r.nexthops.first().cloned();
        outcome.oif = nh.as_ref().and_then(|n| n.oif);
        outcome.gateway = nh.as_ref().and_then(|n| n.gateway);
        outcome.prefsrc = r.prefsrc;
        let mut st = Stage::new("route", "route", r.ip_line(&names, &s.tables), Mark::Match);
        st.fields = r.fields(&names, &s.tables);
        st.refs = vec!["ip-route(8)"];
        st.subject = Subject::Route(idx);
        if r.nexthops.len() > 1 {
            st.result += &format!("  [{} nexthops: the kernel hashes the flow to pick one]", r.nexthops.len());
            st.refs.push("Documentation/networking/ip-sysctl.rst (fib_multipath_hash_policy)");
        }
        if r.nh_id.is_some() && r.nexthops.is_empty() {
            st.result += "  [nexthop object: resolved by the kernel stage]";
            st.refs.push("ip-nexthop(8)");
        }
        stages.push(st);

        if q.iif.is_none() {
            stages.push(source_stage(s, q, r, outcome.oif));
        }
        let inbound = q.iif.is_some();
        match r.kind {
            RouteKind::Local => {
                // ip_route_input_slow validates the source before local delivery.
                if inbound
                    && let Some(st) = rp_filter_stage(s, q) {
                        let stop = st.mark == Mark::Stop;
                        stages.push(st);
                        if stop {
                            outcome.errno = Some(libc::EXDEV);
                        }
                    }
                let mut st = Stage::new("deliver", "local delivery", format!("{} is an address of this host: the packet goes up the stack via lo, not out a device", q.dst), Mark::Match);
                st.refs = vec!["ip-route(8) (route type local)", "net/ipv4/ip_input.c (ip_local_deliver)"];
                if let Some(a) = s.addrs.iter().find(|a| a.prefix.addr == q.dst) {
                    st.raw.push(a.ip_line(&names));
                }
                stages.push(st);
                outcome.oif = Some(lo_index(s));
            }
            RouteKind::Broadcast | RouteKind::Multicast => {
                let mut st = Stage::new("neighbour", "link-layer address", format!("{}: the link-layer address is derived from the IP address, no neighbour lookup", r.kind.name()), Mark::Info);
                st.refs = vec!["ip(7)"];
                stages.push(st);
            }
            _ => {
                let mut forwarded = true;
                if let Some(iif) = q.iif {
                    let st = forwarding_stage(s, iif, Family::of(q.dst));
                    if st.mark == Mark::Stop {
                        forwarded = false;
                        outcome.errno = Some(libc::EHOSTUNREACH);
                    }
                    stages.push(st);
                    if forwarded
                        && let Some(st) = rp_filter_stage(s, q) {
                            stages.push(st);
                        }
                }
                if let (Some(oif), true) = (outcome.oif, forwarded) {
                    let target = outcome.gateway.unwrap_or(q.dst);
                    outcome.nexthop = Some(target);
                    stages.push(neighbour_stage(s, oif, target, outcome.gateway.is_some()));
                    stages.extend(device_stages(s, oif, false));
                }
            }
        }
    }
    tracing::Span::current().record("stages", stages.len());
    debug!(kind = ?outcome.kind, table = ?outcome.table, oif = ?outcome.oif, gateway = ?outcome.gateway, errno = ?outcome.errno, "trail evaluated from the snapshot");
    Trail { query: q.clone(), stages, outcome, agrees: None }
}

fn source_stage(s: &Snapshot, q: &Query, r: &Route, oif: Option<u32>) -> Stage {
    let names = s.names();
    let fam = Family::of(q.dst);
    let (result, mark) = match (q.src, r.prefsrc) {
        (Some(src), _) => (format!("{src}: set by the socket (bind or an earlier connect)"), Mark::Info),
        (None, Some(p)) => (format!("{p}: the route's src attribute"), Mark::Match),
        (None, None) => ("chosen by the kernel from the addresses on the output device; see the kernel stage".into(), Mark::Info),
    };
    let mut st = Stage::new("source", "source address", result, mark);
    if let Some(o) = oif {
        st.raw = s.addrs.iter().filter(|a| a.ifindex == o && a.prefix.family() == fam).map(|a| a.ip_line(&names)).collect();
    }
    st.refs = if fam == Family::V4 {
        vec!["net/ipv4/devinet.c (inet_select_addr)", "ip-address(8)"]
    } else {
        vec!["RFC 6724 (source address selection)", "net/ipv6/addrconf.c (ipv6_dev_get_saddr)"]
    };
    st
}

fn neighbour_stage(s: &Snapshot, oif: u32, target: IpAddr, via_gateway: bool) -> Stage {
    let names = s.names();
    let dev = ifname(&names, oif);
    let link = s.links.get(&oif);
    let how = if via_gateway { "the gateway" } else { "the destination (on-link)" };
    let refs = if target.is_ipv4() { vec!["ip-neighbour(8)", "arp(7)"] } else { vec!["ip-neighbour(8)", "RFC 4861 (neighbour discovery)"] };
    if let Some(l) = link
        && (l.noarp() || l.link_type == "none" || l.flags.contains(&"LOOPBACK")) {
            let mut st = Stage::new("neighbour", "next hop", format!("{target} ({how}) on {dev}: {dev} is NOARP (link/{}), no neighbour resolution", l.link_type), Mark::Info);
            st.refs = refs;
            st.subject = Subject::Link(oif);
            return st;
        }
    match s.neighs.iter().enumerate().find(|(_, n)| n.ifindex == oif && n.dst == target) {
        Some((i, n)) => {
            let mark = if matches!(n.state, "FAILED" | "INCOMPLETE") { Mark::Missing } else { Mark::Match };
            let mut st = Stage::new(
                "neighbour",
                "next hop",
                format!("{target} ({how}) is {} on {dev}, state {}", n.lladdr.clone().unwrap_or_else(|| "unresolved".into()), n.state),
                mark,
            );
            st.raw = vec![n.ip_line(&names)];
            st.fields = n.fields(&names);
            st.refs = refs;
            st.subject = Subject::Neigh(i);
            st
        }
        None => {
            let mut st = Stage::new("neighbour", "next hop", format!("{target} ({how}): no neighbour entry on {dev}; the kernel resolves it when the first packet is sent"), Mark::Missing);
            st.refs = refs;
            st
        }
    }
}

fn device_stages(s: &Snapshot, oif: u32, inbound: bool) -> Vec<Stage> {
    let names = s.names();
    let mut out = vec![];
    let Some(l) = s.links.get(&oif) else {
        out.push(Stage::new("device", "device", format!("ifindex {oif}: not in the link table"), Mark::Missing));
        return out;
    };
    let dir = if inbound { "input device" } else { "output device" };
    let mut st = Stage::new("device", dir, format!("{} {} mtu {} state {}", l.name, l.kind.clone().unwrap_or_else(|| l.link_type.clone()), l.mtu, l.oper), if l.is_up() { Mark::Match } else { Mark::Stop });
    st.raw = vec![l.ip_line(&names)];
    if let Some(m) = l.master.and_then(|m| s.links.get(&m)) {
        st.raw.push(format!("master: {}", m.ip_line(&names)));
    }
    if let Some(peer) = l.link {
        st.raw.push(match l.link_netnsid {
            Some(ns) => format!("link: ifindex {peer} in netns id {ns}"),
            None => format!("link: {}", s.links.get(&peer).map(|p| p.ip_line(&names)).unwrap_or_else(|| format!("ifindex {peer}"))),
        });
    }
    st.fields = l.fields(&names);
    st.refs = match l.kind.as_deref() {
        Some("tun") => vec!["ip-tuntap(8)", "Documentation/networking/tuntap.rst"],
        Some("wireguard") => vec!["wg(8)"],
        Some("bridge") => vec!["bridge(8)", "ip-link(8)"],
        Some("veth") => vec!["veth(4)"],
        Some("vlan") => vec!["ip-link(8) (type vlan)"],
        _ => vec!["ip-link(8)"],
    };
    st.subject = Subject::Link(oif);
    out.push(st);
    if !inbound {
        let qs: Vec<&Qdisc> = s.qdiscs.iter().filter(|q| q.ifindex == oif && q.parent != "ingress").collect();
        if !qs.is_empty() {
            let root = qs.iter().find(|q| q.root).copied().unwrap_or(qs[0]);
            let mut st = Stage::new("qdisc", "egress qdisc", format!("{} at root, {} qdiscs on {}", root.kind, qs.len(), l.name), Mark::Info);
            st.raw = qs.iter().map(|q| q.ip_line(&names)).collect();
            st.fields = root.fields(&names);
            st.refs = vec!["tc(8)", "tc-fq_codel(8)", "tc-mq(8)"];
            st.refs.retain(|r| *r == "tc(8)" || r.contains(&root.kind));
            out.push(st);
        }
    }
    out
}

/// A received packet for another host is routed on only if its input device has forwarding on
/// (ip_route_input_slow in net/ipv4/route.c returns EHOSTUNREACH otherwise).
fn forwarding_stage(s: &Snapshot, iif: u32, fam: Family) -> Stage {
    let names = s.names();
    let dev = ifname(&names, iif);
    let dir = if fam == Family::V4 { "ipv4" } else { "ipv6" };
    let key = format!("net/{dir}/conf/{dev}/forwarding");
    let val = sysctl(&key);
    let on = val.as_deref() == Some("1");
    let mut st = Stage::new(
        "forward",
        "forwarding",
        if on {
            format!("{} = 1: the packet is routed on", key.replace('/', "."))
        } else {
            format!("{} = {}: not forwarded, errno {} ({})", key.replace('/', "."), val.as_deref().unwrap_or("unreadable"), libc::EHOSTUNREACH, crate::rtnl::errno_desc(libc::EHOSTUNREACH))
        },
        if on { Mark::Match } else { Mark::Stop },
    );
    st.fields = vec![(key.replace('/', "."), val.unwrap_or_else(|| "unreadable".into()))];
    st.refs = vec!["Documentation/networking/ip-sysctl.rst (forwarding)", "net/ipv4/route.c (ip_route_input_slow)"];
    st
}

/// Reverse path filtering for a received IPv4 packet: the kernel uses the larger of
/// conf/all and conf/<dev>; strict mode (1) requires the route back to the source to leave by
/// the same device.
fn rp_filter_stage(s: &Snapshot, q: &Query) -> Option<Stage> {
    let src = q.src?;
    if !src.is_ipv4() {
        return None;
    }
    let names = s.names();
    let dev = ifname(&names, q.iif?);
    let all: u8 = sysctl("net/ipv4/conf/all/rp_filter")?.parse().ok()?;
    let per: u8 = sysctl(&format!("net/ipv4/conf/{dev}/rp_filter")).and_then(|v| v.parse().ok()).unwrap_or(0);
    let mode = all.max(per);
    let mut st = Stage::new("rp_filter", "reverse path filter", "", Mark::Info);
    st.fields = vec![
        ("net.ipv4.conf.all.rp_filter".into(), all.to_string()),
        (format!("net.ipv4.conf.{dev}.rp_filter"), per.to_string()),
        ("effective (max)".into(), mode.to_string()),
    ];
    st.refs = vec!["Documentation/networking/ip-sysctl.rst (rp_filter)", "net/ipv4/fib_frontend.c (fib_validate_source)"];
    if mode == 0 {
        st.result = "off (0): source not checked".into();
        return Some(st);
    }
    let mut back = Query::to(src);
    back.mark = q.mark;
    let rev = evaluate(s, &back);
    let back_dev = rev.outcome.oif.map(|o| ifname(&names, o)).unwrap_or_else(|| "none".into());
    st.raw.push(format!("reverse lookup: route to {src} leaves by {back_dev}"));
    match mode {
        1 if back_dev != dev => {
            st.mark = Mark::Stop;
            st.result = format!("strict (1): the route back to {src} uses {back_dev}, not {dev}: dropped");
        }
        1 => st.result = format!("strict (1): the route back to {src} uses {dev}: passes"),
        _ if rev.outcome.errno.is_some() => {
            st.mark = Mark::Stop;
            st.result = format!("loose (2): no route back to {src}: dropped");
        }
        _ => st.result = format!("loose (2): a route back to {src} exists via {back_dev}: passes"),
    }
    Some(st)
}

/// Evaluate, then ask the kernel the same question and append its answer.
#[instrument(level = "debug", skip(s, rtnl), fields(dst = %q.dst, agrees = tracing::field::Empty))]
pub fn trace(s: &Snapshot, rtnl: &mut Rtnl, q: &Query) -> Trail {
    let mut t = evaluate(s, q);
    let names = s.names();
    let rq = q.route_query();
    let resolved = rtnl.route_get(&rq, false);
    let matched = rtnl.route_get(&rq, true);
    let mut st = Stage::new("kernel", "kernel answer", "", Mark::Match);
    st.refs = vec!["ip-route(8) (ip route get, fibmatch)", "rtnetlink(7) (RTM_GETROUTE)"];
    let agrees = match &resolved {
        Ok(k) => {
            let knh = k.nexthops.first();
            let k_oif = knh.and_then(|n| n.oif);
            let k_gw = knh.and_then(|n| n.gateway);
            st.raw.push(format!("ip route get: {}", k.ip_line(&names, &s.tables)));
            st.fields.push(("table".into(), s.tables.name(k.table)));
            st.fields.push(("type".into(), k.kind.name()));
            st.fields.push(("dev".into(), k_oif.map(|o| ifname(&names, o)).unwrap_or_else(|| "none".into())));
            st.fields.push(("via".into(), k_gw.map(|g| g.to_string()).unwrap_or_else(|| "on-link".into())));
            st.fields.push(("src".into(), k.prefsrc.map(|g| g.to_string()).unwrap_or_else(|| "none".into())));
            if t.outcome.prefsrc.is_none() {
                t.outcome.prefsrc = k.prefsrc;
            }
            // Multipath and nexthop objects: the kernel's pick is the fact.
            if t.outcome.oif.is_none() || t.outcome.kind.is_none() {
                t.outcome.oif = k_oif;
                t.outcome.gateway = k_gw;
            }
            let ours_table = t.outcome.table.unwrap_or(0);
            let same_table = ours_table == k.table || (k.kind == RouteKind::Local && ours_table == 255);
            let same = t.outcome.errno.is_none() && same_table && t.outcome.oif == k_oif && t.outcome.gateway == k_gw;
            if !same {
                st.raw.push(format!(
                    "netpath: table {} dev {} via {}",
                    t.outcome.table.map(|x| s.tables.name(x)).unwrap_or_else(|| "none".into()),
                    t.outcome.oif.map(|o| ifname(&names, o)).unwrap_or_else(|| "none".into()),
                    t.outcome.gateway.map(|g| g.to_string()).unwrap_or_else(|| "on-link".into())
                ));
            }
            same
        }
        Err(e) => {
            st.raw.push(format!("ip route get: {e}"));
            st.fields.push(("error".into(), e.to_string()));
            matches!(e, NlError::Kernel { errno, .. } if Some(*errno) == t.outcome.errno)
        }
    };
    if let Ok(m) = &matched {
        st.raw.push(format!("fibmatch: {}", m.ip_line(&names, &s.tables)));
    } else if let Err(e) = &matched {
        st.raw.push(format!("fibmatch: {e}"));
    }
    st.result = if agrees {
        "agrees with the trail above".into()
    } else {
        "differs from the trail above: both answers are listed".into()
    };
    st.mark = if agrees { Mark::Match } else { Mark::Mismatch };
    t.stages.push(st);
    t.agrees = Some(agrees);
    tracing::Span::current().record("agrees", agrees);
    if !agrees {
        tracing::warn!(query = %q.describe(&names), kernel = ?resolved.as_ref().map(|k| k.ip_line(&names, &s.tables)).map_err(|e| e.to_string()), ours = ?t.outcome, "the kernel's route lookup differs from netpath's model");
    }
    t
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn rule(prio: u32, action: RuleAction) -> Rule {
        Rule {
            family: Family::V4,
            priority: prio,
            invert: false,
            src: None,
            dst: None,
            tos: 0,
            fwmark: None,
            fwmask: None,
            iif: None,
            oif: None,
            uid: None,
            ipproto: None,
            sport: None,
            dport: None,
            l3mdev: false,
            action,
            suppress_prefixlen: None,
            suppress_ifgroup: None,
            protocol: 0,
            iif_detached: false,
            oif_detached: false,
        }
    }

    fn route(table: u32, dst: &str, len: u8, gw: Option<&str>, oif: u32, kind: RouteKind) -> Route {
        Route {
            family: Family::V4,
            table,
            dst: Prefix::new(dst.parse().unwrap(), len),
            src: None,
            tos: 0,
            protocol: 4,
            scope: 0,
            kind,
            metric: 0,
            prefsrc: None,
            nexthops: if kind == RouteKind::Unicast || kind == RouteKind::Local {
                vec![NextHop { gateway: gw.map(|g| g.parse().unwrap()), oif: Some(oif), weight: 1, flags: vec![] }]
            } else {
                vec![]
            },
            nh_id: None,
            pref: None,
            mtu: None,
            uid: None,
            cloned: false,
        }
    }

    fn link(index: u32, name: &str, flags: Vec<&'static str>) -> Link {
        Link {
            index,
            name: name.into(),
            kind: None,
            link_type: "ether".into(),
            mac: None,
            mtu: 1500,
            flags,
            oper: "UP".into(),
            master: None,
            link: None,
            link_netnsid: None,
            qdisc: None,
            group: 0,
            txqlen: 1000,
            stats: None,
        }
    }

    /// The tailscale layout on this machine: marked packets skip table 52, everything else
    /// tries it first.
    pub(crate) fn snap() -> Snapshot {
        let fw = |prio, action| {
            let mut r = rule(prio, action);
            r.fwmark = Some(0x80000);
            r.fwmask = Some(0xff0000);
            r
        };
        let rules = vec![
            rule(0, RuleAction::Table(255)),
            fw(5210, RuleAction::Table(254)),
            fw(5230, RuleAction::Table(253)),
            fw(5250, RuleAction::Unreachable),
            rule(5270, RuleAction::Table(52)),
            rule(32766, RuleAction::Table(254)),
            rule(32767, RuleAction::Table(253)),
        ];
        let routes = vec![
            route(52, "100.100.100.100", 32, None, 4, RouteKind::Unicast),
            route(52, "10.9.0.0", 16, None, 4, RouteKind::Throw),
            route(254, "0.0.0.0", 0, Some("192.168.1.254"), 3, RouteKind::Unicast),
            route(254, "192.168.1.0", 24, None, 3, RouteKind::Unicast),
            route(255, "192.168.1.161", 32, None, 3, RouteKind::Local),
        ];
        let mut links = BTreeMap::new();
        links.insert(1, link(1, "lo", vec!["LOOPBACK", "UP"]));
        links.insert(3, link(3, "wlp10s0", vec!["UP", "LOWER_UP"]));
        let mut ts = link(4, "tailscale0", vec!["POINTOPOINT", "NOARP", "UP"]);
        ts.kind = Some("tun".into());
        ts.link_type = "none".into();
        links.insert(4, ts);
        Snapshot { links, rules, routes, ..Snapshot::empty() }
    }

    #[test]
    fn unmarked_to_tailnet_uses_table_52() {
        let s = snap();
        let t = evaluate(&s, &Query::to("100.100.100.100".parse().unwrap()));
        assert_eq!(t.outcome.table, Some(52));
        assert_eq!(t.outcome.oif, Some(4));
        let skipped: Vec<_> = t.stages.iter().filter(|s| s.mark == Mark::Skip).map(|s| s.title.clone()).collect();
        assert_eq!(skipped, ["rule 5210", "rule 5230", "rule 5250"], "the fwmark rules skip unmarked packets");
        assert!(t.stages.iter().any(|s| s.kind == "neighbour" && s.result.contains("NOARP")));
    }

    #[test]
    fn marked_packets_hit_main_before_52() {
        let s = snap();
        let mut q = Query::to("100.100.100.100".parse().unwrap());
        q.mark = 0x80000;
        let t = evaluate(&s, &q);
        assert_eq!(t.outcome.table, Some(254), "rule 5210 sends marked packets to main");
        assert_eq!(t.outcome.gateway, Some("192.168.1.254".parse().unwrap()));
    }

    #[test]
    fn throw_continues_to_the_next_rule() {
        let s = snap();
        let t = evaluate(&s, &Query::to("10.9.1.1".parse().unwrap()));
        assert_eq!(t.outcome.table, Some(254));
        assert!(t.stages.iter().any(|s| s.kind == "table" && s.result.starts_with("throw")));
    }

    #[test]
    fn suppress_prefixlength_skips_the_default_route() {
        let mut s = snap();
        let mut r = rule(100, RuleAction::Table(254));
        r.suppress_prefixlen = Some(0);
        s.rules.insert(1, r);
        let t = evaluate(&s, &Query::to("1.1.1.1".parse().unwrap()));
        assert!(t.stages.iter().any(|st| st.result.contains("suppressed by rule 100")));
        assert_eq!(t.outcome.table, Some(254), "rule 32766 still finds the default route later");
    }

    #[test]
    fn local_and_unreachable() {
        let s = snap();
        let t = evaluate(&s, &Query::to("192.168.1.161".parse().unwrap()));
        assert_eq!(t.outcome.kind, Some(RouteKind::Local));
        assert_eq!(t.outcome.table, Some(255));
        let mut q = Query::to("10.9.1.1".parse().unwrap());
        q.mark = 0x80000;
        let mut s2 = snap();
        s2.routes.retain(|r| r.table != 254 || r.dst.len != 0);
        let t = evaluate(&s2, &q);
        assert_eq!(t.outcome.errno, Some(libc::ENETUNREACH), "rule 5250 is unreachable for marked packets");
    }

    #[test]
    fn invert_and_goto() {
        let mut s = snap();
        let mut g = rule(1, RuleAction::Goto(32766));
        g.dst = Some(Prefix::new("100.64.0.0".parse().unwrap(), 10));
        g.invert = true;
        s.rules.insert(1, g);
        let t = evaluate(&s, &Query::to("1.1.1.1".parse().unwrap()));
        assert!(t.stages.iter().any(|st| st.title == "rule 1" && st.result.contains("goto 32766")));
        assert!(!t.stages.iter().any(|st| st.title == "rule 5270"), "goto skipped every rule in between");
    }
}
