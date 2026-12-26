//! The Hosts screen's data: every other host netpath knows of, by where it is. A LAN host is the
//! union of the kernel's neighbour entries on that device and what sweeps found there (ARP,
//! NDP, mDNS). Tailnet hosts come from tailscaled, namespaces from /proc. Nothing is inferred:
//! each source's facts stay labelled with where they came from.

use std::{collections::BTreeMap, net::IpAddr};

use crate::{
    active::{Kind, Run},
    collect::{FlowId, World},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostScope {
    /// The hosts on one device's link, by ifindex.
    Lan(u32),
    Tailnet,
    Namespaces,
}

#[derive(Clone, Debug, Default)]
pub struct Host {
    pub addr: Option<IpAddr>,
    pub mac: Option<String>,
    pub names: Vec<String>,
    /// One entry per source: `neighbour REACHABLE`, `arp 1.2 ms`, `tailnet online`, …
    pub seen: Vec<String>,
    pub services: Vec<String>,
    /// Flows to it, or through it as their next hop.
    pub flows: Vec<FlowId>,
    /// A namespace, by inode.
    pub netns: Option<u64>,
    /// A tailnet node: 0 is this host, n is peer n - 1.
    pub peer: Option<usize>,
}

fn push_unique(v: &mut Vec<String>, s: &str) {
    if !v.iter().any(|x| x == s) {
        v.push(s.to_string());
    }
}

fn flows_for(w: &World, ip: IpAddr, ifindex: Option<u32>) -> Vec<FlowId> {
    w.flows
        .iter()
        .filter(|f| {
            let to = f.sock.as_ref().and_then(|s| s.remote).map(|r| r.ip().to_canonical()) == Some(ip) || f.out.as_ref().is_some_and(|t| t.query.dst == ip);
            let via = f.out.as_ref().is_some_and(|t| t.outcome.gateway == Some(ip) && ifindex.is_none_or(|i| t.outcome.oif == Some(i)));
            to || via
        })
        .map(|f| f.id)
        .collect()
}

/// Devices with a link layer and an address, the tailnet if tailscaled answers, and the
/// namespaces. Each with its host count.
pub fn scopes(w: &World, runs: &[Run]) -> Vec<(HostScope, String, usize)> {
    let mut v = vec![];
    for l in w.snap.links.values() {
        if l.flags.contains(&"LOOPBACK") || l.noarp() {
            continue;
        }
        let mut addrs: Vec<(bool, String)> = w.snap.addrs.iter().filter(|a| a.ifindex == l.index && a.scope == 0).map(|a| (a.prefix.addr.is_ipv6(), format!("{}/{}", a.prefix.addr, a.prefix.len))).collect();
        if addrs.is_empty() {
            continue;
        }
        addrs.sort();
        let more = if addrs.len() > 1 { format!(" +{}", addrs.len() - 1) } else { String::new() };
        let s = HostScope::Lan(l.index);
        let n = hosts(w, runs, &s).len();
        v.push((s, format!("lan {} {}{more}", l.name, addrs[0].1), n));
    }
    match &w.tailnet {
        Ok(t) => v.push((HostScope::Tailnet, format!("tailnet {}", if t.tailnet.is_empty() { &t.backend } else { &t.tailnet }), t.peers.len() + 1)),
        Err(_) => v.push((HostScope::Tailnet, "tailnet (no tailscaled)".into(), 0)),
    }
    v.push((HostScope::Namespaces, "network namespaces".into(), w.netns.namespaces.len()));
    v
}

pub fn hosts(w: &World, runs: &[Run], scope: &HostScope) -> Vec<Host> {
    match scope {
        HostScope::Lan(ifindex) => lan(w, runs, *ifindex),
        HostScope::Tailnet => {
            let Ok(t) = &w.tailnet else { return vec![] };
            std::iter::once(&t.me)
                .chain(&t.peers)
                .enumerate()
                .map(|(i, p)| {
                    let mut seen = vec![match p.online {
                        Some(true) => "online".to_string(),
                        Some(false) => "offline".into(),
                        None => "online unknown".into(),
                    }];
                    seen.push(p.path());
                    if !p.os.is_empty() {
                        seen.push(p.os.clone());
                    }
                    if p.exit_node {
                        seen.push("exit node".into());
                    }
                    if p.active {
                        seen.push("active".into());
                    }
                    if p.rx + p.tx > 0 {
                        seen.push(format!("rx {} tx {}", crate::ui::human_bytes(p.rx), crate::ui::human_bytes(p.tx)));
                    }
                    let flows = p.ips.iter().flat_map(|ip| flows_for(w, *ip, None)).collect();
                    Host { addr: p.ips.first().copied(), names: vec![p.host.clone(), p.dns.clone()].into_iter().filter(|n| !n.is_empty()).collect(), seen, flows, peer: Some(i), ..Default::default() }
                })
                .collect()
        }
        HostScope::Namespaces => w
            .netns
            .namespaces
            .iter()
            .map(|n| Host {
                names: vec![n.title()],
                seen: vec![format!("{} processes", n.pids.len()), n.ifaces.iter().map(|i| i.name.clone()).collect::<Vec<_>>().join(" ")],
                netns: Some(n.inode),
                ..Default::default()
            })
            .collect(),
    }
}

fn lan(w: &World, runs: &[Run], ifindex: u32) -> Vec<Host> {
    let Some(link) = w.snap.links.get(&ifindex) else { return vec![] };
    let mut by: BTreeMap<(bool, IpAddr), Host> = BTreeMap::new();
    // Multicast and unspecified entries are groups and placeholders, not hosts.
    for n in w.snap.neighs.iter().filter(|n| n.ifindex == ifindex && !n.dst.is_multicast() && !n.dst.is_unspecified()) {
        let h = by.entry((n.dst.is_ipv6(), n.dst)).or_default();
        h.addr = Some(n.dst);
        if h.mac.is_none() {
            h.mac = n.lladdr.clone();
        }
        push_unique(&mut h.seen, &format!("neighbour {}{}", n.state, if n.router { " router" } else { "" }));
    }
    // Oldest run first, so the newest result of each kind is the one kept.
    for r in runs.iter().rev().filter(|r| r.kind.dev() == Some(link.name.as_str())) {
        let what = match r.kind {
            Kind::Arp { .. } => "arp",
            Kind::Ndp { .. } => "ndp",
            Kind::Mdns { .. } => "mdns",
            Kind::Probe { .. } => continue,
        };
        for f in &r.found {
            let Some(a) = f.addr else { continue };
            let h = by.entry((a.is_ipv6(), a)).or_default();
            h.addr = Some(a);
            if h.mac.is_none() {
                h.mac = f.mac.clone();
            }
            h.seen.retain(|s| !s.starts_with(&format!("{what} ")) && s != what);
            h.seen.push(match f.rtt {
                Some(t) if what != "mdns" => format!("{what} {:.1} ms", t.as_secs_f64() * 1000.0),
                _ => what.to_string(),
            });
            for n in &f.names {
                push_unique(&mut h.names, n);
            }
            for s in &f.services {
                push_unique(&mut h.services, s);
            }
        }
    }
    by.into_iter()
        .filter(|((_, a), _)| !w.snap.is_local(*a))
        .map(|((_, a), mut h)| {
            h.flows = flows_for(w, a, Some(ifindex));
            h
        })
        .collect()
}
