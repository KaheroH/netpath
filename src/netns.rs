//! Every network namespace a process is in, read without entering it: `/proc/<pid>/ns/net`
//! groups processes by namespace, and `/proc/<pid>/net/*` (proc(5)) shows that namespace's
//! devices, addresses, routes, ARP table and socket counts. Reading another user's processes
//! needs ptrace access (CAP_SYS_PTRACE); the scan counts the ones it could not read.
//!
//! What /proc can't show: policy rules, tables other than main, and nftables. Those need
//! setns(2), which needs CAP_SYS_ADMIN, which netpath doesn't take.

use std::{
    collections::{BTreeMap, HashMap},
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Instant,
};

use tracing::{debug, instrument};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Iface {
    pub name: String,
    pub index: Option<u32>,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Netns {
    /// The namespace's inode, as `ls -l /proc/<pid>/ns/net` shows it.
    pub inode: u64,
    /// netpath's own namespace.
    pub host: bool,
    pub pids: Vec<u32>,
    /// Process names in it, with how many processes have each.
    pub comms: Vec<(String, usize)>,
    /// From the lowest pid's cgroup: a container, a systemd unit or a scope.
    pub label: String,
    pub cgroup: String,
    pub uid: Option<u32>,
    /// The id netpath's namespace has for it (RTM_GETNSID); a veth's link-netnsid.
    pub nsid: Option<i32>,
    pub ifaces: Vec<Iface>,
    /// (device, address, prefix length).
    pub addrs: Vec<(String, IpAddr, u8)>,
    /// Main-table routes, `ip route` style.
    pub routes: Vec<String>,
    /// ARP entries, `ip neigh` style.
    pub arp: Vec<String>,
    /// Entries in /proc/<pid>/net/{tcp,tcp6,udp,udp6}.
    pub sockets: [usize; 4],
}

impl Netns {
    pub fn only_loopback(&self) -> bool {
        self.ifaces.iter().all(|i| i.name == "lo")
    }

    pub fn title(&self) -> String {
        if self.host {
            return "this namespace".into();
        }
        let top = self.comms.first().map(|(c, _)| c.as_str()).unwrap_or("?");
        format!("{} ({top})", self.label)
    }

    pub fn fields(&self) -> Vec<(String, String)> {
        let mut f = vec![
            ("namespace".into(), format!("net:[{}]", self.inode)),
            ("netns id here".into(), self.nsid.map(|n| n.to_string()).unwrap_or_else(|| "none assigned".into())),
            ("processes".into(), self.pids.len().to_string()),
            ("pids".into(), self.pids.iter().take(12).map(|p| p.to_string()).collect::<Vec<_>>().join(" ") + if self.pids.len() > 12 { " …" } else { "" }),
            ("names".into(), self.comms.iter().map(|(c, n)| if *n > 1 { format!("{c} ×{n}") } else { c.clone() }).collect::<Vec<_>>().join(", ")),
            ("cgroup".into(), self.cgroup.clone()),
        ];
        if let Some(u) = self.uid {
            f.push(("uid".into(), u.to_string()));
        }
        f.push(("sockets tcp/tcp6/udp/udp6".into(), self.sockets.map(|n| n.to_string()).join(" / ")));
        f
    }
}

#[derive(Clone, Debug, Default)]
pub struct Scan {
    pub namespaces: Vec<Netns>,
    pub unreadable: usize,
    pub scanned: usize,
}

/// A label for a cgroup path: Docker and Podman containers by short id, otherwise the unit.
pub fn cgroup_label(path: &str) -> String {
    let last = path.rsplit('/').find(|c| !c.is_empty()).unwrap_or("/");
    // A container's scope may have children of its own (Podman puts the processes in
    // libpod-<id>.scope/container), so look at every component, innermost first.
    for comp in path.rsplit('/') {
        for (prefix, name) in [("docker-", "docker"), ("libpod-", "podman"), ("crio-", "cri-o"), ("cri-containerd-", "containerd")] {
            if let Some(id) = comp.strip_prefix(prefix).and_then(|r| r.strip_suffix(".scope")) {
                return format!("{name} {}", &id[..id.len().min(12)]);
            }
        }
    }
    if let Some(i) = path.find("/docker/") {
        let id = &path[i + 8..];
        return format!("docker {}", &id[..id.len().min(12)]);
    }
    last.to_string()
}

fn hex_v4(h: &str) -> Option<Ipv4Addr> {
    // /proc/net/route prints the address as the host-order u32 of a network-order value.
    Some(Ipv4Addr::from(u32::from_str_radix(h, 16).ok()?.swap_bytes()))
}

fn hex_v6(h: &str) -> Option<Ipv6Addr> {
    Some(Ipv6Addr::from(u128::from_str_radix(h, 16).ok()?))
}

pub fn parse_dev(s: &str) -> Vec<Iface> {
    s.lines()
        .skip(2)
        .filter_map(|l| {
            let (name, rest) = l.split_once(':')?;
            let n: Vec<u64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
            Some(Iface { name: name.trim().into(), index: None, rx_bytes: *n.first()?, rx_packets: *n.get(1)?, tx_bytes: *n.get(8)?, tx_packets: *n.get(9)? })
        })
        .collect()
}

/// IPv4 addresses the namespace owns: the `/32 host LOCAL` leaves of /proc/net/fib_trie.
pub fn parse_fib_trie(s: &str) -> Vec<Ipv4Addr> {
    let mut out = vec![];
    let mut last: Option<Ipv4Addr> = None;
    for l in s.lines() {
        let t = l.trim();
        if let Some(a) = t.strip_prefix("|-- ") {
            last = a.parse().ok();
        } else if t.starts_with("/32 host LOCAL")
            && let Some(a) = last
            && !out.contains(&a)
        {
            out.push(a);
        }
    }
    out
}

/// (device, address, prefix length, ifindex) from /proc/net/if_inet6.
pub fn parse_if_inet6(s: &str) -> Vec<(String, Ipv6Addr, u8, u32)> {
    s.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            Some((w.get(5)?.to_string(), hex_v6(w.first()?)?, u8::from_str_radix(w.get(2)?, 16).ok()?, u32::from_str_radix(w.get(1)?, 16).ok()?))
        })
        .collect()
}

/// /proc/net/route as `ip route` lines, plus (device, network, mask) for connected subnets.
pub fn parse_route(s: &str) -> (Vec<String>, Vec<(String, u32, u32)>) {
    let mut lines = vec![];
    let mut nets = vec![];
    for l in s.lines().skip(1) {
        let w: Vec<&str> = l.split_whitespace().collect();
        let (Some(dev), Some(dst), Some(gw), Some(flags), Some(metric), Some(mask)) = (w.first(), w.get(1).and_then(|x| hex_v4(x)), w.get(2).and_then(|x| hex_v4(x)), w.get(3).and_then(|x| u16::from_str_radix(x, 16).ok()), w.get(6), w.get(7).and_then(|x| hex_v4(x))) else {
            continue;
        };
        let plen = u32::from(mask).count_ones();
        let mut line = if plen == 0 { "default".to_string() } else { format!("{dst}/{plen}") };
        if flags & 0x2 != 0 {
            line += &format!(" via {gw}");
        } else {
            nets.push((dev.to_string(), u32::from(dst), u32::from(mask)));
        }
        line += &format!(" dev {dev}");
        if *metric != "0" {
            line += &format!(" metric {metric}");
        }
        if flags & 0x1 == 0 {
            line += " (down)";
        }
        lines.push(line);
    }
    (lines, nets)
}

pub fn parse_ipv6_route(s: &str) -> Vec<String> {
    s.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let dst = hex_v6(w.first()?)?;
            let plen = u8::from_str_radix(w.get(1)?, 16).ok()?;
            let gw = hex_v6(w.get(4)?)?;
            let metric = u32::from_str_radix(w.get(5)?, 16).ok()?;
            let dev = w.get(9)?;
            let mut line = if plen == 0 { "default".to_string() } else { format!("{dst}/{plen}") };
            if !gw.is_unspecified() {
                line += &format!(" via {gw}");
            }
            line += &format!(" dev {dev} metric {metric}");
            Some(line)
        })
        .collect()
}

pub fn parse_arp(s: &str) -> Vec<String> {
    s.lines()
        .skip(1)
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let flags = u32::from_str_radix(w.get(2)?.trim_start_matches("0x"), 16).ok()?;
            let state = if flags & 0x4 != 0 { "PERMANENT" } else if flags & 0x2 != 0 { "REACHABLE" } else { "INCOMPLETE" };
            Some(format!("{} dev {} lladdr {} {state}", w.first()?, w.get(5)?, w.get(3)?))
        })
        .collect()
}

fn read(pid: u32, f: &str) -> String {
    fs::read_to_string(format!("/proc/{pid}/net/{f}")).unwrap_or_default()
}

/// Devices, addresses, routes, ARP lines and socket counts.
pub type NamespaceTables = (Vec<Iface>, Vec<(String, IpAddr, u8)>, Vec<String>, Vec<String>, [usize; 4]);

/// One namespace's devices, addresses, routes and ARP table, through one of its processes.
pub fn read_namespace(pid: u32) -> NamespaceTables {
    let mut ifaces = parse_dev(&read(pid, "dev"));
    let v6 = parse_if_inet6(&read(pid, "if_inet6"));
    // ifindex: if_inet6 has it for IPv6-enabled devices, dev_mcast for multicast-capable ones.
    let mut index: HashMap<String, u32> = v6.iter().map(|(d, _, _, i)| (d.clone(), *i)).collect();
    for l in read(pid, "dev_mcast").lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        if let (Some(i), Some(d)) = (w.first().and_then(|x| x.parse().ok()), w.get(1)) {
            index.entry(d.to_string()).or_insert(i);
        }
    }
    for i in &mut ifaces {
        i.index = index.get(&i.name).copied();
    }
    let (mut routes, nets) = parse_route(&read(pid, "route"));
    routes.extend(parse_ipv6_route(&read(pid, "ipv6_route")));
    let mut addrs: Vec<(String, IpAddr, u8)> = vec![];
    for a in parse_fib_trie(&read(pid, "fib_trie")) {
        let n = u32::from(a);
        let (dev, plen) = if a.is_loopback() {
            ("lo".to_string(), 8)
        } else {
            nets.iter().filter(|(_, net, mask)| n & mask == *net).max_by_key(|(_, _, m)| m.count_ones()).map(|(d, _, m)| (d.clone(), m.count_ones() as u8)).unwrap_or(("?".into(), 32))
        };
        addrs.push((dev, IpAddr::V4(a), plen));
    }
    addrs.extend(v6.into_iter().map(|(d, a, p, _)| (d, IpAddr::V6(a), p)));
    let count = |f: &str| read(pid, f).lines().count().saturating_sub(1);
    let sockets = [count("tcp"), count("tcp6"), count("udp"), count("udp6")];
    (ifaces, addrs, routes, parse_arp(&read(pid, "arp")), sockets)
}

fn ns_inode(pid: &str) -> Result<u64, std::io::Error> {
    let l = fs::read_link(format!("/proc/{pid}/ns/net"))?;
    l.to_string_lossy().trim_start_matches("net:[").trim_end_matches(']').parse().map_err(|_| std::io::Error::other("unexpected ns link"))
}

/// Every namespace a process is in, netpath's own first. `nsid` asks the kernel what id this
/// namespace has for another one, given a pid in it.
#[instrument(level = "debug", skip(nsid), fields(peer = "procfs", namespaces = tracing::field::Empty, unreadable = tracing::field::Empty, ms = tracing::field::Empty))]
pub fn scan(mut nsid: impl FnMut(u32) -> Option<i32>) -> Scan {
    let started = Instant::now();
    let me = ns_inode("self").unwrap_or(0);
    let mut by: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
    let mut out = Scan::default();
    let Ok(dir) = fs::read_dir("/proc") else { return out };
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        out.scanned += 1;
        match ns_inode(&pid.to_string()) {
            Ok(i) => by.entry(i).or_default().push(pid),
            Err(_) => out.unreadable += 1,
        }
    }
    for (inode, mut pids) in by {
        pids.sort_unstable();
        let first = pids[0];
        let mut comms: BTreeMap<String, usize> = BTreeMap::new();
        for p in &pids {
            let c = fs::read_to_string(format!("/proc/{p}/comm")).map(|s| s.trim().to_string()).unwrap_or_else(|_| "?".into());
            *comms.entry(c).or_default() += 1;
        }
        let mut comms: Vec<(String, usize)> = comms.into_iter().collect();
        comms.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let cgroup = fs::read_to_string(format!("/proc/{first}/cgroup")).ok().and_then(|s| s.lines().find_map(|l| l.strip_prefix("0::").map(String::from))).unwrap_or_default();
        let uid = fs::read_to_string(format!("/proc/{first}/status")).ok().and_then(|s| s.lines().find_map(|l| l.strip_prefix("Uid:")?.split_whitespace().next()?.parse().ok()));
        let host = inode == me;
        let (ifaces, addrs, routes, arp, sockets) = read_namespace(first);
        out.namespaces.push(Netns {
            inode,
            host,
            nsid: if host { None } else { nsid(first) },
            label: if host { "this namespace".into() } else { cgroup_label(&cgroup) },
            cgroup,
            uid,
            comms,
            pids,
            ifaces,
            addrs,
            routes,
            arp,
            sockets,
        });
    }
    // netpath's own first, then the ones with more than loopback, then by size.
    out.namespaces.sort_by_key(|n| (!n.host, n.only_loopback(), std::cmp::Reverse(n.pids.len()), n.inode));
    let span = tracing::Span::current();
    span.record("namespaces", out.namespaces.len());
    span.record("unreadable", out.unreadable);
    span.record("ms", started.elapsed().as_secs_f64() * 1000.0);
    debug!(namespaces = out.namespaces.len(), with_devices = out.namespaces.iter().filter(|n| !n.only_loopback()).count(), "network namespaces scanned");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_from_cgroups() {
        assert_eq!(cgroup_label("/system.slice/docker-0123456789abcdef0123.scope"), "docker 0123456789ab");
        assert_eq!(cgroup_label("/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-feedfacecafe1234.scope/container"), "podman feedfacecafe");
        assert_eq!(cgroup_label("/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-feedfacecafe1234.scope"), "podman feedfacecafe");
        assert_eq!(cgroup_label("/system.slice/systemd-resolved.service"), "systemd-resolved.service");
    }

    #[test]
    fn proc_net_files() {
        let dev = "Inter-|   Receive\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:    100       2    0    0    0     0          0         0      100       2    0    0    0     0       0          0\n  eth0: 5000      40    0    0    0     0          0         0     3000      30    0    0    0     0       0          0\n";
        let i = parse_dev(dev);
        assert_eq!((i[1].name.as_str(), i[1].rx_bytes, i[1].tx_packets), ("eth0", 5000, 30));

        let route = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\neth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";
        let (lines, nets) = parse_route(route);
        assert_eq!(lines, vec!["default via 172.17.0.1 dev eth0", "172.17.0.0/16 dev eth0"]);
        assert_eq!(nets, vec![("eth0".to_string(), u32::from(Ipv4Addr::new(172, 17, 0, 0)), 0xffff0000)]);

        let trie = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n     |-- 172.17.0.2\n        /32 host LOCAL\nLocal:\n     |-- 172.17.0.2\n        /32 host LOCAL\n     |-- 127.0.0.1\n        /32 host LOCAL\n";
        assert_eq!(parse_fib_trie(trie), vec![Ipv4Addr::new(172, 17, 0, 2), Ipv4Addr::new(127, 0, 0, 1)]);

        let v6 = "fe800000000000000042acfffe110002 0002 40 20 80     eth0\n";
        assert_eq!(parse_if_inet6(v6), vec![("eth0".to_string(), "fe80::42:acff:fe11:2".parse().unwrap(), 64, 2)]);

        let r6 = "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0\n";
        assert_eq!(parse_ipv6_route(r6), vec!["fe80::/64 dev eth0 metric 256"]);

        let arp = "IP address       HW type     Flags       HW address            Mask     Device\n172.17.0.1       0x1         0x2         02:42:5e:00:00:01     *        eth0\n";
        assert_eq!(parse_arp(arp), vec!["172.17.0.1 dev eth0 lladdr 02:42:5e:00:00:01 REACHABLE"]);
    }
}
