//! LAN discovery, run only on a key:
//!
//! - ARP: a who-has request to every address of a connected IPv4 subnet (RFC 826), over an
//!   AF_PACKET socket on the device. Needs CAP_NET_RAW. Subnets larger than /22 are refused.
//! - NDP: an ICMPv6 echo request to ff02::1, the all-nodes group (RFC 4291 §2.7.1), over an
//!   unprivileged ping socket. With CAP_NET_RAW an AF_PACKET socket also reads each reply's
//!   source MAC.
//! - mDNS: DNS-SD browsing (RFC 6763 §9) as a legacy unicast querier (RFC 6762 §6.7): queries go
//!   to 224.0.0.251:5353 from an ephemeral port, so responders answer to that port directly.

use std::{
    collections::{BTreeMap, BTreeSet},
    mem::{size_of, zeroed},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    os::fd::{AsRawFd, OwnedFd},
    time::{Duration, Instant},
};

use tracing::{debug, info, instrument, warn};

use crate::{
    active::{Active, Form, Found, Pkt},
    dns, raw,
};

const ETH_P_ARP: u16 = 0x0806;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const ARP_GAP: Duration = Duration::from_millis(2);
const LINGER: Duration = Duration::from_millis(1500);
/// The largest subnet an ARP sweep covers.
pub const MAX_PREFIX: u8 = 22;

fn packet_socket(proto: u16, ifindex: u32) -> Result<OwnedFd, String> {
    let fd = raw::socket(libc::AF_PACKET, libc::SOCK_DGRAM, proto.to_be() as libc::c_int).map_err(|e| match e.raw_os_error() {
        Some(libc::EPERM) => "AF_PACKET needs cap_net_raw: socket(2) answered EPERM (the netpath wrapper grants it)".to_string(),
        _ => format!("socket(AF_PACKET): {e}"),
    })?;
    let mut sll: libc::sockaddr_ll = unsafe { zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = proto.to_be();
    sll.sll_ifindex = ifindex as i32;
    let r = unsafe { libc::bind(fd.as_raw_fd(), &sll as *const _ as *const libc::sockaddr, size_of::<libc::sockaddr_ll>() as libc::socklen_t) };
    if r < 0 {
        return Err(format!("bind(AF_PACKET) to ifindex {ifindex}: {}", std::io::Error::last_os_error()));
    }
    Ok(fd)
}

fn ll_send(fd: &OwnedFd, buf: &[u8], proto: u16, ifindex: u32, mac: [u8; 6]) -> std::io::Result<()> {
    let mut sll: libc::sockaddr_ll = unsafe { zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = proto.to_be();
    sll.sll_ifindex = ifindex as i32;
    sll.sll_halen = 6;
    sll.sll_addr[..6].copy_from_slice(&mac);
    let r = unsafe { libc::sendto(fd.as_raw_fd(), buf.as_ptr() as *const libc::c_void, buf.len(), 0, &sll as *const _ as *const libc::sockaddr, size_of::<libc::sockaddr_ll>() as libc::socklen_t) };
    if r < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

/// One frame's payload and its sender's link-layer address.
fn ll_recv(fd: &OwnedFd, buf: &mut [u8]) -> Option<(usize, [u8; 6])> {
    let mut sll: libc::sockaddr_ll = unsafe { zeroed() };
    let mut len = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
    let r = unsafe { libc::recvfrom(fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0, &mut sll as *mut _ as *mut libc::sockaddr, &mut len) };
    if r < 0 {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&sll.sll_addr[..6]);
    Some((r as usize, mac))
}

/// An ARP request (RFC 826) for `target`, from `mac`/`src`.
pub fn arp_request(mac: [u8; 6], src: Ipv4Addr, target: Ipv4Addr) -> Vec<u8> {
    let mut b = vec![0, 1, 0x08, 0x00, 6, 4, 0, 1];
    b.extend(mac);
    b.extend(src.octets());
    b.extend([0; 6]);
    b.extend(target.octets());
    b
}

/// (sender address, sender MAC) of an ARP reply addressed to `me`.
pub fn arp_reply(b: &[u8], me: Ipv4Addr) -> Option<(Ipv4Addr, [u8; 6])> {
    if b.len() < 28 || b[0..8] != [0, 1, 0x08, 0x00, 6, 4, 0, 2] || b[24..28] != me.octets() {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&b[8..14]);
    Some((Ipv4Addr::new(b[14], b[15], b[16], b[17]), mac))
}

/// The addresses an ARP sweep of `src/prefix` asks for: every host address but our own.
pub fn sweep_targets(src: Ipv4Addr, prefix: u8) -> Result<Vec<Ipv4Addr>, String> {
    if prefix < MAX_PREFIX {
        return Err(format!("a /{prefix} holds {} addresses; ARP sweeps stop at /{MAX_PREFIX} ({})", (1u64 << (32 - prefix)) - 2, (1u32 << (32 - MAX_PREFIX)) - 2));
    }
    if prefix >= 31 {
        return Err(format!("a /{prefix} has no other hosts to ask for"));
    }
    let mask = u32::MAX << (32 - prefix);
    let net = u32::from(src) & mask;
    Ok((net + 1..(net | !mask)).map(Ipv4Addr::from).filter(|a| *a != src).collect())
}

#[instrument(level = "info", skip(active, mac), fields(peer = "lan"), err(level = "info"))]
pub fn arp(active: &Active, id: u32, ifindex: u32, src: Ipv4Addr, prefix: u8, mac: [u8; 6]) -> Result<(), String> {
    let targets = sweep_targets(src, prefix)?;
    let fd = packet_socket(ETH_P_ARP, ifindex)?;
    active.update(id, |r| {
        r.facts = vec![
            ("asks for".into(), format!("{} addresses, every host of {}/{prefix} but {src}", targets.len(), crate::model::Prefix { addr: IpAddr::V4(src), len: prefix }.network())),
            ("sent as".into(), format!("ARP who-has, broadcast to ff:ff:ff:ff:ff:ff from {} {src}, {} ms apart", crate::model::mac(&mac), ARP_GAP.as_millis())),
            ("waits".into(), format!("{} s after the last request", LINGER.as_secs_f32())),
            ("kernel table".into(), "replies to these requests don't enter the neighbour table: the kernel didn't ask (arp_accept)".into()),
        ]
    });
    info!(targets = targets.len(), ifindex, %src, prefix, "ARP sweep sending");
    let started = Instant::now();
    let mut asked: BTreeMap<Ipv4Addr, Instant> = BTreeMap::new();
    let mut seen: BTreeSet<Ipv4Addr> = BTreeSet::new();
    let mut buf = [0u8; 256];
    let mut drain = |asked: &BTreeMap<Ipv4Addr, Instant>, seen: &mut BTreeSet<Ipv4Addr>| {
        while let Some((n, from_mac)) = ll_recv(&fd, &mut buf) {
            let b = &buf[..n];
            let Some((ip, mac)) = arp_reply(b, src) else { continue };
            let rtt = asked.get(&ip).map(|t| t.elapsed());
            let mut p = Pkt::new(IpAddr::V4(ip), format!("ARP reply {ip} is-at {}", crate::model::mac(&mac)), b.to_vec(), Form::Arp);
            p.rtt = rtt;
            p.mac = Some(crate::model::mac(&from_mac));
            let first = seen.insert(ip);
            debug!(%ip, mac = %crate::model::mac(&mac), first, rtt_ms = rtt.map(|r| r.as_secs_f64() * 1000.0), "ARP reply");
            active.update(id, |r| {
                r.got.push(p);
                let g = r.got.len() - 1;
                match r.found.iter_mut().find(|f| f.addr == Some(IpAddr::V4(ip))) {
                    Some(f) => f.replies.push(g),
                    None => r.found.push(Found { addr: Some(IpAddr::V4(ip)), mac: Some(crate::model::mac(&mac)), rtt, replies: vec![g], ..Default::default() }),
                }
            });
        }
    };
    for t in &targets {
        let req = arp_request(mac, src, *t);
        if let Err(e) = ll_send(&fd, &req, ETH_P_ARP, ifindex, [0xff; 6]) {
            return Err(format!("sendto(2) ARP for {t}: {e}"));
        }
        asked.insert(*t, Instant::now());
        active.update(id, |r| r.sent.push(Pkt::new(IpAddr::V4(*t), format!("ARP who-has {t} tell {src}"), req, Form::Arp)));
        raw::wait(&[&fd], ARP_GAP);
        drain(&asked, &mut seen);
    }
    let end = Instant::now() + LINGER;
    while Instant::now() < end {
        raw::wait(&[&fd], Duration::from_millis(50));
        drain(&asked, &mut seen);
    }
    info!(asked = targets.len(), answered = seen.len(), ms = started.elapsed().as_millis() as u64, "ARP sweep finished");
    Ok(())
}

#[instrument(level = "info", skip(active), fields(peer = "lan"), err(level = "info"))]
pub fn ndp(active: &Active, id: u32, ifindex: u32) -> Result<(), String> {
    let ping = raw::socket(libc::AF_INET6, libc::SOCK_DGRAM, libc::IPPROTO_ICMPV6).map_err(|e| match e.raw_os_error() {
        Some(libc::EACCES | libc::EPERM) => format!("ping socket refused ({e}): this group isn't in net.ipv4.ping_group_range"),
        _ => format!("socket(ICMPv6 ping): {e}"),
    })?;
    let idx = ifindex as libc::c_int;
    raw::setsockopt(&ping, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF, &idx).map_err(|e| format!("IPV6_MULTICAST_IF: {e}"))?;
    let _ = raw::setsockopt(&ping, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, &(0 as libc::c_int));
    let macs = packet_socket(ETH_P_IPV6, ifindex);
    let mut facts = vec![
        ("sent as".to_string(), "one ICMPv6 echo request to ff02::1 (all nodes on the link), from an unprivileged ping socket".to_string()),
        ("waits".into(), format!("{} s", LINGER.as_secs_f32() + 0.5)),
    ];
    facts.push(("source MACs".into(), match &macs {
        Ok(_) => "read from an AF_PACKET socket on the device".into(),
        Err(e) => format!("not read: {e}"),
    }));
    active.update(id, |r| r.facts = facts);
    let mut req = vec![128, 0, 0, 0, 0, 0, 0, 1];
    req.extend(b"netpath ndp");
    let to = SocketAddr::V6(SocketAddrV6::new("ff02::1".parse().unwrap(), 0, 0, ifindex));
    raw::send_to(&ping, &req, to).map_err(|e| format!("sendto(2) ff02::1: {e}"))?;
    let at = Instant::now();
    active.update(id, |r| r.sent.push(Pkt::new(IpAddr::V6("ff02::1".parse().unwrap()), "ICMPv6 echo request to ff02::1", req.clone(), Form::Raw)));
    info!(ifindex, "NDP echo sent to all nodes");
    let mut mac_of: BTreeMap<Ipv6Addr, String> = BTreeMap::new();
    let mut buf = [0u8; 1500];
    let end = at + LINGER + Duration::from_millis(500);
    while Instant::now() < end {
        let fds: Vec<&OwnedFd> = std::iter::once(&ping).chain(macs.as_ref().ok()).collect();
        raw::wait(&fds, Duration::from_millis(50));
        if let Ok(m) = &macs {
            while let Some((n, mac)) = ll_recv(m, &mut buf) {
                let b = &buf[..n];
                if b.len() >= 48 && b[0] >> 4 == 6 && b[6] == 58 && b[40] == 129 {
                    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&b[8..24]).unwrap_or_default());
                    mac_of.insert(src, crate::model::mac(&mac));
                }
            }
        }
        while let Ok(Some((n, from))) = raw::recv_from(&ping, &mut buf) {
            let IpAddr::V6(ip) = from.ip() else { continue };
            if buf.first() != Some(&129) {
                continue;
            }
            let rtt = at.elapsed();
            let mut p = Pkt::new(IpAddr::V6(ip), format!("ICMPv6 echo reply from {ip}"), buf[..n].to_vec(), Form::Raw);
            p.rtt = Some(rtt);
            debug!(%ip, rtt_ms = rtt.as_secs_f64() * 1000.0, "NDP echo reply");
            active.update(id, |r| {
                r.got.push(p);
                let g = r.got.len() - 1;
                if !r.found.iter().any(|f| f.addr == Some(IpAddr::V6(ip))) {
                    r.found.push(Found { addr: Some(IpAddr::V6(ip)), rtt: Some(rtt), replies: vec![g], ..Default::default() });
                }
            });
        }
    }
    let n = active.with(id, |r| r.found.len());
    active.update(id, |r| {
        for f in &mut r.found {
            if let Some(IpAddr::V6(a)) = f.addr {
                f.mac = mac_of.get(&a).cloned();
            }
        }
    });
    info!(answered = n, macs = mac_of.len(), "NDP echo finished");
    Ok(())
}

/// The source and payload of an IPv4 UDP datagram from port 5353 to `port`, as an AF_PACKET
/// SOCK_DGRAM socket hands it over (from the IP header on).
pub fn udp_to(b: &[u8], port: u16) -> Option<(IpAddr, &[u8])> {
    if b.first()? >> 4 != 4 || *b.get(9)? != 17 {
        return None;
    }
    let ihl = (b[0] & 0x0f) as usize * 4;
    let u = b.get(ihl..)?;
    let (sport, dport, len) = (u16::from_be_bytes([*u.first()?, *u.get(1)?]), u16::from_be_bytes([*u.get(2)?, *u.get(3)?]), u16::from_be_bytes([*u.get(4)?, *u.get(5)?]) as usize);
    if sport != 5353 || dport != port {
        return None;
    }
    Some((IpAddr::V4(Ipv4Addr::new(b[12], b[13], b[14], b[15])), u.get(8..len.min(u.len()))?))
}

/// Hosts from mDNS records, by the address that answered: its names (A/AAAA owners and SRV
/// targets) and its service instances.
pub fn mdns_found(records: &[(IpAddr, dns::Record)], replies: &BTreeMap<IpAddr, Vec<usize>>) -> Vec<Found> {
    let mut by: BTreeMap<IpAddr, Found> = BTreeMap::new();
    for (from, r) in records {
        let f = by.entry(*from).or_insert_with(|| Found { addr: Some(*from), replies: replies.get(from).cloned().unwrap_or_default(), ..Default::default() });
        match &r.data {
            dns::Data::A(_) | dns::Data::Aaaa(_) => {
                if !f.names.contains(&r.name) {
                    f.names.push(r.name.clone());
                }
            }
            dns::Data::Srv { port, target, .. } => {
                let s = format!("{} port {port} on {target}", r.name);
                if !f.services.contains(&s) {
                    f.services.push(s);
                }
            }
            _ => {}
        }
    }
    by.into_values().collect()
}

#[instrument(level = "info", skip(active), fields(peer = "lan"), err(level = "info"))]
pub fn mdns(active: &Active, id: u32, ifindex: u32) -> Result<(), String> {
    let s = raw::socket(libc::AF_INET, libc::SOCK_DGRAM, 0).map_err(|e| format!("socket(UDP): {e}"))?;
    raw::bind(&s, "0.0.0.0:0".parse().unwrap()).map_err(|e| format!("bind(2): {e}"))?;
    let mreq = libc::ip_mreqn { imr_multiaddr: libc::in_addr { s_addr: 0 }, imr_address: libc::in_addr { s_addr: 0 }, imr_ifindex: ifindex as libc::c_int };
    raw::setsockopt(&s, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &mreq).map_err(|e| format!("IP_MULTICAST_IF: {e}"))?;
    raw::setsockopt(&s, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &(255 as libc::c_int)).map_err(|e| format!("IP_MULTICAST_TTL: {e}"))?;
    let port = raw::local_addr(&s).map(|a| a.port()).unwrap_or(0);
    // Legacy unicast replies come from each responder's own address, not 224.0.0.251, so a
    // stateful firewall's conntrack entry for the query doesn't cover them. An AF_PACKET tap
    // sees them before netfilter does.
    let tap = packet_socket(ETH_P_IP, ifindex);
    let read_from = match &tap {
        Ok(_) => "the UDP socket, and an AF_PACKET tap on the device, which sees packets before netfilter (a firewall's INPUT chain) does".to_string(),
        Err(e) => format!("the UDP socket only (no AF_PACKET tap: {e}); replies come from each responder's own address, which the conntrack entry for a query to 224.0.0.251 doesn't cover"),
    };
    if let Err(e) = &tap {
        info!(reason = %e, "no AF_PACKET tap for mDNS replies; reading the UDP socket only");
    }
    active.update(id, |r| {
        r.facts = vec![
            ("replies read from".into(), read_from),
            ("sent as".into(), format!("DNS queries to 224.0.0.251:5353 from port {port} (legacy unicast: replies come straight back to that port)")),
            ("rounds".into(), "1: PTR _services._dns-sd._udp.local; 2: PTR for each service type; 3: SRV and TXT for each instance, A and AAAA for each host".into()),
            ("waits".into(), format!("{} s per round", LINGER.as_secs_f32())),
            ("multicast".into(), "TTL 255 (RFC 6762 §11), out of this device only (IP_MULTICAST_IF)".into()),
        ]
    });
    let to: SocketAddr = "224.0.0.251:5353".parse().unwrap();
    let mut records: Vec<(IpAddr, dns::Record)> = vec![];
    let mut replies: BTreeMap<IpAddr, Vec<usize>> = BTreeMap::new();
    let mut qid: u16 = (uuid::Uuid::new_v4().as_u128() as u16) | 1;
    let mut buf = [0u8; 9000];
    let mut seen: BTreeSet<(IpAddr, Vec<u8>)> = BTreeSet::new();
    let started = Instant::now();
    for round in 1..=3 {
        let questions: Vec<(String, u16)> = match round {
            1 => vec![("_services._dns-sd._udp.local".into(), dns::PTR)],
            2 => {
                let types: BTreeSet<String> = records.iter().filter(|(_, r)| r.name == "_services._dns-sd._udp.local.").filter_map(|(_, r)| if let dns::Data::Ptr(t) = &r.data { Some(t.clone()) } else { None }).collect();
                types.into_iter().map(|t| (t, dns::PTR)).collect()
            }
            _ => {
                let instances: BTreeSet<String> = records.iter().filter(|(_, r)| r.name != "_services._dns-sd._udp.local." && r.rtype == dns::PTR).filter_map(|(_, r)| if let dns::Data::Ptr(t) = &r.data { Some(t.clone()) } else { None }).collect();
                let have_srv: BTreeSet<&str> = records.iter().filter(|(_, r)| r.rtype == dns::SRV).map(|(_, r)| r.name.as_str()).collect();
                let hosts: BTreeSet<String> = records.iter().filter_map(|(_, r)| if let dns::Data::Srv { target, .. } = &r.data { Some(target.clone()) } else { None }).collect();
                let have_addr: BTreeSet<&str> = records.iter().filter(|(_, r)| matches!(r.rtype, dns::A | dns::AAAA)).map(|(_, r)| r.name.as_str()).collect();
                let mut q: Vec<(String, u16)> = vec![];
                for i in instances.iter().filter(|i| !have_srv.contains(i.as_str())) {
                    q.push((i.clone(), dns::SRV));
                    q.push((i.clone(), dns::TXT));
                }
                for h in hosts.iter().filter(|h| !have_addr.contains(h.as_str())) {
                    q.push((h.clone(), dns::A));
                    q.push((h.clone(), dns::AAAA));
                }
                q
            }
        };
        if questions.is_empty() {
            debug!(round, "nothing left to ask; browsing ends");
            break;
        }
        for chunk in questions.chunks(8) {
            qid = qid.wrapping_add(1);
            let refs: Vec<(&str, u16)> = chunk.iter().map(|(n, t)| (n.as_str(), *t)).collect();
            let q = dns::query(qid, &refs, false);
            raw::send_to(&s, &q, to).map_err(|e| format!("sendto(2) 224.0.0.251: {e}"))?;
            let summary = format!("query {}", chunk.iter().map(|(n, t)| format!("{n} {}", dns::type_name(*t))).collect::<Vec<_>>().join(", "));
            active.update(id, |r| r.sent.push(Pkt::new(to.ip(), summary, q, Form::Dns)));
        }
        debug!(round, questions = questions.len(), "mDNS queries sent");
        let sent_at = Instant::now();
        while sent_at.elapsed() < LINGER {
            let fds: Vec<&OwnedFd> = std::iter::once(&s).chain(tap.as_ref().ok()).collect();
            raw::wait(&fds, Duration::from_millis(50));
            let mut got: Vec<(IpAddr, Vec<u8>, &'static str)> = vec![];
            while let Ok(Some((n, from))) = raw::recv_from(&s, &mut buf) {
                got.push((from.ip(), buf[..n].to_vec(), "udp socket"));
            }
            if let Ok(t) = &tap {
                while let Some((n, _)) = ll_recv(t, &mut buf) {
                    if let Some((from, payload)) = udp_to(&buf[..n], port) {
                        got.push((from, payload.to_vec(), "af_packet tap"));
                    }
                }
            }
            for (from, bytes, via) in got {
                // With the firewall open both readers see a reply; keep one copy.
                if seen.contains(&(from, bytes.clone())) {
                    continue;
                }
                seen.insert((from, bytes.clone()));
                let Some(m) = dns::parse(&bytes) else {
                    warn!(from = %from, bytes = bytes.len(), "an mDNS reply that doesn't parse; kept as bytes");
                    continue;
                };
                debug!(%from, via, records = m.records.len(), "mDNS reply");
                let mut p = Pkt::new(from, format!("{} records from {from} (read by the {via})", m.records.len()), bytes.clone(), Form::Dns);
                p.rtt = Some(sent_at.elapsed());
                active.update(id, |r| r.got.push(p));
                let g = active.with(id, |r| r.got.len() - 1).unwrap_or(0);
                replies.entry(from).or_default().push(g);
                for rec in m.records {
                    if !records.iter().any(|(f, x)| *f == from && *x == rec) {
                        records.push((from, rec));
                    }
                }
            }
        }
        let found = mdns_found(&records, &replies);
        active.update(id, |r| r.found = found);
    }
    info!(records = records.len(), responders = replies.len(), ms = started.elapsed().as_millis() as u64, "mDNS browse finished");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_frames_and_sweep_bounds() {
        let me: Ipv4Addr = "192.168.1.161".parse().unwrap();
        let req = arp_request([1, 2, 3, 4, 5, 6], me, "192.168.1.1".parse().unwrap());
        assert_eq!(req.len(), 28);
        let mut rep = req.clone();
        rep[7] = 2;
        rep[8..14].copy_from_slice(&[0xaa; 6]);
        rep[14..18].copy_from_slice(&[192, 168, 1, 1]);
        rep[24..28].copy_from_slice(&me.octets());
        assert_eq!(arp_reply(&rep, me), Some(("192.168.1.1".parse().unwrap(), [0xaa; 6])));
        assert_eq!(arp_reply(&req, me), None, "a request is not a reply");

        let t = sweep_targets(me, 24).unwrap();
        assert_eq!((t.len(), t[0].to_string(), t[t.len() - 1].to_string()), (253, "192.168.1.1".into(), "192.168.1.254".into()));
        assert!(!t.contains(&me));
        assert!(sweep_targets(me, 16).unwrap_err().contains("65534"));
        assert_eq!(sweep_targets(me, 22).unwrap().len(), 1021);
    }

    #[test]
    fn mdns_hosts_from_records() {
        let m = dns::parse(&dns::tests::sample_response()).unwrap();
        let from: IpAddr = "192.168.1.50".parse().unwrap();
        let recs: Vec<(IpAddr, dns::Record)> = m.records.into_iter().map(|r| (from, r)).collect();
        let f = mdns_found(&recs, &BTreeMap::from([(from, vec![0])]));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].names, vec!["printer-host.local."]);
        assert_eq!(f[0].services, vec!["printer._ipp._tcp.local. port 631 on printer-host.local."]);
    }
}
