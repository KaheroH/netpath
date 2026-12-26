//! Everything netpath sends on its own: TTL probes past the gateway (`probe`), and ARP, NDP and
//! mDNS sweeps of a LAN (`discover`). Nothing runs unless a key starts it. Each run keeps every
//! packet it sent and every reply, with the bytes, so the Probes screen can show exactly what
//! went out.
//!
//! Runs live in one shared registry; the worker thread of each run updates its entry in place
//! and the UI reads it on every frame, the way the capture ring works.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use tracing::{info, info_span, warn};

use crate::{capture, collect::FlowId};

/// Runs kept; the oldest go first. An ARP sweep of a /22 alone holds a thousand packets.
const KEEP: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Icmp,
    /// None: the classic traceroute, destination port 33434 plus the probe number.
    Udp(Option<u16>),
    Tcp(u16),
}

impl Method {
    pub fn name(&self) -> String {
        match self {
            Method::Icmp => "icmp".into(),
            Method::Udp(None) => "udp 33434+".into(),
            Method::Udp(Some(p)) => format!("udp {p}"),
            Method::Tcp(p) => format!("tcp {p}"),
        }
    }

    pub fn proto(&self) -> u8 {
        match self {
            Method::Icmp => 1,
            Method::Udp(_) => 17,
            Method::Tcp(_) => 6,
        }
    }

    /// The method that follows a flow's own packets: its protocol and destination port.
    pub fn for_flow(proto: Option<u8>, dport: Option<u16>) -> Self {
        match (proto, dport) {
            (Some(6), Some(p)) => Method::Tcp(p),
            (Some(17), Some(p)) => Method::Udp(Some(p)),
            _ => Method::Icmp,
        }
    }

    /// `icmp`, `udp`, `udp PORT` or `tcp PORT`, then optionally `max N` for the highest TTL.
    pub fn parse(words: &str) -> Result<(Self, u8), String> {
        let w: Vec<&str> = words.split_whitespace().collect();
        let port = |i: usize| -> Result<Option<u16>, String> { w.get(i).filter(|x| **x != "max").map(|p| p.parse().map_err(|_| format!("{p:?} is not a port"))).transpose() };
        let (m, used) = match w.first().copied() {
            Some("icmp") => (Method::Icmp, 1),
            Some("udp") => {
                let p = port(1)?;
                (Method::Udp(p), 1 + p.is_some() as usize)
            }
            Some("tcp") => (Method::Tcp(port(1)?.ok_or("tcp needs a port, e.g. tcp 443")?), 2),
            Some(o) => return Err(format!("method is icmp, udp [PORT] or tcp PORT, not {o:?}")),
            None => return Err("empty method".into()),
        };
        let max = match w.get(used..) {
            Some(["max", n]) => n.parse().ok().filter(|n| (1..=64).contains(n)).ok_or("max takes a TTL from 1 to 64")?,
            Some([]) | None => 30,
            Some(rest) => return Err(format!("unexpected {:?}", rest.join(" "))),
        };
        Ok((m, max))
    }
}

#[derive(Clone, Debug)]
pub enum Kind {
    Probe { dst: IpAddr, method: Method, max_ttl: u8, mark: u32, src: Option<IpAddr> },
    Arp { dev: String, ifindex: u32, src: Ipv4Addr, prefix: u8, mac: [u8; 6] },
    Ndp { dev: String, ifindex: u32 },
    Mdns { dev: String, ifindex: u32 },
}

impl Kind {
    pub fn dev(&self) -> Option<&str> {
        match self {
            Kind::Probe { .. } => None,
            Kind::Arp { dev, .. } | Kind::Ndp { dev, .. } | Kind::Mdns { dev, .. } => Some(dev),
        }
    }
}

/// How a stored packet's bytes read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// An IPv4 or IPv6 packet from its network header on.
    Ip,
    /// An ARP payload (AF_PACKET SOCK_DGRAM strips the Ethernet header).
    Arp,
    /// A DNS message (a UDP payload).
    Dns,
    /// Bytes with no header netpath rebuilds (an ICMPv6 message from a ping socket).
    Raw,
}

#[derive(Clone, Debug)]
pub struct Pkt {
    pub at: SystemTime,
    /// Where it went, or where it came from.
    pub peer: IpAddr,
    pub summary: String,
    pub bytes: Vec<u8>,
    pub form: Form,
    /// For a reply: the sent packet it answers.
    pub answers: Option<usize>,
    pub rtt: Option<Duration>,
    /// For a reply: its IP TTL or hop limit as it arrived.
    pub ttl: Option<u8>,
    pub mac: Option<String>,
}

impl Pkt {
    pub fn new(peer: IpAddr, summary: impl Into<String>, bytes: Vec<u8>, form: Form) -> Self {
        Self { at: SystemTime::now(), peer, summary: summary.into(), bytes, form, answers: None, rtt: None, ttl: None, mac: None }
    }

    /// As a captured packet, for the capture decoder's layers and summary.
    pub fn as_packet(&self) -> Option<capture::Packet> {
        let protocol = match (self.form, self.bytes.first().map(|b| b >> 4)) {
            (Form::Arp, _) => 0x0806,
            (Form::Ip, Some(4)) => 0x0800,
            (Form::Ip, Some(6)) => 0x86dd,
            _ => return None,
        };
        Some(capture::Packet {
            n: 0,
            at: self.at,
            ifindex: 0,
            pkttype: 0,
            hatype: 0xfffe,
            protocol,
            len: self.bytes.len() as u32,
            net_off: 0,
            vlan: None,
            data: self.bytes.clone(),
            tuple: None,
        })
    }
}

/// One probe: its TTL, the packet sent and the reply that answered it.
#[derive(Clone, Debug)]
pub struct Try {
    pub ttl: u8,
    pub sent: usize,
    pub reply: Option<usize>,
}

/// A host a sweep found.
#[derive(Clone, Debug, Default)]
pub struct Found {
    pub addr: Option<IpAddr>,
    pub mac: Option<String>,
    pub rtt: Option<Duration>,
    pub names: Vec<String>,
    pub services: Vec<String>,
    /// The packets (indices into `got`) that showed it.
    pub replies: Vec<usize>,
}

#[derive(Clone, Debug)]
pub struct Run {
    pub id: u32,
    pub kind: Kind,
    pub trace_id: String,
    pub flow: Option<FlowId>,
    pub started: SystemTime,
    pub finished: Option<SystemTime>,
    pub error: Option<String>,
    /// What the run chose and why: source address, port, mark, and so on.
    pub facts: Vec<(String, String)>,
    pub sent: Vec<Pkt>,
    pub got: Vec<Pkt>,
    pub tries: Vec<Try>,
    /// PTR answers for probe responders, or why there is none.
    pub names: BTreeMap<IpAddr, Result<String, String>>,
    pub found: Vec<Found>,
    /// The lowest TTL the destination answered at.
    pub dest_ttl: Option<u8>,
}

/// The tries at one TTL.
pub struct Hop<'a> {
    pub ttl: u8,
    pub tries: Vec<&'a Try>,
}

impl Run {
    pub fn label(&self) -> String {
        match &self.kind {
            Kind::Probe { dst, method, .. } => format!("probe {} → {dst}", method.name()),
            Kind::Arp { dev, src, prefix, .. } => format!("arp sweep {dev} {}/{prefix}", crate::model::Prefix { addr: IpAddr::V4(*src), len: *prefix }.network()),
            Kind::Ndp { dev, .. } => format!("ndp echo {dev} ff02::1"),
            Kind::Mdns { dev, .. } => format!("mdns browse {dev}"),
        }
    }

    pub fn state(&self) -> String {
        match (&self.error, self.finished) {
            (Some(e), _) => format!("failed: {e}"),
            (None, Some(_)) => "done".into(),
            (None, None) => "running".into(),
        }
    }

    pub fn target(&self) -> Option<IpAddr> {
        match &self.kind {
            Kind::Probe { dst, .. } => Some(*dst),
            _ => None,
        }
    }

    /// Tries grouped by TTL, up to the destination's.
    pub fn hops(&self) -> Vec<Hop<'_>> {
        let mut by: BTreeMap<u8, Vec<&Try>> = BTreeMap::new();
        for t in &self.tries {
            if self.dest_ttl.is_none_or(|d| t.ttl <= d) {
                by.entry(t.ttl).or_default().push(t);
            }
        }
        by.into_iter().map(|(ttl, tries)| Hop { ttl, tries }).collect()
    }

    pub fn name_of(&self, ip: IpAddr) -> Option<&str> {
        self.names.get(&ip).and_then(|r| r.as_ref().ok()).map(String::as_str)
    }

    /// One line per hop, `traceroute` style: TTL, each responder with its name, each RTT.
    pub fn hop_line(&self, h: &Hop) -> String {
        let mut s = format!("{:>2} ", h.ttl);
        let mut last: Option<IpAddr> = None;
        for t in &h.tries {
            match t.reply.and_then(|r| self.got.get(r)) {
                Some(r) => {
                    if last != Some(r.peer) {
                        match self.name_of(r.peer) {
                            Some(n) => s += &format!(" {n} ({})", r.peer),
                            None => s += &format!(" {}", r.peer),
                        }
                        last = Some(r.peer);
                    }
                    s += &format!("  {:.3} ms", r.rtt.unwrap_or_default().as_secs_f64() * 1000.0);
                    if let Some(flag) = r.summary.split_whitespace().find(|w| w.starts_with('!')) {
                        s += &format!(" {flag}");
                    }
                }
                None => s += "  *",
            }
        }
        s
    }
}

#[derive(Default)]
struct Inner {
    /// Newest first.
    runs: Vec<Run>,
    next: u32,
}

#[derive(Clone, Default)]
pub struct Active(Arc<Mutex<Inner>>);

impl Active {
    /// Register a run and start its worker thread. Returns the run's id.
    pub fn launch(&self, kind: Kind, flow: Option<FlowId>, trace_id: String) -> u32 {
        let id = {
            let Ok(mut g) = self.0.lock() else { return 0 };
            g.next += 1;
            let id = g.next;
            g.runs.insert(0, Run {
                id,
                kind: kind.clone(),
                trace_id: trace_id.clone(),
                flow,
                started: SystemTime::now(),
                finished: None,
                error: None,
                facts: vec![],
                sent: vec![],
                got: vec![],
                tries: vec![],
                names: BTreeMap::new(),
                found: vec![],
                dest_ttl: None,
            });
            g.runs.truncate(KEEP);
            id
        };
        let me = self.clone();
        let label = self.with(id, |r| r.label()).unwrap_or_default();
        info!(trace_id = %trace_id, run = id, %label, ?flow, "active run started by the user");
        let r = std::thread::Builder::new().name(format!("active-{id}")).spawn(move || {
            let span = info_span!("active_run", trace_id = %trace_id, run = id, label = %label);
            let _e = span.enter();
            let r = match kind {
                Kind::Probe { dst, method, max_ttl, mark, src } => crate::probe::run(&me, id, dst, method, max_ttl, mark, src),
                Kind::Arp { ifindex, src, prefix, mac, .. } => crate::discover::arp(&me, id, ifindex, src, prefix, mac),
                Kind::Ndp { ifindex, .. } => crate::discover::ndp(&me, id, ifindex),
                Kind::Mdns { ifindex, .. } => crate::discover::mdns(&me, id, ifindex),
            };
            me.update(id, |run| {
                run.finished = Some(SystemTime::now());
                if let Err(e) = &r {
                    run.error = Some(e.clone());
                }
            });
            match r {
                Ok(()) => info!("active run finished"),
                Err(e) => warn!(error = %e, "active run failed"),
            }
        });
        if let Err(e) = r {
            self.update(id, |run| {
                run.error = Some(format!("thread: {e}"));
                run.finished = Some(SystemTime::now());
            });
        }
        id
    }

    pub fn update(&self, id: u32, f: impl FnOnce(&mut Run)) {
        if let Ok(mut g) = self.0.lock()
            && let Some(r) = g.runs.iter_mut().find(|r| r.id == id)
        {
            f(r);
        }
    }

    pub fn with<T>(&self, id: u32, f: impl FnOnce(&Run) -> T) -> Option<T> {
        let g = self.0.lock().ok()?;
        g.runs.iter().find(|r| r.id == id).map(f)
    }

    /// Every run, newest first, borrowed under the lock: runs hold their packets, so the UI
    /// reads them in place rather than copying them each frame. Workers wait while `f` runs.
    pub fn with_all<T>(&self, f: impl FnOnce(&[Run]) -> T) -> T {
        match self.0.lock() {
            Ok(g) => f(&g.runs),
            Err(_) => f(&[]),
        }
    }

    pub fn running(&self) -> usize {
        self.0.lock().map(|g| g.runs.iter().filter(|r| r.finished.is_none()).count()).unwrap_or(0)
    }

    /// Wait for a run to finish (the headless commands).
    pub fn join(&self, id: u32) -> Option<Run> {
        loop {
            match self.with(id, |r| r.finished.map(|_| r.clone())) {
                Some(Some(r)) => return Some(r),
                Some(None) => std::thread::sleep(Duration::from_millis(50)),
                None => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods_parse() {
        assert_eq!(Method::parse("icmp"), Ok((Method::Icmp, 30)));
        assert_eq!(Method::parse("udp"), Ok((Method::Udp(None), 30)));
        assert_eq!(Method::parse("udp 53 max 12"), Ok((Method::Udp(Some(53)), 12)));
        assert_eq!(Method::parse("tcp 443"), Ok((Method::Tcp(443), 30)));
        assert!(Method::parse("tcp").is_err());
        assert!(Method::parse("sctp 1").is_err());
        assert!(Method::parse("icmp max 99").is_err());
        assert_eq!(Method::for_flow(Some(6), Some(443)), Method::Tcp(443));
        assert_eq!(Method::for_flow(None, None), Method::Icmp);
    }
}
