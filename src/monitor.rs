//! Change notifications from the kernel (rtnetlink multicast groups, see rtnetlink(7), the
//! interface `ip monitor` uses). Each one is sent to the UI as a [`Change`] for the history view,
//! and marks the collector's snapshot dirty so the next cycle re-reads the tables.

use std::{sync::mpsc, time::SystemTime};

use netlink_packet_core::{NetlinkBuffer, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};
use tokio::sync::mpsc::UnboundedSender;
use tracing::{debug, error, info, info_span, warn};

use crate::{
    collect::{Cmd, Msg},
    model::{Addr, Family, Link, Neigh, Qdisc, Route, Rule},
    rtnl,
};

#[derive(Clone, Debug)]
pub enum Entry {
    Link(Link),
    Addr(Addr),
    Route(Route),
    Rule(Rule),
    Neigh(Neigh),
    Qdisc(Qdisc),
}

impl Entry {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Link(_) => "link",
            Self::Addr(_) => "address",
            Self::Route(_) => "route",
            Self::Rule(_) => "rule",
            Self::Neigh(_) => "neighbour",
            Self::Qdisc(_) => "qdisc",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Change {
    pub at: SystemTime,
    /// `new` or `del`, from RTM_NEW* / RTM_DEL*.
    pub op: &'static str,
    pub entry: Entry,
}

/// RTNLGRP_* group numbers (linux/rtnetlink.h).
const GROUPS: [(u32, &str); 9] = [
    (1, "link"),
    (3, "neigh"),
    (4, "tc"),
    (5, "ipv4_ifaddr"),
    (7, "ipv4_route"),
    (8, "ipv4_rule"),
    (9, "ipv6_ifaddr"),
    (11, "ipv6_route"),
    (19, "ipv6_rule"),
];

fn family_of(f: AddressFamily) -> Family {
    if f == AddressFamily::Inet6 { Family::V6 } else { Family::V4 }
}

fn entry(m: RouteNetlinkMessage) -> Option<(&'static str, Entry)> {
    use RouteNetlinkMessage as R;
    Some(match m {
        R::NewLink(l) => ("new", Entry::Link(rtnl::convert_link(l))),
        R::DelLink(l) => ("del", Entry::Link(rtnl::convert_link(l))),
        R::NewAddress(a) => ("new", Entry::Addr(rtnl::convert_addr(a)?)),
        R::DelAddress(a) => ("del", Entry::Addr(rtnl::convert_addr(a)?)),
        R::NewRoute(r) => {
            let f = family_of(r.header.address_family);
            ("new", Entry::Route(rtnl::convert_route(r, f)))
        }
        R::DelRoute(r) => {
            let f = family_of(r.header.address_family);
            ("del", Entry::Route(rtnl::convert_route(r, f)))
        }
        R::NewRule(r) => {
            let f = family_of(r.header.family);
            ("new", Entry::Rule(rtnl::convert_rule(r, f)))
        }
        R::DelRule(r) => {
            let f = family_of(r.header.family);
            ("del", Entry::Rule(rtnl::convert_rule(r, f)))
        }
        R::NewNeighbour(n) => ("new", Entry::Neigh(rtnl::convert_neigh(n)?)),
        R::DelNeighbour(n) => ("del", Entry::Neigh(rtnl::convert_neigh(n)?)),
        R::NewQueueDiscipline(q) => ("new", Entry::Qdisc(rtnl::convert_qdisc(q))),
        R::DelQueueDiscipline(q) => ("del", Entry::Qdisc(rtnl::convert_qdisc(q))),
        _ => return None,
    })
}

/// Start the monitor thread. It runs until either channel closes.
pub fn spawn(ui: UnboundedSender<Msg>, collector: mpsc::Sender<Cmd>) {
    let r = std::thread::Builder::new().name("rtnl-monitor".into()).spawn(move || {
        let span = info_span!("monitor", peer = "rtnetlink");
        let _e = span.enter();
        if let Err(e) = run(&ui, &collector) {
            error!(error = %e, "rtnetlink monitor stopped; the tables now refresh only on the 30 s timer");
        }
    });
    if let Err(e) = r {
        error!(error = %e, "could not start the rtnetlink monitor thread");
    }
}

fn run(ui: &UnboundedSender<Msg>, collector: &mpsc::Sender<Cmd>) -> std::io::Result<()> {
    let mut sock = Socket::new(NETLINK_ROUTE)?;
    sock.bind(&SocketAddr::new(0, 0))?;
    for (g, name) in GROUPS {
        if let Err(e) = sock.add_membership(g) {
            warn!(group = g, name, error = %e, "could not join an rtnetlink group; its changes will not show");
        }
    }
    if let Err(e) = sock.set_rx_buf_sz(4 << 20) {
        warn!(error = %e, "could not raise the monitor receive buffer");
    }
    info!(groups = ?GROUPS.map(|g| g.1), "listening for rtnetlink changes");
    let mut rx = vec![0u8; 1 << 16];
    loop {
        let n = match sock.recv(&mut &mut rx[..], 0) {
            Ok(n) => n,
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                // The kernel dropped notifications: the history has a gap, so say so and re-read.
                warn!("monitor buffer overrun (ENOBUFS): some changes were lost; forcing a full re-read");
                if collector.send(Cmd::Dirty { why: "monitor overrun" }).is_err() {
                    return Ok(());
                }
                continue;
            }
            Err(e) => return Err(e),
        };
        let mut off = 0;
        let mut kinds = vec![];
        while off < n {
            let Ok(nb) = NetlinkBuffer::new_checked(&rx[off..n]) else { break };
            let len = nb.length() as usize;
            if len == 0 {
                break;
            }
            let parsed = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&rx[off..off + len]);
            off += (len + 3) & !3;
            match parsed {
                Ok(NetlinkMessage { payload: NetlinkPayload::InnerMessage(m), .. }) => {
                    if let Some((op, e)) = entry(m) {
                        kinds.push(e.kind());
                        if ui.send(Msg::Change(Box::new(Change { at: SystemTime::now(), op, entry: e }))).is_err() {
                            return Ok(());
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => debug!(error = %e, "skipping a notification that did not parse"),
            }
        }
        if !kinds.is_empty() {
            debug!(?kinds, "kernel tables changed");
            if collector.send(Cmd::Dirty { why: kinds[0] }).is_err() {
                return Ok(());
            }
        }
    }
}
