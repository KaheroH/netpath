//! The collector thread: owns the kernel sockets, reads the tables, sockets and processes once a
//! second, and builds every flow's trail. Trails are cached per snapshot generation, so the
//! kernel is asked about a flow again only after its tables change. The conntrack table is
//! dumped every cycle, and each socket gets the entry that tracks it.

use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, ToSocketAddrs},
    sync::{mpsc, Arc},
    time::{Duration, Instant, SystemTime},
};

use tokio::sync::mpsc::UnboundedSender;
use tracing::{debug, info, info_span, instrument, warn};

use crate::{
    conntrack::{self, Conntrack, Tuple},
    model::{LinkStats, Snapshot},
    netns, tailnet,
    monitor::Change,
    procfs::{self, Caps, Proc},
    rtnl::Rtnl,
    sockets::{Proto, Sock, SockDiag},
    trail::{self, Query, Trail},
};

/// Full table re-read at least this often, even without change notifications.
const FULL_EVERY: Duration = Duration::from_secs(30);
/// tailscaled's status and the namespace scan are re-read this often.
const SLOW_EVERY: Duration = Duration::from_secs(5);

pub enum Cmd {
    Tick { trace_id: String },
    Dirty { why: &'static str },
    Refresh { trace_id: String },
    /// `ip route get`-style words: `DST [from SRC] [mark N] [tcp dport 443] …`. DST may be a name.
    Query { words: String, trace_id: String },
    DropQuery { id: u32, trace_id: String },
}

pub enum Msg {
    World(Arc<World>),
    Change(Box<Change>),
    /// A command failed in a way the user should see (a query that did not parse).
    Notice(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FlowId {
    Sock(u64),
    Query(u32),
}

#[derive(Clone, Debug)]
pub struct Flow {
    pub id: FlowId,
    /// For a query: the words it was typed as.
    pub label: Option<String>,
    pub sock: Option<Sock>,
    pub proc_: Option<Proc>,
    /// What leaves this host (None for a listener).
    pub out: Option<Arc<Trail>>,
    /// What arrives for it: the reply direction of a connected socket.
    pub inb: Option<Arc<Trail>>,
    /// Its conntrack entry, an index into `World::conntrack`.
    pub ct: Option<usize>,
}

impl Flow {
    /// The tuples its packets carry: the socket's own and, behind NAT, both of its conntrack
    /// entry's (a packet may match either direction of each).
    pub fn tuples(&self, ct: Option<&conntrack::Table>) -> Vec<Tuple> {
        let mut v = vec![];
        if let Some(t) = self.sock.as_ref().and_then(sock_tuple) {
            v.push(t);
        }
        if let (Some(i), Some(t)) = (self.ct, ct)
            && let Some(e) = t.entries.get(i)
        {
            v.extend([e.orig, e.reply]);
        }
        v
    }
}

/// A connected socket's tuple, from its own end.
pub fn sock_tuple(s: &Sock) -> Option<Tuple> {
    let r = s.remote?;
    Some(Tuple::ports(s.proto.number(), s.local.ip(), s.local.port(), r.ip(), r.port()))
}

pub struct World {
    pub snap: Arc<Snapshot>,
    pub flows: Vec<Flow>,
    pub caps: Caps,
    pub procs_unreadable: usize,
    pub procs_scanned: usize,
    pub taken: SystemTime,
    pub cycle_ms: f64,
    pub link_stats: BTreeMap<u32, LinkStats>,
    /// The conntrack table, or why there is none.
    pub conntrack: Result<Arc<conntrack::Table>, String>,
    /// tailscaled's view of the tailnet, or why there is none.
    pub tailnet: Result<Arc<tailnet::Tailnet>, String>,
    pub netns: Arc<netns::Scan>,
}

struct UserQuery {
    id: u32,
    words: String,
    q: Query,
}

pub fn spawn(ui: UnboundedSender<Msg>, caps: Caps) -> mpsc::Sender<Cmd> {
    let (tx, rx) = mpsc::channel();
    let r = std::thread::Builder::new().name("collector".into()).spawn(move || {
        if let Err(e) = run(rx, ui, caps) {
            tracing::error!(error = %e, "collector stopped");
        }
    });
    if let Err(e) = r {
        tracing::error!(error = %e, "could not start the collector thread");
    }
    tx
}

struct State {
    rtnl: Rtnl,
    diag: SockDiag,
    snap: Arc<Snapshot>,
    full_at: Instant,
    dirty: Option<&'static str>,
    cache: HashMap<Query, Arc<Trail>>,
    queries: Vec<UserQuery>,
    next_query: u32,
    caps: Caps,
    ct: Result<Conntrack, String>,
    tailnet: Result<Arc<tailnet::Tailnet>, String>,
    netns: Arc<netns::Scan>,
    slow_at: Option<Instant>,
}

fn run(rx: mpsc::Receiver<Cmd>, ui: UnboundedSender<Msg>, caps: Caps) -> color_eyre::Result<()> {
    let mut rtnl = Rtnl::open()?;
    let snap = Arc::new(rtnl.snapshot(1)?);
    let mut st = State {
        rtnl,
        diag: SockDiag::open()?,
        snap,
        full_at: Instant::now(),
        dirty: None,
        cache: HashMap::new(),
        queries: vec![],
        next_query: 1,
        caps,
        ct: Conntrack::open(),
        tailnet: Err("not read yet".into()),
        netns: Arc::new(netns::Scan::default()),
        slow_at: None,
    };
    if let Err(e) = &st.ct {
        info!(reason = %e, "no conntrack table to read; flows show the reason in their conntrack stage");
    }
    info!(caps = %caps.summary(), "collector started");
    while let Ok(cmd) = rx.recv() {
        match cmd {
            Cmd::Dirty { why } => {
                if st.dirty.is_none() {
                    debug!(why, "tables marked dirty; re-read on the next cycle");
                }
                st.dirty.get_or_insert(why);
                continue;
            }
            Cmd::Tick { trace_id } => {
                let span = info_span!("cycle", trace_id = %trace_id);
                let _e = span.enter();
                st.cycle(&ui);
            }
            Cmd::Refresh { trace_id } => {
                let span = info_span!("refresh", trace_id = %trace_id);
                let _e = span.enter();
                st.dirty = Some("user refresh");
                st.slow_at = None;
                st.cycle(&ui);
            }
            Cmd::Query { words, trace_id } => {
                let span = info_span!("query", trace_id = %trace_id, words = %words);
                let _e = span.enter();
                match st.add_query(&words) {
                    Ok(()) => st.cycle(&ui),
                    Err(e) => {
                        warn!(error = %e, "query rejected");
                        let _ = ui.send(Msg::Notice(format!("query {words:?}: {e}")));
                    }
                }
            }
            Cmd::DropQuery { id, trace_id } => {
                let span = info_span!("drop_query", trace_id = %trace_id, id);
                let _e = span.enter();
                st.queries.retain(|q| q.id != id);
                debug!(remaining = st.queries.len(), "query dropped");
                st.cycle(&ui);
            }
        }
    }
    info!("collector channel closed; stopping");
    Ok(())
}

impl State {
    #[instrument(level = "debug", skip(self), err)]
    fn add_query(&mut self, words: &str) -> Result<(), String> {
        let w: Vec<String> = words.split_whitespace().map(String::from).collect();
        let Some(first) = w.first() else { return Err("empty".into()) };
        let mut resolved = w.clone();
        if first.parse::<IpAddr>().is_err() {
            // A name: resolve it the way the system resolver would (getaddrinfo, nsswitch).
            let started = Instant::now();
            let addrs: Vec<IpAddr> = (first.as_str(), 0)
                .to_socket_addrs()
                .map_err(|e| format!("resolving {first}: {e}"))?
                .map(|s| s.ip())
                .collect();
            let pick = addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()).copied().ok_or(format!("{first} has no addresses"))?;
            info!(name = %first, ?addrs, chose = %pick, ms = started.elapsed().as_millis() as u64, "resolved a query name; chose the first IPv4 address because the trail follows one destination");
            resolved[0] = pick.to_string();
        }
        let refs: Vec<&str> = resolved.iter().map(String::as_str).collect();
        let mut q = trail::parse_query(&refs, &self.snap)?;
        if !w.iter().any(|x| x == "uid") {
            q.uid = unsafe { libc::getuid() };
        }
        let id = self.next_query;
        self.next_query += 1;
        self.queries.push(UserQuery { id, words: words.to_string(), q });
        Ok(())
    }

    fn trail_for(&mut self, q: &Query) -> Arc<Trail> {
        if let Some(t) = self.cache.get(q) {
            return t.clone();
        }
        let t = Arc::new(trail::trace(&self.snap, &mut self.rtnl, q));
        self.cache.insert(q.clone(), t.clone());
        t
    }

    #[instrument(level = "debug", skip(self, ui), fields(generation = self.snap.generation, flows = tracing::field::Empty, ms = tracing::field::Empty))]
    fn cycle(&mut self, ui: &UnboundedSender<Msg>) {
        let started = Instant::now();
        let stale = self.full_at.elapsed() >= FULL_EVERY;
        if self.dirty.is_some() || stale {
            let why = self.dirty.take().unwrap_or("30 s timer");
            match self.rtnl.snapshot(self.snap.generation + 1) {
                Ok(s) => {
                    debug!(why, generation = s.generation, cached_trails = self.cache.len(), "full table re-read; trail cache cleared");
                    self.snap = Arc::new(s);
                    self.cache.clear();
                    self.full_at = Instant::now();
                }
                Err(e) => warn!(why, error = %e, "full table re-read failed; keeping the previous snapshot"),
            }
        } else {
            // Counters change every second; the tables do not. Refresh just the link stats.
            match self.rtnl.links() {
                Ok(links) => {
                    let mut s = (*self.snap).clone();
                    for (i, l) in links {
                        if let Some(old) = s.links.get_mut(&i) {
                            old.stats = l.stats;
                        }
                    }
                    self.snap = Arc::new(s);
                }
                Err(e) => warn!(error = %e, "link counter read failed"),
            }
        }
        let socks = self.diag.all().unwrap_or_else(|e| {
            warn!(error = %e, "socket dump failed; showing no sockets this cycle");
            vec![]
        });
        let owners = procfs::socket_owners();
        let ct = match &mut self.ct {
            Ok(c) => match c.dump() {
                Ok(e) => Ok(Arc::new(conntrack::Table::new(e))),
                // Capabilities don't change while netpath runs, so a refusal is final.
                Err(e @ crate::rtnl::NlError::Kernel { errno: libc::EPERM, .. }) => {
                    let why = conntrack::unavailable_reason(&e);
                    info!(reason = %why, "ctnetlink refused the dump; not asking again this run");
                    self.ct = Err(why.clone());
                    Err(why)
                }
                Err(e) => {
                    warn!(error = %e, "conntrack dump failed; flows show the reason this cycle");
                    Err(conntrack::unavailable_reason(&e))
                }
            },
            Err(e) => Err(e.clone()),
        };
        let mut flows = Vec::with_capacity(socks.len() + self.queries.len());
        let qs: Vec<(u32, String, Query)> = self.queries.iter().map(|u| (u.id, u.words.clone(), u.q.clone())).collect();
        for (id, words, q) in qs {
            let out = self.trail_for(&q);
            flows.push(Flow { id: FlowId::Query(id), label: Some(words), sock: None, proc_: None, out: Some(out), inb: None, ct: None });
        }
        for s in socks {
            let proc_ = owners.by_inode.get(&s.inode).cloned();
            let (out, inb) = match s.remote {
                Some(r) => {
                    // An IPv4-mapped peer (::ffff:a.b.c.d) on a dual-stack socket is sent as
                    // IPv4 (tcp_v6_connect hands it to tcp_v4_connect), so look it up as IPv4.
                    let (rip, lip) = (r.ip().to_canonical(), s.local.ip().to_canonical());
                    let out_q = socket_query(&s, rip, r.port());
                    let out = self.trail_for(&out_q);
                    // The reply arrives on the device the request leaves by.
                    let iif = out.outcome.oif.filter(|o| self.snap.links.get(o).is_some_and(|l| !l.flags.contains(&"LOOPBACK")));
                    let inb = iif.map(|iif| {
                        let mut q = Query::to(lip);
                        q.src = Some(rip);
                        q.iif = Some(iif);
                        q.proto = Some(s.proto.number());
                        q.sport = Some(r.port());
                        q.dport = Some(s.local.port());
                        self.trail_for(&q)
                    });
                    (Some(out), inb)
                }
                None => (None, None),
            };
            let ctx = match (&ct, sock_tuple(&s)) {
                (Ok(t), Some(tu)) => t.find(&tu),
                _ => None,
            };
            flows.push(Flow { id: FlowId::Sock(s.cookie), label: None, sock: Some(s), proc_, out, inb, ct: ctx });
        }
        if self.slow_at.is_none_or(|t| t.elapsed() >= SLOW_EVERY) {
            self.slow_at = Some(Instant::now());
            let had = self.tailnet.is_ok();
            self.tailnet = tailnet::status().map(Arc::new);
            match (&self.tailnet, had) {
                (Err(e), true) => warn!(reason = %e, "tailscaled status stopped answering"),
                (Ok(t), false) => info!(peers = t.peers.len(), backend = %t.backend, "tailscaled status read"),
                _ => {}
            }
            // Only foreign namespaces get an RTM_GETNSID; a refusal just leaves the id unknown.
            let rtnl = &mut self.rtnl;
            let mut scan = netns::scan(|pid| rtnl.nsid_of_pid(pid).ok().flatten());
            // Our own namespace's addresses come from rtnetlink, which knows every device's;
            // /proc only places an IPv4 address by a main-table route.
            let names = self.snap.names();
            if let Some(me) = scan.namespaces.iter_mut().find(|n| n.host) {
                me.addrs = self.snap.addrs.iter().map(|a| (crate::model::ifname(&names, a.ifindex), a.prefix.addr, a.prefix.len)).collect();
            }
            self.netns = Arc::new(scan);
        }
        let link_stats = self.snap.links.iter().filter_map(|(i, l)| Some((*i, l.stats.clone()?))).collect();
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let span = tracing::Span::current();
        span.record("flows", flows.len());
        span.record("ms", ms);
        let world = World {
            snap: self.snap.clone(),
            flows,
            caps: self.caps,
            procs_unreadable: owners.unreadable,
            procs_scanned: owners.scanned,
            taken: SystemTime::now(),
            cycle_ms: ms,
            link_stats,
            conntrack: ct,
            tailnet: self.tailnet.clone(),
            netns: self.netns.clone(),
        };
        let _ = ui.send(Msg::World(Arc::new(world)));
    }
}

/// The lookup the kernel does for a connected socket's packets.
fn socket_query(s: &Sock, dst: IpAddr, dport: u16) -> Query {
    let mut q = Query::to(dst);
    let local = s.local.ip().to_canonical();
    if !local.is_unspecified() {
        q.src = Some(local);
    }
    q.oif = (s.bound_if != 0).then_some(s.bound_if);
    q.mark = s.mark.unwrap_or(0);
    q.uid = s.uid;
    q.proto = Some(match s.proto {
        Proto::Tcp => 6,
        Proto::Udp => 17,
    });
    q.sport = Some(s.local.port());
    q.dport = Some(dport);
    q.tos = s.tos.unwrap_or(0);
    q
}
