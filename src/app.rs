//! UI state: six screens of three panes each, all following one selection, plus the
//! telemetry view. Rendering lives in `ui` and `screens`; this module owns the cursor, history
//! and keys, the packet capture, and the probes and sweeps (each started from here, on demand).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    net::IpAddr,
    sync::{mpsc, Arc},
    time::SystemTime,
};

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use tracing::{debug, info, instrument};

use crate::{
    active::{Active, Kind, Method, Run},
    capture::{Capture, Packet},
    hosts::{Host, HostScope},
    kernel::Kernel,
    collect::{Cmd, Flow, FlowId, Msg, World},
    conntrack::Tuple,
    model::{Family, Names},
    monitor::{Change, Entry},
    telemetry::{new_trace_id, StatusSink},
    trail::{Mark, Stage, Subject},
};

/// Samples kept per series: two minutes at one per second.
pub const HISTORY: usize = 120;
const CHANGES: usize = 2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    Flows,
    Map,
    Tables,
    Packets,
    Hosts,
    Probes,
    Kernel,
}

/// What a probe started from the keyboard aims at, and what it inherits from a flow.
#[derive(Clone, Debug)]
pub struct ProbeCtx {
    pub dst: IpAddr,
    pub flow: Option<FlowId>,
    pub mark: u32,
    pub src: Option<IpAddr>,
    pub method: Method,
}

/// A row of the Packets screen's scope pane: everything, packets no socket claims, or a flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    All,
    Unmatched,
    Flow(FlowId),
}

/// Which flows a captured packet belongs to, rebuilt from each World: exact tuples (the
/// socket's and its conntrack entry's, both directions), then unconnected sockets by protocol
/// and port. Over loopback both ends of a connection are local sockets, so a packet belongs to
/// both.
#[derive(Default)]
pub struct Matcher {
    exact: HashMap<Tuple, Vec<FlowId>>,
    ports: HashMap<(u8, u16), FlowId>,
    local: BTreeSet<std::net::IpAddr>,
}

impl Matcher {
    fn build(w: &World) -> Self {
        let ct = w.conntrack.as_ref().ok().map(|t| &**t);
        let mut m = Matcher { local: w.snap.addrs.iter().map(|a| a.prefix.addr.to_canonical()).collect(), ..Default::default() };
        for f in &w.flows {
            for t in f.tuples(ct) {
                for k in [t, t.reversed()] {
                    let v = m.exact.entry(k).or_default();
                    if !v.contains(&f.id) {
                        v.push(f.id);
                    }
                }
            }
            if let Some(s) = &f.sock
                && s.remote.is_none()
            {
                m.ports.entry((s.proto.number(), s.local.port())).or_insert(f.id);
            }
        }
        m
    }

    /// Every flow the packet belongs to, sockets in the order the collector listed them.
    pub fn flows_of(&self, p: &Packet) -> Vec<FlowId> {
        let Some(t) = p.tuple else { return vec![] };
        if let Some(f) = self.exact.get(&t) {
            return f.clone();
        }
        let (to_us, from_us) = (self.local.contains(&t.dst), self.local.contains(&t.src));
        let port = match (to_us, from_us) {
            (true, _) => t.dport.and_then(|d| self.ports.get(&(t.proto, d))),
            (_, true) => t.sport.and_then(|s| self.ports.get(&(t.proto, s))),
            _ => None,
        };
        port.copied().into_iter().collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Auto,
    Small,
    Large,
}

impl std::str::FromStr for Profile {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "auto" => Ok(Self::Auto),
            "small" => Ok(Self::Small),
            "large" => Ok(Self::Large),
            o => Err(format!("--layout takes auto, small or large, not {o:?}")),
        }
    }
}

/// A cursor and the first visible row, kept per pane between frames.
#[derive(Clone, Copy, Debug, Default)]
pub struct Cursor {
    pub pos: usize,
    pub offset: usize,
}

impl Cursor {
    pub fn step(&mut self, delta: i64, len: usize) {
        if len == 0 {
            self.pos = 0;
            return;
        }
        self.pos = (self.pos as i64 + delta).clamp(0, len as i64 - 1) as usize;
    }
    pub fn clamp(&mut self, len: usize) {
        self.pos = self.pos.min(len.saturating_sub(1));
    }
    /// The offset for this frame, scrolling only when the cursor nears an edge.
    pub fn scroll(&mut self, len: usize, height: usize) -> usize {
        self.clamp(len);
        self.offset = flowmap::scroll::offset(self.offset, self.pos, len, height);
        self.offset
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    Out,
    In,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TableKind {
    Links,
    Addrs,
    Rules(Family),
    Routes(Family, u32),
    Neighs(Family),
    Qdiscs,
    Conntrack,
    Changes,
    /// netpath's own state: capabilities, collector, capture, probes.
    Process,
}

pub enum InputKind {
    Filter,
    Query,
    /// A probe method for `App::pending_probe`'s target.
    Probe,
}

pub struct Input {
    pub kind: InputKind,
    pub buf: String,
}

/// Per-second rates derived from successive samples.
#[derive(Default)]
pub struct History {
    pub links: HashMap<u32, VecDeque<(u64, u64)>>,
    pub flows: HashMap<FlowId, VecDeque<(u64, u64)>>,
    prev_links: BTreeMap<u32, (SystemTime, u64, u64)>,
    prev_flows: HashMap<FlowId, (SystemTime, u64, u64)>,
}

fn push(series: &mut VecDeque<(u64, u64)>, v: (u64, u64)) {
    series.push_back(v);
    while series.len() > HISTORY {
        series.pop_front();
    }
}

fn rate(prev: Option<&(SystemTime, u64, u64)>, at: SystemTime, a: u64, b: u64) -> Option<(u64, u64)> {
    let (t0, a0, b0) = prev?;
    let dt = at.duration_since(*t0).ok()?.as_secs_f64();
    (dt > 0.0).then(|| ((a.saturating_sub(*a0) as f64 / dt) as u64, (b.saturating_sub(*b0) as f64 / dt) as u64))
}

impl History {
    fn record(&mut self, w: &World) {
        for (i, s) in &w.link_stats {
            if let Some(r) = rate(self.prev_links.get(i), w.taken, s.rx_bytes, s.tx_bytes) {
                push(self.links.entry(*i).or_default(), r);
            }
            self.prev_links.insert(*i, (w.taken, s.rx_bytes, s.tx_bytes));
        }
        let mut live = BTreeSet::new();
        for f in &w.flows {
            let Some(t) = f.sock.as_ref().and_then(|s| s.tcp.as_ref()) else { continue };
            live.insert(f.id);
            if let Some(r) = rate(self.prev_flows.get(&f.id), w.taken, t.bytes_acked, t.bytes_received) {
                push(self.flows.entry(f.id).or_default(), r);
            }
            self.prev_flows.insert(f.id, (w.taken, t.bytes_acked, t.bytes_received));
        }
        // Closed sockets: drop their series so memory tracks open sockets.
        self.flows.retain(|id, _| live.contains(id));
        self.prev_flows.retain(|id, _| live.contains(id));
    }
}

pub struct App {
    pub screen: Screen,
    pub telemetry: bool,
    pub world: Option<Arc<World>>,
    pub hist: History,
    pub changes: VecDeque<Change>,
    pub profile: Profile,
    pub status: StatusSink,
    pub notice: Option<String>,
    pub input: Option<Input>,
    pub flow_view: flowmap::FlowView,
    pub quit: bool,
    tx: mpsc::Sender<Cmd>,
    /// A query was submitted; select it when it first appears.
    pending_query: bool,

    // Flows screen.
    pub flows_focus: usize,
    pub flows_cur: Cursor,
    pub stage_cur: Cursor,
    pub detail_cur: Cursor,
    pub selected: Option<FlowId>,
    pub dir: Dir,
    pub hide_skipped: bool,
    pub show_listeners: bool,
    pub filter: String,

    // Map screen.
    pub map_focus: usize,
    pub map_col: usize,
    pub map_rows: [Cursor; 4],
    pub map_flows_cur: Cursor,
    pub map_detail_cur: Cursor,
    pub map_all_edges: bool,

    // Tables screen.
    pub tables_focus: usize,
    pub kind_cur: Cursor,
    pub entry_cur: Cursor,
    pub fields_cur: Cursor,

    // Packets screen.
    pub capture: Capture,
    pub matcher: Matcher,
    pub pkt_focus: usize,
    pub scope_cur: Cursor,
    pub pkt_cur: Cursor,
    pub pkt_detail_cur: Cursor,
    /// Keep the newest packet selected as packets arrive.
    pub pkt_follow: bool,
    /// The selected packet, by capture number, so it stays put as the ring moves.
    pub pkt_sel: Option<u64>,

    // Probes and sweeps.
    pub active: Active,
    pub pending_probe: Option<ProbeCtx>,

    // Hosts screen.
    pub hosts_focus: usize,
    pub hscope_cur: Cursor,
    pub host_cur: Cursor,
    pub host_detail_cur: Cursor,

    // Probes screen.
    pub runs_focus: usize,
    pub run_cur: Cursor,
    /// The selected run, by id, so it stays put as new runs arrive on top.
    pub sel_run: Option<u32>,
    pub hop_cur: Cursor,
    pub hop_detail_cur: Cursor,

    // Kernel tracing and its screen.
    pub kernel: Kernel,
    pub kern_focus: usize,
    pub ktrace_cur: Cursor,
    /// The selected trace, by id.
    pub sel_ktrace: Option<u8>,
    pub kev_cur: Cursor,
    /// The selected event, by number; None follows the newest.
    pub sel_kev: Option<u64>,
    pub kev_detail_cur: Cursor,
}

impl App {
    pub fn new(tx: mpsc::Sender<Cmd>, status: StatusSink, flow: flowmap::Flow, profile: Profile, ring: usize) -> Self {
        Self {
            screen: Screen::Flows,
            telemetry: false,
            world: None,
            hist: History::default(),
            changes: VecDeque::new(),
            profile,
            status,
            notice: None,
            input: None,
            flow_view: flowmap::FlowView::new(flow),
            quit: false,
            tx,
            pending_query: false,
            flows_focus: 0,
            flows_cur: Cursor::default(),
            stage_cur: Cursor::default(),
            detail_cur: Cursor::default(),
            selected: None,
            dir: Dir::Out,
            hide_skipped: false,
            show_listeners: false,
            filter: String::new(),
            map_focus: 0,
            map_col: 0,
            map_rows: [Cursor::default(); 4],
            map_flows_cur: Cursor::default(),
            map_detail_cur: Cursor::default(),
            map_all_edges: false,
            tables_focus: 0,
            kind_cur: Cursor::default(),
            entry_cur: Cursor::default(),
            fields_cur: Cursor::default(),
            capture: Capture::new(ring),
            matcher: Matcher::default(),
            pkt_focus: 0,
            scope_cur: Cursor::default(),
            pkt_cur: Cursor::default(),
            pkt_detail_cur: Cursor::default(),
            pkt_follow: true,
            pkt_sel: None,
            active: Active::default(),
            pending_probe: None,
            hosts_focus: 0,
            hscope_cur: Cursor::default(),
            host_cur: Cursor::default(),
            host_detail_cur: Cursor::default(),
            runs_focus: 0,
            run_cur: Cursor::default(),
            sel_run: None,
            hop_cur: Cursor::default(),
            hop_detail_cur: Cursor::default(),
            kernel: Kernel::default(),
            kern_focus: 0,
            ktrace_cur: Cursor::default(),
            sel_ktrace: None,
            kev_cur: Cursor::default(),
            sel_kev: None,
            kev_detail_cur: Cursor::default(),
        }
    }

    pub fn send(&self, cmd: Cmd) {
        if self.tx.send(cmd).is_err() {
            tracing::error!("collector channel closed; the screen will stop updating");
        }
    }

    pub fn tick(&self) {
        self.send(Cmd::Tick { trace_id: new_trace_id() });
    }

    pub fn on_msg(&mut self, m: Msg) {
        match m {
            Msg::World(w) => {
                self.hist.record(&w);
                self.matcher = Matcher::build(&w);
                let newest_query = w.flows.iter().filter_map(|f| if let FlowId::Query(n) = f.id { Some(n) } else { None }).max();
                self.world = Some(w);
                if let (true, Some(n)) = (self.pending_query, newest_query) {
                    self.pending_query = false;
                    self.select_flow(FlowId::Query(n));
                    debug!(query = n, "selected the query that was just submitted");
                } else {
                    self.follow_selection();
                }
            }
            Msg::Change(c) => {
                self.changes.push_front(*c);
                self.changes.truncate(CHANGES);
            }
            Msg::Notice(n) => {
                self.pending_query = false;
                self.notice = Some(n);
            }
        }
    }

    // ---- Flows ------------------------------------------------------------------------------

    /// Flows in display order: queries first, then sockets by process and peer.
    pub fn visible_flows(&self) -> Vec<&Flow> {
        let Some(w) = &self.world else { return vec![] };
        let names = w.snap.names();
        let mut v: Vec<&Flow> = w
            .flows
            .iter()
            .filter(|f| self.show_listeners || f.sock.as_ref().is_none_or(|s| !s.listening()))
            .filter(|f| self.filter.is_empty() || flow_text(f, &names).to_lowercase().contains(&self.filter.to_lowercase()))
            .collect();
        v.sort_by_key(|f| {
            let s = f.sock.as_ref();
            (
                matches!(f.id, FlowId::Sock(_)),
                s.is_some_and(|s| s.listening()),
                f.proc_.as_ref().map(|p| p.comm.clone()).unwrap_or_else(|| "~".into()),
                s.map(|s| s.remote.map(|r| r.to_string()).unwrap_or_default()),
                f.id,
            )
        });
        v
    }

    pub fn selected_flow(&self) -> Option<&Flow> {
        let id = self.selected?;
        self.world.as_ref()?.flows.iter().find(|f| f.id == id)
    }

    /// Keep the cursor on the same flow when the list reorders; fall back to the same row.
    fn follow_selection(&mut self) {
        let ids: Vec<FlowId> = self.visible_flows().iter().map(|f| f.id).collect();
        match self.selected.and_then(|id| ids.iter().position(|x| *x == id)) {
            Some(p) => self.flows_cur.pos = p,
            None => {
                self.flows_cur.clamp(ids.len());
                let before = self.selected;
                self.selected = ids.get(self.flows_cur.pos).copied();
                if before.is_some() && before != self.selected {
                    debug!(was = ?before, now = ?self.selected, "selected flow closed; the cursor moved to the flow now on that row");
                }
            }
        }
    }

    fn select_row(&mut self, pos: usize) {
        let ids: Vec<FlowId> = self.visible_flows().iter().map(|f| f.id).collect();
        self.flows_cur.pos = pos.min(ids.len().saturating_sub(1));
        let new = ids.get(self.flows_cur.pos).copied();
        if new != self.selected {
            self.selected = new;
            self.stage_cur = Cursor::default();
            self.detail_cur = Cursor::default();
        }
    }

    pub fn select_flow(&mut self, id: FlowId) {
        self.selected = Some(id);
        self.follow_selection();
        self.stage_cur = Cursor::default();
        self.detail_cur = Cursor::default();
    }

    /// The selected flow's stages for the current direction: the socket first, then the trail.
    pub fn stages(&self) -> Vec<Stage> {
        let Some(f) = self.selected_flow() else { return vec![] };
        let Some(w) = &self.world else { return vec![] };
        let mut v = vec![];
        if let Some(s) = &f.sock {
            v.push(crate::ui::socket_stage(s, f.proc_.as_ref(), &w.caps, &w.snap.names()));
        }
        let trail = match self.dir {
            Dir::Out => f.out.as_ref(),
            Dir::In => f.inb.as_ref(),
        };
        if let Some(t) = trail {
            v.extend(t.stages.iter().filter(|s| !(self.hide_skipped && s.mark == Mark::Skip)).cloned());
        }
        // Conntrack runs in netfilter's hooks: on the way out after the route lookup and before
        // the neighbour and the device (LOCAL_OUT, then POST_ROUTING); on the way in after the
        // device and before the route lookup (PRE_ROUTING).
        if f.sock.as_ref().is_some_and(|s| s.remote.is_some()) && trail.is_some() {
            let st = crate::ui::conntrack_stage(f, w, self.dir);
            let at = match self.dir {
                Dir::Out => v.iter().position(|s| matches!(s.kind, "neighbour" | "device" | "deliver" | "kernel")),
                Dir::In => v.iter().skip(1).position(|s| !matches!(s.kind, "device" | "qdisc")).map(|p| p + 1),
            };
            v.insert(at.unwrap_or(v.len()), st);
        }
        // What the kernel did to the flow's newest packet this way, from a trace: its chain runs
        // and any drop, where netfilter runs (beside conntrack).
        let kst = self.kernel.with_all(|ts| ts.iter().find(|t| t.flow == Some(f.id)).map(|t| crate::screens::kernel_stages(t, self.dir)).unwrap_or_default());
        if !kst.is_empty() {
            let at = v.iter().position(|s| s.kind == "conntrack").map(|p| p + 1).or_else(|| match self.dir {
                Dir::Out => v.iter().position(|s| matches!(s.kind, "neighbour" | "device" | "deliver" | "kernel")),
                Dir::In => v.iter().skip(1).position(|s| !matches!(s.kind, "device" | "qdisc")).map(|p| p + 1),
            });
            let at = at.unwrap_or(v.len()).min(v.len());
            v.splice(at..at, kst);
        }
        // Past the device: the hops the newest probe to this destination found.
        if self.dir == Dir::Out
            && let Some(dst) = flow_dst(f)
        {
            v.extend(self.active.with_all(|runs| runs.iter().find(|r| r.target() == Some(dst)).map(crate::screens::hop_stages)).unwrap_or_default());
        }
        v
    }

    // ---- Probes and sweeps ------------------------------------------------------------------

    /// A probe of the selected flow: its destination, protocol and port, mark and source.
    fn probe_ctx_for_flow(&self) -> Option<ProbeCtx> {
        let f = self.selected_flow()?;
        let dst = flow_dst(f)?;
        Some(match &f.sock {
            Some(s) => ProbeCtx {
                dst,
                flow: Some(f.id),
                mark: s.mark.unwrap_or(0),
                src: Some(s.local.ip().to_canonical()).filter(|a| !a.is_unspecified()),
                method: Method::for_flow(Some(s.proto.number()), s.remote.map(|r| r.port())),
            },
            None => {
                let q = &f.out.as_ref()?.query;
                ProbeCtx { dst, flow: Some(f.id), mark: q.mark, src: q.src, method: Method::for_flow(q.proto, q.dport) }
            }
        })
    }

    fn probe_ctx_for_host(&self) -> Option<ProbeCtx> {
        let h = self.selected_host()?;
        Some(ProbeCtx { dst: h.addr?, flow: None, mark: 0, src: None, method: Method::Icmp })
    }

    fn launch_probe(&mut self, ctx: ProbeCtx, method: Method, max_ttl: u8, trace_id: String) {
        let id = self.active.launch(Kind::Probe { dst: ctx.dst, method, max_ttl, mark: ctx.mark, src: ctx.src }, ctx.flow, trace_id);
        self.sel_run = Some(id);
        self.hop_cur = Cursor::default();
        self.notice = Some(format!("probe {id}: {} to {}, max TTL {max_ttl}; 6 shows every packet", method.name(), ctx.dst));
    }

    /// `p` probes with the default method, `P` asks for one first.
    fn probe_key(&mut self, ctx: Option<ProbeCtx>, ask: bool, trace_id: String) {
        let Some(ctx) = ctx else {
            self.notice = Some("nothing with an address selected to probe".into());
            return;
        };
        if ask {
            self.input = Some(Input { kind: InputKind::Probe, buf: ctx.method.name().replace(" 33434+", "") });
            self.pending_probe = Some(ctx);
        } else {
            let m = ctx.method;
            debug!(method = %m.name(), dst = %ctx.dst, "probing with the default method: the flow's own protocol and port, or ICMP for a host");
            self.launch_probe(ctx, m, 30, trace_id);
        }
    }

    /// ARP (or mDNS) on the selected LAN scope's device, plus NDP for IPv6.
    #[instrument(level = "info", skip(self), fields(trace_id = %trace_id))]
    fn sweep(&mut self, mdns: bool, trace_id: String) {
        let Some(w) = self.world.clone() else { return };
        let Some((HostScope::Lan(ifindex), _, _)) = self.host_scopes().get(self.hscope_cur.pos).cloned() else {
            self.notice = Some("select a lan scope to sweep".into());
            return;
        };
        let Some(link) = w.snap.links.get(&ifindex) else { return };
        let dev = link.name.clone();
        let v4: Vec<_> = w.snap.addrs.iter().filter(|a| a.ifindex == ifindex && a.scope == 0).filter_map(|a| if let IpAddr::V4(v) = a.prefix.addr { Some((v, a.prefix.len)) } else { None }).collect();
        let v6 = w.snap.addrs.iter().any(|a| a.ifindex == ifindex && a.prefix.addr.is_ipv6());
        let mut started = vec![];
        if mdns {
            if v4.is_empty() {
                self.notice = Some(format!("{dev} has no IPv4 address to browse mDNS from"));
                return;
            }
            started.push(self.active.launch(Kind::Mdns { dev: dev.clone(), ifindex }, None, trace_id.clone()));
        } else {
            let mac = link.mac.as_deref().and_then(parse_mac);
            for (src, prefix) in v4 {
                match mac {
                    Some(mac) => started.push(self.active.launch(Kind::Arp { dev: dev.clone(), ifindex, src, prefix, mac }, None, trace_id.clone())),
                    None => info!(%dev, "no MAC address on the device; no ARP sweep"),
                }
            }
            if v6 {
                started.push(self.active.launch(Kind::Ndp { dev: dev.clone(), ifindex }, None, trace_id.clone()));
            }
        }
        self.notice = Some(format!("{} started on {dev} (runs {}); 6 shows every packet", if mdns { "mDNS browse" } else { "sweep" }, started.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ")));
    }

    // ---- Hosts ------------------------------------------------------------------------------

    pub fn host_scopes(&self) -> Vec<(HostScope, String, usize)> {
        let Some(w) = &self.world else { return vec![] };
        self.active.with_all(|runs| crate::hosts::scopes(w, runs))
    }

    pub fn hosts_in(&self, scope: &HostScope) -> Vec<Host> {
        let Some(w) = &self.world else { return vec![] };
        self.active.with_all(|runs| crate::hosts::hosts(w, runs, scope))
    }

    pub fn host_scope(&self) -> Option<HostScope> {
        self.host_scopes().get(self.hscope_cur.pos).map(|s| s.0.clone())
    }

    pub fn selected_host(&self) -> Option<Host> {
        let s = self.host_scope()?;
        self.hosts_in(&s).get(self.host_cur.pos).cloned()
    }

    // ---- Probes screen ----------------------------------------------------------------------

    /// The selected run's position among `runs` (newest first), kept on the same run as new
    /// ones arrive on top.
    pub fn run_pos(&mut self, runs: &[Run]) -> usize {
        let pos = self.sel_run.and_then(|id| runs.iter().position(|r| r.id == id)).unwrap_or(self.run_cur.pos.min(runs.len().saturating_sub(1)));
        self.run_cur.pos = pos;
        self.sel_run = runs.get(pos).map(|r| r.id);
        pos
    }

    pub fn run_rows(r: &Run) -> usize {
        match r.kind {
            Kind::Probe { .. } => r.hops().len(),
            _ => r.found.len(),
        }
    }

    // ---- Packets ----------------------------------------------------------------------------

    /// The scope pane's rows: everything, packets no socket claims, then the flows in the Flows
    /// screen's order.
    pub fn scopes(&self) -> Vec<Scope> {
        let mut v = vec![Scope::All, Scope::Unmatched];
        v.extend(self.visible_flows().iter().filter(|f| f.sock.is_some()).map(|f| Scope::Flow(f.id)));
        v
    }

    pub fn scope(&self) -> Scope {
        self.scopes().get(self.scope_cur.pos).copied().unwrap_or(Scope::All)
    }

    pub fn in_scope(&self, scope: Scope, p: &Packet) -> bool {
        match scope {
            Scope::All => true,
            Scope::Unmatched => self.matcher.flows_of(p).is_empty(),
            Scope::Flow(id) => self.matcher.flows_of(p).contains(&id),
        }
    }

    /// Put the scope cursor on the selected flow, as the Packets screen opens.
    fn scope_to_selection(&mut self) {
        if let Some(id) = self.selected
            && let Some(p) = self.scopes().iter().position(|s| *s == Scope::Flow(id))
        {
            self.scope_cur.pos = p;
        }
    }

    #[instrument(level = "info", skip(self), fields(trace_id = %trace_id))]
    fn toggle_capture(&mut self, trace_id: String) {
        if self.capture.running() {
            self.capture.stop();
            info!("capture stopped by the user; the ring keeps what it holds");
        } else {
            match self.capture.start() {
                Ok(()) => info!("capture started by the user"),
                Err(e) => self.notice = Some(e),
            }
        }
    }

    /// Save the packets in scope as a pcap under the state directory.
    #[instrument(level = "info", skip(self), fields(trace_id = %trace_id, scope = ?self.scope()))]
    fn write_pcap(&mut self, trace_id: String) {
        let scope = self.scope();
        let ring = self.capture.ring.clone();
        let Ok(g) = ring.lock() else { return };
        let pk: Vec<&Packet> = g.packets.iter().filter(|p| self.in_scope(scope, p)).collect();
        if pk.is_empty() {
            self.notice = Some("no packets in this scope to write".into());
            return;
        }
        let name = match scope {
            Scope::All => "all".to_string(),
            Scope::Unmatched => "no-socket".into(),
            Scope::Flow(FlowId::Sock(c)) => format!("sock-{c}"),
            Scope::Flow(FlowId::Query(q)) => format!("query-{q}"),
        };
        let path = crate::telemetry::log_dir()
            .with_file_name("captures")
            .join(format!("{}-{name}.pcap", chrono::Local::now().format("%Y%m%d-%H%M%S")));
        self.notice = Some(match crate::capture::write_pcap(&path, &pk) {
            Ok(()) => format!("wrote {} packets to {}", pk.len(), path.display()),
            Err(e) => format!("writing {}: {e}", path.display()),
        });
    }

    pub fn skipped_count(&self) -> usize {
        let Some(f) = self.selected_flow() else { return 0 };
        let t = match self.dir {
            Dir::Out => f.out.as_ref(),
            Dir::In => f.inb.as_ref(),
        };
        t.map(|t| t.stages.iter().filter(|s| s.mark == Mark::Skip).count()).unwrap_or(0)
    }

    // ---- Tables -----------------------------------------------------------------------------

    pub fn table_kinds(&self) -> Vec<(TableKind, String, usize)> {
        let Some(w) = &self.world else { return vec![] };
        let s = &w.snap;
        let mut v = vec![(TableKind::Links, "links".to_string(), s.links.len()), (TableKind::Addrs, "addresses".into(), s.addrs.len())];
        for f in [Family::V4, Family::V6] {
            v.push((TableKind::Rules(f), format!("rules {}", f.name()), s.rules.iter().filter(|r| r.family == f).count()));
        }
        let mut tables: BTreeMap<(Family, u32), usize> = BTreeMap::new();
        for r in &s.routes {
            *tables.entry((r.family, r.table)).or_default() += 1;
        }
        for ((f, t), n) in tables {
            v.push((TableKind::Routes(f, t), format!("routes {} table {}", f.name(), s.tables.name(t)), n));
        }
        for f in [Family::V4, Family::V6] {
            v.push((TableKind::Neighs(f), format!("neighbours {}", f.name()), s.neighs.iter().filter(|n| n.dst.is_ipv4() == (f == Family::V4)).count()));
        }
        v.push((TableKind::Qdiscs, "qdiscs".into(), s.qdiscs.len()));
        v.push((TableKind::Conntrack, "conntrack".into(), w.conntrack.as_ref().map(|t| t.entries.len()).unwrap_or(0)));
        v.push((TableKind::Changes, "changes (rtnetlink)".into(), self.changes.len()));
        v.push((TableKind::Process, "netpath (this process)".into(), 5));
        v
    }

    /// Entries of one table: the `ip` line, the fields, and the subject they correspond to.
    pub fn table_entries(&self, kind: TableKind) -> Vec<TableEntry> {
        let Some(w) = &self.world else { return vec![] };
        let s = &w.snap;
        let n = s.names();
        match kind {
            TableKind::Links => s.links.values().map(|l| (l.ip_line(&n), l.fields(&n), Subject::Link(l.index))).collect(),
            TableKind::Addrs => s.addrs.iter().map(|a| (a.ip_line(&n), a.fields(&n), Subject::None)).collect(),
            TableKind::Rules(f) => s.rules.iter().enumerate().filter(|(_, r)| r.family == f).map(|(i, r)| (r.ip_line(&s.tables), r.fields(&s.tables), Subject::Rule(i))).collect(),
            TableKind::Routes(f, t) => s
                .routes
                .iter()
                .enumerate()
                .filter(|(_, r)| r.family == f && r.table == t)
                .map(|(i, r)| (r.ip_line(&n, &s.tables), r.fields(&n, &s.tables), Subject::Route(i)))
                .collect(),
            TableKind::Neighs(f) => s
                .neighs
                .iter()
                .enumerate()
                .filter(|(_, x)| x.dst.is_ipv4() == (f == Family::V4))
                .map(|(i, x)| (x.ip_line(&n), x.fields(&n), Subject::Neigh(i)))
                .collect(),
            TableKind::Qdiscs => s.qdiscs.iter().map(|q| (q.ip_line(&n), q.fields(&n), Subject::None)).collect(),
            TableKind::Conntrack => match &w.conntrack {
                Ok(t) => t.entries.iter().map(|e| (e.line(), e.fields(), Subject::Conntrack(e.orig))).collect(),
                Err(why) => vec![(why.clone(), vec![], Subject::None)],
            },
            TableKind::Changes => self.changes.iter().map(|c| change_row(c, &n, s)).collect(),
            TableKind::Process => self.process_rows(w),
        }
    }

    /// What the header leaves out: capabilities, the collector's cycle, the capture's counters
    /// and the runs.
    fn process_rows(&self, w: &World) -> Vec<TableEntry> {
        let missing = w.caps.missing();
        let caps = (
            format!("capabilities: {}", if missing.is_empty() { "all held".into() } else { format!("missing {}", missing.join(" ")) }),
            w.caps.fields(),
            Subject::None,
        );
        let age = w.snap.taken.elapsed().map(|d| d.as_secs()).unwrap_or(0);
        let socks = w.flows.iter().filter(|f| f.sock.is_some()).count();
        let collector = (
            format!("collector: {socks} sockets, tables generation {}, cycle {:.1} ms", w.snap.generation, w.cycle_ms),
            vec![
                ("sockets (sock_diag)".into(), socks.to_string()),
                ("queries".into(), w.flows.iter().filter(|f| f.sock.is_none()).count().to_string()),
                ("tables generation".into(), w.snap.generation.to_string()),
                ("tables read".into(), format!("{age} s ago")),
                ("cycle".into(), format!("{:.1} ms", w.cycle_ms)),
                ("/proc/<pid>/fd unreadable".into(), format!("{} of {} processes", w.procs_unreadable, w.procs_scanned)),
                ("namespaces unreadable".into(), format!("{} of {} processes", w.netns.unreadable, w.netns.scanned)),
            ],
            Subject::None,
        );
        let capture = match self.capture.ring.lock() {
            Ok(g) => (
                format!("capture: {}, {} held of {}", if g.running { "on" } else { "off" }, g.packets.len(), g.cap),
                vec![
                    ("running".into(), g.running.to_string()),
                    ("started".into(), g.started.map(|t| chrono::DateTime::<chrono::Local>::from(t).format("%H:%M:%S").to_string()).unwrap_or_else(|| "-".into())),
                    ("seen".into(), g.seen.to_string()),
                    ("held / ring size".into(), format!("{} / {}", g.packets.len(), g.cap)),
                    ("pushed out of the ring".into(), g.evicted.to_string()),
                    ("kernel drops (PACKET_STATISTICS)".into(), g.kernel_drops.to_string()),
                    ("error".into(), g.error.clone().unwrap_or_else(|| "none".into())),
                ],
                Subject::None,
            ),
            Err(_) => ("capture: ring lock poisoned".into(), vec![], Subject::None),
        };
        let (n, running) = self.active.with_all(|r| (r.len(), r.iter().filter(|x| x.finished.is_none()).count()));
        let runs = (format!("probes and sweeps: {n} kept, {running} running"), vec![("kept".into(), n.to_string()), ("running".into(), running.to_string())], Subject::None);
        let kfacts = self.kernel.facts();
        let kernel = (format!("kernel tracing: {} running, {}", self.kernel.running(), kfacts.first().map(|f| f.1.clone()).unwrap_or_default()), kfacts, Subject::None);
        vec![caps, collector, capture, runs, kernel]
    }

    /// Jump from a trail stage to its entry on the Tables screen.
    #[instrument(level = "debug", skip(self))]
    fn open_in_tables(&mut self, subject: Subject) {
        let Some(w) = self.world.clone() else { return };
        if let Subject::Kernel(trace, n) = subject {
            self.screen = Screen::Kernel;
            self.sel_ktrace = Some(trace);
            self.sel_kev = Some(n);
            self.kev_detail_cur = Cursor::default();
            self.kern_focus = 1;
            info!(trace, n, "opened the kernel event on the Kernel screen");
            return;
        }
        if let Subject::Hop(run, ttl) = subject {
            self.screen = Screen::Probes;
            self.sel_run = Some(run);
            let pos = self.active.with(run, |r| r.hops().iter().position(|h| h.ttl == ttl)).flatten().unwrap_or(0);
            self.hop_cur = Cursor { pos, offset: 0 };
            self.hop_detail_cur = Cursor::default();
            self.runs_focus = 1;
            info!(run, ttl, "opened the hop on the Probes screen");
            return;
        }
        let kind = match &subject {
            Subject::Rule(i) => w.snap.rules.get(*i).map(|r| TableKind::Rules(r.family)),
            Subject::Route(i) => w.snap.routes.get(*i).map(|r| TableKind::Routes(r.family, r.table)),
            Subject::Neigh(i) => w.snap.neighs.get(*i).map(|n| TableKind::Neighs(Family::of(n.dst))),
            Subject::Link(_) => Some(TableKind::Links),
            Subject::Conntrack(_) => Some(TableKind::Conntrack),
            _ => None,
        };
        let Some(kind) = kind else {
            debug!("this stage has no table entry to open");
            return;
        };
        let kinds = self.table_kinds();
        let Some(k) = kinds.iter().position(|(k, _, _)| *k == kind) else { return };
        let entries = self.table_entries(kind);
        let e = entries.iter().position(|(_, _, s)| *s == subject).unwrap_or(0);
        self.screen = Screen::Tables;
        self.kind_cur.pos = k;
        self.entry_cur.pos = e;
        self.fields_cur = Cursor::default();
        self.tables_focus = 1;
        info!(?kind, entry = e, "opened the stage's entry on the Tables screen");
    }

    // ---- Keys -------------------------------------------------------------------------------

    pub fn on_event(&mut self, ev: Event) {
        let Event::Key(key) = ev else { return };
        if key.kind != KeyEventKind::Press {
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if self.input.is_some() {
            self.on_input_key(key);
            return;
        }
        if self.telemetry {
            if !self.flow_view.handle_key(key) && matches!(key.code, KeyCode::Esc | KeyCode::Char('T') | KeyCode::Char('q')) {
                self.telemetry = false;
            }
            return;
        }
        let trace_id = new_trace_id();
        let span = tracing::debug_span!("key", trace_id = %trace_id, key = ?key.code, screen = ?self.screen);
        let _e = span.enter();
        self.notice = None;
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('1') => self.screen = Screen::Flows,
            KeyCode::Char('2') => self.screen = Screen::Map,
            KeyCode::Char('3') => self.screen = Screen::Tables,
            KeyCode::Char('4') => {
                self.screen = Screen::Packets;
                self.scope_to_selection();
            }
            KeyCode::Char('5') => self.screen = Screen::Hosts,
            KeyCode::Char('6') => self.screen = Screen::Probes,
            KeyCode::Char('7') => self.screen = Screen::Kernel,
            KeyCode::Char('T') => self.telemetry = true,
            KeyCode::Char('r') => self.send(Cmd::Refresh { trace_id }),
            KeyCode::Char('c') => self.toggle_capture(trace_id),
            _ => match self.screen {
                Screen::Flows => self.flows_key(key, trace_id),
                Screen::Map => self.map_key(key),
                Screen::Tables => self.tables_key(key),
                Screen::Packets => self.packets_key(key, trace_id),
                Screen::Hosts => self.hosts_key(key, trace_id),
                Screen::Probes => self.probes_key(key, trace_id),
                Screen::Kernel => self.kernel_key(key, trace_id),
            },
        }
    }

    fn on_input_key(&mut self, key: KeyEvent) {
        let Some(inp) = self.input.as_mut() else { return };
        match key.code {
            KeyCode::Esc => {
                if matches!(inp.kind, InputKind::Filter) {
                    self.filter.clear();
                }
                self.input = None;
                self.pending_probe = None;
            }
            KeyCode::Enter => {
                let inp = self.input.take().expect("checked above");
                match inp.kind {
                    InputKind::Filter => self.filter = inp.buf,
                    InputKind::Query if !inp.buf.trim().is_empty() => {
                        let trace_id = new_trace_id();
                        info!(trace_id = %trace_id, words = %inp.buf, "query submitted");
                        self.pending_query = true;
                        self.send(Cmd::Query { words: inp.buf, trace_id });
                    }
                    InputKind::Query => {}
                    InputKind::Probe => {
                        let trace_id = new_trace_id();
                        match (Method::parse(&inp.buf), self.pending_probe.take()) {
                            (Ok((m, max)), Some(ctx)) => self.launch_probe(ctx, m, max, trace_id),
                            (Err(e), _) => self.notice = Some(format!("probe: {e}")),
                            (_, None) => {}
                        }
                    }
                }
                self.follow_selection();
            }
            KeyCode::Backspace => {
                inp.buf.pop();
                if matches!(inp.kind, InputKind::Filter) {
                    self.filter = inp.buf.clone();
                }
            }
            KeyCode::Char(c) => {
                inp.buf.push(c);
                if matches!(inp.kind, InputKind::Filter) {
                    self.filter = inp.buf.clone();
                }
            }
            _ => {}
        }
    }

    fn vertical(key: &KeyEvent) -> Option<i64> {
        Some(match key.code {
            // Classic Colemak: n down, e up (h and i are left and right).
            KeyCode::Down | KeyCode::Char('n') => 1,
            KeyCode::Up | KeyCode::Char('e') => -1,
            KeyCode::PageDown | KeyCode::Char('N') => 20,
            KeyCode::PageUp | KeyCode::Char('E') => -20,
            KeyCode::Home | KeyCode::Char('g') => i64::MIN / 2,
            KeyCode::End | KeyCode::Char('G') => i64::MAX / 2,
            _ => return None,
        })
    }

    /// h/i, arrows, Tab, Enter and Esc move the focus between three panes.
    fn horizontal(key: &KeyEvent, focus: &mut usize) -> bool {
        match key.code {
            KeyCode::Left | KeyCode::Char('h') | KeyCode::Esc | KeyCode::BackTab => *focus = focus.saturating_sub(1),
            KeyCode::Right | KeyCode::Char('i') | KeyCode::Enter | KeyCode::Tab => *focus = (*focus + 1).min(2),
            _ => return false,
        }
        true
    }

    fn flows_key(&mut self, key: KeyEvent, trace_id: String) {
        if let Some(d) = Self::vertical(&key) {
            match self.flows_focus {
                0 => {
                    let len = self.visible_flows().len();
                    let mut c = self.flows_cur;
                    c.step(d, len);
                    self.select_row(c.pos);
                }
                1 => {
                    let len = self.stages().len();
                    self.stage_cur.step(d, len);
                    self.detail_cur = Cursor::default();
                }
                _ => self.detail_cur.step(d, 10_000),
            }
            return;
        }
        if Self::horizontal(&key, &mut self.flows_focus) {
            return;
        }
        match key.code {
            KeyCode::Char('/') => self.input = Some(Input { kind: InputKind::Filter, buf: self.filter.clone() }),
            KeyCode::Char('t') => self.input = Some(Input { kind: InputKind::Query, buf: String::new() }),
            KeyCode::Char('d') => {
                self.dir = if self.dir == Dir::Out { Dir::In } else { Dir::Out };
                self.stage_cur = Cursor::default();
                debug!(dir = ?self.dir, "trail direction switched");
            }
            KeyCode::Char('s') => self.hide_skipped = !self.hide_skipped,
            KeyCode::Char('a') => {
                self.show_listeners = !self.show_listeners;
                self.follow_selection();
            }
            KeyCode::Char('x') => {
                if let Some(FlowId::Query(id)) = self.selected {
                    self.send(Cmd::DropQuery { id, trace_id });
                }
            }
            KeyCode::Char('o') => {
                let stages = self.stages();
                if let Some(st) = stages.get(self.stage_cur.pos) {
                    self.open_in_tables(st.subject.clone());
                }
            }
            KeyCode::Char('p') => self.probe_key(self.probe_ctx_for_flow(), false, trace_id),
            KeyCode::Char('P') => self.probe_key(self.probe_ctx_for_flow(), true, trace_id),
            KeyCode::Char('b') => self.toggle_kernel_trace(trace_id),
            _ => {}
        }
    }

    // ---- Kernel tracing ---------------------------------------------------------------------

    /// `b` on a flow: start tracing its packets in the kernel, or stop.
    #[instrument(level = "info", skip(self), fields(trace_id = %trace_id))]
    fn toggle_kernel_trace(&mut self, trace_id: String) {
        let Some(f) = self.selected_flow().cloned() else { return };
        let Some(w) = self.world.clone() else { return };
        if let Some(id) = self.kernel.running_for(f.id) {
            self.kernel.stop(id);
            self.notice = Some(format!("kernel trace {id} stopped"));
            return;
        }
        let local: Vec<std::net::IpAddr> = w.snap.addrs.iter().map(|a| a.prefix.addr.to_canonical()).collect();
        let slots = crate::kernel::flow_slots(&f, w.conntrack.as_ref().ok().map(|t| t.as_ref()), &local);
        let label = crate::ui::short_flow(&f, &w.snap.names());
        match self.kernel.start(label, Some(f.id), slots, trace_id) {
            Ok(id) => {
                self.sel_ktrace = Some(id);
                self.sel_kev = None;
                self.notice = Some(format!("kernel trace {id} started: Kernel (7) shows it, b stops it"));
            }
            Err(e) => self.notice = Some(format!("kernel trace: {e}")),
        }
    }

    /// The selected trace's position among `traces` (newest first).
    pub fn ktrace_pos(&mut self, traces: &[crate::kernel::Trace]) -> usize {
        let pos = self.sel_ktrace.and_then(|id| traces.iter().position(|t| t.id == id)).unwrap_or(self.ktrace_cur.pos.min(traces.len().saturating_sub(1)));
        self.ktrace_cur.pos = pos;
        self.sel_ktrace = traces.get(pos).map(|t| t.id);
        pos
    }

    /// The selected event's position in a trace (oldest first); the newest while following.
    pub fn kev_pos(&mut self, t: &crate::kernel::Trace) -> usize {
        let len = t.events.len();
        let pos = match self.sel_kev {
            Some(n) => t.events.iter().position(|e| e.common().n == n).unwrap_or(self.kev_cur.pos.min(len.saturating_sub(1))),
            None => len.saturating_sub(1),
        };
        self.kev_cur.pos = pos;
        pos
    }

    fn kernel_key(&mut self, key: KeyEvent, trace_id: String) {
        let kernel = self.kernel.clone();
        let (ids, sel) = kernel.with_all(|ts| {
            let pos = self.ktrace_pos(ts);
            let sel = ts.get(pos).map(|t| {
                let p = self.kev_pos(t);
                (t.id, t.running(), t.flow, t.label.clone(), t.slots.clone(), t.events.iter().map(|e| e.common().n).collect::<Vec<u64>>(), p)
            });
            (ts.iter().map(|t| t.id).collect::<Vec<u8>>(), sel)
        });
        if let Some(d) = Self::vertical(&key) {
            match self.kern_focus {
                0 => {
                    self.ktrace_cur.step(d, ids.len());
                    self.sel_ktrace = ids.get(self.ktrace_cur.pos).copied();
                    self.sel_kev = None;
                    self.kev_detail_cur = Cursor::default();
                }
                1 => {
                    if let Some((.., ns, p)) = &sel {
                        let mut c = Cursor { pos: *p, offset: self.kev_cur.offset };
                        c.step(d, ns.len());
                        // Back on the newest row: follow again.
                        self.sel_kev = if c.pos + 1 >= ns.len() { None } else { ns.get(c.pos).copied() };
                        self.kev_cur = c;
                        self.kev_detail_cur = Cursor::default();
                    }
                }
                _ => self.kev_detail_cur.step(d, 10_000),
            }
            return;
        }
        if Self::horizontal(&key, &mut self.kern_focus) {
            return;
        }
        if key.code == KeyCode::Char('b')
            && let Some((id, running, flow, label, slots, ..)) = sel
        {
            if running {
                self.kernel.stop(id);
                self.notice = Some(format!("kernel trace {id} stopped"));
            } else {
                // Again, with the same tuples.
                match self.kernel.start(label, flow, slots, trace_id) {
                    Ok(n) => {
                        self.sel_ktrace = Some(n);
                        self.sel_kev = None;
                        self.notice = Some(format!("kernel trace {n} started"));
                    }
                    Err(e) => self.notice = Some(format!("kernel trace: {e}")),
                }
            }
        }
    }

    fn hosts_key(&mut self, key: KeyEvent, trace_id: String) {
        if let Some(d) = Self::vertical(&key) {
            match self.hosts_focus {
                0 => {
                    let len = self.host_scopes().len();
                    self.hscope_cur.step(d, len);
                    self.host_cur = Cursor::default();
                    self.host_detail_cur = Cursor::default();
                }
                1 => {
                    let len = self.host_scope().map(|s| self.hosts_in(&s).len()).unwrap_or(0);
                    self.host_cur.step(d, len);
                    self.host_detail_cur = Cursor::default();
                }
                _ => self.host_detail_cur.step(d, 10_000),
            }
            return;
        }
        if Self::horizontal(&key, &mut self.hosts_focus) {
            return;
        }
        match key.code {
            KeyCode::Char('s') => self.sweep(false, trace_id),
            KeyCode::Char('m') => self.sweep(true, trace_id),
            KeyCode::Char('p') => self.probe_key(self.probe_ctx_for_host(), false, trace_id),
            KeyCode::Char('P') => self.probe_key(self.probe_ctx_for_host(), true, trace_id),
            _ => {}
        }
    }

    fn probes_key(&mut self, key: KeyEvent, trace_id: String) {
        let active = self.active.clone();
        // Only what the keys need: ids, the selected run's row count, kind, flow and label.
        let (ids, pos, sel) = active.with_all(|runs| {
            let pos = self.run_pos(runs);
            (runs.iter().map(|r| r.id).collect::<Vec<u32>>(), pos, runs.get(pos).map(|r| (Self::run_rows(r), r.kind.clone(), r.flow, r.label())))
        });
        if let Some(d) = Self::vertical(&key) {
            match self.runs_focus {
                0 => {
                    self.run_cur.step(d, ids.len());
                    self.sel_run = ids.get(self.run_cur.pos).copied();
                    self.hop_cur = Cursor::default();
                    self.hop_detail_cur = Cursor::default();
                }
                1 => {
                    let len = sel.as_ref().map(|s| s.0).unwrap_or(0);
                    self.hop_cur.step(d, len);
                    self.hop_detail_cur = Cursor::default();
                }
                _ => self.hop_detail_cur.step(d, 10_000),
            }
            return;
        }
        if Self::horizontal(&key, &mut self.runs_focus) {
            return;
        }
        if key.code == KeyCode::Char('p')
            && let Some((_, kind, flow, label)) = sel
        {
            // Again, the same way.
            let id = self.active.launch(kind, flow, trace_id);
            self.sel_run = Some(id);
            self.hop_cur = Cursor::default();
            self.notice = Some(format!("run {id}: {label} again"));
            debug!(pos, "re-ran the selected run");
        }
    }

    fn map_key(&mut self, key: KeyEvent) {
        let graph = crate::ui::map_graph(self);
        if let Some(d) = Self::vertical(&key) {
            match self.map_focus {
                0 => {
                    let len = graph.columns[self.map_col].len();
                    self.map_rows[self.map_col].step(d, len);
                    self.map_flows_cur = Cursor::default();
                    self.map_detail_cur = Cursor::default();
                }
                1 => self.map_detail_cur.step(d, 10_000),
                _ => {
                    let len = graph.selected_flows(self).len();
                    self.map_flows_cur.step(d, len);
                }
            }
            return;
        }
        if self.map_focus == 0 {
            let to = match key.code {
                KeyCode::Left | KeyCode::Char('h') => Some(self.map_col.saturating_sub(1)),
                KeyCode::Right | KeyCode::Char('i') => Some((self.map_col + 1).min(3)),
                _ => None,
            };
            if let Some(to) = to {
                // Land on the first node in the new column that shares a flow with the old one.
                let sel: BTreeSet<FlowId> = graph.selected_flows(self).into_iter().collect();
                if let Some(row) = graph.columns[to].iter().position(|n| n.flows.iter().any(|f| sel.contains(f))) {
                    self.map_rows[to].pos = row;
                }
                self.map_col = to;
                self.map_flows_cur = Cursor::default();
                self.map_detail_cur = Cursor::default();
                return;
            }
        }
        match key.code {
            KeyCode::Tab => self.map_focus = (self.map_focus + 1) % 3,
            KeyCode::BackTab => self.map_focus = (self.map_focus + 2) % 3,
            KeyCode::Esc => self.map_focus = self.map_focus.saturating_sub(1),
            KeyCode::Char('x') => self.map_all_edges = !self.map_all_edges,
            KeyCode::Enter if self.map_focus == 2 => {
                let flows = graph.selected_flows(self);
                if let Some(id) = flows.get(self.map_flows_cur.pos) {
                    let id = *id;
                    self.screen = Screen::Flows;
                    self.flows_focus = 1;
                    self.select_flow(id);
                    info!(flow = ?id, "opened a map flow on the Flows screen");
                }
            }
            KeyCode::Enter => self.map_focus = (self.map_focus + 1).min(2),
            _ => {}
        }
    }

    fn tables_key(&mut self, key: KeyEvent) {
        if let Some(d) = Self::vertical(&key) {
            match self.tables_focus {
                0 => {
                    let len = self.table_kinds().len();
                    self.kind_cur.step(d, len);
                    self.entry_cur = Cursor::default();
                    self.fields_cur = Cursor::default();
                }
                1 => {
                    let kinds = self.table_kinds();
                    let len = kinds.get(self.kind_cur.pos).map(|(k, _, _)| self.table_entries(*k).len()).unwrap_or(0);
                    self.entry_cur.step(d, len);
                    self.fields_cur = Cursor::default();
                }
                _ => self.fields_cur.step(d, 10_000),
            }
            return;
        }
        Self::horizontal(&key, &mut self.tables_focus);
    }

    fn packets_key(&mut self, key: KeyEvent, trace_id: String) {
        if let Some(d) = Self::vertical(&key) {
            match self.pkt_focus {
                0 => {
                    let scopes = self.scopes();
                    self.scope_cur.step(d, scopes.len());
                    if let Some(Scope::Flow(id)) = scopes.get(self.scope_cur.pos) {
                        self.selected = Some(*id);
                    }
                    self.pkt_follow = true;
                    self.pkt_sel = None;
                    self.pkt_detail_cur = Cursor::default();
                }
                1 => {
                    let scope = self.scope();
                    let ring = self.capture.ring.clone();
                    let Ok(g) = ring.lock() else { return };
                    let ns: Vec<u64> = g.packets.iter().filter(|p| self.in_scope(scope, p)).map(|p| p.n).collect();
                    drop(g);
                    let mut c = self.pkt_cur;
                    c.pos = self.pkt_sel.and_then(|n| ns.binary_search(&n).ok()).unwrap_or(ns.len().saturating_sub(1));
                    c.step(d, ns.len());
                    self.pkt_cur.pos = c.pos;
                    self.pkt_follow = c.pos + 1 >= ns.len();
                    self.pkt_sel = if self.pkt_follow { None } else { ns.get(c.pos).copied() };
                    self.pkt_detail_cur = Cursor::default();
                }
                _ => self.pkt_detail_cur.step(d, 10_000),
            }
            return;
        }
        if Self::horizontal(&key, &mut self.pkt_focus) {
            return;
        }
        match key.code {
            KeyCode::Char('w') => self.write_pcap(trace_id),
            KeyCode::Char('C') => {
                if let Ok(mut g) = self.capture.ring.lock() {
                    g.clear();
                }
                self.pkt_sel = None;
                self.pkt_follow = true;
                info!(trace_id = %trace_id, "capture ring cleared by the user");
            }
            _ => {}
        }
    }
}

/// A table entry: its `ip` line, its fields, and the trail subject it corresponds to.
pub type TableEntry = (String, Vec<(String, String)>, Subject);

/// Where a flow's packets go: a socket's peer, or a query's destination.
pub fn flow_dst(f: &Flow) -> Option<IpAddr> {
    match &f.sock {
        Some(s) => s.remote.map(|r| r.ip().to_canonical()),
        None => f.out.as_ref().map(|t| t.query.dst),
    }
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let v: Vec<u8> = s.split(':').filter_map(|x| u8::from_str_radix(x, 16).ok()).collect();
    v.try_into().ok()
}

/// One line of text per flow, for the filter.
pub fn flow_text(f: &Flow, names: &Names) -> String {
    let mut s = String::new();
    if let Some(l) = &f.label {
        s += l;
    }
    if let Some(k) = &f.sock {
        s += &format!(" {} {} {} {}", k.proto.name(), k.state, k.local, k.remote.map(|r| r.to_string()).unwrap_or_default());
    }
    if let Some(p) = &f.proc_ {
        s += &format!(" {} {}", p.comm, p.pid);
    }
    if let Some(o) = f.out.as_ref().and_then(|t| t.outcome.oif) {
        s += &format!(" {}", crate::model::ifname(names, o));
    }
    s
}

fn change_row(c: &Change, n: &Names, s: &crate::model::Snapshot) -> TableEntry {
    let at = chrono::DateTime::<chrono::Local>::from(c.at).format("%H:%M:%S%.3f").to_string();
    let (line, mut fields) = match &c.entry {
        Entry::Link(l) => (l.ip_line(n), l.fields(n)),
        Entry::Addr(a) => (a.ip_line(n), a.fields(n)),
        Entry::Route(r) => (r.ip_line(n, &s.tables), r.fields(n, &s.tables)),
        Entry::Rule(r) => (r.ip_line(&s.tables), r.fields(&s.tables)),
        Entry::Neigh(x) => (x.ip_line(n), x.fields(n)),
        Entry::Qdisc(q) => (q.ip_line(n), q.fields(n)),
    };
    fields.insert(0, ("at".into(), at.clone()));
    fields.insert(1, ("message".into(), format!("RTM_{}{}", c.op.to_uppercase(), c.entry.kind().to_uppercase())));
    (format!("{at} {:<3} {:<9} {line}", c.op, c.entry.kind()), fields, Subject::None)
}
