//! Kernel tracing: what the stack did to one flow's packets, from the eBPF programs in
//! `ebpf/src/main.rs`. They're loaded while a trace runs and detached when the last one stops.
//!
//! - Drops: skb:kfree_skb, with the kernel's drop reason (`enum skb_drop_reason`, named from
//!   BTF), the dropping function and the stack.
//! - nf_tables: each base chain's run (nft_do_chain) and the verdict it returned, with the
//!   expressions the packet reached on the way and their rules' handles.
//!
//! Kernel struct offsets come from BTF (`/sys/kernel/btf/vmlinux` and the nf_tables modules'
//! split BTF), since the programs can't relocate field accesses themselves. A packet belongs to
//! a trace when its tuple matches one of the trace's filter slots in either direction.

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    os::fd::{AsFd, AsRawFd},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aya::{
    Ebpf, EbpfLoader,
    maps::{Array, MapData, RingBuf},
    programs::{KProbe, RawTracePoint},
};
use btf_rs::{Btf, Type};
use netpath_common as nc;
use tracing::{debug, info, info_span, instrument, warn};

use crate::{
    active::{Form, Pkt},
    collect::{Flow, FlowId},
    conntrack,
};

static OBJ: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/netpath.bpf.o"));

/// Events kept per trace; the oldest go first.
const KEEP: usize = 4096;
/// Traces kept, running or not.
const TRACES: usize = 16;
const BTF_DIR: &str = "/sys/kernel/btf";

// ---- BTF ----------------------------------------------------------------------------------------

/// What netpath read from the running kernel's BTF.
#[derive(Clone, Debug, Default)]
pub struct Kbtf {
    pub offsets: nc::Offsets,
    /// enum skb_drop_reason, without its SKB_DROP_REASON_ prefix.
    pub reasons: HashMap<u32, String>,
    /// nf_tables expression eval functions in the loaded modules: (module, function).
    pub evals: Vec<(String, String)>,
    /// Why nf_tables tracing is off, when it is.
    pub nft_off: Option<String>,
}

fn find_struct(btf: &Btf, name: &str) -> Result<btf_rs::Struct, String> {
    let types = btf.resolve_types_by_name(name).map_err(|e| format!("struct {name}: {e}"))?;
    types
        .into_iter()
        .find_map(|t| match t {
            Type::Struct(s) if !s.members.is_empty() => Some(s),
            _ => None,
        })
        .ok_or_else(|| format!("struct {name} isn't in BTF"))
}

/// Skips typedefs and qualifiers.
fn strip(btf: &Btf, mut t: Type) -> Type {
    for _ in 0..16 {
        let next = match &t {
            Type::Typedef(x) => btf.resolve_chained_type(x),
            Type::Const(x) => btf.resolve_chained_type(x),
            Type::Volatile(x) => btf.resolve_chained_type(x),
            Type::Restrict(x) => btf.resolve_chained_type(x),
            Type::TypeTag(x) => btf.resolve_chained_type(x),
            _ => return t,
        };
        match next {
            Ok(n) => t = n,
            Err(_) => return t,
        }
    }
    t
}

/// The bit offset and bitfield width of `field`, looking inside anonymous members.
fn find_member(btf: &Btf, members: &[btf_rs::Member], field: &str, depth: u32) -> Option<(u32, Option<u32>)> {
    for m in members {
        let name = btf.resolve_name(m).unwrap_or_default();
        if name == field {
            return Some((m.bit_offset(), m.bitfield_size()));
        }
        if name.is_empty() && depth < 8 {
            let inner = btf.resolve_chained_type(m).ok().map(|t| strip(btf, t));
            if let Some(Type::Struct(s) | Type::Union(s)) = inner
                && let Some((bits, w)) = find_member(btf, &s.members, field, depth + 1)
            {
                return Some((m.bit_offset() + bits, w));
            }
        }
    }
    None
}

/// The byte offset of a field that isn't a bitfield.
fn off(btf: &Btf, sname: &str, field: &str) -> Result<u32, String> {
    let s = find_struct(btf, sname)?;
    let (bits, w) = find_member(btf, &s.members, field, 0).ok_or_else(|| format!("{sname}.{field} isn't in BTF"))?;
    if w.is_some_and(|w| w > 0) || bits % 8 != 0 {
        return Err(format!("{sname}.{field} is a bitfield"));
    }
    Ok(bits / 8)
}

/// A bitfield's bit position and width.
fn bitfield(btf: &Btf, sname: &str, field: &str) -> Result<(u32, u32), String> {
    let s = find_struct(btf, sname)?;
    match find_member(btf, &s.members, field, 0) {
        Some((bits, Some(w))) if w > 0 => Ok((bits, w)),
        Some(_) => Err(format!("{sname}.{field} isn't a bitfield")),
        None => Err(format!("{sname}.{field} isn't in BTF")),
    }
}

/// Whether a parameter is a pointer to `struct name`.
fn points_to(btf: &Btf, p: &btf_rs::Parameter, name: &str) -> bool {
    let Ok(t) = btf.resolve_chained_type(p) else { return false };
    let Type::Ptr(ptr) = strip(btf, t) else { return false };
    let Ok(t) = btf.resolve_chained_type(&ptr) else { return false };
    match strip(btf, t) {
        Type::Struct(s) => btf.resolve_name(&s).is_ok_and(|n| n == name),
        Type::Fwd(f) => btf.resolve_name(&f).is_ok_and(|n| n == name),
        _ => false,
    }
}

fn skb_offsets(o: &mut nc::Offsets, btf: &Btf) -> Result<(), String> {
    o.skb_head = off(btf, "sk_buff", "head")?;
    o.skb_network_header = off(btf, "sk_buff", "network_header")?;
    o.skb_len = off(btf, "sk_buff", "len")?;
    o.skb_dev = off(btf, "sk_buff", "dev")?;
    o.dev_ifindex = off(btf, "net_device", "ifindex")?;
    o.state_hook = off(btf, "nf_hook_state", "hook")?;
    o.state_pf = off(btf, "nf_hook_state", "pf")?;
    o.state_in = off(btf, "nf_hook_state", "in")?;
    o.state_out = off(btf, "nf_hook_state", "out")?;
    o.skb_ok = 1;
    Ok(())
}

fn nft_offsets(o: &mut nc::Offsets, btf: &Btf) -> Result<(), String> {
    o.pkt_skb = off(btf, "nft_pktinfo", "skb")?;
    o.pkt_state = off(btf, "nft_pktinfo", "state")?;
    o.chain_blob0 = off(btf, "nft_chain", "blob_gen_0")?;
    o.chain_blob1 = off(btf, "nft_chain", "blob_gen_1")?;
    o.chain_table = off(btf, "nft_chain", "table")?;
    o.chain_name = off(btf, "nft_chain", "name")?;
    o.table_name = off(btf, "nft_table", "name")?;
    o.base_chain = off(btf, "nft_base_chain", "chain")?;
    o.base_policy = off(btf, "nft_base_chain", "policy")?;
    o.blob_size = off(btf, "nft_rule_blob", "size")?;
    o.blob_data = off(btf, "nft_rule_blob", "data")?;
    (o.dp_last_bit, _) = bitfield(btf, "nft_rule_dp", "is_last")?;
    (o.dp_dlen_bit, o.dp_dlen_bits) = bitfield(btf, "nft_rule_dp", "dlen")?;
    (o.dp_handle_bit, o.dp_handle_bits) = bitfield(btf, "nft_rule_dp", "handle")?;
    o.dp_data = off(btf, "nft_rule_dp", "data")?;
    o.expr_ops = off(btf, "nft_expr", "ops")?;
    o.expr_data = off(btf, "nft_expr", "data")?;
    o.ops_type = off(btf, "nft_expr_ops", "type")?;
    o.type_name = off(btf, "nft_expr_type", "name")?;
    let data = off(btf, "nft_immediate_expr", "data")?;
    o.imm_code = data + off(btf, "nft_verdict", "code")?;
    o.imm_chain = data + off(btf, "nft_verdict", "chain")?;
    o.imm_dreg = off(btf, "nft_immediate_expr", "dreg")?;
    o.nft_ok = 1;
    Ok(())
}

/// Every function in a module's own BTF shaped like an expression's eval:
/// `(const struct nft_expr *, struct nft_regs *, const struct nft_pktinfo *)`.
fn eval_functions(btf: &Btf) -> Vec<String> {
    let Some(split) = btf.split() else { return vec![] };
    let (first, last) = split.type_id_range();
    let mut v = vec![];
    for id in first..=last {
        let Ok(Type::Func(f)) = btf.resolve_type_by_id(id) else { continue };
        let Ok(Type::FuncProto(p)) = btf.resolve_chained_type(&f) else { continue };
        if p.parameters.len() == 3
            && points_to(btf, &p.parameters[0], "nft_expr")
            && points_to(btf, &p.parameters[1], "nft_regs")
            && let Ok(name) = btf.resolve_name(&f)
        {
            v.push(name);
        }
    }
    v
}

/// Reads the offsets, drop reasons and eval functions from the running kernel's BTF.
#[instrument(level = "info", fields(peer = "btf"))]
pub fn read_btf() -> Result<Kbtf, String> {
    let vmlinux = Path::new(BTF_DIR).join("vmlinux");
    let base = Btf::from_file(&vmlinux).map_err(|e| format!("{}: {e} (the kernel needs CONFIG_DEBUG_INFO_BTF)", vmlinux.display()))?;
    let mut k = Kbtf::default();
    skb_offsets(&mut k.offsets, &base)?;
    for t in base.resolve_types_by_name("skb_drop_reason").unwrap_or_default() {
        if let Type::Enum(e) = t {
            for m in &e.members {
                if let Ok(n) = base.resolve_name(m) {
                    k.reasons.insert(m.val(), n.trim_start_matches("SKB_DROP_REASON_").to_string());
                }
            }
        }
    }
    let nft = Path::new(BTF_DIR).join("nf_tables");
    if !nft.exists() {
        k.nft_off = Some("nf_tables isn't loaded (no /sys/kernel/btf/nf_tables), so no ruleset runs".into());
    } else {
        match Btf::from_split_file(&nft, &base).map_err(|e| format!("{}: {e}", nft.display())).and_then(|b| nft_offsets(&mut k.offsets, &b).map(|_| b)) {
            Ok(b) => {
                k.evals.extend(eval_functions(&b).into_iter().map(|f| ("nf_tables".to_string(), f)));
                // Expression modules: nft_ct, nft_compat (iptables-nft's match and target), …
                let mut mods: Vec<String> = std::fs::read_dir(BTF_DIR)
                    .map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("nft_")).collect())
                    .unwrap_or_default();
                mods.sort();
                for m in mods {
                    match Btf::from_split_file(Path::new(BTF_DIR).join(&m), &base) {
                        Ok(b) => k.evals.extend(eval_functions(&b).into_iter().map(|f| (m.clone(), f))),
                        Err(e) => warn!(module = %m, error = %e, "skipped a module whose BTF didn't parse"),
                    }
                }
            }
            Err(e) => k.nft_off = Some(e),
        }
    }
    info!(reasons = k.reasons.len(), evals = k.evals.len(), nft_off = ?k.nft_off, "read the kernel's BTF");
    Ok(k)
}

// ---- Events ---------------------------------------------------------------------------------

/// What every event carries.
#[derive(Clone, Debug)]
pub struct Common {
    /// Per trace, counting from 1.
    pub n: u64,
    pub at: SystemTime,
    pub skb: u64,
    /// 0 out, 1 in.
    pub dir: u8,
    pub cpu: u32,
    pub pid: u32,
    pub tid: u32,
    pub len: u32,
    pub ifindex: u32,
    /// From the network header, as far as the program copied.
    pub pkt: Pkt,
}

#[derive(Clone, Debug)]
pub struct ExprEv {
    pub handle: Option<u64>,
    pub chain: String,
    pub expr: String,
    /// The verdict an immediate writes.
    pub code: Option<i32>,
    pub target: String,
}

#[derive(Clone, Debug)]
pub struct ChainEv {
    pub c: Common,
    pub seq: u64,
    pub verdict: u32,
    pub hook: u8,
    pub pf: u8,
    pub policy: u8,
    pub depth: u8,
    pub in_if: u32,
    pub out_if: u32,
    pub table: String,
    pub chain: String,
    pub exprs: Vec<ExprEv>,
}

#[derive(Clone, Debug)]
pub struct DropEv {
    pub c: Common,
    pub reason: u32,
    pub reason_name: String,
    pub location: String,
    pub stack: Vec<String>,
}

#[derive(Clone, Debug)]
pub enum KEvent {
    Chain(ChainEv),
    Drop(DropEv),
}

impl KEvent {
    pub fn common(&self) -> &Common {
        match self {
            KEvent::Chain(e) => &e.c,
            KEvent::Drop(e) => &e.c,
        }
    }
}

pub fn family_name(pf: u8) -> &'static str {
    match pf {
        1 => "inet",
        2 => "ip",
        3 => "arp",
        5 => "netdev",
        7 => "bridge",
        10 => "ip6",
        _ => "?",
    }
}

/// enum nf_inet_hooks, or the netdev and arp families' own.
pub fn hook_name(pf: u8, hook: u8) -> String {
    let n = match (pf, hook) {
        (5, 0) => "ingress",
        (5, 1) => "egress",
        (3, 0) => "input",
        (3, 1) => "output",
        (3, 2) => "forward",
        (_, 0) => "prerouting",
        (_, 1) => "input",
        (_, 2) => "forward",
        (_, 3) => "output",
        (_, 4) => "postrouting",
        (_, 5) => "ingress",
        _ => return format!("hook {hook}"),
    };
    n.to_string()
}

/// A netfilter verdict (NF_*), with NF_QUEUE's queue number and NF_DROP's errno.
pub fn verdict_name(v: u32) -> String {
    let high = v >> 16;
    match v & 0xff {
        0 if high != 0 => format!("drop (errno {high})"),
        0 => "drop".into(),
        1 => "accept".into(),
        2 => "stolen".into(),
        3 => format!("queue {high}"),
        4 => "repeat".into(),
        x => format!("verdict {x}"),
    }
}

/// An immediate's verdict code: netfilter's, or nf_tables' own (NFT_*).
pub fn code_name(code: i32, target: &str) -> String {
    match code {
        -1 => "continue".into(),
        -2 => "break".into(),
        -3 => format!("jump {target}"),
        -4 => format!("goto {target}"),
        -5 => "return".into(),
        c => verdict_name(c as u32),
    }
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

impl ExprEv {
    pub fn line(&self) -> String {
        let rule = match self.handle {
            Some(h) => format!("rule {h}"),
            None => "rule ?".into(),
        };
        let v = self.code.map(|c| format!(" {}", code_name(c, &self.target))).unwrap_or_default();
        format!("{rule} in {}: {}{v}", if self.chain.is_empty() { "?" } else { &self.chain }, self.expr)
    }
}

impl ChainEv {
    /// `nft list` names: the family, the table and the chain.
    pub fn path(&self) -> String {
        format!("{} {} {}", family_name(self.pf), self.table, self.chain)
    }

    pub fn policy_name(&self) -> String {
        match self.policy {
            0 => "drop".into(),
            1 => "accept".into(),
            _ => "?".into(),
        }
    }
}

impl KEvent {
    /// One line: when, which way, what happened, the packet.
    pub fn line(&self) -> String {
        let c = self.common();
        let t = chrono::DateTime::<chrono::Local>::from(c.at).format("%H:%M:%S%.6f");
        let dir = if c.dir == 0 { "out" } else { "in " };
        let pkt = crate::screens::pkt_summary(&c.pkt);
        match self {
            KEvent::Chain(e) => format!("{t} {dir} {} {} → {}  {pkt}", hook_name(e.pf, e.hook), e.path(), verdict_name(e.verdict)),
            KEvent::Drop(e) => format!("{t} {dir} dropped {} at {}  {pkt}", e.reason_name, e.location),
        }
    }
}

impl KEvent {
    /// The line, then the expressions reached (a chain run) or the stack (a drop).
    pub fn text_lines(&self) -> Vec<String> {
        let mut v = vec![self.line()];
        match self {
            KEvent::Chain(e) => {
                v.extend(e.exprs.iter().map(|x| format!("    {}", x.line())));
                v.push(format!("    base chain policy {}", e.policy_name()));
            }
            KEvent::Drop(e) => v.extend(e.stack.iter().map(|f| format!("    {f}"))),
        }
        v
    }
}

// ---- Traces ---------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Trace {
    pub id: u8,
    pub flow: Option<FlowId>,
    pub label: String,
    pub trace_id: String,
    pub started: SystemTime,
    pub stopped: Option<SystemTime>,
    pub slots: Vec<nc::Slot>,
    /// Oldest first.
    pub events: VecDeque<KEvent>,
    /// Events numbered so far (the newest one's `n`).
    pub total: u64,
    pub drops: u64,
    pub chains: u64,
}

impl Trace {
    pub fn running(&self) -> bool {
        self.stopped.is_none()
    }

    pub fn row(&self) -> String {
        let state = if self.running() { "tracing" } else { "stopped" };
        format!("{} {}  {} chain runs, {} drops  {state}", self.id, self.label, self.chains, self.drops)
    }
}

/// A raw event off the ring buffer. Drops are the largest; a batch of them is short-lived.
#[derive(Clone, Copy)]
#[allow(clippy::large_enum_variant)]
enum Raw {
    Drop(nc::Drop),
    Expr(nc::Expr),
    Chain(nc::Chain),
}

fn read_raw<T: Copy>(b: &[u8]) -> Option<T> {
    (b.len() >= size_of::<T>()).then(|| unsafe { std::ptr::read_unaligned(b.as_ptr() as *const T) })
}

impl Raw {
    fn parse(b: &[u8]) -> Option<Raw> {
        match *b.first()? {
            nc::EV_DROP => read_raw(b).map(Raw::Drop),
            nc::EV_EXPR => read_raw(b).map(Raw::Expr),
            nc::EV_CHAIN => read_raw(b).map(Raw::Chain),
            _ => None,
        }
    }

    fn head(&self) -> &nc::Head {
        match self {
            Raw::Drop(e) => &e.head,
            Raw::Expr(e) => &e.head,
            Raw::Chain(e) => &e.head,
        }
    }
}

struct Loaded {
    _bpf: Ebpf,
    filter: Array<MapData, nc::Slot>,
    stop: Arc<AtomicBool>,
    reader: Option<thread::JoinHandle<()>>,
    attached: Vec<String>,
    failed: Vec<(String, String)>,
}

#[derive(Default)]
struct Inner {
    /// Newest first.
    traces: Vec<Trace>,
    next: u8,
    loaded: Option<Loaded>,
    btf: Option<Arc<Kbtf>>,
    /// The trace that owns each filter slot.
    owners: [Option<u8>; nc::SLOTS as usize],
    /// Expressions waiting for their chain run's return, by its seq.
    pending: HashMap<u64, Vec<ExprEv>>,
    /// Nanoseconds to add to CLOCK_MONOTONIC for the wall clock.
    wall_offset: i128,
    /// Events whose slot no running trace owned (they raced a stop) or that didn't parse.
    orphans: u64,
    last_error: Option<String>,
    attached: Vec<String>,
    failed: Vec<(String, String)>,
}

fn monotonic_ns() -> i128 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as i128 * 1_000_000_000 + ts.tv_nsec as i128
}

fn wall(offset: i128, ts: u64) -> SystemTime {
    let ns = ts as i128 + offset;
    if ns <= 0 { UNIX_EPOCH } else { UNIX_EPOCH + Duration::from_nanos(ns as u64) }
}

impl Inner {
    fn common(&self, h: &nc::Head, p: Option<&nc::Pkt>) -> Common {
        let (len, ifindex, bytes) = match p {
            Some(p) => (p.len, p.ifindex, p.bytes[..(p.captured as usize).min(nc::PKT_BYTES)].to_vec()),
            None => (0, 0, vec![]),
        };
        let at = wall(self.wall_offset, h.ts);
        let peer = IpAddr::from([0u8; 4]);
        let mut pkt = Pkt::new(peer, "", bytes, Form::Ip);
        pkt.at = at;
        Common { n: 0, at, skb: h.skb, dir: h.dir, cpu: h.cpu, pid: (h.pid_tgid >> 32) as u32, tid: h.pid_tgid as u32, len, ifindex, pkt }
    }

    fn apply(&mut self, raw: Raw) {
        let h = *raw.head();
        let Some(owner) = self.owners.get(h.slot as usize).copied().flatten() else {
            self.orphans += 1;
            return;
        };
        let ev = match raw {
            Raw::Expr(e) => {
                let x = ExprEv {
                    handle: (e.flags & nc::EXPR_FOUND != 0).then_some(e.handle),
                    chain: cstr(&e.chain),
                    expr: cstr(&e.expr),
                    code: (e.flags & nc::EXPR_VERDICT != 0).then_some(e.code),
                    target: cstr(&e.target),
                };
                if self.pending.len() > 4096 {
                    // Returns that never came (a missed kretprobe): don't grow without bound.
                    self.pending.clear();
                }
                self.pending.entry(e.seq).or_default().push(x);
                return;
            }
            Raw::Chain(e) => KEvent::Chain(ChainEv {
                c: self.common(&e.head, Some(&e.pkt)),
                seq: e.seq,
                verdict: e.verdict,
                hook: e.hook,
                pf: e.pf,
                policy: e.policy,
                depth: e.depth,
                in_if: e.in_ifindex,
                out_if: e.out_ifindex,
                table: cstr(&e.table),
                chain: cstr(&e.chain),
                exprs: self.pending.remove(&e.seq).unwrap_or_default(),
            }),
            Raw::Drop(e) => {
                let reason_name = self.btf.as_ref().and_then(|b| b.reasons.get(&e.reason).cloned()).unwrap_or_else(|| format!("reason {}", e.reason));
                KEvent::Drop(DropEv {
                    c: self.common(&e.head, Some(&e.pkt)),
                    reason: e.reason,
                    reason_name,
                    location: cstr(&e.location),
                    stack: e.stack.iter().map(|f| cstr(f)).filter(|s| !s.is_empty()).collect(),
                })
            }
        };
        let Some(t) = self.traces.iter_mut().find(|t| t.id == owner) else { return };
        t.total += 1;
        let mut ev = ev;
        match &mut ev {
            KEvent::Chain(e) => {
                e.c.n = t.total;
                t.chains += 1;
            }
            KEvent::Drop(e) => {
                e.c.n = t.total;
                t.drops += 1;
            }
        }
        t.events.push_back(ev);
        while t.events.len() > KEEP {
            t.events.pop_front();
        }
    }

    fn write_slots(&mut self) -> Result<(), String> {
        // Slot i holds the k-th tuple of its owner, k counting that owner's earlier slots.
        let mut want = [nc::Slot::default(); nc::SLOTS as usize];
        for (i, o) in self.owners.iter().enumerate() {
            if let Some(id) = o
                && let Some(t) = self.traces.iter().find(|t| t.id == *id)
            {
                let k = self.owners[..i].iter().filter(|x| **x == Some(*id)).count();
                if let Some(s) = t.slots.get(k) {
                    want[i] = *s;
                    want[i].trace = *id;
                    want[i].used = 1;
                }
            }
        }
        let Some(l) = self.loaded.as_mut() else { return Ok(()) };
        for (i, s) in want.iter().enumerate() {
            l.filter.set(i as u32, s, 0).map_err(|e| format!("FILTER[{i}]: {e}"))?;
        }
        debug!(slots = ?want.iter().filter(|s| s.used == 1).count(), "wrote the filter slots");
        Ok(())
    }
}

fn reader(mut ring: RingBuf<MapData>, inner: Arc<Mutex<Inner>>, stop: Arc<AtomicBool>, trace_id: String) {
    let span = info_span!("kernel_reader", trace_id = %trace_id, peer = "bpf");
    let _e = span.enter();
    let fd = ring.as_fd().as_raw_fd();
    let mut batch = vec![];
    let mut bad = 0u64;
    while !stop.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        unsafe { libc::poll(&mut pfd, 1, 200) };
        while let Some(item) = ring.next() {
            match Raw::parse(&item) {
                Some(r) => batch.push(r),
                None => bad += 1,
            }
        }
        if batch.is_empty() {
            continue;
        }
        let n = batch.len();
        if let Ok(mut g) = inner.lock() {
            for r in batch.drain(..) {
                g.apply(r);
            }
            g.orphans += bad;
        }
        bad = 0;
        debug!(events = n, "read events from the ring buffer");
    }
    info!("stopped reading the ring buffer, since no trace is running");
}

fn attach_error<E: std::fmt::Display + std::fmt::Debug>(what: &str, e: E) -> String {
    // aya keeps the errno in the error's sources; the Debug form carries them.
    with_hint(what, format!("{e}: {e:?}"))
}

fn with_hint(what: &str, s: String) -> String {
    let hint = if s.contains("Operation not permitted") || s.contains("EPERM") || s.contains("Permission denied") {
        " (loading and attaching need cap_bpf and cap_perfmon, which the NixOS wrapper grants)"
    } else {
        ""
    };
    format!("{what}: {s}{hint}")
}

/// Loads the programs, attaches them and starts the reader.
#[instrument(level = "info", skip(btf, inner), fields(peer = "bpf"), err)]
fn load(btf: &Kbtf, inner: Arc<Mutex<Inner>>, trace_id: String) -> Result<Loaded, String> {
    let mut bpf = EbpfLoader::new().override_global("OFFSETS", &btf.offsets, true).load(OBJ).map_err(|e| attach_error("loading the eBPF object", e))?;
    let mut attached = vec![];
    let mut failed = vec![];
    {
        let p: &mut RawTracePoint = bpf.program_mut("kfree_skb").ok_or("no kfree_skb program")?.try_into().map_err(|e| format!("kfree_skb: {e}"))?;
        p.load().map_err(|e| with_hint("kfree_skb", verifier(e)))?;
        p.attach("kfree_skb").map_err(|e| attach_error("raw tracepoint kfree_skb", e))?;
        attached.push("raw_tp skb:kfree_skb".to_string());
    }
    if btf.offsets.nft_ok == 1 {
        for (prog, ret) in [("nft_enter", false), ("nft_exit", true)] {
            let p: &mut KProbe = bpf.program_mut(prog).ok_or("missing nft program")?.try_into().map_err(|e| format!("{prog}: {e}"))?;
            p.load().map_err(|e| with_hint(prog, verifier(e)))?;
            p.attach("nft_do_chain", 0).map_err(|e| attach_error(&format!("{} nft_do_chain", if ret { "kretprobe" } else { "kprobe" }), e))?;
            attached.push(format!("{} nf_tables:nft_do_chain", if ret { "kretprobe" } else { "kprobe" }));
        }
        let p: &mut KProbe = bpf.program_mut("nft_expr").ok_or("no nft_expr program")?.try_into().map_err(|e| format!("nft_expr: {e}"))?;
        p.load().map_err(|e| with_hint("nft_expr", verifier(e)))?;
        for (m, f) in &btf.evals {
            match p.attach(f.as_str(), 0) {
                Ok(_) => attached.push(format!("kprobe {m}:{f}")),
                Err(e) => {
                    debug!(module = %m, function = %f, error = %e, "skipped an eval function the kernel wouldn't probe");
                    failed.push((format!("{m}:{f}"), e.to_string()));
                }
            }
        }
    }
    let filter: Array<MapData, nc::Slot> = Array::try_from(bpf.take_map("FILTER").ok_or("no FILTER map")?).map_err(|e| format!("FILTER: {e}"))?;
    let ring = RingBuf::try_from(bpf.take_map("EVENTS").ok_or("no EVENTS map")?).map_err(|e| format!("EVENTS: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let reader = {
        let stop = stop.clone();
        thread::Builder::new().name("kernel-reader".into()).spawn(move || reader(ring, inner, stop, trace_id)).map_err(|e| format!("reader thread: {e}"))?
    };
    info!(attached = attached.len(), failed = failed.len(), "loaded the eBPF programs and attached them");
    Ok(Loaded { _bpf: bpf, filter, stop, reader: Some(reader), attached, failed })
}

/// A verifier rejection carries the whole log: keep it in the log file, show its tail.
fn verifier(e: aya::programs::ProgramError) -> String {
    let s = format!("{e:#}");
    warn!(error = %s, "the kernel refused a program");
    let tail: Vec<&str> = s.lines().rev().take(3).collect();
    tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
}

#[derive(Clone, Default)]
pub struct Kernel(Arc<Mutex<Inner>>);

impl Kernel {
    /// Starts tracing packets that match `slots`, loading the programs if none are running.
    #[instrument(level = "info", skip(self, slots), fields(trace_id = %trace_id, slots = slots.len()), err)]
    pub fn start(&self, label: String, flow: Option<FlowId>, slots: Vec<nc::Slot>, trace_id: String) -> Result<u8, String> {
        if slots.is_empty() {
            return Err("nothing to match: the flow has no tuple".into());
        }
        let (btf, loaded) = {
            let g = self.0.lock().map_err(|_| "kernel state lock poisoned")?;
            (g.btf.clone(), g.loaded.is_some())
        };
        let btf = match btf {
            Some(b) => b,
            None => {
                let b = Arc::new(read_btf()?);
                self.0.lock().map_err(|_| "kernel state lock poisoned")?.btf = Some(b.clone());
                b
            }
        };
        let fresh = if loaded {
            None
        } else {
            let offset = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as i128).unwrap_or(0) - monotonic_ns();
            self.0.lock().map_err(|_| "kernel state lock poisoned")?.wall_offset = offset;
            match load(&btf, self.0.clone(), trace_id.clone()) {
                Ok(l) => Some(l),
                Err(e) => {
                    if let Ok(mut g) = self.0.lock() {
                        g.last_error = Some(e.clone());
                    }
                    return Err(e);
                }
            }
        };
        let mut g = self.0.lock().map_err(|_| "kernel state lock poisoned")?;
        if let Some(l) = fresh {
            g.attached = l.attached.clone();
            g.failed = l.failed.clone();
            g.loaded = Some(l);
        }
        let free: Vec<usize> = g.owners.iter().enumerate().filter(|(_, o)| o.is_none()).map(|(i, _)| i).collect();
        if free.len() < slots.len() {
            return Err(format!("{} filter slots free, the flow needs {}: stop a trace first", free.len(), slots.len()));
        }
        g.next = g.next.wrapping_add(1).max(1);
        let id = g.next;
        for i in free.iter().take(slots.len()) {
            g.owners[*i] = Some(id);
        }
        g.traces.insert(
            0,
            Trace { id, flow, label, trace_id, started: SystemTime::now(), stopped: None, slots, events: VecDeque::new(), total: 0, drops: 0, chains: 0 },
        );
        while g.traces.len() > TRACES {
            if let Some(pos) = g.traces.iter().rposition(|t| !t.running()) {
                g.traces.remove(pos);
            } else {
                break;
            }
        }
        g.last_error = None;
        g.write_slots()?;
        info!(id, "trace started");
        Ok(id)
    }

    /// Stops a trace; with none left running, detaches the programs.
    #[instrument(level = "info", skip(self))]
    pub fn stop(&self, id: u8) {
        let unload = {
            let Ok(mut g) = self.0.lock() else { return };
            if let Some(t) = g.traces.iter_mut().find(|t| t.id == id && t.running()) {
                t.stopped = Some(SystemTime::now());
            }
            for o in g.owners.iter_mut() {
                if *o == Some(id) {
                    *o = None;
                }
            }
            if let Err(e) = g.write_slots() {
                warn!(error = %e, "couldn't clear the trace's filter slots");
            }
            if g.traces.iter().any(|t| t.running()) { None } else { g.loaded.take() }
        };
        // Outside the lock: the reader takes it to deliver events.
        if let Some(mut l) = unload {
            l.stop.store(true, Ordering::Relaxed);
            if let Some(h) = l.reader.take() {
                let _ = h.join();
            }
            info!("detached the eBPF programs, since no trace is running");
        }
    }

    pub fn stop_all(&self) {
        let ids: Vec<u8> = self.with_all(|t| t.iter().filter(|t| t.running()).map(|t| t.id).collect());
        for id in ids {
            self.stop(id);
        }
    }

    /// Every trace, newest first, borrowed under the lock.
    pub fn with_all<T>(&self, f: impl FnOnce(&[Trace]) -> T) -> T {
        match self.0.lock() {
            Ok(g) => f(&g.traces),
            Err(_) => f(&[]),
        }
    }

    pub fn running(&self) -> usize {
        self.with_all(|t| t.iter().filter(|t| t.running()).count())
    }

    /// The running trace of a flow.
    pub fn running_for(&self, flow: FlowId) -> Option<u8> {
        self.with_all(|t| t.iter().find(|t| t.running() && t.flow == Some(flow)).map(|t| t.id))
    }

    /// Loader facts: what's attached, what wasn't, the BTF it used.
    pub fn facts(&self) -> Vec<(String, String)> {
        let Ok(g) = self.0.lock() else { return vec![] };
        let mut v = vec![("programs".to_string(), if g.loaded.is_some() { format!("{} attached", g.attached.len()) } else { "not loaded".into() })];
        if let Some(b) = &g.btf {
            v.push(("BTF".into(), format!("/sys/kernel/btf: {} drop reasons, {} nf_tables eval functions", b.reasons.len(), b.evals.len())));
            if let Some(why) = &b.nft_off {
                v.push(("nf_tables".into(), why.clone()));
            }
        }
        if !g.failed.is_empty() {
            v.push(("not attached".into(), format!("{} ({})", g.failed.len(), g.failed.iter().map(|(f, _)| f.as_str()).collect::<Vec<_>>().join(", "))));
        }
        v.push(("unclaimed events".into(), g.orphans.to_string()));
        if let Some(e) = &g.last_error {
            v.push(("error".into(), e.clone()));
        }
        v
    }
}

// ---- Slots ----------------------------------------------------------------------------------

fn v6(a: IpAddr) -> [u8; 16] {
    match a.to_canonical() {
        IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
        IpAddr::V6(v) => v.octets(),
    }
}

/// One slot: `src → dst` is the direction `dir`. None for an unspecified address.
pub fn slot(proto: u8, src: Option<IpAddr>, sport: Option<u16>, dst: Option<IpAddr>, dport: Option<u16>, dir: u8) -> nc::Slot {
    let a = |x: Option<IpAddr>| x.filter(|a| !a.is_unspecified()).map(v6).unwrap_or([0; 16]);
    nc::Slot { used: 1, proto, trace: 0, dir, sport: sport.unwrap_or(0), dport: dport.unwrap_or(0), src: a(src), dst: a(dst) }
}

/// The slots for a flow: its socket's tuple and, behind NAT, its conntrack entry's, each once
/// (a slot matches both directions). A listener matches anything to or from its port.
pub fn flow_slots(f: &Flow, ct: Option<&conntrack::Table>, local: &[IpAddr]) -> Vec<nc::Slot> {
    let mut v: Vec<nc::Slot> = vec![];
    let same = |a: &nc::Slot, b: &nc::Slot| {
        a.proto == b.proto && ((a.src, a.sport, a.dst, a.dport) == (b.src, b.sport, b.dst, b.dport) || (a.src, a.sport, a.dst, a.dport) == (b.dst, b.dport, b.src, b.sport))
    };
    let mut push = |s: nc::Slot| {
        if !v.iter().any(|x| same(x, &s)) {
            v.push(s);
        }
    };
    if let Some(s) = &f.sock
        && s.remote.is_none()
    {
        push(slot(s.proto.number(), Some(s.local.ip()), Some(s.local.port()), None, None, 0));
        return v;
    }
    for t in f.tuples(ct) {
        let out = local.contains(&t.src.to_canonical());
        push(slot(t.proto, Some(t.src), t.sport, Some(t.dst), t.dport, if out { 0 } else { 1 }));
    }
    v
}

#[cfg(test)]
impl Kernel {
    /// A trace with one accepted chain run, one that dropped and the drop, as if read from
    /// the ring buffer, for UI tests.
    pub fn insert_sample(&self, flow: Option<FlowId>) {
        let mut g = self.0.lock().expect("unpoisoned");
        g.next += 1;
        let id = g.next;
        g.owners[0] = Some(id);
        if g.btf.is_none() {
            g.btf = Some(Arc::new(Kbtf { reasons: HashMap::from([(12, "NETFILTER_DROP".to_string())]), ..Default::default() }));
        }
        g.traces.insert(0, Trace { id, flow, label: "sample".into(), trace_id: "t".into(), started: SystemTime::now(), stopped: None, slots: vec![], events: VecDeque::new(), total: 0, drops: 0, chains: 0 });
        for r in tests::sample_raws() {
            g.apply(r);
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// accept at INPUT through nixos-fw-accept, then a drop in nixos-fw-refuse.
    pub(super) fn sample_raws() -> Vec<Raw> {
        let expr = |seq: u64, handle: u64, chain: &[u8], name: &[u8], code: Option<i32>, target: &[u8]| {
            let mut e: nc::Expr = unsafe { std::mem::zeroed() };
            e.head.kind = nc::EV_EXPR;
            e.head.skb = 0x1000 + seq;
            e.seq = seq;
            e.handle = handle;
            e.flags = nc::EXPR_FOUND | if code.is_some() { nc::EXPR_VERDICT } else { 0 };
            e.code = code.unwrap_or(0);
            e.chain[..chain.len()].copy_from_slice(chain);
            e.expr[..name.len()].copy_from_slice(name);
            e.target[..target.len()].copy_from_slice(target);
            Raw::Expr(e)
        };
        let mut a = chain_raw(0, 1, 1);
        a.head.skb = 0x1001;
        let mut b = chain_raw(0, 2, 2);
        b.head.skb = 0x1002;
        let mut d: nc::Drop = unsafe { std::mem::zeroed() };
        d.head.kind = nc::EV_DROP;
        d.head.skb = 0x1002;
        d.reason = 12;
        d.location[..20].copy_from_slice(b"nft_do_chain+0x477/0");
        d.stack[0][..12].copy_from_slice(b"nf_hook_slow");
        vec![
            expr(1, 15, b"INPUT", b"immediate", Some(-3), b"nixos-fw"),
            expr(1, 2, b"nixos-fw-accept", b"immediate", Some(1), b""),
            Raw::Chain(a),
            expr(2, 4, b"nixos-fw-refuse", b"immediate", Some(0), b""),
            Raw::Drop(d),
            Raw::Chain(b),
        ]
    }

    fn chain_raw(slot: u8, seq: u64, verdict: u32) -> nc::Chain {
        let mut c: nc::Chain = unsafe { std::mem::zeroed() };
        c.head.kind = nc::EV_CHAIN;
        c.head.slot = slot;
        c.head.ts = 5;
        c.seq = seq;
        c.verdict = verdict;
        c.hook = 1;
        c.pf = 2;
        c.policy = 0;
        c.table[..6].copy_from_slice(b"filter");
        c.chain[..5].copy_from_slice(b"INPUT");
        c.pkt.captured = 20;
        c.pkt.bytes[0] = 0x45;
        c
    }

    fn bytes<T>(v: &T) -> Vec<u8> {
        unsafe { std::slice::from_raw_parts(v as *const T as *const u8, size_of::<T>()) }.to_vec()
    }

    #[test]
    fn events_join_their_chain_run_and_their_trace() {
        let mut g = Inner { owners: [Some(3), None, None, None, None, None, None, None], ..Default::default() };
        g.traces.push(Trace {
            id: 3,
            flow: None,
            label: "x".into(),
            trace_id: "t".into(),
            started: SystemTime::now(),
            stopped: None,
            slots: vec![],
            events: VecDeque::new(),
            total: 0,
            drops: 0,
            chains: 0,
        });
        let mut e: nc::Expr = unsafe { std::mem::zeroed() };
        e.head.kind = nc::EV_EXPR;
        e.seq = 9;
        e.handle = 12;
        e.flags = nc::EXPR_FOUND | nc::EXPR_VERDICT;
        e.code = -3;
        e.chain[..8].copy_from_slice(b"nixos-fw");
        e.expr[..9].copy_from_slice(b"immediate");
        e.target[..15].copy_from_slice(b"nixos-fw-accept");
        g.apply(Raw::parse(&bytes(&e)).expect("expr parses"));
        g.apply(Raw::parse(&bytes(&chain_raw(0, 9, 1))).expect("chain parses"));
        // A slot nobody owns: counted, not kept.
        g.apply(Raw::parse(&bytes(&chain_raw(1, 10, 0))).expect("chain parses"));
        let t = &g.traces[0];
        assert_eq!((t.chains, t.drops, t.events.len(), g.orphans), (1, 0, 1, 1));
        let KEvent::Chain(c) = &t.events[0] else { panic!("a chain run") };
        assert_eq!(c.path(), "ip filter INPUT");
        assert_eq!(hook_name(c.pf, c.hook), "input");
        assert_eq!(verdict_name(c.verdict), "accept");
        assert_eq!(c.exprs.len(), 1);
        assert_eq!(c.exprs[0].line(), "rule 12 in nixos-fw: immediate jump nixos-fw-accept");
        assert!(g.pending.is_empty());
        // Too short for its kind: rejected.
        assert!(Raw::parse(&bytes(&e)[..20]).is_none());
    }

    #[test]
    fn verdicts_and_codes_have_names() {
        assert_eq!(verdict_name(0), "drop");
        assert_eq!(verdict_name(1 << 16), "drop (errno 1)");
        assert_eq!(verdict_name((4 << 16) | 3), "queue 4");
        assert_eq!(code_name(-5, ""), "return");
        assert_eq!(code_name(-4, "x"), "goto x");
        assert_eq!(code_name(1, ""), "accept");
        assert_eq!(hook_name(5, 0), "ingress");
        assert_eq!(hook_name(10, 4), "postrouting");
    }

    #[test]
    fn slots_cover_each_tuple_once() {
        let a = slot(6, Some("10.0.0.2".parse().unwrap()), Some(5000), Some("1.1.1.1".parse().unwrap()), Some(443), 0);
        assert_eq!(&a.src[..12], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]);
        assert_eq!(&a.src[12..], &[10, 0, 0, 2]);
        let any = slot(17, Some("0.0.0.0".parse().unwrap()), Some(53), None, None, 0);
        assert_eq!((any.src, any.dst, any.sport, any.dport), ([0; 16], [0; 16], 53, 0));
    }

    #[test]
    fn the_running_kernels_btf_gives_offsets() {
        // Reads /sys/kernel/btf, which every user may; skipped on kernels without BTF.
        let Ok(k) = read_btf() else { return };
        assert_eq!(k.offsets.skb_ok, 1);
        assert!(k.reasons.values().any(|r| r == "NETFILTER_DROP"));
        if k.nft_off.is_none() {
            assert_eq!(k.offsets.nft_ok, 1);
            assert_eq!((k.offsets.dp_last_bit, k.offsets.dp_dlen_bits), (0, 12));
            assert!(k.evals.iter().any(|(_, f)| f == "nft_immediate_eval"));
        }
    }
}
