//! netpath's kernel side: what happens to one flow's packets inside the stack.
//!
//! - `kfree_skb` (raw tracepoint skb:kfree_skb): a matching packet was dropped, with the
//!   kernel's drop reason, the dropping function and the stack, formatted in the kernel with
//!   `%pS` (so no /proc/kallsyms, which kptr_restrict hides).
//! - `nft_enter` / `nft_exit` (kprobe and kretprobe on nft_do_chain): one base chain's run for
//!   a matching packet and the verdict it returned.
//! - `nft_expr` (one kprobe on every nf_tables expression eval function netpath finds in BTF):
//!   each expression the packet reached during that run, with its rule's handle.
//!
//! A packet matches when its tuple fits one of the FILTER slots, in either direction. Kernel
//! struct offsets come from OFFSETS, which netpath fills from BTF before loading.
#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext,
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_smp_processor_id, bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_probe_read_kernel_buf, bpf_probe_read_kernel_str_bytes,
        generated::{bpf_get_stack, bpf_snprintf},
    },
    macros::{kprobe, kretprobe, map, raw_tracepoint},
    maps::{Array, LruHashMap, PerCpuArray, RingBuf},
    programs::{ProbeContext, RawTracePointContext, RetProbeContext},
};
use netpath_common::{
    Chain, Drop, EV_CHAIN, EV_DROP, EV_EXPR, EXPR_FOUND, EXPR_VERDICT, Expr, FRAME_TEXT, FRAMES, Head, NAME, Offsets, PKT_BYTES, Pkt, SLOTS, Slot,
};

#[unsafe(no_mangle)]
static OFFSETS: Offsets = unsafe { core::mem::zeroed() };

#[map]
static FILTER: Array<Slot> = Array::with_max_entries(SLOTS, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);

/// Nested nft_do_chain runs per task, so a kretprobe finds its own call's frame. A chain run
/// can nest in another on one task (a softirq on irq exit, or a REJECT's reply going out), and
/// always returns before the one it interrupted, so a stack per task is enough.
#[map]
static TASKS: LruHashMap<u64, Frames> = LruHashMap::with_max_entries(2048, 0);

#[map]
static ZERO: PerCpuArray<Frames> = PerCpuArray::with_max_entries(1, 0);

#[map]
static SEQ: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

static FMT_SYM: [u8; 4] = *b"%pS\0";

const DEPTH: u32 = 4;
const CANDS: usize = 4;
/// Rules walked per chain to find the one holding an expression.
const MAX_RULES: u32 = 512;
const NFT_JUMP: i32 = -3;
const NFT_GOTO: i32 = -4;

#[repr(C)]
#[derive(Clone, Copy)]
struct Frame {
    skb: u64,
    chain: u64,
    state: u64,
    seq: u64,
    traced: u8,
    slot: u8,
    dir: u8,
    ncand: u8,
    _pad: u32,
    /// Chains this run jumped to, where its later expressions may live.
    cands: [u64; CANDS],
    pkt: Pkt,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Frames {
    depth: u32,
    _pad: u32,
    f: [Frame; DEPTH as usize],
}

macro_rules! off {
    ($f:ident) => {
        unsafe { core::ptr::read_volatile(&OFFSETS.$f) } as u64
    };
}

#[inline(always)]
fn read<T>(addr: u64) -> Option<T> {
    unsafe { bpf_probe_read_kernel(addr as *const T).ok() }
}

#[inline(always)]
fn read_or<T: Copy>(addr: u64, d: T) -> T {
    read(addr).unwrap_or(d)
}

#[inline(always)]
fn read_name(ptr_at: u64, out: &mut [u8; NAME]) {
    let p: u64 = read_or(ptr_at, 0);
    if p != 0 {
        let _ = unsafe { bpf_probe_read_kernel_str_bytes(p as *const u8, out) };
    }
}

/// A task's key: its pid_tgid, or the CPU for the idle tasks (pid 0 on every CPU).
#[inline(always)]
fn task_key() -> u64 {
    let id = bpf_get_current_pid_tgid();
    if id as u32 == 0 { (1u64 << 63) | unsafe { bpf_get_smp_processor_id() } as u64 } else { id }
}

#[inline(always)]
fn next_seq() -> u64 {
    let cpu = unsafe { bpf_get_smp_processor_id() } as u64;
    match SEQ.get_ptr_mut(0) {
        Some(p) => unsafe {
            *p += 1;
            (cpu << 48) | (*p & 0xffff_ffff_ffff)
        },
        None => cpu << 48,
    }
}

struct Tuple {
    proto: u8,
    src: [u64; 2],
    dst: [u64; 2],
    sport: u16,
    dport: u16,
}

/// The network header's address and the tuple in it, or None when it isn't set or isn't IP.
#[inline(always)]
fn parse(skb: u64) -> Option<(u64, Tuple)> {
    let head: u64 = read(skb + off!(skb_head))?;
    let nh: u16 = read(skb + off!(skb_network_header))?;
    if nh == 0xffff || head == 0 {
        return None;
    }
    let l3 = head + nh as u64;
    let b0: u8 = read(l3)?;
    let mut t = Tuple { proto: 0, src: [0; 2], dst: [0; 2], sport: 0, dport: 0 };
    let l4;
    let mut ports = true;
    match b0 >> 4 {
        4 => {
            let h: [u8; 20] = read(l3)?;
            t.proto = h[9];
            // ::ffff:a.b.c.d, as two native-endian words like the slots hold.
            let mapped = |a: [u8; 4]| u64::from_ne_bytes([0, 0, 0xff, 0xff, a[0], a[1], a[2], a[3]]);
            t.src = [0, mapped([h[12], h[13], h[14], h[15]])];
            t.dst = [0, mapped([h[16], h[17], h[18], h[19]])];
            l4 = l3 + ((h[0] & 0xf) as u64) * 4;
            if u16::from_be_bytes([h[6], h[7]]) & 0x1fff != 0 {
                ports = false;
            }
        }
        6 => {
            let h: [u8; 40] = read(l3)?;
            t.proto = h[6];
            let w = |i: usize| u64::from_ne_bytes([h[i], h[i + 1], h[i + 2], h[i + 3], h[i + 4], h[i + 5], h[i + 6], h[i + 7]]);
            t.src = [w(8), w(16)];
            t.dst = [w(24), w(32)];
            l4 = l3 + 40;
        }
        _ => return None,
    }
    if ports && matches!(t.proto, 6 | 17 | 132 | 136) {
        let p: [u8; 4] = read(l4)?;
        t.sport = u16::from_be_bytes([p[0], p[1]]);
        t.dport = u16::from_be_bytes([p[2], p[3]]);
    }
    Some((l3, t))
}

#[inline(always)]
fn words(a: &[u8; 16]) -> [u64; 2] {
    [
        u64::from_ne_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]]),
        u64::from_ne_bytes([a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]]),
    ]
}

#[inline(always)]
fn fits(want: [u64; 2], got: [u64; 2], wport: u16, gport: u16) -> bool {
    ((want[0] == 0 && want[1] == 0) || (want[0] == got[0] && want[1] == got[1])) && (wport == 0 || wport == gport)
}

/// The slot the tuple matches and the packet's direction.
#[inline(always)]
fn matched(t: &Tuple) -> Option<(u8, u8)> {
    for i in 0..SLOTS {
        let Some(s) = FILTER.get(i) else { continue };
        if s.used == 0 || (s.proto != 0 && s.proto != t.proto) {
            continue;
        }
        let (src, dst) = (words(&s.src), words(&s.dst));
        if fits(src, t.src, s.sport, t.sport) && fits(dst, t.dst, s.dport, t.dport) {
            return Some((i as u8, s.dir));
        }
        if fits(src, t.dst, s.sport, t.dport) && fits(dst, t.src, s.dport, t.sport) {
            return Some((i as u8, s.dir ^ 1));
        }
    }
    None
}

#[inline(always)]
fn fill_pkt(pkt: &mut Pkt, skb: u64, l3: u64) {
    pkt.len = read_or(skb + off!(skb_len), 0u32);
    let dev: u64 = read_or(skb + off!(skb_dev), 0);
    pkt.ifindex = if dev != 0 { read_or(dev + off!(dev_ifindex), 0u32) } else { 0 };
    pkt.captured = if unsafe { bpf_probe_read_kernel_buf(l3 as *const u8, &mut pkt.bytes) }.is_ok() {
        if (pkt.len as usize) < PKT_BYTES { pkt.len } else { PKT_BYTES as u32 }
    } else {
        0
    };
}

#[inline(always)]
fn fill_head(h: &mut Head, kind: u8, slot: u8, dir: u8, skb: u64) {
    h.kind = kind;
    h.slot = slot;
    h.dir = dir;
    h._pad = 0;
    h.cpu = unsafe { bpf_get_smp_processor_id() };
    h.pid_tgid = bpf_get_current_pid_tgid();
    h.ts = unsafe { bpf_ktime_get_ns() };
    h.skb = skb;
}

#[inline(always)]
fn sym(out: &mut [u8; FRAME_TEXT], addr: u64) {
    let mut data = [addr];
    unsafe {
        bpf_snprintf(out.as_mut_ptr() as *mut _, FRAME_TEXT as u32, FMT_SYM.as_ptr() as *const _, data.as_mut_ptr(), 8);
    }
}

#[raw_tracepoint(tracepoint = "kfree_skb")]
pub fn kfree_skb(ctx: RawTracePointContext) -> i32 {
    let _ = on_drop(&ctx);
    0
}

fn on_drop(ctx: &RawTracePointContext) -> Option<()> {
    if off!(skb_ok) == 0 {
        return None;
    }
    let skb: u64 = ctx.arg(0);
    let location: u64 = ctx.arg(1);
    let reason: u64 = ctx.arg(2);
    let (l3, t) = parse(skb)?;
    let (slot, dir) = matched(&t)?;
    let mut frames = [0u64; FRAMES];
    let n = unsafe { bpf_get_stack(ctx.as_ptr(), frames.as_mut_ptr() as *mut _, (FRAMES * 8) as u32, 0) };
    let mut entry = EVENTS.reserve::<Drop>(0)?;
    let e = unsafe { &mut *entry.as_mut_ptr() };
    unsafe { core::ptr::write_bytes(e as *mut Drop, 0, 1) };
    fill_head(&mut e.head, EV_DROP, slot, dir, skb);
    fill_pkt(&mut e.pkt, skb, l3);
    e.reason = reason as u32;
    sym(&mut e.location, location);
    let n = if n > 0 { (n as usize) / 8 } else { 0 };
    for i in 0..FRAMES {
        if i < n {
            sym(&mut e.stack[i], frames[i]);
        }
    }
    entry.submit(0);
    Some(())
}

/// The calling task's frame stack, created empty on first use.
#[inline(always)]
fn frames() -> Option<&'static mut Frames> {
    let key = task_key();
    if let Some(p) = TASKS.get_ptr_mut(&key) {
        return Some(unsafe { &mut *p });
    }
    let zero = unsafe { &*ZERO.get_ptr(0)? };
    TASKS.insert(&key, zero, 0).ok()?;
    TASKS.get_ptr_mut(&key).map(|p| unsafe { &mut *p })
}

#[kprobe]
pub fn nft_enter(ctx: ProbeContext) -> u32 {
    let _ = on_enter(&ctx);
    0
}

fn on_enter(ctx: &ProbeContext) -> Option<()> {
    if off!(nft_ok) == 0 {
        return None;
    }
    let pkt: u64 = ctx.arg(0)?;
    let chain: u64 = ctx.arg(1)?;
    let fs = frames()?;
    let d = fs.depth;
    if d >= DEPTH {
        // Returns were missed (a kretprobe can run out of instances): start over.
        fs.depth = 0;
        return None;
    }
    fs.depth = d + 1;
    let f = &mut fs.f[(d & (DEPTH - 1)) as usize];
    f.traced = 0;
    f.skb = 0;
    let skb: u64 = read(pkt + off!(pkt_skb))?;
    let (l3, t) = parse(skb)?;
    let (slot, dir) = matched(&t)?;
    f.traced = 1;
    f.skb = skb;
    f.chain = chain;
    f.state = read_or(pkt + off!(pkt_state), 0);
    f.seq = next_seq();
    f.slot = slot;
    f.dir = dir;
    f.ncand = 0;
    f.cands = [0; CANDS];
    fill_pkt(&mut f.pkt, skb, l3);
    Some(())
}

#[kretprobe]
pub fn nft_exit(ctx: RetProbeContext) -> u32 {
    let _ = on_exit(&ctx);
    0
}

fn on_exit(ctx: &RetProbeContext) -> Option<()> {
    let fs = TASKS.get_ptr_mut(&task_key()).map(|p| unsafe { &mut *p })?;
    let d = fs.depth;
    if d == 0 || d > DEPTH {
        return None;
    }
    fs.depth = d - 1;
    let f = &fs.f[((d - 1) & (DEPTH - 1)) as usize];
    if f.traced == 0 {
        return None;
    }
    let verdict: u64 = ctx.ret();
    let mut entry = EVENTS.reserve::<Chain>(0)?;
    let e = unsafe { &mut *entry.as_mut_ptr() };
    unsafe { core::ptr::write_bytes(e as *mut Chain, 0, 1) };
    fill_head(&mut e.head, EV_CHAIN, f.slot, f.dir, f.skb);
    e.pkt = f.pkt;
    e.seq = f.seq;
    e.verdict = verdict as u32;
    e.depth = (d - 1) as u8;
    if f.state != 0 {
        e.hook = read_or(f.state + off!(state_hook), 0u8);
        e.pf = read_or(f.state + off!(state_pf), 0u8);
        let ind: u64 = read_or(f.state + off!(state_in), 0);
        let outd: u64 = read_or(f.state + off!(state_out), 0);
        e.in_ifindex = if ind != 0 { read_or(ind + off!(dev_ifindex), 0u32) } else { 0 };
        e.out_ifindex = if outd != 0 { read_or(outd + off!(dev_ifindex), 0u32) } else { 0 };
    }
    read_name(f.chain + off!(chain_name), &mut e.chain);
    let table: u64 = read_or(f.chain + off!(chain_table), 0);
    if table != 0 {
        read_name(table + off!(table_name), &mut e.table);
    }
    // The base chain holds the chain: its policy sits before it.
    e.policy = read_or(f.chain - off!(base_chain) + off!(base_policy), 0xffu8);
    entry.submit(0);
    Some(())
}

/// The rule holding `expr`, by walking a chain's rule blob: (chain, handle).
#[inline(always)]
fn locate(expr: u64, f: &Frame) -> (u64, Option<u64>) {
    let cands = [f.chain, f.cands[0], f.cands[1], f.cands[2], f.cands[3]];
    for c in cands {
        if c == 0 {
            continue;
        }
        for g in [off!(chain_blob0), off!(chain_blob1)] {
            let blob: u64 = read_or(c + g, 0);
            if blob == 0 {
                continue;
            }
            let size: u64 = read_or(blob + off!(blob_size), 0);
            let data = blob + off!(blob_data);
            if expr >= data && expr < data + size {
                return (c, walk(data, expr));
            }
        }
    }
    (0, None)
}

#[inline(always)]
fn walk(data: u64, expr: u64) -> Option<u64> {
    let mask = |bits: u64| if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let (dlen_bit, dlen_mask) = (off!(dp_dlen_bit), mask(off!(dp_dlen_bits)));
    let (handle_bit, handle_mask) = (off!(dp_handle_bit), mask(off!(dp_handle_bits)));
    let (last_bit, dp_data) = (off!(dp_last_bit), off!(dp_data));
    let mut cur = data;
    for _ in 0..MAX_RULES {
        let hdr: u64 = read(cur)?;
        let end = cur + dp_data + ((hdr >> (dlen_bit & 63)) & dlen_mask);
        if expr < end {
            return Some((hdr >> (handle_bit & 63)) & handle_mask);
        }
        if (hdr >> (last_bit & 63)) & 1 == 1 {
            return None;
        }
        cur = end;
    }
    None
}

/// Byte by byte: a slice comparison would call bcmp, which BPF doesn't have.
#[inline(always)]
fn is_immediate(name: &[u8; NAME]) -> bool {
    let want = *b"immediate\0";
    let mut same = true;
    for i in 0..want.len() {
        same &= name[i] == want[i];
    }
    same
}

#[kprobe]
pub fn nft_expr(ctx: ProbeContext) -> u32 {
    let _ = on_expr(&ctx);
    0
}

fn on_expr(ctx: &ProbeContext) -> Option<()> {
    let expr: u64 = ctx.arg(0)?;
    let pkt: u64 = ctx.arg(2)?;
    let fs = TASKS.get_ptr_mut(&task_key()).map(|p| unsafe { &mut *p })?;
    let d = fs.depth;
    if d == 0 || d > DEPTH {
        return None;
    }
    let f = &mut fs.f[((d - 1) & (DEPTH - 1)) as usize];
    if f.traced == 0 || read_or(pkt + off!(pkt_skb), 0u64) != f.skb {
        return None;
    }
    let mut entry = EVENTS.reserve::<Expr>(0)?;
    let e = unsafe { &mut *entry.as_mut_ptr() };
    unsafe { core::ptr::write_bytes(e as *mut Expr, 0, 1) };
    fill_head(&mut e.head, EV_EXPR, f.slot, f.dir, f.skb);
    e.seq = f.seq;
    let ops: u64 = read_or(expr + off!(expr_ops), 0);
    let ty: u64 = if ops != 0 { read_or(ops + off!(ops_type), 0) } else { 0 };
    if ty != 0 {
        read_name(ty + off!(type_name), &mut e.expr);
    }
    let (chain, handle) = locate(expr, f);
    if let Some(h) = handle {
        e.handle = h;
        e.flags |= EXPR_FOUND;
    }
    if chain != 0 {
        read_name(chain + off!(chain_name), &mut e.chain);
    }
    let data = expr + off!(expr_data);
    if is_immediate(&e.expr) && read_or(data + off!(imm_dreg), 0xffu8) == 0 {
        e.flags |= EXPR_VERDICT;
        e.code = read_or(data + off!(imm_code), 0i32);
        if e.code == NFT_JUMP || e.code == NFT_GOTO {
            let target: u64 = read_or(data + off!(imm_chain), 0);
            if target != 0 {
                read_name(target + off!(chain_name), &mut e.target);
                let n = f.ncand as usize;
                let seen = f.cands[0] == target || f.cands[1] == target || f.cands[2] == target || f.cands[3] == target;
                if n < CANDS && !seen {
                    f.cands[n & (CANDS - 1)] = target;
                    f.ncand += 1;
                }
            }
        }
    }
    entry.submit(0);
    Some(())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
