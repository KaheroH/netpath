//! What netpath and its eBPF programs share: the filter slots userspace writes, the struct
//! offsets it reads from BTF and passes in as a global, and the events the programs send back
//! through the ring buffer. Every type is `repr(C)` and plain bytes, so both sides read the same
//! layout; a test in netpath checks the sizes.
#![no_std]

/// Filter slots: each one is a tuple, and a packet matches it in either orientation.
pub const SLOTS: u32 = 8;
/// Bytes of a packet copied from its network header.
pub const PKT_BYTES: usize = 96;
/// Bytes kept of a chain, table or expression type name.
pub const NAME: usize = 32;
/// Kernel stack frames formatted at a drop, one `%pS` each.
pub const FRAMES: usize = 12;
pub const FRAME_TEXT: usize = 64;

/// One tuple to trace. Zero fields match anything; addresses are IPv6, with IPv4 mapped
/// (`::ffff:a.b.c.d`), and ports are in host order.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Slot {
    /// 1 when the slot is in use.
    pub used: u8,
    /// IP protocol number, 0 for any.
    pub proto: u8,
    /// Which trace the slot belongs to (netpath's id for it).
    pub trace: u8,
    /// The direction of a packet that matches `src → dst` as written: 0 out, 1 in.
    pub dir: u8,
    pub sport: u16,
    pub dport: u16,
    pub src: [u8; 16],
    pub dst: [u8; 16],
}

/// Byte offsets (and bit positions) of the kernel fields the programs read, from BTF. The
/// programs can't relocate field accesses themselves (aya-ebpf has no CO-RE for kernel types),
/// so netpath works them out for the running kernel and sets this before loading.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Offsets {
    /// 1 once netpath has filled the sk_buff offsets.
    pub skb_ok: u32,
    pub skb_head: u32,
    pub skb_network_header: u32,
    pub skb_len: u32,
    pub skb_dev: u32,
    pub dev_ifindex: u32,
    /// 1 when nf_tables is loaded and its offsets below are filled.
    pub nft_ok: u32,
    pub pkt_skb: u32,
    pub pkt_state: u32,
    pub state_hook: u32,
    pub state_pf: u32,
    pub state_in: u32,
    pub state_out: u32,
    pub chain_blob0: u32,
    pub chain_blob1: u32,
    pub chain_table: u32,
    pub chain_name: u32,
    pub table_name: u32,
    /// Where `struct nft_chain chain` sits in `struct nft_base_chain`.
    pub base_chain: u32,
    pub base_policy: u32,
    pub blob_size: u32,
    pub blob_data: u32,
    /// `struct nft_rule_dp`'s header word: bit positions and widths of its bitfields.
    pub dp_last_bit: u32,
    pub dp_dlen_bit: u32,
    pub dp_dlen_bits: u32,
    pub dp_handle_bit: u32,
    pub dp_handle_bits: u32,
    pub dp_data: u32,
    pub expr_ops: u32,
    pub expr_data: u32,
    pub ops_type: u32,
    pub type_name: u32,
    /// In `struct nft_immediate_expr`: the verdict code, its chain, and the register.
    pub imm_code: u32,
    pub imm_chain: u32,
    pub imm_dreg: u32,
}

pub const EV_DROP: u8 = 1;
pub const EV_EXPR: u8 = 2;
pub const EV_CHAIN: u8 = 3;

/// Every event starts with this.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Head {
    pub kind: u8,
    /// The filter slot the packet matched.
    pub slot: u8,
    /// 0 out, 1 in: the slot's direction, flipped when the packet matched it reversed.
    pub dir: u8,
    pub _pad: u8,
    pub cpu: u32,
    pub pid_tgid: u64,
    /// bpf_ktime_get_ns: CLOCK_MONOTONIC.
    pub ts: u64,
    /// The sk_buff's address, the same for one packet across hooks.
    pub skb: u64,
}

/// The packet as the program saw it: skb->len, its device, and its first bytes from the
/// network header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Pkt {
    pub len: u32,
    pub ifindex: u32,
    pub captured: u32,
    pub _pad: u32,
    pub bytes: [u8; PKT_BYTES],
}

/// skb:kfree_skb for a matching packet.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Drop {
    pub head: Head,
    pub pkt: Pkt,
    /// enum skb_drop_reason.
    pub reason: u32,
    pub _pad: u32,
    /// The dropping function, `%pS`.
    pub location: [u8; FRAME_TEXT],
    /// The kernel stack, innermost first, each `%pS`; empty past the last frame.
    pub stack: [[u8; FRAME_TEXT]; FRAMES],
}

/// Flags on an [`Expr`].
pub const EXPR_FOUND: u32 = 1;
/// The expression is an immediate that writes the verdict register.
pub const EXPR_VERDICT: u32 = 2;

/// An nf_tables expression a matching packet reached, in the chain run `seq`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Expr {
    pub head: Head,
    pub seq: u64,
    /// The rule's handle, when EXPR_FOUND.
    pub handle: u64,
    /// The verdict code an immediate sets, when EXPR_VERDICT: NF_DROP 0, NF_ACCEPT 1, …,
    /// NFT_CONTINUE -1, NFT_BREAK -2, NFT_JUMP -3, NFT_GOTO -4, NFT_RETURN -5.
    pub code: i32,
    pub flags: u32,
    /// The chain holding the rule.
    pub chain: [u8; NAME],
    /// The expression type: immediate, cmp, payload, match, target, …
    pub expr: [u8; NAME],
    /// For a jump or goto: the chain it goes to.
    pub target: [u8; NAME],
}

/// nft_do_chain returned for a matching packet: one base chain's verdict.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Chain {
    pub head: Head,
    pub pkt: Pkt,
    pub seq: u64,
    /// The return value: NF_DROP 0, NF_ACCEPT 1, NF_STOLEN 2, NF_QUEUE 3 (with the queue
    /// number above bit 16), NF_REPEAT 4.
    pub verdict: u32,
    pub hook: u8,
    /// NFPROTO_*: 1 inet, 2 ipv4, 3 arp, 5 netdev, 7 bridge, 10 ipv6.
    pub pf: u8,
    /// The base chain's policy, NF_DROP or NF_ACCEPT.
    pub policy: u8,
    /// How deep the call nests in other chain runs on this task (0 for none).
    pub depth: u8,
    pub in_ifindex: u32,
    pub out_ifindex: u32,
    pub table: [u8; NAME],
    pub chain: [u8; NAME],
}

#[cfg(feature = "user")]
mod pod {
    unsafe impl aya::Pod for super::Slot {}
    unsafe impl aya::Pod for super::Offsets {}
}
