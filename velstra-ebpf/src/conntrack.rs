use aya_ebpf::{
    helpers::bpf_ktime_get_ns,
    macros::map,
    maps::{Array, PerCpuArray},
};
use velstra_common::{
    ConntrackTimeouts, Counter, FirewallKey, FirewallState, FlowKey, ResetCheck, StatePublication,
    ip_proto, publish_state_pair, tcp_flags,
};

use super::{CONNTRACK, FW_FLOWS, ROUTER_NAT_POLICY, bump};

#[map]
static CT_TIMEOUTS: Array<ConntrackTimeouts> = Array::with_max_entries(1, 0);

#[inline(always)]
pub(super) fn timeouts() -> ConntrackTimeouts {
    CT_TIMEOUTS
        .get(0)
        .copied()
        .unwrap_or(ConntrackTimeouts::DEFAULT)
}

#[inline(always)]
pub(super) fn ct_control(data: usize, end: usize, off: usize, proto: u8) -> u8 {
    if proto == ip_proto::UDP {
        return 0;
    }
    if proto == ip_proto::TCP {
        // Also captures this segment's sequence evidence for the state
        // machine below; every classify/record caller computes control first.
        return capture_tcp(data, end, off);
    }
    let head = read_head4(data, end, off);
    if head == u64::MAX {
        return 255;
    }
    head as u8
}

/// The TCP header fields of the packet whose `control` was computed last on
/// this CPU. A per-CPU slot rather than arguments: every classify/record call
/// site already passes the control byte, and the TC/XDP frames calling them
/// have no stack left for a sequence tuple. Consumers require `flags` to equal
/// the control byte they were given.
#[repr(C)]
#[derive(Clone, Copy)]
struct TcpSegment {
    seq: u32,
    ack: u32,
    window: u16,
    flags: u8,
    /// `CSUM_*`, computed only for resets.
    checksum: u8,
    valid: u32,
}
const CSUM_UNKNOWN: u8 = 0;
const CSUM_GOOD: u8 = 1;
const CSUM_BAD: u8 = 2;

#[map]
static CT_SEGMENT: PerCpuArray<TcpSegment> = PerCpuArray::with_max_entries(1, 0);

/// Read flags, sequence, acknowledgement and window. Returns the flags byte,
/// or 255 for a truncated header (exactly the historical `ct_control` value).
#[inline(never)]
fn capture_tcp(data: usize, end: usize, off: usize) -> u8 {
    let head = read_head4(data, end, off + 12);
    if head == u64::MAX {
        return 255;
    }
    let flags = (head >> 8) as u8;
    let Some(segment) = CT_SEGMENT.get_ptr_mut(0) else {
        return flags;
    };
    let seq = read_head4(data, end, off + 4);
    let ack = read_head4(data, end, off + 8);
    // read_head4 returns the four wire bytes as a little-endian integer.
    unsafe {
        (*segment).seq = (seq as u32).swap_bytes();
        (*segment).ack = (ack as u32).swap_bytes();
        (*segment).window = ((head >> 16) as u16).swap_bytes();
        (*segment).flags = flags;
        (*segment).checksum = CSUM_UNKNOWN;
        (*segment).valid = (seq != u64::MAX && ack != u64::MAX) as u32;
    }
    flags
}

/// Record whether this packet's TCP checksum is valid when it is a reset.
/// Called at XDP ingress only: there wire checksums are always complete, and
/// the call site has the verifier budget for the bounded sum. TC egress keeps
/// `CSUM_UNKNOWN`; sequence validation still applies there.
#[inline(never)]
pub(super) fn ct_verify_reset(data: usize, end: usize, off: usize, control: u8) {
    if control == 255 || control & tcp_flags::RST == 0 {
        return;
    }
    let checksum = tcp_checksum(data, end, off);
    if let Some(segment) = CT_SEGMENT.get_ptr_mut(0) {
        unsafe {
            if (*segment).flags == control {
                (*segment).checksum = checksum;
            }
        }
    }
}

/// Verify an IPv4 TCP segment's checksum (only resets pay for this). The sum
/// runs over at most 64 bytes in a constant-bound loop; a longer segment, one
/// whose length is not a multiple of four, or IPv6 is `CSUM_UNKNOWN` and keeps
/// sequence validation as its only gate. XDP receive-side checksums are
/// complete (virtio-net disables guest checksum offload under XDP), so no
/// CHECKSUM_PARTIAL form is accepted.
#[inline(never)]
fn tcp_checksum(data: usize, end: usize, off: usize) -> u8 {
    let ip = read_head4(data, end, 14);
    if ip == u64::MAX || (ip as u8) >> 4 != 4 {
        return CSUM_UNKNOWN;
    }
    let ihl = ((ip as u8) & 0x0f) as usize * 4;
    let total = ((ip >> 16) as u16).swap_bytes() as usize;
    if off != 14 + ihl || total < ihl + 20 {
        return CSUM_UNKNOWN;
    }
    let length = total - ihl;
    if length > 64 || length % 4 != 0 {
        return CSUM_UNKNOWN;
    }
    let src = read_head4(data, end, 26);
    let dst = read_head4(data, end, 30);
    if src == u64::MAX || dst == u64::MAX {
        return CSUM_UNKNOWN;
    }
    // One's-complement sums are byte-order independent: add the wire words as
    // read (byte-swapped) and the pseudo-header constants byte-swapped too.
    let pseudo: u64 = (src & 0xffff)
        + (src >> 16)
        + (dst & 0xffff)
        + (dst >> 16)
        + (ip_proto::TCP as u16).swap_bytes() as u64
        + (length as u16).swap_bytes() as u64;
    let mut sum = pseudo;
    let mut i = 0usize;
    while i < 16 {
        if i * 4 >= length {
            break;
        }
        let word = read_head4(data, end, off + i * 4);
        if word == u64::MAX {
            return CSUM_UNKNOWN;
        }
        sum += (word & 0xffff) + (word >> 16);
        i += 1;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    if sum == 0xffff { CSUM_GOOD } else { CSUM_BAD }
}

/// This packet's captured segment, if it is the one `control` was read from.
#[inline(always)]
fn segment(control: u8) -> Option<TcpSegment> {
    let segment = CT_SEGMENT.get(0).copied()?;
    if segment.flags != control || segment.valid == 0 {
        return None;
    }
    Some(segment)
}

/// RFC 5961 admission of a reset that matches live state: 1 forwards it, 2
/// refuses it. Exact and in-window resets are forwarded; only an exact one
/// will tear state down (see `reset_tears_down`).
#[inline(never)]
fn reset_verdict(state: &FirewallState, control: u8) -> u8 {
    let Some(segment) = segment(control) else {
        return 1;
    };
    if segment.checksum == CSUM_BAD || state.reset_check(segment.seq) == ResetCheck::Invalid {
        bump(Counter::TcpInvalidReset);
        return 2;
    }
    1
}

/// Whether an admitted reset ends the connection. Without sequence evidence
/// (imported/legacy state, or a capture mismatch) the historical behaviour
/// stands; a reset with a wrong checksum never ends one.
#[inline(always)]
fn reset_tears_down(state: &FirewallState, control: u8) -> bool {
    let Some(segment) = segment(control) else {
        return true;
    };
    segment.checksum != CSUM_BAD
        && matches!(
            state.reset_check(segment.seq),
            ResetCheck::Exact | ResetCheck::Unknown
        )
}

/// Keep a variable-offset packet read and its range proof in one small frame.
/// Returning a scalar avoids pointer merges and memcpy loops in callers.
#[inline(never)]
pub(super) fn read_head4(data: usize, end: usize, off: usize) -> u64 {
    // Leave headroom below the verifier's 65535-byte packet-offset limit
    // for the four-byte range proof. The bounded IPv6 walk needs < 17 KiB.
    if off > 32767 {
        return u64::MAX;
    }
    let ptr = (data + off) as *const [u8; 4];
    if ptr as usize + 4 > end {
        return u64::MAX;
    }
    let head = unsafe { core::ptr::read_volatile(ptr) };
    u32::from_le_bytes(head) as u64
}

#[inline(always)]
pub(super) fn ct_key4(mut flow: FlowKey, data: usize, end: usize, off: usize) -> FirewallKey {
    if flow.proto == ip_proto::ICMP {
        let id = read_head4(data, end, off + 4);
        let head = read_head4(data, end, off);
        if id != u64::MAX && head != u64::MAX {
            flow.src_port = (id as u16).swap_bytes();
            flow.dst_port = head as u8 as u16;
        }
    }
    FirewallKey::ipv4(flow)
}

/// Keep NAT lookup state out of the main firewall's near-full stack frame.
/// Explicit rules still use the real on-wire packet; only the TCP/UDP state
/// machine uses this canonical identity, so an invalid ACK remains invalid.
#[inline(never)]
pub(super) fn ct_router_normalize(key: &mut FirewallKey) {
    if key.family != 4 || !matches!(key.proto, ip_proto::TCP | ip_proto::UDP) {
        return;
    }
    let Some(scratch) = CT_SCRATCH.get_ptr_mut(0) else {
        return;
    };
    // The firewall key already exists on the caller's stack. Keep the separate
    // NAT lookup key in per-CPU scratch: forcing another FlowKey onto TC's
    // frame exceeds its cumulative stack budget with the NAPT port search.
    unsafe {
        (*scratch).flow = FlowKey::new(
            key.policy,
            [key.src[0], key.src[1], key.src[2], key.src[3]],
            [key.dst[0], key.dst[1], key.dst[2], key.dst[3]],
            key.src_port,
            key.dst_port,
            key.proto,
        );
        let flow = &mut (*scratch).flow;
        if !router_canonical(flow) {
            return;
        }
        key.policy = ROUTER_NAT_POLICY;
        key.src[..4].copy_from_slice(&flow.src_ip);
        key.dst[..4].copy_from_slice(&flow.dst_ip);
        key.src_port = flow.src_port;
        key.dst_port = flow.dst_port;
    }
}

/// Rewrite `flow` to the canonical router-NAT identity the stateful firewall
/// tracks it under, when a live router-NAT translation names it. `false`
/// leaves no identity to use; `flow` is then unchanged or scratch.
#[inline(always)]
fn router_canonical(flow: &mut FlowKey) -> bool {
    // A retained expired tenant binding must not shadow a live router-NAT
    // identity. As below, this is only a read, never expiry reclamation.
    if flow.policy != ROUTER_NAT_POLICY && super::nat_binding_live(flow) {
        return false;
    }
    flow.policy = ROUTER_NAT_POLICY;
    let Some(state) = (unsafe { CONNTRACK.get(&*flow) }) else {
        return false;
    };
    !state.expired(flow.proto, unsafe { bpf_ktime_get_ns() }, timeouts())
        && state.router_firewall_flow(flow)
}

#[inline(always)]
pub(super) fn ct_key6(key: &mut FirewallKey, data: usize, end: usize, off: usize) {
    if key.proto == 58 {
        let id = read_head4(data, end, off + 4);
        let head = read_head4(data, end, off);
        if id != u64::MAX && head != u64::MAX {
            key.src_port = (id as u16).swap_bytes();
            key.dst_port = head as u8 as u16;
        }
    }
}

#[inline(always)]
pub(super) fn write_key4(
    key: &mut FirewallKey,
    flow: FlowKey,
    data: usize,
    end: usize,
    off: usize,
) {
    key.policy = flow.policy;
    key.src = [
        flow.src_ip[0],
        flow.src_ip[1],
        flow.src_ip[2],
        flow.src_ip[3],
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    key.dst = [
        flow.dst_ip[0],
        flow.dst_ip[1],
        flow.dst_ip[2],
        flow.dst_ip[3],
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    key.src_port = flow.src_port;
    key.dst_port = flow.dst_port;
    key.proto = flow.proto;
    key.family = 4;
    key._pad = [0; 2];
    if flow.proto == ip_proto::ICMP {
        let id = read_head4(data, end, off + 4);
        let head = read_head4(data, end, off);
        if id != u64::MAX && head != u64::MAX {
            key.src_port = (id as u16).swap_bytes();
            key.dst_port = head as u8 as u16;
        }
    }
}

// A caller in the NAT forward tail already needs most of a 512-byte BPF
// stack. Keep full IPv6 keys and paired state out of the cumulative call stack.
#[repr(C)]
struct Scratch {
    key: FirewallKey,
    reverse: FirewallKey,
    state: FirewallState,
    reverse_state: FirewallState,
    flow: FlowKey,
}
#[map]
static CT_SCRATCH: PerCpuArray<Scratch> = PerCpuArray::with_max_entries(1, 0);

/// Initialize an IPv4 key directly in per-CPU storage. Volatile scalar tail
/// stores prevent LLVM from introducing out-of-line memset calls: those extra
/// BPF frames exceed the forwarding tail's cumulative stack budget.
#[inline(always)]
fn scratch_key4(key: &mut FirewallKey, flow: &FlowKey) {
    const _: () = {
        assert!(core::mem::align_of::<FirewallKey>() >= 4);
        assert!(core::mem::offset_of!(FirewallKey, src) % 4 == 0);
        assert!(core::mem::offset_of!(FirewallKey, dst) % 4 == 0);
    };
    key.policy = flow.policy;
    key.src[..4].copy_from_slice(&flow.src_ip);
    key.dst[..4].copy_from_slice(&flow.dst_ip);
    // SAFETY: repr(C) and the assertions above align each address to u32;
    // offsets 4, 8 and 12 are entirely inside its initialized 16-byte array.
    unsafe {
        for offset in [4, 8, 12] {
            core::ptr::write_volatile(key.src.as_mut_ptr().add(offset).cast::<u32>(), 0);
            core::ptr::write_volatile(key.dst.as_mut_ptr().add(offset).cast::<u32>(), 0);
        }
    }
    key.src_port = flow.src_port;
    key.dst_port = flow.dst_port;
    key.proto = flow.proto;
    key.family = 4;
    key._pad = [0; 2];
}

/// For a packet that has just come in: 0 = untracked/expired, 1 = valid tracked
/// packet, 2 = invalid transition. Untracked is also what the rules have not
/// judged the sender of ([`FirewallState::initiator_unjudged`]).
/// A denied packet never refreshes a connection's idle timeout.
/// Classification is read-only: observing one expired direction does not own
/// either map key. The reverse direction can be newer, and another CPU may
/// refresh the observed entry before a delete-by-key would execute. Logical
/// expiry still denies stale state; physical reclamation needs a writer fence.
#[inline(never)]
pub(super) fn ct_classify(key: &FirewallKey, control: u8) -> u8 {
    classify(key, control, 0)
}

/// A valid tracked packet that the guest it is about to enter never asked for.
pub(super) const CT_NOT_ASKED_FOR: u8 = 3;

/// [`ct_classify`] for a packet about to leave `port`: if a guest is behind it
/// that has sent nothing on this connection, a tracked packet is
/// [`CT_NOT_ASKED_FOR`] instead of 1. It is still valid, so a rule can admit it,
/// but it cannot override an inbound default drop. See
/// [`FirewallState::wanted_by`].
///
/// A router-NAT identity stays 1: a configured forward created it, and that is
/// the permission. So does any connection through an interface without a guest,
/// where a router forwards what one side opened to the other.
#[inline(never)]
pub(super) fn ct_classify_egress(key: &FirewallKey, control: u8, port: u32) -> u8 {
    classify(key, control, port)
}

/// Whether live state shows that the guest behind `port` wants packets with
/// this key. For what is not itself part of a connection: an ICMP error about
/// one, the answer to a request that was broadcast. True on an interface
/// without a guest.
#[inline(never)]
pub(super) fn ct_wanted(key: &FirewallKey, port: u32) -> bool {
    let Some(state) = (unsafe { FW_FLOWS.get(key) }) else {
        return false;
    };
    state.phase != FirewallState::RESET
        && !state.expired(key.proto, unsafe { bpf_ktime_get_ns() }, timeouts())
        && (!super::guest_port(port) || state.wanted_by(super::port_number(port)))
}

#[inline(always)]
fn classify(key: &FirewallKey, control: u8, egress: u32) -> u8 {
    let mut state = unsafe { FW_FLOWS.get(key) };
    if egress == 0 && state.is_some_and(|state| state.initiator_unjudged()) {
        // Not on the word of an element that is being reused, see `copy_entry`.
        state = unsafe { FW_FLOWS.get(key) }.filter(|state| !state.initiator_unjudged());
    }
    let Some(state) = state else {
        // DP-37: scans and malformed flag combinations never belong to a
        // connection. Port zero marks a non-first fragment (no TCP header).
        if key.proto == ip_proto::TCP
            && key.src_port != 0
            && key.dst_port != 0
            && !FirewallState::tcp_flags_plausible(control)
        {
            bump(Counter::TcpInvalidFlags);
            return 2;
        }
        return 0;
    };
    let now = unsafe { bpf_ktime_get_ns() };
    let timeouts = timeouts();
    let mut verdict = state.classify(key.proto, control, now, timeouts);
    if verdict == 1 && key.proto == ip_proto::TCP && control & tcp_flags::RST != 0 {
        verdict = reset_verdict(state, control);
    }
    if egress != 0
        && verdict == 1
        && key.policy != ROUTER_NAT_POLICY
        && super::guest_port(egress)
        && !state.wanted_by(super::port_number(egress))
    {
        return CT_NOT_ASKED_FOR;
    }
    verdict
}

/// Whether a UDP packet about to leave `port` answers a DHCP request the guest
/// behind it has sent. The request went to everybody, so the answer matches no
/// connection: it is looked up under the address the request was sent to. Both
/// to the guest without an address (`0.0.0.0`) and to one renewing.
#[inline(never)]
pub(super) fn ct_dhcp_answer(key: &FirewallKey, port: u32) -> bool {
    let v4 = key.family == 4 && key.src_port == 67 && key.dst_port == 68;
    let v6 = key.family == 6 && key.src_port == 547 && key.dst_port == 546;
    if key.proto != ip_proto::UDP || !(v4 || v6) || !super::guest_port(port) {
        return false;
    }
    let Some(scratch) = CT_SCRATCH.get_ptr_mut(0) else {
        return false;
    };
    let asked = unsafe {
        (*scratch).key = *key;
        &mut (*scratch).key
    };
    let [a, b, c, d] = super::port_number(port).to_ne_bytes();
    if v6 {
        asked.src = [0xff, 2, 0, 0, a, b, c, d, 0, 0, 0, 0, 0, 1, 0, 2];
        return ct_wanted(asked, port);
    }
    asked.src = [255, 255, 255, 255, a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0];
    if ct_wanted(asked, port) {
        return true;
    }
    asked.dst = [0; 16];
    ct_wanted(asked, port)
}

/// Give a guest's DHCP request an entry of its own. Every guest without an
/// address sends the same one, `0.0.0.0` to `255.255.255.255`, so in a shared
/// entry the guest that asked last would take the answers from all others of its
/// policy. The port's number goes where both destination addresses are zero;
/// [`ct_dhcp_answer`] looks there.
#[inline(never)]
fn own_dhcp_request(key: &mut FirewallKey, port: u32) {
    if key.proto != ip_proto::UDP
        || !matches!((key.src_port, key.dst_port), (68, 67) | (546, 547))
        || !matches!(key.dst[0], 255)
        || !super::guest_port(port)
    {
        return;
    }
    let [a, b, c, d] = super::port_number(port).to_ne_bytes();
    key.dst[4] = a;
    key.dst[5] = b;
    key.dst[6] = c;
    key.dst[7] = d;
}

/// Preserve an admitted WAN-initiated connection's routed response. This reads
/// existing direction/phase/age metadata, never creates an exemption or changes
/// map layout. The caller records activity only after receiving true.
#[inline(never)]
pub(super) fn ct_is_routed_reply4(flow: &FlowKey, control: u8) -> bool {
    if !matches!(flow.proto, ip_proto::TCP | ip_proto::UDP) {
        return false;
    }
    let Some(scratch) = CT_SCRATCH.get_ptr_mut(0) else {
        return false;
    };
    unsafe {
        scratch_key4(&mut (*scratch).key, flow);
        is_answer(scratch, control)
    }
}

/// Whether the packet is live traffic in the responder's direction of its
/// connection, i.e. one opened towards its source (DP-15: what an ingress-only
/// blocklist lets a listed address send). Judged on a copy that is known to be
/// whole (see [`copy_entry`]): if there is none the answer is no.
#[inline(never)]
pub(super) fn ct_is_answer(key: &FirewallKey, control: u8) -> bool {
    let Some(scratch) = CT_SCRATCH.get_ptr_mut(0) else {
        return false;
    };
    unsafe {
        (*scratch).key = *key;
        is_answer(scratch, control)
    }
}

/// [`ct_is_answer`] for the key in the scratch slot.
#[inline(always)]
unsafe fn is_answer(scratch: *mut Scratch, control: u8) -> bool {
    unsafe {
        copy_entry(scratch, false) == Copied::Whole
            && (*scratch).state.is_answer(
                (*scratch).key.proto,
                control,
                bpf_ktime_get_ns(),
                timeouts(),
            )
    }
}

/// Record an admitted packet. `port` is the interface it entered the host at,
/// or 0 where it is only leaving: its sender is known only on entry.
#[inline(never)]
pub(super) fn ct_record(key: &FirewallKey, control: u8, port: u32) -> StatePublication {
    let Some(scratch) = CT_SCRATCH.get_ptr_mut(0) else {
        return StatePublication::Failed;
    };
    unsafe {
        (*scratch).key = *key;
        record_scratch(scratch, control, port)
    }
}

/// Keep the physical ingress/reverse-egress handshake current as well as its
/// canonical NAT identity. Only called after the real ingress verdict admits
/// the packet; it cannot create state from an untracked non-opener.
#[inline(never)]
pub(super) fn ct_record_wire4(flow: &FlowKey, control: u8, port: u32) -> StatePublication {
    if !matches!(flow.proto, ip_proto::TCP | ip_proto::UDP) {
        return StatePublication::NoChange;
    }
    let Some(scratch) = CT_SCRATCH.get_ptr_mut(0) else {
        return StatePublication::Failed;
    };
    unsafe {
        scratch_key4(&mut (*scratch).key, flow);
        record_scratch(scratch, control, port)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Copied {
    Missing,
    Whole,
    Mixed,
}

/// Each failure needs another CPU to write the same connection meanwhile, or no
/// entry at all.
const COPY_TRIES: u32 = 3;

/// Copy the entry of the scratch slot's key to its state.
///
/// An update puts a new element into the map and frees the old one, and the next
/// update may reuse that at once: for the other direction of the same connection,
/// or for another one. A copy made meanwhile is a mixture. It would misjudge the
/// packet, and published it would make the responder the initiator for good. So
/// what the entry says must still be the same when it is looked up again. The role
/// is safe because `reply` itself is compared. The time proves nothing about it:
/// it is taken before the write, and both directions are written with the same one.
///
/// A lookup can also miss an entry that is just being replaced, and a new one
/// would say that this packet opened the connection. So who writes one afterwards
/// passes `insist`: then it is missing only if no try has found it. Who only reads
/// does not, as most packets that leave through NAT have no entry here.
#[inline(always)]
unsafe fn copy_entry(scratch: *mut Scratch, insist: bool) -> Copied {
    let mut copied = Copied::Missing;
    for _ in 0..COPY_TRIES {
        unsafe {
            let Some(old) = FW_FLOWS.get(&(*scratch).key) else {
                if insist {
                    continue;
                }
                return copied;
            };
            // Keep this fixed-size map-to-scratch copy as scalar stores. The
            // aggregate assignment becomes an overlap-checking byte loop with
            // some BPF backends, multiplying verifier paths in this caller.
            let state = &raw mut (*scratch).state;
            core::ptr::write_volatile(&raw mut (*state).last_seen_ns, old.last_seen_ns);
            core::ptr::write_volatile(&raw mut (*state).age_ns, old.age_ns);
            core::ptr::write_volatile(&raw mut (*state).phase, old.phase);
            core::ptr::write_volatile(&raw mut (*state).reply, old.reply);
            core::ptr::write_volatile(&raw mut (*state).acks[0], old.acks[0]);
            core::ptr::write_volatile(&raw mut (*state).acks[1], old.acks[1]);
            core::ptr::write_volatile(&raw mut (*state).windows[0], old.windows[0]);
            core::ptr::write_volatile(&raw mut (*state).windows[1], old.windows[1]);
            core::ptr::write_volatile(&raw mut (*state).track, old.track);
            copied = Copied::Mixed;
            let Some(now) = FW_FLOWS.get(&(*scratch).key) else {
                continue;
            };
            if core::ptr::read_volatile(&raw const now.last_seen_ns)
                == core::ptr::read_volatile(&raw const (*state).last_seen_ns)
                && core::ptr::read_volatile(&raw const now.reply)
                    == core::ptr::read_volatile(&raw const (*state).reply)
                && core::ptr::read_volatile(&raw const now.track)
                    == core::ptr::read_volatile(&raw const (*state).track)
            {
                return Copied::Whole;
            }
        }
    }
    copied
}

/// `track` of the other direction's entry, zero if it has none. `None` if another
/// CPU is writing it, see [`copy_entry`].
#[inline(always)]
unsafe fn reverse_track(scratch: *mut Scratch) -> Option<u32> {
    let read = || unsafe {
        FW_FLOWS
            .get(&(*scratch).reverse)
            .map_or(FirewallState::receiver_track(0), |state| {
                core::ptr::read_volatile(&raw const state.track)
            })
    };
    let track = read();
    (track == read()).then_some(track)
}

#[inline(always)]
unsafe fn record_scratch(scratch: *mut Scratch, control: u8, port: u32) -> StatePublication {
    // The callers own this CPU's scratch slot and initialize its key first.
    if port != 0 {
        own_dhcp_request(unsafe { &mut (*scratch).key }, port);
    }
    let now = unsafe { bpf_ktime_get_ns() };
    unsafe {
        (*scratch).reverse = (*scratch).key.reverse();
        let proto = (*scratch).key.proto;
        let copied = copy_entry(scratch, true);
        if copied == Copied::Mixed {
            // Another CPU keeps writing this connection: leave it what it wrote.
            return StatePublication::NoChange;
        }
        let phase = if copied == Copied::Whole {
            if !(*scratch).state.expired(proto, now, timeouts()) {
                (*scratch).state.next_phase(proto, control)
            } else {
                None
            }
        } else {
            None
        };
        let old_phase = (*scratch).state.phase;
        let mut opened = false;
        if let Some(phase) = phase {
            if phase == FirewallState::RESET && !reset_tears_down(&(*scratch).state, control) {
                // In-window but not exact (RFC 5961 challenge-ACK case), or a
                // bad checksum: forwarded at most, and no state is touched.
                return StatePublication::NoChange;
            }
            (*scratch).state.phase = phase;
        } else if FirewallState::is_opener(proto, control) {
            if copied == Copied::Missing
                && FW_FLOWS
                    .get(&(*scratch).reverse)
                    .is_some_and(|other| other.opened_against(proto, now, timeouts()))
            {
                // The next packet of the other end writes both entries again.
                return StatePublication::NoChange;
            }
            (*scratch).state.phase = FirewallState::NEW;
            (*scratch).state.reply = 0;
            (*scratch).state.acks = [0; 2];
            (*scratch).state.windows = [0; 2];
            // Nobody has sent the other way yet.
            (*scratch).state.track = FirewallState::receiver_track(0);
            opened = true;
        } else {
            return StatePublication::NoChange;
        }
        if proto == ip_proto::TCP
            && let Some(segment) = segment(control)
        {
            (*scratch)
                .state
                .track_segment(old_phase, control, segment.ack, segment.window);
        }
        (*scratch).state.track = (*scratch).state.judged_track(port != 0, opened);
        (*scratch).state.last_seen_ns = now;
        (*scratch).state.age_ns = 0;
        (*scratch).reverse_state = (*scratch).state.reverse();
        // What comes back goes to the port this packet came from. Where that is
        // not known, on the way out, the other direction keeps what it says.
        let receiver = if port != 0 {
            FirewallState::receiver_track(super::port_number(port))
        } else if opened {
            FirewallState::receiver_track(0)
        } else {
            match reverse_track(scratch) {
                Some(track) => track,
                None => return StatePublication::NoChange,
            }
        };
        (*scratch).reverse_state.track =
            FirewallState::join_track((*scratch).state.track, receiver);
        if (*scratch).state.phase == FirewallState::RESET {
            // Reset deletion ownership is a separate unresolved boundary. Do
            // not present this historical best-effort cleanup as publication.
            let _ = FW_FLOWS.remove(&(*scratch).key);
            let _ = FW_FLOWS.remove(&(*scratch).reverse);
            StatePublication::NoChange
        } else {
            publish_scratch(scratch)
        }
    }
}

/// NAT knows the policy on which a reply will arrive. Seed that direction as
/// waiting for a response, never as an already established TCP connection. That
/// policy has not judged the client, so the pair admits nothing but the replies.
#[inline(never)]
pub(super) fn ct_seed_reply(flow: &FlowKey, control: u8) -> StatePublication {
    if FirewallState::new(flow.proto, control, 0).is_none() {
        return StatePublication::NoChange;
    }
    let Some(scratch) = CT_SCRATCH.get_ptr_mut(0) else {
        return StatePublication::Failed;
    };
    unsafe {
        scratch_key4(&mut (*scratch).key, flow);
        if let Some(old) = FW_FLOWS.get(&(*scratch).key)
            && !old.expired(flow.proto, bpf_ktime_get_ns(), timeouts())
        {
            // This is not proof that the reverse key exists. Preserve the
            // existing seed semantics without claiming paired publication.
            return StatePublication::NoChange;
        }
        // An EXPIRED entry for this reply tuple is a previous connection on a
        // reused public port (bindings now expire with their connection). It
        // must not suppress the new connection's seed: its reply would meet
        // dead state and the zone's default drop.
        (*scratch).reverse = (*scratch).key.reverse();
        (*scratch).state = FirewallState {
            last_seen_ns: bpf_ktime_get_ns(),
            age_ns: 0,
            phase: FirewallState::NEW,
            reply: 1,
            track: FirewallState::TRACK_OPENED_LEAVING,
            ..FirewallState::UNTRACKED
        };
        (*scratch).reverse_state = (*scratch).state.reverse();
        publish_scratch(scratch)
    }
}

/// Seed an admitted router-NAT opener without materializing a full IPv6-sized
/// firewall key on the forwarding tail's nearly full 512-byte stack.
#[inline(never)]
pub(super) fn ct_router_open(flow: &FlowKey, control: u8) -> StatePublication {
    if !FirewallState::is_opener(flow.proto, control) {
        return StatePublication::NoChange;
    }
    let Some(scratch) = CT_SCRATCH.get_ptr_mut(0) else {
        return StatePublication::Failed;
    };
    unsafe {
        scratch_key4(&mut (*scratch).key, flow);
        (*scratch).key.policy = ROUTER_NAT_POLICY;
        (*scratch).reverse = (*scratch).key.reverse();
        (*scratch).state = FirewallState {
            last_seen_ns: bpf_ktime_get_ns(),
            age_ns: 0,
            phase: FirewallState::NEW,
            reply: 0,
            ..FirewallState::UNTRACKED
        };
        (*scratch).reverse_state = (*scratch).state.reverse();
        publish_scratch(scratch)
    }
}

/// The SYN-cookie engine has authenticated and completed the handshake of the
/// client behind `port`, whose packets so far were not recorded.
#[inline(never)]
pub(super) fn ct_cookie_admitted(flow: &FlowKey, port: u32) -> StatePublication {
    let Some(scratch) = CT_SCRATCH.get_ptr_mut(0) else {
        return StatePublication::Failed;
    };
    unsafe {
        scratch_key4(&mut (*scratch).key, flow);
        (*scratch).reverse = (*scratch).key.reverse();
        (*scratch).state = FirewallState {
            last_seen_ns: bpf_ktime_get_ns(),
            age_ns: 0,
            phase: FirewallState::ESTABLISHED,
            reply: 0,
            ..FirewallState::UNTRACKED
        };
        (*scratch).reverse_state = (*scratch).state.reverse();
        (*scratch).reverse_state.track = FirewallState::receiver_track(super::port_number(port));
        publish_scratch(scratch)
    }
}

/// The SYN proxy answered the server's SYN-ACK with the handshake's final ACK
/// itself (`XDP_TX`, so no egress hook saw it). Advance the server-facing state
/// exactly as that ACK would have on its way out, or the connection stays
/// `SYN_RECV` there and every server segment is refused as invalid until the
/// client happens to send one — which a protocol whose server speaks first
/// (SMTP, FTP, SSH, POP, IMAP) never does (DP-31). `flow` is the SYN-ACK as it
/// arrived; its identity is normalised the way the ingress firewall looked it
/// up ([`ct_router_normalize`]), then reversed into the direction the ACK
/// travels. The normalisation is inlined rather than called: one more frame
/// puts the forwarding tail's call chain past the 512-byte stack limit.
#[inline(never)]
pub(super) fn ct_synproxy_acked(flow: &FlowKey) -> StatePublication {
    let Some(scratch) = CT_SCRATCH.get_ptr_mut(0) else {
        return StatePublication::Failed;
    };
    unsafe {
        (*scratch).flow = *flow;
        if !router_canonical(&mut (*scratch).flow) {
            (*scratch).flow = *flow;
        }
        scratch_key4(&mut (*scratch).key, &(*scratch).flow);
        // Reverse in place. An IPv4 TCP key differs from its reverse only in
        // the first address word and the ports; `FirewallKey::reverse` would
        // build two whole keys on a stack the forwarding tail cannot spare.
        let key = &mut (*scratch).key;
        let src = u32::from_ne_bytes([key.src[0], key.src[1], key.src[2], key.src[3]]);
        let dst = u32::from_ne_bytes([key.dst[0], key.dst[1], key.dst[2], key.dst[3]]);
        key.src[..4].copy_from_slice(&dst.to_ne_bytes());
        key.dst[..4].copy_from_slice(&src.to_ne_bytes());
        core::mem::swap(&mut key.src_port, &mut key.dst_port);
        record_scratch(scratch, tcp_flags::ACK, 0)
    }
}

/// Helper success is not an atomic pair transaction or an LRU-retention proof.
/// In particular, never undo the first insert by key after the second fails:
/// another CPU may already have advanced that key. Callers must drop the packet
/// and report the error, while any partial state remains for fenced recovery.
#[inline(always)]
unsafe fn publish_scratch(scratch: *mut Scratch) -> StatePublication {
    publish_state_pair(
        || unsafe {
            FW_FLOWS
                .insert(&(*scratch).key, &(*scratch).state, 0)
                .is_ok()
        },
        || unsafe {
            FW_FLOWS
                .insert(&(*scratch).reverse, &(*scratch).reverse_state, 0)
                .is_ok()
        },
    )
}
