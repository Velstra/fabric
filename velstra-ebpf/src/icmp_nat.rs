//! Identifier-aware ICMP echo SNAT. Separate tails keep NAT and conntrack
//! processing within the kernel's per-call-chain stack limit.
use aya_ebpf::{
    bindings::{TC_ACT_OK, TC_ACT_SHOT, xdp_action},
    helpers::bpf_ktime_get_ns,
    macros::{classifier, xdp},
    programs::{TcContext, XdpContext},
};
use velstra_common::{
    CgnatLayout, Counter, FlowKey, FlowState, NaptClaim, NaptSlot, ip_proto, napt_claim, napt_port,
    napt_seed, napt_slot, plan_icmp_echo_nat,
};

use super::{
    CONNTRACK, FW_FLOWS, IFACE_POLICY, MASQUERADE, O_IP_CSUM, O_IP_DST, O_IP_ID, O_IP_SRC, SCRATCH,
    VELSTRA_PROGS, account_flow, account_masquerade_binding, bump, claim_masquerade_nat,
    conntrack::{ct_control, ct_key4, ct_record, timeouts},
    epoch, existing_napt_port, frag_nat, link_layer, masquerade_source_exempt, ptr_at,
};

const ICMP: usize = 34;
const CHECK: usize = ICMP + 2;
const ID: usize = ICMP + 4;

#[xdp]
pub fn velstra_icmp_nat(ctx: XdpContext) -> u32 {
    let before = epoch::snapshot();
    let action = reply(&ctx).unwrap_or(xdp_action::XDP_DROP);
    if epoch::unchanged(before) {
        link_layer::finish_xdp(&ctx, action)
    } else {
        xdp_action::XDP_DROP
    }
}

#[inline(always)]
fn reply(ctx: &XdpContext) -> Result<u32, ()> {
    let scratch = SCRATCH.get(0).ok_or(())?;
    // RELATED admission occurred in the ordinary policy path. Recompute the
    // binding here rather than trusting a stale scratch decision; do not
    // account/refresh or insert any NAT/firewall state for an error message.
    if super::icmp_related::error_probe(scratch.icmp_type) {
        if super::icmp_related::classify_xdp(ctx, scratch.policy_id) {
            super::icmp_related::translate_xdp(ctx, scratch.policy_id)?;
            bump(Counter::EstablishedAllowed);
            return Ok(xdp_action::XDP_PASS);
        }
        // Policy explicitly admitted an ordinary, unrelated/non-NAT error.
        // Never give it a translation or create a reverse permission.
        return forward(ctx);
    }
    if scratch.ihl_bytes != 20 {
        return forward(ctx);
    }
    let echo = unsafe { *ptr_at::<[u8; 8]>(ctx, ICMP)? };
    if echo[0] != 0 || echo[1] != 0 {
        return forward(ctx);
    }
    let id = u16::from_be_bytes([echo[4], echo[5]]);
    let key = FlowKey::new(
        scratch.policy_id,
        scratch.src_addr,
        scratch.dst_addr,
        0,
        id,
        ip_proto::ICMP,
    );
    let Some(state) = account_flow(&key, (ctx.data_end() - ctx.data()) as u64, 0) else {
        return forward(ctx);
    };
    // Identification and fragment word of a fragmented echo reply (DP-05).
    let ident = unsafe { *ptr_at::<[u8; 4]>(ctx, O_IP_ID)? };
    let nat = plan_icmp_echo_nat(
        scratch.dst_addr,
        state.nat_ip,
        id,
        state.nat_port,
        scratch.checksum,
        u16::from_be_bytes([echo[2], echo[3]]),
    );
    let data = ctx.data();
    if data + ICMP + 8 > ctx.data_end() {
        return Err(());
    }
    unsafe {
        *((data + O_IP_DST) as *mut [u8; 4]) = nat.new_ip;
        *((data + O_IP_CSUM) as *mut [u8; 2]) = nat.new_ip_checksum.to_be_bytes();
        *((data + CHECK) as *mut [u8; 2]) = nat.new_l4_checksum.to_be_bytes();
        *((data + ID) as *mut [u8; 2]) = nat.new_port.to_be_bytes();
    }
    frag_nat::note_first(
        u32::from_ne_bytes(scratch.src_addr),
        u32::from_ne_bytes(scratch.dst_addr),
        frag_nat::meta(
            ip_proto::ICMP,
            frag_nat::HOOK_INGRESS,
            u16::from_be_bytes([ident[2], ident[3]]),
            u16::from_be_bytes([ident[0], ident[1]]),
            0,
        ),
        u32::from_ne_bytes(scratch.src_addr),
        u32::from_ne_bytes(nat.new_ip),
    );
    bump(Counter::from_u32(scratch.fw_counter).unwrap_or(Counter::PassedRule));
    Ok(xdp_action::XDP_PASS)
}

#[inline(always)]
fn forward(ctx: &XdpContext) -> Result<u32, ()> {
    // Ordinary ICMP still needs overlay/local-port/routing transforms. Only a
    // matching SNAT reply terminates here. A missing forwarding tail fails closed.
    let _ = unsafe { VELSTRA_PROGS.tail_call(ctx, 0) };
    Ok(xdp_action::XDP_DROP)
}

#[classifier]
pub fn velstra_egress_icmp(ctx: TcContext) -> i32 {
    let before = epoch::egress_snapshot();
    let action = request(&ctx).unwrap_or_else(|()| {
        bump(Counter::EgressDropped);
        TC_ACT_SHOT as i32
    });
    if epoch::unchanged(before) {
        link_layer::finish_tc(&ctx, action)
    } else {
        TC_ACT_SHOT as i32
    }
}

/// A non-echo-request ICMP message on a masquerade uplink: true when it may
/// leave untranslated. Only the box's own sources, and the reply to a routed,
/// WAN-initiated echo that policy admitted, may; anything else would leak an
/// inside source (DP-04). Its own frame keeps the firewall key off the
/// translation path's stack.
#[inline(never)]
fn untranslated_icmp_allowed(ctx: &TcContext, index: u32, policy: u32, icmp: usize) -> bool {
    let Ok(ip) = ctx.load::<[u8; 20]>(14) else {
        return false;
    };
    let Some(public) = (unsafe { MASQUERADE.get(&index) }).copied() else {
        return false;
    };
    let source = [ip[12], ip[13], ip[14], ip[15]];
    if masquerade_source_exempt(index, source, public) {
        return true;
    }
    let Ok(head) = ctx.load::<[u8; 1]>(icmp) else {
        return false;
    };
    if head[0] != 0 {
        return false;
    }
    let key = ct_key4(
        FlowKey::new(
            policy,
            source,
            [ip[16], ip[17], ip[18], ip[19]],
            0,
            0,
            ip_proto::ICMP,
        ),
        ctx.data(),
        ctx.data_end(),
        icmp,
    );
    let Some(state) = (unsafe { FW_FLOWS.get(&key) }) else {
        return false;
    };
    state.reply == 1
        && state.classify(ip_proto::ICMP, 0, unsafe { bpf_ktime_get_ns() }, timeouts()) == 1
}

#[inline(always)]
fn request(ctx: &TcContext) -> Result<i32, ()> {
    let ip: [u8; 20] = ctx.load(14).map_err(|_| ())?;
    if ip[0] >> 4 != 4 || ip[9] != ip_proto::ICMP {
        return Ok(TC_ACT_OK as i32);
    }
    let index = unsafe { (*ctx.skb.skb).ifindex };
    let policy = unsafe { IFACE_POLICY.get(&index) }.copied().unwrap_or(0);
    let Some(public) = (unsafe { MASQUERADE.get(&index) }).copied() else {
        return Err(());
    };
    let source = [ip[12], ip[13], ip[14], ip[15]];
    let remote = [ip[16], ip[17], ip[18], ip[19]];
    if ip[0] != 0x45 || u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff != 0 {
        // IPv4 options (the echo translation below needs constant offsets
        // within this tail's stack budget) and later fragments (translated or
        // refused before this tail) leave only from the box's own sources:
        // refused, never leaked with an inside source (DP-04, DP-05).
        if masquerade_source_exempt(index, source, public) {
            return Ok(TC_ACT_OK as i32);
        }
        bump(Counter::EgressNatUnsupportedDropped);
        return Err(());
    }
    let echo: [u8; 8] = ctx.load(ICMP).map_err(|_| ())?;
    if echo[0] != 8 || echo[1] != 0 {
        // Only echo requests have an identifier to translate.
        if untranslated_icmp_allowed(ctx, index, policy, ICMP) {
            return Ok(TC_ACT_OK as i32);
        }
        bump(Counter::EgressNatUnsupportedDropped);
        return Err(());
    }
    let original_id = u16::from_be_bytes([echo[4], echo[5]]);
    if source != public {
        let seed = napt_seed(source, remote, original_id, 0);
        let bytes = (ctx.data_end() - ctx.data()) as u64;
        let flow = FlowKey::new(policy, source, remote, original_id, 0, ip_proto::ICMP);
        // As with TCP/UDP, a live owned identifier later in the window wins
        // over an earlier vacancy. This preserves the established public ID.
        // ICMP keeps its existing candidate seed/range and has no CGNAT layout.
        let mut mapped = existing_napt_port(&flow, source, public, &CgnatLayout::default(), seed);
        if mapped != 0 {
            let key = FlowKey::new(policy, remote, public, 0, mapped, ip_proto::ICMP);
            if !account_masquerade_binding(&key, source, original_id, bytes) {
                mapped = 0;
            }
        }
        let state = FlowState::masquerade(source, original_id);
        for probe in 0..8 {
            if mapped != 0 {
                break;
            }
            let candidate = napt_port(seed, probe);
            let key = FlowKey::new(policy, remote, public, 0, candidate, ip_proto::ICMP);
            let observed = napt_slot(unsafe { CONNTRACK.get(&key) }, source, original_id);
            match napt_claim(
                observed,
                || match claim_masquerade_nat(&key, &state, bytes) {
                    0 => Ok(()),
                    error => Err(error),
                },
                || {
                    matches!(
                        napt_slot(unsafe { CONNTRACK.get(&key) }, source, original_id),
                        NaptSlot::Owned
                    )
                },
            ) {
                NaptClaim::Existing => {
                    if account_masquerade_binding(&key, source, original_id, bytes) {
                        mapped = candidate;
                    }
                }
                NaptClaim::Inserted => mapped = candidate,
                NaptClaim::Busy => {
                    // Foreign expiry is not atomic ownership permission. Do
                    // not account it, delete it, or emit using its public ID.
                }
                NaptClaim::Failed => {
                    bump(Counter::EgressNatClaimFailed);
                    return Err(());
                }
            }
        }
        if mapped == 0 {
            bump(Counter::EgressNatNoCandidate);
            return Err(());
        }
        let from = u32::from_ne_bytes(source) as u64;
        let to = u32::from_ne_bytes(public) as u64;
        ctx.l3_csum_replace(O_IP_CSUM, from, to, 4)
            .map_err(|_| ())?;
        ctx.l4_csum_replace(
            CHECK,
            u16::from_ne_bytes(original_id.to_be_bytes()) as u64,
            u16::from_ne_bytes(mapped.to_be_bytes()) as u64,
            2,
        )
        .map_err(|_| ())?;
        ctx.store(O_IP_SRC, &public, 0).map_err(|_| ())?;
        ctx.store(ID, &mapped.to_be_bytes(), 0).map_err(|_| ())?;
        frag_nat::note_first(
            u32::from_ne_bytes(source),
            u32::from_ne_bytes(remote),
            frag_nat::meta(
                ip_proto::ICMP,
                frag_nat::HOOK_EGRESS,
                u16::from_be_bytes([ip[6], ip[7]]),
                u16::from_be_bytes([ip[4], ip[5]]),
                0,
            ),
            u32::from_ne_bytes(public),
            u32::from_ne_bytes(remote),
        );
    }
    let key = ct_key4(
        FlowKey::new(policy, public, remote, 0, 0, ip_proto::ICMP),
        ctx.data(),
        ctx.data_end(),
        ICMP,
    );
    if ct_record(
        &key,
        ct_control(ctx.data(), ctx.data_end(), ICMP, ip_proto::ICMP),
        0,
    )
    .failed()
    {
        bump(Counter::FirewallStateWriteFailed);
        return Err(());
    }
    if source != public {
        bump(Counter::EgressMasqueraded);
    }
    Ok(TC_ACT_OK as i32)
}
