//! Programs for a port without a valid configuration.
//!
//! They replace the firewall's own programs on a hook, so they hold whatever its
//! maps, its gate or its tail calls say. None of them reads the configuration.

use aya_ebpf::{
    bindings::{TC_ACT_SHOT, xdp_action},
    macros::{classifier, map, xdp},
    maps::{LpmTrie, lpm_trie::Key},
    programs::{TcContext, XdpContext},
};
use velstra_common::{
    MAX_RECOVERY_ENTRIES, RECOVERY_KEY_BITS, Recovery, RecoverySource, RecoveryUse, Transport,
    recovery_key, recovery_verdict,
};

use crate::link_layer::raw_ip;

/// Whom [`velstra_recovery`] admits for what, by [`recovery_key`].
#[map]
static RECOVERY_SOURCES: LpmTrie<[u8; 20], u32> =
    LpmTrie::with_max_entries(MAX_RECOVERY_ENTRIES, 0);

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88a8;
const ETHERTYPE_IPV6: u16 = 0x86dd;
/// Below it the field is a length: spanning tree and IS-IS.
const ETHERTYPE_MIN: u16 = 0x0600;
const TCP: u8 = 6;
const UDP: u8 = 17;

/// A guest's port: nothing it sends gets anywhere.
#[xdp]
pub fn velstra_closed(_ctx: XdpContext) -> u32 {
    xdp_action::XDP_DROP
}

/// A guest's port: nothing the host sends or forwards reaches it.
#[classifier]
pub fn velstra_closed_tc(_ctx: TcContext) -> i32 {
    TC_ACT_SHOT as i32
}

/// An uplink: see [`recovery_verdict`].
#[xdp]
pub fn velstra_recovery(ctx: XdpContext) -> u32 {
    if admits(&ctx) == Some(true) {
        xdp_action::XDP_PASS
    } else {
        xdp_action::XDP_DROP
    }
}

#[inline(always)]
fn read<const N: usize>(ctx: &XdpContext, offset: usize) -> Option<[u8; N]> {
    let start = ctx.data() + offset;
    if start + N > ctx.data_end() {
        return None;
    }
    // SAFETY: the bytes lie within the packet.
    Some(unsafe { core::ptr::read_unaligned(start as *const [u8; N]) })
}

#[inline(always)]
fn admits(ctx: &XdpContext) -> Option<bool> {
    if raw_ip(ctx.ingress_ifindex() as u32) {
        // Not a single byte: the verifier derives no bound from that comparison.
        return match read::<20>(ctx, 0)?[0] >> 4 {
            4 => ipv4(ctx, 0),
            6 => ipv6(ctx, 0),
            _ => Some(false),
        };
    }
    let mut offset = 12;
    let mut kind = u16::from_be_bytes(read(ctx, offset)?);
    for _ in 0..2 {
        if kind == ETHERTYPE_VLAN || kind == ETHERTYPE_QINQ {
            offset += 4;
            kind = u16::from_be_bytes(read(ctx, offset)?);
        }
    }
    match kind {
        ETHERTYPE_IPV4 => ipv4(ctx, offset + 2),
        ETHERTYPE_IPV6 => ipv6(ctx, offset + 2),
        ETHERTYPE_ARP => Some(true),
        kind => Some(kind < ETHERTYPE_MIN),
    }
}

#[inline(always)]
fn ipv4(ctx: &XdpContext, offset: usize) -> Option<bool> {
    let header: [u8; 20] = read(ctx, offset)?;
    // A later fragment is worth nothing without the first one.
    if u16::from_be_bytes([header[6], header[7]]) & 0x1fff != 0 {
        return Some(true);
    }
    let length = ((header[0] & 0x0f) as usize) * 4;
    if length < 20 {
        return Some(false);
    }
    let source = [header[12], header[13], header[14], header[15]];
    transport(ctx, offset + length, header[9], &RecoverySource::V4(source))
}

/// Extension headers are refused.
#[inline(always)]
fn ipv6(ctx: &XdpContext, offset: usize) -> Option<bool> {
    let header: [u8; 40] = read(ctx, offset)?;
    let source: [u8; 16] = read(ctx, offset + 8)?;
    transport(ctx, offset + 40, header[6], &RecoverySource::V6(source))
}

#[inline(always)]
fn transport(
    ctx: &XdpContext,
    offset: usize,
    protocol: u8,
    source: &RecoverySource,
) -> Option<bool> {
    let mut packet = Transport {
        protocol,
        source_port: 0,
        destination_port: 0,
        tcp_flags: 0,
    };
    if protocol == TCP || protocol == UDP {
        let [s0, s1, d0, d1] = read(ctx, offset)?;
        packet.source_port = u16::from_be_bytes([s0, s1]);
        packet.destination_port = u16::from_be_bytes([d0, d1]);
    }
    if protocol == TCP {
        packet.tcp_flags = read::<2>(ctx, offset + 12)?[1];
    }
    Some(match recovery_verdict(&packet) {
        Recovery::Admit => true,
        Recovery::Refuse => false,
        Recovery::Ask { service, answer } => {
            let port = packet.destination_port;
            (service && has(recovery_key(RecoveryUse::Service, protocol, port, source)))
                || (answer && has(recovery_key(RecoveryUse::Answer, protocol, 0, source)))
        }
    })
}

#[inline(always)]
fn has(key: [u8; 20]) -> bool {
    let bits = RECOVERY_KEY_BITS + 128;
    RECOVERY_SOURCES.get(Key::new(bits, key)).is_some()
}
