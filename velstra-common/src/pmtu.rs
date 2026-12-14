//! Overlay path MTU: what the encapsulation guard answers when a tenant frame
//! would not fit the underlay once the outer headers are added.
//!
//! The guard used to drop such a frame with only a counter. A sender that set
//! Don't Fragment then never learned why its large packets vanished: TCP
//! stalled on the first full-sized segment, and a UDP application timed out.
//! Now an IPv4 packet with DF set (and nothing else in its fragment field) is
//! answered with ICMP Destination Unreachable / Fragmentation Needed (type 3,
//! code 4, RFC 1191) carrying the tenant-side MTU, and dropped.
//!
//! The rules follow Linux's own answer for a bridged tunnel
//! (`iptunnel_pmtud_check_icmp` / `iptunnel_pmtud_build_icmp`): no answer to a
//! packet without exactly DF, to an ICMP error, to a broadcast or multicast
//! destination, to a source that names no single host, or for an MTU below
//! [`PMTU_ICMP_MIN_MTU`]. The answer comes from the inner destination's address
//! (the host is a transparent bridge on the tenant segment and has no address
//! of its own there) back to the inner source, and leaves through the port the
//! frame came in on, so it never reaches a segment other than the sender's. A
//! frame routed by the symmetric-IRB anycast gateway gets the same answer: the
//! gateway has a MAC but no address here, and the sender needs only the MTU.
//!
//! As everywhere in this crate, the arithmetic lives here and is tested on the
//! host; the data plane only grows the frame, writes these bytes at constant
//! offsets and transmits it.

use crate::{
    forward::ipv4_checksum,
    packet::ip_proto,
    reject::{icmp, icmp_checksum},
};

/// Code 4 under [`icmp::DEST_UNREACHABLE`]: Fragmentation Needed and DF set.
pub const ICMP_FRAG_NEEDED: u8 = 4;

/// Bytes of the offending packet the answer quotes: its option-less IPv4
/// header (20) and the first 8 bytes of its payload — the ports (or the ICMP
/// identifier) the sender needs to find the socket, as RFC 792 requires.
pub const ICMP_FRAG_NEEDED_QUOTE: usize = 28;
/// Bytes the data plane prepends to turn the offending frame into the answer: a
/// fresh IPv4 header (20) and the ICMP header (8). The frame's own IPv4 header
/// then sits exactly where the quote belongs.
pub const ICMP_FRAG_NEEDED_PREPEND: usize = 28;
/// The whole answer on the wire: Ethernet (14) + IPv4 (20) + ICMP (8) + quote.
pub const ICMP_FRAG_NEEDED_FRAME: usize = 14 + 20 + 8 + ICMP_FRAG_NEEDED_QUOTE;
/// IPv4 total length of the answer: IPv4 (20) + ICMP (8) + quote.
pub const ICMP_FRAG_NEEDED_TOTAL_LEN: u16 = (20 + 8 + ICMP_FRAG_NEEDED_QUOTE) as u16;

/// The smallest tenant MTU worth announcing. Linux's tunnel PMTU code answers
/// nothing below it (576 is the datagram size every IPv4 host must accept), and
/// an underlay that small is a misconfiguration the drop counter already shows.
pub const PMTU_ICMP_MIN_MTU: u16 = 576;

/// Sustained rate, in messages per second, of the shared bucket every overlay
/// PMTU answer spends from: Linux's `net.ipv4.icmp_msgs_per_sec` default.
pub const PMTU_ICMP_RATE: u32 = 1000;
/// Burst of that bucket: Linux's `net.ipv4.icmp_msgs_burst` default.
pub const PMTU_ICMP_BURST: u32 = 50;

/// ICMP types that are errors (Linux `icmp_is_err`): an error is never answered
/// with another error (RFC 1122 §3.2.2), or two boxes could trade them forever.
#[inline(always)]
pub const fn icmp_is_error(kind: u8) -> bool {
    matches!(kind, 3 | 4 | 5 | 11 | 12)
}

/// Whether the overlay guard may answer the packet whose IPv4 header is `ip`
/// with Fragmentation Needed for `mtu`.
///
/// `l4_first` is the first byte after the header (the ICMP type when the
/// packet is ICMP) and `eth_dst0` the first byte of its Ethernet destination.
/// Every condition is one Linux applies to the same answer, plus two that the
/// fixed-size quote needs:
///
/// * an option-less IPv4 header (the quote is exactly header + 8 bytes);
/// * a total length that really exceeds `mtu`, so the answer is true;
/// * the fragment field is exactly DF: no MF, no offset — a fragment, or a
///   packet the sender allowed to be fragmented, gets no answer;
/// * `mtu` is at least [`PMTU_ICMP_MIN_MTU`];
/// * no answer to a broadcast or multicast destination (IPv4 or Ethernet), nor
///   to a source in `0/8`, `127/8`, multicast or `255.255.255.255`;
/// * no answer to an ICMP error.
#[inline(always)]
pub const fn icmp_frag_needed_allowed(ip: &[u8; 20], l4_first: u8, eth_dst0: u8, mtu: u16) -> bool {
    let total_len = u16::from_be_bytes([ip[2], ip[3]]);
    let frag = u16::from_be_bytes([ip[6], ip[7]]);
    let (src0, dst0) = (ip[12], ip[16]);
    let src_broadcast = ip[12] == 0xff && ip[13] == 0xff && ip[14] == 0xff && ip[15] == 0xff;
    let dst_broadcast = ip[16] == 0xff && ip[17] == 0xff && ip[18] == 0xff && ip[19] == 0xff;
    ip[0] == 0x45
        && total_len > mtu
        && frag == 0x4000
        && mtu >= PMTU_ICMP_MIN_MTU
        && eth_dst0 & 1 == 0
        && dst0 & 0xf0 != 0xe0
        && !dst_broadcast
        && src0 != 0
        && src0 != 127
        && src0 & 0xf0 != 0xe0
        && !src_broadcast
        && !(ip[9] == ip_proto::ICMP && icmp_is_error(l4_first))
}

/// The IPv4 header of the Fragmentation Needed answering the packet whose
/// header is `ip`: from its destination back to its source, total length
/// [`ICMP_FRAG_NEEDED_TOTAL_LEN`], DF set, TTL 64, checksum filled in.
#[inline(always)]
pub fn icmp_frag_needed_ip_header(ip: &[u8; 20]) -> [u8; 20] {
    let mut h = [0u8; 20];
    h[0] = 0x45;
    h[2..4].copy_from_slice(&ICMP_FRAG_NEEDED_TOTAL_LEN.to_be_bytes());
    h[6] = 0x40; // DF, as Linux sends it
    h[8] = 64;
    h[9] = ip_proto::ICMP;
    h[12..16].copy_from_slice(&ip[16..20]);
    h[16..20].copy_from_slice(&ip[12..16]);
    let checksum = ipv4_checksum(&h);
    h[10..12].copy_from_slice(&checksum.to_be_bytes());
    h
}

/// The 8-byte ICMP header of that answer with its checksum left zero: type 3,
/// code 4, unused 16 bits, then the next-hop MTU (RFC 1191 §4). The checksum
/// covers this header and the quote; [`icmp_frag_needed_message`] fills it in
/// for hosts and tests, the data plane sums the bytes in the frame.
#[inline(always)]
pub const fn icmp_frag_needed_header(mtu: u16) -> [u8; 8] {
    let mtu = mtu.to_be_bytes();
    [
        icmp::DEST_UNREACHABLE,
        ICMP_FRAG_NEEDED,
        0,
        0,
        0,
        0,
        mtu[0],
        mtu[1],
    ]
}

/// The complete ICMP message (header with checksum, then the quote) answering
/// a packet whose first [`ICMP_FRAG_NEEDED_QUOTE`] bytes are `quote`.
pub fn icmp_frag_needed_message(
    quote: &[u8; ICMP_FRAG_NEEDED_QUOTE],
    mtu: u16,
) -> [u8; 8 + ICMP_FRAG_NEEDED_QUOTE] {
    let mut message = [0u8; 8 + ICMP_FRAG_NEEDED_QUOTE];
    message[..8].copy_from_slice(&icmp_frag_needed_header(mtu));
    message[8..].copy_from_slice(quote);
    let checksum = icmp_checksum(&message);
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
    message
}

/// The whole Ethernet frame answering `frame` (at least its first
/// [`ICMP_FRAG_NEEDED_QUOTE`] + 14 bytes), or `None` when it must not be
/// answered. The reference for the data plane, which writes the same bytes.
pub fn plan_icmp_frag_needed(frame: &[u8], mtu: u16) -> Option<[u8; ICMP_FRAG_NEEDED_FRAME]> {
    if frame.len() < 14 + ICMP_FRAG_NEEDED_QUOTE || frame[12..14] != [0x08, 0x00] {
        return None;
    }
    let mut ip = [0u8; 20];
    ip.copy_from_slice(&frame[14..34]);
    if !icmp_frag_needed_allowed(&ip, frame[34], frame[0], mtu) {
        return None;
    }
    let mut quote = [0u8; ICMP_FRAG_NEEDED_QUOTE];
    quote.copy_from_slice(&frame[14..14 + ICMP_FRAG_NEEDED_QUOTE]);
    let mut out = [0u8; ICMP_FRAG_NEEDED_FRAME];
    out[0..6].copy_from_slice(&frame[6..12]);
    out[6..12].copy_from_slice(&frame[0..6]);
    out[12..14].copy_from_slice(&[0x08, 0x00]);
    out[14..34].copy_from_slice(&icmp_frag_needed_ip_header(&ip));
    out[34..].copy_from_slice(&icmp_frag_needed_message(&quote, mtu));
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OverlayConfig, Srv6Config, encap_kind};

    const VM: [u8; 4] = [192, 168, 100, 1];
    const PEER: [u8; 4] = [192, 168, 100, 2];
    const VM_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x0a, 0x01];
    const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x0b, 0x02];

    /// An Ethernet frame carrying an IPv4 packet of `total_len` bytes.
    fn frame(proto: u8, total_len: u16, frag: u16, l4: [u8; 8]) -> Vec<u8> {
        let mut f = vec![0u8; 14 + total_len as usize];
        f[0..6].copy_from_slice(&PEER_MAC);
        f[6..12].copy_from_slice(&VM_MAC);
        f[12..14].copy_from_slice(&[0x08, 0x00]);
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&total_len.to_be_bytes());
        ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        ip[6..8].copy_from_slice(&frag.to_be_bytes());
        ip[8] = 64;
        ip[9] = proto;
        ip[12..16].copy_from_slice(&VM);
        ip[16..20].copy_from_slice(&PEER);
        let checksum = ipv4_checksum(&ip);
        ip[10..12].copy_from_slice(&checksum.to_be_bytes());
        f[14..34].copy_from_slice(&ip);
        f[34..42].copy_from_slice(&l4);
        f
    }

    const UDP: [u8; 8] = [0x9c, 0x40, 0x00, 0x09, 0x05, 0xac, 0, 0];
    const ECHO: [u8; 8] = [8, 0, 0, 0, 0x12, 0x34, 0, 1];
    const DF: u16 = 0x4000;

    fn fold(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        for pair in bytes.chunks(2) {
            sum += u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn tenant_mtu_is_underlay_minus_every_header_the_overlay_adds() {
        let vxlan = OverlayConfig::new([10, 0, 0, 1], [0; 6], 4789, encap_kind::VXLAN, 1500);
        // Outer IPv4 20 + UDP 8 + VXLAN 8, and the inner Ethernet header 14.
        assert_eq!(vxlan.inner_ip_mtu(), 1450);
        let geneve = OverlayConfig::new([10, 0, 0, 1], [0; 6], 6081, encap_kind::GENEVE, 9000);
        assert_eq!(geneve.inner_ip_mtu(), 8950);
        // SRv6 reduced encap: outer IPv6 40 + inner Ethernet 14.
        let srv6 = Srv6Config::new([0; 16], [0; 6], 1500);
        assert_eq!(srv6.inner_ip_mtu(), 1446);
        // Absurd underlays saturate instead of wrapping.
        let tiny = OverlayConfig::new([10, 0, 0, 1], [0; 6], 4789, encap_kind::VXLAN, 40);
        assert_eq!(tiny.inner_ip_mtu(), 0);
        assert_eq!(Srv6Config::new([0; 16], [0; 6], 50).inner_ip_mtu(), 0);
        // The frame guard and the announced MTU describe the same boundary: the
        // largest IP packet that fits is exactly the largest frame minus 14.
        assert_eq!(vxlan.max_inner_len() - 14, vxlan.inner_ip_mtu());
        assert_eq!(srv6.max_inner_len() - 14, srv6.inner_ip_mtu());
    }

    /// The answer is addressed back to the sender from the address it tried,
    /// carries the MTU, quotes the offending header and the first 8 bytes, and
    /// both of its checksums verify independently.
    #[test]
    fn df_udp_gets_fragmentation_needed_with_the_tenant_mtu() {
        let f = frame(ip_proto::UDP, 1468, DF, UDP);
        let out = plan_icmp_frag_needed(&f, 1450).expect("answered");
        // Ethernet: back to the sender, from the MAC it addressed.
        assert_eq!(out[0..6], VM_MAC);
        assert_eq!(out[6..12], PEER_MAC);
        assert_eq!(out[12..14], [0x08, 0x00]);
        // IPv4: from the inner destination to the inner source, ICMP, DF.
        let ip = &out[14..34];
        assert_eq!(ip[0], 0x45);
        assert_eq!(u16::from_be_bytes([ip[2], ip[3]]), 56);
        assert_eq!(u16::from_be_bytes([ip[6], ip[7]]), DF);
        assert_eq!(ip[9], ip_proto::ICMP);
        assert_eq!(ip[12..16], PEER);
        assert_eq!(ip[16..20], VM);
        assert_eq!(fold(ip), 0, "IPv4 header checksum");
        // ICMP: type 3 code 4, next-hop MTU in the low 16 bits of the second word.
        let icmp_msg = &out[34..];
        assert_eq!((icmp_msg[0], icmp_msg[1]), (3, 4));
        assert_eq!(icmp_msg[4..6], [0, 0]);
        assert_eq!(u16::from_be_bytes([icmp_msg[6], icmp_msg[7]]), 1450);
        assert_eq!(icmp_msg[8..], f[14..42]);
        assert_eq!(fold(icmp_msg), 0, "ICMP checksum");
        assert_eq!(out.len(), 70);
    }

    #[test]
    fn df_echo_and_tcp_are_answered_too() {
        assert!(plan_icmp_frag_needed(&frame(ip_proto::ICMP, 1468, DF, ECHO), 1450).is_some());
        let syn = [0x9c, 0x40, 0x00, 0x50, 0, 0, 0, 1];
        assert!(plan_icmp_frag_needed(&frame(ip_proto::TCP, 1500, DF, syn), 1450).is_some());
    }

    /// The MTU travels in the answer, so different underlays (and the
    /// different overheads of VXLAN and SRv6) give different answers.
    #[test]
    fn the_announced_mtu_follows_the_overlay_that_refused_the_frame() {
        let f = frame(ip_proto::UDP, 1468, DF, UDP);
        let vxlan = plan_icmp_frag_needed(&f, 1450).unwrap();
        let srv6 = plan_icmp_frag_needed(&f, 1446).unwrap();
        assert_eq!(u16::from_be_bytes([vxlan[40], vxlan[41]]), 1450);
        assert_eq!(u16::from_be_bytes([srv6[40], srv6[41]]), 1446);
        assert_ne!(vxlan[36..38], srv6[36..38], "checksum covers the MTU");
        assert_eq!(fold(&srv6[34..]), 0);
    }

    #[test]
    fn without_exactly_df_nothing_is_answered() {
        // No DF: the sender allowed fragmentation; the guard drops silently.
        assert!(plan_icmp_frag_needed(&frame(ip_proto::UDP, 1468, 0, UDP), 1450).is_none());
        // DF with MF or an offset is not a packet any sender emits whole.
        assert!(
            plan_icmp_frag_needed(&frame(ip_proto::UDP, 1468, DF | 0x2000, UDP), 1450).is_none()
        );
        assert!(plan_icmp_frag_needed(&frame(ip_proto::UDP, 1468, DF | 5, UDP), 1450).is_none());
        // A first fragment without DF either.
        assert!(plan_icmp_frag_needed(&frame(ip_proto::UDP, 1468, 0x2000, UDP), 1450).is_none());
    }

    #[test]
    fn icmp_errors_are_never_answered_but_informational_icmp_is() {
        for kind in [3u8, 4, 5, 11, 12] {
            let l4 = [kind, 0, 0, 0, 0, 0, 0, 0];
            assert!(
                plan_icmp_frag_needed(&frame(ip_proto::ICMP, 1468, DF, l4), 1450).is_none(),
                "ICMP type {kind} is an error"
            );
        }
        for kind in [0u8, 8, 13, 14] {
            let l4 = [kind, 0, 0, 0, 0, 0, 0, 0];
            assert!(plan_icmp_frag_needed(&frame(ip_proto::ICMP, 1468, DF, l4), 1450).is_some());
        }
        // An error type byte in a UDP packet is just a port.
        let udp = [3, 0, 0, 9, 0, 0, 0, 0];
        assert!(plan_icmp_frag_needed(&frame(ip_proto::UDP, 1468, DF, udp), 1450).is_some());
    }

    #[test]
    fn group_destinations_and_non_unicast_sources_are_never_answered() {
        let base = frame(ip_proto::UDP, 1468, DF, UDP);
        let with = |offset: usize, bytes: &[u8]| {
            let mut f = base.clone();
            f[offset..offset + bytes.len()].copy_from_slice(bytes);
            f
        };
        assert!(plan_icmp_frag_needed(&base, 1450).is_some());
        // Ethernet group destination.
        assert!(plan_icmp_frag_needed(&with(0, &[0x01]), 1450).is_none());
        // Multicast and limited-broadcast destinations.
        assert!(plan_icmp_frag_needed(&with(30, &[224, 0, 0, 251]), 1450).is_none());
        assert!(plan_icmp_frag_needed(&with(30, &[239, 1, 2, 3]), 1450).is_none());
        assert!(plan_icmp_frag_needed(&with(30, &[255, 255, 255, 255]), 1450).is_none());
        // Sources naming no single host.
        for src in [
            [0, 0, 0, 0],
            [0, 1, 2, 3],
            [127, 0, 0, 1],
            [224, 0, 0, 1],
            [255; 4],
        ] {
            assert!(
                plan_icmp_frag_needed(&with(26, &src), 1450).is_none(),
                "source {src:?}"
            );
        }
        // A directed broadcast or class-E source is still one address on the
        // wire; Linux answers those and so do we.
        assert!(plan_icmp_frag_needed(&with(26, &[10, 255, 255, 255]), 1450).is_some());
    }

    #[test]
    fn only_a_packet_that_really_exceeds_a_sane_mtu_is_answered() {
        // Exactly the MTU fits: nothing to announce (the frame was refused for
        // trailing bytes beyond the IP packet, not for the packet's size).
        assert!(plan_icmp_frag_needed(&frame(ip_proto::UDP, 1450, DF, UDP), 1450).is_none());
        assert!(plan_icmp_frag_needed(&frame(ip_proto::UDP, 1451, DF, UDP), 1450).is_some());
        // Below 576 Linux does not announce, and neither do we.
        assert!(plan_icmp_frag_needed(&frame(ip_proto::UDP, 1468, DF, UDP), 575).is_none());
        assert!(plan_icmp_frag_needed(&frame(ip_proto::UDP, 1468, DF, UDP), 576).is_some());
    }

    #[test]
    fn ip_options_and_non_ipv4_frames_are_not_quoted() {
        let mut options = frame(ip_proto::UDP, 1468, DF, UDP);
        options[14] = 0x46;
        assert!(plan_icmp_frag_needed(&options, 1450).is_none());
        let mut v6 = frame(ip_proto::UDP, 1468, DF, UDP);
        v6[12..14].copy_from_slice(&[0x86, 0xdd]);
        assert!(plan_icmp_frag_needed(&v6, 1450).is_none());
        assert!(plan_icmp_frag_needed(&[0u8; 41], 1450).is_none());
    }

    /// The data plane writes the header and sums the frame bytes itself; the
    /// reference message must agree with the crate's general ICMP checksum.
    #[test]
    fn message_checksum_matches_the_crate_icmp_checksum() {
        let f = frame(ip_proto::UDP, 1468, DF, UDP);
        let mut quote = [0u8; ICMP_FRAG_NEEDED_QUOTE];
        quote.copy_from_slice(&f[14..42]);
        let message = icmp_frag_needed_message(&quote, 1450);
        let mut zeroed = message;
        zeroed[2..4].copy_from_slice(&[0, 0]);
        assert_eq!(
            icmp_checksum(&zeroed).to_be_bytes(),
            [message[2], message[3]]
        );
        assert_eq!(zeroed[..8], icmp_frag_needed_header(1450));
    }

    #[test]
    fn the_answer_rate_is_bounded_like_linux_icmp() {
        let mut bucket = crate::RateBucket::new(PMTU_ICMP_RATE, PMTU_ICMP_BURST);
        let t0 = 1_000_000_000u64;
        let sent = (0..200).filter(|_| bucket.take(t0)).count();
        assert_eq!(sent, PMTU_ICMP_BURST as usize, "a burst drains to the cap");
        // One millisecond later exactly one more message has been earned.
        assert!(bucket.take(t0 + 1_000_000));
        assert!(!bucket.take(t0 + 1_000_000));
    }
}
