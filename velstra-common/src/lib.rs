//! # velstra-common
//!
//! Shared, dependency-light building blocks for the Velstra SDN stack.
//!
//! This crate is the contract between the **data plane** (`velstra-ebpf`,
//! compiled to eBPF/XDP and running in kernel space) and the **control plane**
//! (`velstra`, the user-space daemon). Everything that both sides must agree
//! on lives here:
//!
//! * the **binary layout of every BPF map key/value** ([`GlobalConfig`],
//!   [`PortKey`], the per-CPU statistics indexed by [`Counter`]),
//! * the **firewall policy** itself ([`decide`]), expressed as a pure function
//!   so the exact same verdict logic runs in the kernel *and* in the unit-test
//!   suite, and
//! * a **reference packet parser** ([`parse::parse_frame`]) that mirrors, on a
//!   safe `&[u8]`, what the XDP program does on raw packet pointers.
//!
//! ## `no_std`
//!
//! The crate is `#![no_std]` for normal builds so it can be linked into the
//! eBPF object, but switches to `std` under `cfg(test)` so the logic can be
//! exercised with the regular test harness (`cargo test -p velstra-common`).
//! It pulls in **no** external dependencies in its default configuration; the
//! optional `user` feature only adds `aya` to provide the [`aya::Pod`] marker
//! impls the user-space map API requires.
//!
//! ## Feature flags
//!
//! * `user` — enable [`aya::Pod`] implementations for the map types. The
//!   control-plane crate turns this on; the eBPF crate does not need it.
#![cfg_attr(not(test), no_std)]

mod alias;
mod cgnat;
mod cidr;
mod config;
mod conntrack;
mod dhcp;
mod firewall_session;
mod flow_admission;
mod forward;
mod fragment_guard;
mod icmp_related;
mod icmpv6;
mod lb;
mod mac;
mod masquerade;
mod mss;
mod npt;
mod overlay;
mod packet;
pub mod parse;
mod pmtu;
mod policy;
mod portal;
mod ratelimit;
mod recovery;
mod reject;
mod segment;
pub mod spb;
pub mod srv6;
mod state_publication;
mod synproxy;
mod tcp_key;
mod tcp_packet;
mod tcp_state;
mod telemetry;

pub use alias::{
    AliasSet, MAC_ALIAS_ENTRIES, MAX_ALIAS_PES, NO_ALIAS, alias_flow, alias_index, alias_pick,
    mix32,
};
pub use cgnat::CgnatLayout;
pub use cidr::{Cidr4, Cidr6, CidrError, mask_v4, mask_v6, parse_cidr_v4, parse_cidr_v6};
pub use config::{ConfigFlags, GlobalConfig, SourceValidation};
pub use conntrack::{
    ConntrackTimeouts, FirewallKey, FirewallState, HALF_CLOSE_MIN_S, RESET_WINDOW_MAX, ResetCheck,
    nat_lifetime,
};
pub use dhcp::{
    DHCP_FIB_NOT_FORWARDED, dhcp_fib_is_local, dhcpv4_reply_matches, steers_ipv4, steers_ipv6,
};
pub use firewall_session::{FirewallSession, FirewallSessionKey, SessionDirection, SessionError};
pub use flow_admission::{
    Revalidation, RuleTables, opening_verdict_v4, revalidate, rule_winner_v4,
};
pub use forward::{
    ForwardOutcome, Rewrite, RouteEntry, csum_replace_u16, decrement_ttl, ipv4_checksum,
    plan_forward,
};
pub use fragment_guard::{
    FRAGMENT_HOOK_EGRESS, FRAGMENT_HOOK_INGRESS, FRAGMENT_NAT_TIMEOUT_NS, FragmentKey, FragmentNat,
    FragmentPosition, forwarded_masquerade_fragment_drops,
};
pub use icmp_related::{
    RelatedChecksums, related_checksum_copy_length, related_checksums,
    related_hairpin_firewall_candidate, related_icmp_error,
};
pub use icmpv6::{
    ICMPV6_ERROR_QUOTE, MLD_HOP_LIMIT, ND_HOP_LIMIT, QUOTE_EXT_MAX, QuoteStep, icmpv6_link_control,
    icmpv6_type, quote_ext_step, related_icmpv6_error, related_icmpv6_key,
};
pub use lb::{
    Backend, FlowKey, FlowState, Nat, PortFwd, ServiceKey, ServiceValue, plan_dnat,
    plan_icmp_echo_nat, plan_nat, select_backend, session_hash,
};
pub use mac::{MacError, parse_mac};
pub use masquerade::{
    MasqueradeCommit, NAPT_WINDOW, NaptClaim, NaptDomain, NaptSlot, UNADDRESSED, legacy_napt_seed,
    masquerade_commit, napt_binding_matches, napt_claim, napt_find_existing, napt_port, napt_seed,
    napt_slot, nat_entry_replaceable, unaddressed_uplink_drops,
};
pub use mss::{ipv6_mss_ceiling, mss_clamp_csum_operands};
pub use npt::{Npt66, npt66_rewrite, oc_add};
pub use overlay::{
    ARP_REPLY, ARP_REQUEST, ArpEntry, ArpKey, ArpReply, ETHERTYPE_ARP, Encap, FloodSet,
    GENEVE_PORT, ICMPV6_NEIGHBOR_ADVERT, ICMPV6_NEIGHBOR_SOLICIT, ICMPV6_REDIRECT,
    ICMPV6_ROUTER_ADVERT, IrbEndpoint, IrbRewrite, LocalMac, LocalMacKey, MAX_FLOOD_VTEPS,
    MacFdbKey, ND_NA_MSG_LEN, NaReply, NdKey, OVERLAY_OUTER_LEN, OverlayConfig, TunnelEndpoint,
    TunnelKey, UNDERLAY_LISTED, UNDERLAY_NEVER, UNDERLAYS_ARE_LISTED, VXLAN_PORT, build_encap,
    checksums, decode_vni, encap_kind, icmpv6_checksum, is_overlay_dport, may_unwrap,
    overlay_src_port, plan_arp_reply, plan_irb, plan_na_reply, write_encap,
};
pub use packet::{
    ETHERTYPE_IPV4, ETHERTYPE_IPV6, IEEE_8023_MAX_LENGTH, MAX_PRIORITY_TAGS, PORT_BLOCKLIST,
    PORT_CHECK_STRICT_SOURCE, PORT_ENFORCE_MAC, PORT_ENFORCE_V4, PORT_ENFORCE_V6, PORT_GUEST,
    PORT_POLICED, PORT_ROUTER, PORT_STRICT_LINK_LOCAL, PacketMeta, PolicyId, PortAddr4, PortAddr6,
    PortBinding, PortKey, PortNumber, RawFraming, ScopedAddr, ScopedAddr6, ScopedDstPortKey,
    ScopedDstPortKey6, ScopedMac, ScopedPortKey, ScopedSrcPortKey, ScopedSrcPortKey6, VLAN_TAG_LEN,
    ethertype_is_link_control, ethertype_passes_unfiltered, hides_ip, icmp_reply_probe,
    icmp_type_key, icmp_type_probe, ip_proto, ipv4_options_refused, ipv6_ext_len, is_ipv6_ext,
    is_priority_tag, is_vlan_tag, llc_passes_unfiltered, lpm_key_addr, raw_ip_framing, vlan_tag,
};
pub use parse::{ParseResult, parse_frame};
pub use pmtu::{
    ICMP_FRAG_NEEDED, ICMP_FRAG_NEEDED_FRAME, ICMP_FRAG_NEEDED_PREPEND, ICMP_FRAG_NEEDED_QUOTE,
    ICMP_FRAG_NEEDED_TOTAL_LEN, PMTU_ICMP_BURST, PMTU_ICMP_MIN_MTU, PMTU_ICMP_RATE,
    icmp_frag_needed_allowed, icmp_frag_needed_header, icmp_frag_needed_ip_header,
    icmp_frag_needed_message, icmp_is_error, plan_icmp_frag_needed,
};
pub use policy::{
    Action, CLOSED_PROGRAM, CONFIG_FAILED, CONFIG_READY, CONFIG_UPDATING, Counter, MAX_BLOCKLIST,
    MAX_RULE_LIMITS, PORT_RULE_IN_ONLY, PORT_RULE_LOG, PORT_RULE_OUT_ONLY, PORT_RULE_PRESENT,
    PORT_RULE_V4_ONLY, PORT_RULE_V6_ONLY, StateFacts, VERDICT_REASONS, Verdict,
    admit_egress_icmp_error, admit_established_egress_reply, blocklist_refuses_egress,
    blocklist_refuses_ingress, decide, decide_egress, egress_posture, port_rule_action,
    port_rule_bits, port_rule_denies, port_rule_excluded, port_rule_limit, port_rule_logs,
    port_rule_present, port_rule_value, port_rule_winner, port_rule_with_limit, stateful_verdict,
};
pub use portal::{
    PortalClientKey, PortalGate, PortalSeenKey, gate_admits_unauthenticated, v6_source_is_v4_mapped,
};
pub use ratelimit::RateBucket;
pub use recovery::{
    MAX_RECOVERY_ENTRIES, RECOVERY_KEY_BITS, Recovery, RecoverySource, RecoveryUse, Transport,
    is_overlay, recovery_key, recovery_verdict,
};
pub use reject::{
    ICMP_UNREACH_FRAME, ICMP_UNREACH_PREPEND, ICMP_UNREACH_QUOTE, ICMP_UNREACH_TOTAL_LEN,
    ICMPV6_UNREACH_FRAME, ICMPV6_UNREACH_PREPEND, ICMPV6_UNREACH_QUOTE, IcmpUnreach, Icmpv6Unreach,
    TcpRst, icmp, icmp_checksum, icmpv6_error_allowed, icmpv6_port_unreachable_checksum,
    plan_icmp_unreachable, plan_icmpv6_port_unreachable, plan_tcp_rst, plan_tcp_rst_v6, tcp_flags,
};
pub use segment::{EsMeta, EsPort, EsVerdict, MAX_ES_PEERS, es_verdict};
pub use srv6::{
    SRV6_L2_OUTER_LEN, Srv6Config, Srv6Encap, Srv6Endpoint, Srv6FloodSet, Srv6IrbEndpoint,
    Srv6LocalSid, Srv6Sid, Srv6SidKey, build_service_sid, build_srv6_encap, decode_service_sid,
    plan_srv6_irb, write_srv6_encap,
};
pub use state_publication::{StatePublication, publish_state_pair};
pub use synproxy::{
    EPOCH_SHIFT, MSS_TABLE, SPLICE_POLICY, SYNTH_WINDOW, SynFlow, SynProxyCfg, SynProxyKey,
    TcpSynth, check_cookie, csum_replace_u32, epoch_of, firewall_claim, make_cookie, mss_index,
    nat_claim, plan_server_ack, plan_server_syn, plan_syn_ack, seq_delta, splice_key,
    translate_to_client, translate_to_server,
};
pub use tcp_key::TcpSessionKey;
pub use tcp_packet::{TcpChecksumState, TcpPacket, TcpPacketError, parse_tcp_packet};
pub use tcp_state::{
    TCP_SCALE_ABSENT, TCP_SEGMENT_VALIDATED, TCP_STATE_ABI, TcpDecision, TcpDisposition, TcpPeer,
    TcpReason, TcpSegment, TcpSession, TcpSnapshot,
};
pub use telemetry::{PacketEvent, RuleCounterKey, RuleCounters, tag_rule, winning_tagged_rule};
