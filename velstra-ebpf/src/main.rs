#![no_std]
#![no_main]

//! # Velstra data plane (XDP)
//!
//! The kernel-space half of Velstra: a single XDP program, attached at the
//! earliest possible point in the receive path (the NIC driver, before the
//! kernel allocates an `sk_buff`), that decides the fate of every incoming
//! packet in a handful of instructions.
//!
//! ## What it does
//!
//! For each frame it parses Ethernet → IPv4 → (TCP/UDP ports) with strict bounds
//! checks, then runs three stages, each driven by maps the control plane fills:
//!
//! 1. **Firewall (Phase 1):** [`velstra_common::decide`] → `XDP_DROP` or pass.
//! 2. **Load balancer + NAT (Phase 3):** a tracked flow (`CONNTRACK`) or a new
//!    connection to a `SERVICES` VIP is NAT-rewritten ([`plan_nat`]) — DNAT to a
//!    backend on the way in, SNAT back to the VIP on the reply path — and passed
//!    for the kernel to route.
//! 3. **Router/switch (Phase 2):** a matching `ROUTES` entry rewrites the L2
//!    header ([`plan_forward`]) and `XDP_REDIRECT`s it out another interface.
//!
//! Each stage either takes over the verdict or falls through to the next; a
//! packet that survives all three is passed to the kernel stack.
//!
//! ## Maps (the control-plane interface)
//!
//! | Map            | Type            | Purpose                                    |
//! |----------------|-----------------|--------------------------------------------|
//! | `IFACE_POLICY` | `HashMap`       | ingress ifindex → policy id (per-tenant)   |
//! | `CONFIG`       | `HashMap`       | policy id → [`GlobalConfig`]               |
//! | `BLOCKLIST`    | `LpmTrie`       | `(policy, src CIDR)` drop list (DDoS lever)|
//! | `BLOCKLIST6`   | `LpmTrie`       | `(policy, src IPv6 CIDR)` drop list        |
//! | `PORT_RULES`   | `LpmTrie`       | `(policy, proto, dport, src CIDR)` → action |
//! | `ROUTES`      | `LpmTrie`        | Dest-IP prefix → [`RouteEntry`] (Phase 2)  |
//! | `TX_PORTS`    | `DevMapHash`     | Redirect device map (Phase 2)              |
//! | `SERVICES`    | `HashMap`        | `ServiceKey` → backend window (Phase 3)    |
//! | `BACKENDS`    | `Array`          | Flat backend pool (Phase 3)                |
//! | `CONNTRACK`   | `LruHashMap`     | Flow 5-tuple → NAT target/direction (Ph 3) |
//! | `STATS`       | `PerCpuArray`    | Lock-free counters indexed by [`Counter`]  |
//!
//! Per-CPU stats mean the hot path never contends a lock or a shared cache
//! line; the control plane sums across CPUs when it reports.
//!
//! All the *decision logic* — the firewall policy, the forwarding plan, the DNAT
//! arithmetic — lives in `velstra-common` and is unit tested there, so the
//! kernel and the tests can never disagree.

use aya_ebpf::{
    bindings::{
        BPF_F_MARK_MANGLED_0, BPF_F_PSEUDO_HDR, BPF_FIB_LKUP_RET_FWD_DISABLED,
        BPF_FIB_LKUP_RET_NO_NEIGH, BPF_FIB_LKUP_RET_NOT_FWDED, BPF_FIB_LKUP_RET_SUCCESS,
        BPF_NOEXIST, TC_ACT_OK, TC_ACT_SHOT, bpf_fib_lookup, xdp_action, xdp_md,
    },
    helpers::{
        bpf_check_mtu, bpf_fib_lookup as fib_lookup, bpf_get_current_pid_tgid,
        bpf_ktime_get_boot_ns, bpf_ktime_get_ns, bpf_skb_change_tail, bpf_skb_load_bytes,
        bpf_skb_store_bytes, bpf_xdp_adjust_head, bpf_xdp_adjust_tail, bpf_xdp_load_bytes,
    },
    macros::{classifier, map, raw_tracepoint, xdp},
    maps::{
        Array, DevMapHash, HashMap, LpmTrie, LruHashMap, PerCpuArray, ProgramArray, lpm_trie::Key,
    },
    programs::{RawTracePointContext, TcContext, XdpContext},
};
mod answer;
mod conntrack;
mod deferred_nat;
mod egress_vlan;
mod epoch;
mod frag_nat;
mod generic_nat;
mod icmp_nat;
mod icmp_related;
mod ingress;
mod link_layer;
mod napt_domain;
mod pmtu;
mod priority_tag;
mod reject_v6;
mod segment;
mod telemetry;
mod tenant;
use aya_log_ebpf::info;
use conntrack::{
    ct_classify, ct_classify_egress, ct_control, ct_cookie_admitted, ct_dhcp_answer, ct_is_answer,
    ct_is_routed_reply4, ct_key4, ct_key6, ct_record, ct_record_wire4, ct_router_normalize,
    ct_router_open, ct_seed_reply, ct_synproxy_acked, ct_verify_reset,
};
use network_types::{
    eth::EthHdr,
    ip::{Ipv4Hdr, Ipv6Hdr},
};
use telemetry::{
    observe, port_rule_action, port_rule_excluded, port_rule_limit, port_rule_logs,
    port_rule_present, port_rule_winner,
};
use velstra_common::{
    ARP_REPLY, ARP_REQUEST, Action, AliasSet, ArpEntry, ArpKey, Backend, CgnatLayout, ConfigFlags,
    Counter, ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_IPV6, FirewallKey, FirewallState, FloodSet,
    FlowKey, FlowState, ForwardOutcome, FragmentPosition, GlobalConfig, ICMP_UNREACH_FRAME,
    ICMP_UNREACH_PREPEND, ICMP_UNREACH_QUOTE, ICMP_UNREACH_TOTAL_LEN, ICMPV6_ERROR_QUOTE,
    ICMPV6_NEIGHBOR_SOLICIT, ICMPV6_REDIRECT, ICMPV6_ROUTER_ADVERT, IrbEndpoint, IrbRewrite,
    LocalMac, LocalMacKey, MAC_ALIAS_ENTRIES, MAX_BLOCKLIST, MAX_FLOOD_VTEPS, MAX_RULE_LIMITS,
    MacFdbKey, ND_NA_MSG_LEN, Nat, NdKey, Npt66, OVERLAY_OUTER_LEN, OverlayConfig, PORT_BLOCKLIST,
    PORT_ENFORCE_MAC, PORT_ENFORCE_V4, PORT_ENFORCE_V6, PORT_GUEST, PORT_POLICED, PORT_ROUTER,
    PORT_RULE_IN_ONLY, PORT_RULE_OUT_ONLY, PORT_RULE_V4_ONLY, PORT_RULE_V6_ONLY,
    PORT_STRICT_LINK_LOCAL, PacketMeta, PolicyId, PortAddr4, PortAddr6, PortBinding, PortFwd,
    PortNumber, PortalClientKey, PortalGate, PortalSeenKey, RateBucket, Rewrite, RouteEntry,
    SRV6_L2_OUTER_LEN, ScopedAddr, ScopedAddr6, ScopedDstPortKey, ScopedDstPortKey6, ScopedMac,
    ScopedPortKey, ScopedSrcPortKey, ScopedSrcPortKey6, ServiceKey, ServiceValue, SourceValidation,
    Srv6Config, Srv6Endpoint, Srv6FloodSet, Srv6IrbEndpoint, Srv6LocalSid, Srv6SidKey, StateFacts,
    SynFlow, SynProxyCfg, SynProxyKey, TcpSynth, TunnelEndpoint, TunnelKey, VERDICT_REASONS,
    Verdict, admit_egress_icmp_error, admit_established_egress_reply, alias_flow, alias_index,
    blocklist_refuses_egress, blocklist_refuses_ingress, build_encap, build_srv6_encap,
    check_cookie, csum_replace_u32, decide, decide_egress, decode_vni, epoch_of,
    ethertype_is_link_control, ethertype_passes_unfiltered, gate_admits_unauthenticated, hides_ip,
    icmp, icmp_checksum, icmp_type_probe, icmpv6_link_control, ip_proto, ipv4_options_refused,
    ipv6_ext_len, ipv6_mss_ceiling, is_ipv6_ext, is_overlay_dport, is_vlan_tag, legacy_napt_seed,
    lpm_key_addr, make_cookie, masquerade_commit, mss_clamp_csum_operands, napt_binding_matches,
    napt_claim, napt_find_existing, napt_port, napt_seed, napt_slot, nat_lifetime, plan_arp_reply,
    plan_forward, plan_icmp_unreachable, plan_irb, plan_na_reply, plan_nat, plan_server_ack,
    plan_server_syn, plan_srv6_irb, plan_syn_ack, plan_tcp_rst, select_backend, session_hash,
    stateful_verdict, steers_ipv4, steers_ipv6, tcp_flags, translate_to_client,
    translate_to_server, unaddressed_uplink_drops, v6_source_is_v4_mapped, write_encap,
    write_srv6_encap,
};

/// Absolute CLOCK_BOOTTIME deadline, shared with the persistent TC guard. Zero
/// closes HA links; standalone interfaces are not enrolled in HA_IFACES.
#[map]
static HA_DEADLINE: Array<u64> = Array::with_max_entries(1, 0);
#[map]
static HA_OWNER: Array<u32> = Array::with_max_entries(1, 0);
#[map]
static HA_IFACES: HashMap<u32, u8> = HashMap::with_max_entries(1024, 0);
#[map]
static HA_WG_PORTS: HashMap<u16, u8> = HashMap::with_max_entries(1024, 0);
#[inline(always)]
fn ha_permits(ifindex: u32) -> bool {
    if unsafe { HA_IFACES.get(&ifindex) }.is_none() {
        return true;
    }
    ha_lease_valid()
}
#[inline(always)]
fn ha_lease_valid() -> bool {
    if !HA_OWNER.get(0).is_some_and(|owner| *owner != 0) {
        return false;
    }
    HA_DEADLINE
        .get(0)
        .is_some_and(|deadline| unsafe { bpf_ktime_get_boot_ns() } < *deadline)
}
/// XDP redirects bypass the kernel TC egress path. An unfenced control ingress
/// must therefore still check the target data link before redirecting.
#[inline(always)]
fn ha_redirect(ctx: &XdpContext, target: u32) -> u32 {
    if ctx.data() + EthHdr::LEN + SMALL_MTU < ctx.data_end() {
        count_too_big(ctx.ctx, target);
    }
    permitted_redirect(target)
}
/// What fits this is not compared with the MTU of the other interface: it is the
/// smallest one that IPv6 allows, and small packets are the ones that come fast.
const SMALL_MTU: usize = 1280;
/// The kernel refuses a redirect of a frame that is longer than the MTU of the
/// other interface, its header and a VLAN tag, and does not tell the program.
#[inline(never)]
fn count_too_big(ctx: *mut xdp_md, target: u32) {
    const VLAN_TAG: i32 = 4;
    const TOO_BIG: i64 = 1; // BPF_MTU_CHK_RET_FRAG_NEEDED
    let mut mtu = 0;
    // SAFETY: the context is that of the running program, and `mtu` is writable.
    if unsafe { bpf_check_mtu(ctx.cast(), target, &mut mtu, -VLAN_TAG, 0) } == TOO_BIG {
        bump(Counter::RedirectTooBig);
    }
}
#[inline(never)]
fn permitted_redirect(target: u32) -> u32 {
    if !ha_permits(target) {
        return xdp_action::XDP_DROP;
    }
    TX_PORTS.redirect(target, 0).unwrap_or(xdp_action::XDP_DROP)
}
/// sched_process_exit precedes exit_files, so revoke liveness before the
/// agent's last file-table reference can detach its ordinary NAT/TCX hooks.
/// The separate owner word cannot be reopened by a racing userspace heartbeat.
#[raw_tracepoint(tracepoint = "sched_process_exit")]
pub fn velstra_ha_exit(_ctx: RawTracePointContext) -> u32 {
    let tid = bpf_get_current_pid_tgid() as u32;
    if let Some(owner) = HA_OWNER.get_ptr_mut(0) {
        unsafe {
            if *owner != 0 && *owner == tid {
                *owner = 0;
            }
        }
    }
    0
}
/// Drops what an interface receives while its XDP program is off, see
/// `hook_order.rs` in the agent.
#[classifier]
pub fn velstra_hold(_ctx: TcContext) -> i32 {
    TC_ACT_SHOT as i32
}
/// For a card below an interface with a tunnel, see `cards.rs` in the agent. A
/// driver that hands frames to a program fills in no checksum later, so none is
/// left open in what it receives.
#[xdp(frags)]
pub fn velstra_card(_ctx: XdpContext) -> u32 {
    xdp_action::XDP_PASS
}
/// Netlink-attached ingress AND egress fallback. Its kernel attachment and map
/// pins survive agent exit, including orderly shutdown of the ordinary hooks.
#[classifier]
pub fn velstra_ha_guard(_ctx: TcContext) -> i32 {
    if ha_lease_valid() {
        -1
    } else {
        TC_ACT_SHOT as i32
    }
}

/// Maps an ingress interface index to its policy id, so one XDP program can
/// enforce a different firewall per interface/tenant. Interfaces absent here use
/// policy `0` (the default), so a single-tenant deployment needs no entries.
#[map]
static IFACE_POLICY: HashMap<u32, PolicyId> = HashMap::with_max_entries(1024, 0);

/// Only declared local DHCPv4 clients, with the NIC's actual Ethernet address.
/// A UDP destination port alone is never a local-control admission criterion.
#[map]
static DHCP_CLIENTS: HashMap<u32, [u8; 8]> = HashMap::with_max_entries(1024, 0);

/// Maps an ingress interface index to its overlay segment (VNI), independent of
/// its firewall policy. Absent / `0` means the interface is local-only and its
/// traffic is never encapsulated.
#[map]
static IFACE_VNI: HashMap<u32, u32> = HashMap::with_max_entries(1024, 0);

/// The set of overlay segments (VNIs) this host actually serves — one entry per
/// distinct VNI a local tenant port lives on. Consulted at overlay **decap**: an
/// inbound tunnel frame is only admitted when its inner VNI is present here, so a
/// (trusted-or-spoofed) peer VTEP cannot inject an inner frame under an arbitrary
/// VNI into whatever local segment its inner MAC happens to match. The value is a
/// reserved per-VNI bridge ifindex for a future dedicated-bridge demux. Known
/// unicast is delivered directly to a learned local tap; the value remains `0`
/// today and unknown/BUM traffic falls back to the kernel network stack.
#[map]
static LOCAL_VNIS: HashMap<u32, u32> = HashMap::with_max_entries(4096, 0);

/// Per-policy global configuration (`policy_id` → default action + flags).
#[map]
static CONFIG: HashMap<PolicyId, GlobalConfig> = HashMap::with_max_entries(1024, 0);

/// Traffic is admitted only after a complete configuration is installed.
/// The agent closes this gate and drains old readers before modifying maps.
#[map]
static APPLY_STATE: Array<u32> = Array::with_max_entries(1, 0);

#[inline(always)]
fn configuration_ready() -> bool {
    APPLY_STATE.get(0).is_some_and(|state| {
        // SAFETY: the map owns this aligned u32 for the program's lifetime.
        // Volatile prevents caching a state userspace changes concurrently.
        (unsafe { core::ptr::read_volatile(state) }) == velstra_common::CONFIG_READY
    })
}

/// Host-wide fail-closed switch: a single-slot flag (`0` / absent = fail **open**,
/// non-zero = fail **closed**). It governs only what happens when the data plane
/// cannot parse a packet at all — a `ptr_at` bounds failure — which is decided
/// before any policy is known, so it cannot live in the per-policy [`CONFIG`].
///
/// Fail-open (the default, and the historical behaviour) lets an unparseable
/// packet through: a firewall should not black-hole traffic because of its own
/// parsing limits. Under a deny-by-default posture that is the wrong trade — a
/// packet the filter cannot understand is exactly the one it must not admit — so
/// an operator can flip this to drop instead.
#[map]
static FAIL_CLOSED: Array<u32> = Array::with_max_entries(1, 0);

/// Per-policy source-IP CIDR blocklist, keyed by [`ScopedAddr`] (policy id +
/// address prefix).
///
/// Sized for **whole-country blocking** and threat feeds, not just the handful of
/// addresses an operator types: one country is thousands of prefixes (China is
/// ~8k, Russia ~13k), and a list capped in the hundreds would make the feature
/// impossible rather than merely limited. An LPM trie allocates its nodes on
/// insert, so a large `max_entries` costs nothing until it is used — it is a
/// ceiling, not a reservation.
#[map]
static BLOCKLIST: LpmTrie<ScopedAddr, u32> = LpmTrie::with_max_entries(MAX_BLOCKLIST, 0);

/// Per-policy source-IPv6 CIDR blocklist, keyed by [`ScopedAddr6`] (policy id +
/// IPv6 address prefix). The IPv4 ([`BLOCKLIST`]) and IPv6 lists are separate
/// maps because the LPM key widths differ, but they share the same `policy_id`
/// space and the same `[[policy]]` config — one blocklist, two address families.
#[map]
static BLOCKLIST6: LpmTrie<ScopedAddr6, u32> = LpmTrie::with_max_entries(MAX_BLOCKLIST, 0);

/// Per-policy `(proto, destination port)` → [`Action`] allow/deny rules. Shared
/// across address families: a port rule applies to IPv4 *and* IPv6 alike.
#[map]
static PORT_RULES: LpmTrie<ScopedSrcPortKey, u64> = LpmTrie::with_max_entries(8192, 0);

/// The destination-address counterpart of [`PORT_RULES`]: per-policy
/// `(proto, destination port, destination CIDR)` → [`Action`]. IPv4 only, exactly
/// like the source constraint. See [`ScopedDstPortKey`] for why this is a second
/// trie rather than a second dimension of the first.
#[map]
static DST_RULES: LpmTrie<ScopedDstPortKey, u64> = LpmTrie::with_max_entries(8192, 0);

/// The IPv6 counterparts of [`PORT_RULES`] and [`DST_RULES`].
///
/// Separate tries rather than wider keys: an LPM trie matches a prefix that is
/// contiguous from byte zero, so a 32-bit and a 128-bit address cannot be ranked
/// in one trie without one of them carrying dead bits every lookup still has to
/// walk. Splitting them also leaves the v4 key — and the v4 path's stack use
/// inside this program — untouched.
///
/// Until these existed an address-scoped rule simply did not apply to IPv6: the
/// v6 path looked the tries up with the address as `0`, so only rules with no
/// address constraint could ever match. On a dual-stacked network that is a rule
/// which reads as enforced and is not.
#[map]
static PORT_RULES6: LpmTrie<ScopedSrcPortKey6, u64> = LpmTrie::with_max_entries(8192, 0);

#[map]
static DST_RULES6: LpmTrie<ScopedDstPortKey6, u64> = LpmTrie::with_max_entries(8192, 0);

/// Per-rule token buckets (roadmap C15), indexed by the 1-based slot a rule's
/// packed value carries. Slot 0 is never used, so an unlimited rule — nearly all
/// of them — costs no lookup here at all.
#[map]
static RULE_LIMITS: Array<RateBucket> = Array::with_max_entries(MAX_RULE_LIMITS + 1, 0);

/// Deterministic CGNAT port blocks (roadmap C16), per masquerade egress ifindex.
/// Absent (or a disabled layout) leaves the plain hash-spread NAPT in place, so a
/// box that is not a carrier NAT pays nothing.
#[map]
static CGNAT: HashMap<u32, CgnatLayout> = HashMap::with_max_entries(64, 0);

/// Per-policy 1:1 DNAT port-forwards: `(policy, proto, destination port)` → the
/// internal `(ip, port)` an inbound connection is rewritten to. Empty by default
/// (port-forwarding is opt-in). A match also implicitly opens the firewall for
/// that destination port; the reply is SNAT'd back via a `CONNTRACK` reverse
/// entry, exactly like the load-balancer path.
#[map]
static PORT_FORWARDS: HashMap<ScopedPortKey, PortFwd> = HashMap::with_max_entries(1024, 0);

/// Per-interface masquerade (source NAT) targets: egress ifindex → that
/// interface's public IPv4. A packet leaving an interface present here has its
/// source rewritten to this address at the TC egress hook — the classic WAN
/// masquerade — and the reply is un-NAT'd on ingress via the shared `CONNTRACK`
/// map. Empty by default; masquerade is opt-in per interface. Populated by the
/// control plane (`program_masquerade`), which reads the live interface address.
#[map]
static MASQUERADE: HashMap<u32, [u8; 4]> = HashMap::with_max_entries(64, 0);

/// Egress ifindex + an address configured on that interface. A local control
/// socket must retain its own source even when SNAT selects a different VIP.
/// `skb.ingress_ifindex` is not a reliable local-origin discriminator at TC.
#[map]
static LOCAL_EGRESS_ADDRS: HashMap<[u8; 8], u8> = HashMap::with_max_entries(1024, 0);

/// A source hardware address this policy has a verdict for (`mac-group`).
///
/// Consulted once, from the Ethernet header, and folded into the decision the
/// way the blocklist is — not as a dimension on the rule tries. Those are already
/// asked twice per packet, and a fifth lookup reaching the same merge point is
/// what the verifier refuses. The consequence is worth stating rather than
/// hiding: a MAC rule is a verdict on the sender, not a condition that combines
/// with a protocol and a port.
///
/// Empty by default, so a box with no MAC rules pays one missing lookup.
#[map]
static MAC_RULES: HashMap<ScopedMac, u64> = HashMap::with_max_entries(4096, 0);

/// Ingress ifindex → the identity that port was given (B12, port security).
///
/// The one thing a guest cannot forge is which tap its frame arrived on, so that
/// is the key. Everything else in the frame is under its control, which is the
/// whole reason this exists: uRPF asks whether a source address is *routable*
/// back this way and cannot tell two guests on one subnet apart, because both
/// their addresses route there perfectly.
///
/// Empty by default, so a box with no tenant ports pays one missing lookup on
/// the Ethernet header and nothing else.
#[map]
static PORT_BINDINGS: HashMap<u32, PortBinding> = HashMap::with_max_entries(4096, 0);

/// Interface index → the number connection state calls the port behind it by.
/// Kept across agent restarts together with `FW_FLOWS`, whose entries hold these
/// numbers; the entry for index 0 is the agent's own.
#[map]
static PORT_NUMBERS: HashMap<u32, PortNumber> = HashMap::with_max_entries(8192, 0);

/// The IPv4 addresses each port may send from: `(ifindex, addr) → 1`.
///
/// A set, because one port legitimately has several — its own address, a
/// floating one just attached — and a binding that held only one would break the
/// moment a second was assigned.
#[map]
static PORT_ADDRS_V4: HashMap<PortAddr4, u8> = HashMap::with_max_entries(8192, 0);

/// The IPv6 half of [`PORT_ADDRS_V4`].
#[map]
static PORT_ADDRS_V6: HashMap<PortAddr6, u8> = HashMap::with_max_entries(8192, 0);

/// Egress interface index → the largest TCP MSS a SYN may advertise on it.
///
/// A tunnel takes bytes out of every packet, and a host that never learns this
/// keeps sending full-size segments that cannot fit. Path MTU discovery is
/// supposed to tell it; on a link where the ICMP that carries that news is
/// filtered — which is most of the internet — the connection carries small
/// traffic perfectly and hangs on anything large. Clamping the option as the SYN
/// leaves is the fix that does not depend on anybody else's ICMP.
///
/// Every port on a segment has an entry, so there is room for as many as in
/// [`IFACE_VNI`]. This used to be an nftables table rendered next to the data plane;
/// it is the last packet-touching thing that was not eBPF.
#[map]
static MSS_CLAMP: HashMap<u32, u16> = HashMap::with_max_entries(1024, 0);

/// Per-interface NPTv6 (RFC 6296) prefix translation: boundary ifindex → the
/// stateless mapping between an internal and an external IPv6 prefix. On TC egress
/// of this interface an internal source is rewritten to the external prefix; on
/// XDP ingress an external destination is rewritten back to the internal prefix.
/// Checksum-neutral (the [`Npt66`] adjustment keeps the L4 checksum valid with no
/// recompute). Empty by default; opt-in per interface via `program_npt66`.
#[map]
static NPTV6: HashMap<u32, Npt66> = HashMap::with_max_entries(64, 0);

/// Phase 2 forwarding table: `(policy, destination-IP prefix)` → [`RouteEntry`].
/// The FIB is scoped by policy (C3) so two tenants with overlapping prefixes
/// each resolve to their own next hop — the same [`ScopedAddr`] key the
/// blocklist uses. Empty by default, so routing is entirely opt-in and never
/// interferes with a firewall-only deployment.
#[map]
static ROUTES: LpmTrie<ScopedAddr, RouteEntry> = LpmTrie::with_max_entries(4096, 0);

/// Redirect target devices, keyed by interface index. Required by
/// `bpf_redirect_map`; the control plane mirrors each route's egress ifindex
/// into it. A hash, not an array: ifindexes only ever grow, so a host that
/// starts and stops guests soon hands out numbers past any array's end. The
/// kernel removes the entry of a device that goes away.
#[map]
static TX_PORTS: DevMapHash = DevMapHash::with_max_entries(4096, 0);

/// Phase 3 load-balancer services: `(VIP, port, proto)` → a window into
/// [`BACKENDS`]. Empty by default, so load balancing is opt-in.
#[map]
static SERVICES: HashMap<ServiceKey, ServiceValue> = HashMap::with_max_entries(1024, 0);

/// Phase 3 flat backend table, indexed by `ServiceValue::backend_start + offset`.
#[map]
static BACKENDS: Array<Backend> = Array::with_max_entries(4096, 0);

/// Phase 3 connection tracking: a flow's 5-tuple → its NAT target/direction.
/// An LRU map so it self-evicts under pressure without any user-space pruning.
/// Populated by the data plane itself (forward + reverse entries per new flow);
/// shared across every interface the program is attached to.
#[map]
static CONNTRACK: LruHashMap<FlowKey, FlowState> = LruHashMap::with_max_entries(65536, 0);

/// Zero/default/unknown: legacy replicated allocator. One: standalone complete
/// port-domain discovery. Programmed only under the quiesced config writer.
#[map]
static NAPT_MODE: Array<u32> = Array::with_max_entries(1, 0);

/// The policy namespace router-style DNAT (port-forward) records its `CONNTRACK`
/// entries under. A tenant load-balancer flow is scoped to its own policy so the
/// same VIP can exist in different tenants without crossing — but a router's
/// DNAT inherently bridges zones: the forward packet enters through the *ingress*
/// zone's policy while the reply enters through the *internal* zone's policy, so
/// a policy-scoped reverse entry can never be found on the reply. Router NAT
/// therefore keys its conntrack under this single, policy-independent namespace
/// (`0`, the default policy — never a real tenant, and unused by a zoned
/// firewall/router config); the reply path in [`try_load_balance`] falls back to
/// it after the policy-scoped miss. LB tenant isolation is untouched.
const ROUTER_NAT_POLICY: PolicyId = 0;

/// C15 **SYN proxy**: the TCP ports a proxy stands in front of, and what it
/// offers. Small on purpose — this names services, not connections.
#[map]
static SYNPROXY: HashMap<SynProxyKey, SynProxyCfg> = HashMap::with_max_entries(1024, 0);

/// Per-connection SYN-proxy state, created only once a client has proved itself.
/// An LRU, so a client that vanishes between its ACK and the server's answer
/// costs a slot that is reclaimed rather than leaked.
#[map]
static SYN_FLOWS: LruHashMap<FlowKey, SynFlow> = LruHashMap::with_max_entries(65536, 0);

/// The key the SYN cookies are minted with, installed by user space at load.
///
/// A per-boot random value, and it must be: an attacker who knew it could mint
/// cookies for connections they cannot receive, which is precisely the property
/// the proxy rests on. Zero means "no key installed" and the proxy stays out of
/// the way rather than issuing forgeable cookies.
#[map]
static SYN_SECRET: Array<u64> = Array::with_max_entries(2, 0);

/// Read the cookie key, or `None` when user space has not installed one.
#[inline(always)]
fn syn_secret() -> Option<[u64; 2]> {
    let lo = *SYN_SECRET.get(0)?;
    let hi = *SYN_SECRET.get(1)?;
    if lo == 0 && hi == 0 {
        return None;
    }
    Some([lo, hi])
}

/// The key a proxied connection's state lives under.
///
/// Deliberately **not** the full 5-tuple: the server's address is zeroed, so the
/// key is identical on both sides of a destination NAT. A port-forward that
/// rewrites the address is therefore transparent here, and the same lookup
/// serves the client's packets (where the protected port is the destination) and
/// the server's (where it is the source). `service_port` is the port the
/// SERVER uses: a forward that also rewrites the port (8080 -> 80) has the
/// client's half resolve it before keying (see [`server_port`]), because the
/// server's half only ever sees the translated one. The namespace is the
/// policy-independent one for the same reason conntrack's router-NAT entries
/// are — the two directions arrive through different zones.
#[inline(always)]
fn syn_flow_key(client: [u8; 4], client_port: u16, service_port: u16) -> FlowKey {
    velstra_common::splice_key(client, client_port, service_port)
}

// The agent's splice sweep names splices by the same function and namespace.
const _: () = assert!(ROUTER_NAT_POLICY == velstra_common::SPLICE_POLICY);

/// Look a flow up in `CONNTRACK` and, on a hit, **account this packet to it**.
///
/// Accounting has to happen here rather than in a pass of its own: the value is
/// already being fetched, and the packet's size is knowledge only the data plane
/// holds — by the time user space reads the table, the traffic it wants to
/// measure has been gone for a while.
///
/// The update goes through `get_ptr_mut` and is plain (non-atomic) 64-bit
/// arithmetic; [`FlowState`]'s *Accounting* section states why an entry has a
/// single writer in practice and what it costs when it does not. The value is
/// copied out afterwards, so every caller keeps working on a snapshot exactly as
/// it did when this was a bare `get`.
#[inline(always)]
fn account_flow(key: &FlowKey, bytes: u64, control: u8) -> Option<FlowState> {
    let entry = CONNTRACK.get_ptr_mut(key)?;
    let now = unsafe { bpf_ktime_get_ns() };
    if unsafe { (*entry).expired(key.proto, now, conntrack::timeouts()) } {
        // Observing expiry does not own a subsequent delete-by-key: another
        // packet or HA writer can refresh/replace this binding in between.
        // Do not translate, account, refresh or reclaim from this observation.
        // Physical reclamation requires exclusion of every relevant writer.
        return None;
    }
    // Keep existing immediate, best-effort accounting. This is not an atomic
    // owner check or synchronization with concurrent map writers.
    unsafe {
        (*entry).account(bytes);
        // DP-07: embryonic and closed TCP connections stop holding a binding
        // for the established timeout. Bits are node-local, never replicated.
        // Write only on change: see `nat_lifetime::update` (lost-update race).
        if let Some(bits) = nat_lifetime::update((*entry)._pad, key.proto, control) {
            (*entry)._pad = bits;
        }
        (*entry).last_seen_ns = now;
        (*entry).age_ns = 0;
        Some(*entry)
    }
}

/// Advance a masquerade binding's TCP lifetime for one segment the inside
/// client sent; `created` marks the packet that just inserted it (DP-07). A
/// bare SYN on a reused tuple starts the lifetime afresh (`nat_lifetime::reopen`).
#[inline(never)]
fn nat_lifetime_update(key: &FlowKey, control: u8, created: bool) {
    if key.proto != ip_proto::TCP {
        return;
    }
    let Some(entry) = CONNTRACK.get_ptr_mut(key) else {
        return;
    };
    unsafe {
        if created {
            // Only this CPU knows the binding yet: its first segment is a SYN.
            (*entry)._pad = nat_lifetime::opening(key.proto, control);
        } else if let Some(bits) = nat_lifetime::reopen((*entry)._pad, key.proto, control) {
            // Write only on change: see `nat_lifetime::update`.
            (*entry)._pad = bits;
        }
    }
}

/// DP-05: a LATER IPv4 fragment gets its datagram's recorded address rewrite
/// (see `frag_nat`), or is refused when it would leave a masquerade uplink with
/// an inside source. `-1` continues with `try_egress`. A separate subprogram,
/// explored once, because `try_egress` is close to the verifier's limit.
#[inline(never)]
fn egress_fragment_gate(ctx: &TcContext) -> i32 {
    let Ok(ethertype) = ctx.load::<[u8; 2]>(12) else {
        return -1;
    };
    let Ok(ip) = ctx.load::<[u8; 20]>(EthHdr::LEN) else {
        return -1;
    };
    if u16::from_be_bytes(ethertype) != ETHERTYPE_IPV4
        || ip[0] >> 4 != 4
        || FragmentPosition::of(u16::from_be_bytes([ip[6], ip[7]])) != FragmentPosition::Later
    {
        return -1;
    }
    let ifindex = unsafe { (*ctx.skb.skb).ifindex };
    let src = [ip[12], ip[13], ip[14], ip[15]];
    let must_translate = unsafe { MASQUERADE.get(&ifindex) }
        .copied()
        .is_some_and(|public| !masquerade_source_exempt(ifindex, src, public));
    frag_nat::egress_later(
        ctx,
        u32::from_ne_bytes(src),
        u32::from_ne_bytes([ip[16], ip[17], ip[18], ip[19]]),
        frag_nat::meta(
            ip[9],
            must_translate as u8,
            0,
            u16::from_be_bytes([ip[4], ip[5]]),
            0,
        ),
    )
}

/// A source that may leave a masquerade uplink untranslated: the uplink's own
/// public address or an address the agent registered as owned by it. Every
/// other source must be translated or refused, never leaked (DP-04).
#[inline(never)]
fn masquerade_source_exempt(ifindex: u32, src: [u8; 4], public: [u8; 4]) -> bool {
    if src == public {
        return true;
    }
    let index = ifindex.to_ne_bytes();
    let key = [
        index[0], index[1], index[2], index[3], src[0], src[1], src[2], src[3],
    ];
    unsafe { LOCAL_EGRESS_ADDRS.get(&key) }.is_some()
}

/// Physical presence is not a live translation. Keep expiry/map lookup in a
/// scalar-returning subprogram so the large forwarding tail does not carry its
/// timeout branches and map-value registers through unrelated packet rewrites.
#[inline(never)]
fn nat_binding_live(key: &FlowKey) -> bool {
    let Some(state) = (unsafe { CONNTRACK.get(key) }) else {
        return false;
    };
    !state.expired(
        key.proto,
        unsafe { bpf_ktime_get_ns() },
        conntrack::timeouts(),
    )
}

#[map]
static NAT_INSERT_SCRATCH: PerCpuArray<FlowState> = PerCpuArray::with_max_entries(1, 0);

/// Publish a NAT entry built field by field in per-CPU scratch, so the
/// forwarding tail never holds a 48-byte `FlowState` on its own stack (its
/// frame is at the BPF limit on Linux 6.6). Addresses are wire bytes as
/// native-endian words; `ports` = nat_port | nat2_port << 16; `meta` = flags
/// | lifetime bits << 16 | accounted bytes << 32 (one packet when nonzero).
#[inline(never)]
fn publish_nat(key: &FlowKey, nat_ip: u32, ports: u32, nat2_ip: u32, meta: u64) -> bool {
    let Some(state) = NAT_INSERT_SCRATCH.get_ptr_mut(0) else {
        return false;
    };
    let bytes = meta >> 32;
    unsafe {
        core::ptr::write_volatile(&raw mut (*state).nat_ip, nat_ip.to_ne_bytes());
        core::ptr::write_volatile(&raw mut (*state).nat2_ip, nat2_ip.to_ne_bytes());
        core::ptr::write_volatile(&raw mut (*state).nat_port, ports as u16);
        core::ptr::write_volatile(&raw mut (*state).nat2_port, (ports >> 16) as u16);
        core::ptr::write_volatile(&raw mut (*state).flags, meta as u16 & !NAT_CLAIM);
        core::ptr::write_volatile(&raw mut (*state)._pad, (meta >> 16) as u16);
        core::ptr::write_volatile(&raw mut (*state).packets, (bytes != 0) as u64);
        core::ptr::write_volatile(&raw mut (*state).bytes, bytes);
        core::ptr::write_volatile(&raw mut (*state).last_seen_ns, bpf_ktime_get_ns());
        core::ptr::write_volatile(&raw mut (*state).age_ns, 0);
        if meta as u16 & NAT_CLAIM == 0 {
            return CONNTRACK.insert(key, &*state, 0).is_ok();
        }
        // DP-24: a reverse entry is claimed, never blindly overwritten.
        if CONNTRACK.insert(key, &*state, BPF_NOEXIST as u64).is_ok() {
            return true;
        }
        let replaceable = match CONNTRACK.get(key) {
            Some(existing) => velstra_common::nat_entry_replaceable(
                existing,
                &*state,
                key.proto,
                bpf_ktime_get_ns(),
                conntrack::timeouts(),
            ),
            None => true,
        };
        if !replaceable {
            bump(Counter::NatClaimCollision);
            return false;
        }
        CONNTRACK.insert(key, &*state, 0).is_ok()
    }
}

/// `nat_meta` flag: publish as a claim (BPF_NOEXIST, see `publish_nat`).
/// Never stored: FlowState flags use only the low bits.
const NAT_CLAIM: u16 = 1 << 15;

#[inline(always)]
fn nat_ports(primary: u16, secondary: u16) -> u32 {
    primary as u32 | (secondary as u32) << 16
}

#[inline(always)]
fn nat_meta(flags: u16, lifetime: u16, bytes: u64) -> u64 {
    flags as u64 | (lifetime as u64) << 16 | (bytes & 0xffff_ffff) << 32
}

/// Claim only an absent NAPT reverse key. Unlike generic NAT publication this
/// must never replace the endpoint that won a concurrent allocation race.
#[inline(never)]
fn claim_masquerade_nat(key: &FlowKey, original: &FlowState, bytes: u64) -> i32 {
    insert_masquerade_binding(key, original, bytes)
}

/// The NOEXIST insert behind `claim_masquerade_nat`, inlined into the
/// standalone allocator's loop callback; other claimants use the
/// out-of-line wrapper.
#[inline(always)]
fn insert_masquerade_binding(key: &FlowKey, original: &FlowState, bytes: u64) -> i32 {
    let Some(state) = NAT_INSERT_SCRATCH.get_ptr_mut(0) else {
        return -12;
    };
    unsafe {
        // Keep this fixed-size initialization in the caller. An aggregate
        // copy can introduce a memset subprogram for the timestamp fields,
        // overflowing the cumulative BPF stack in the allocator callback.
        // Volatile stores constrain code generation, not synchronization:
        // this remains CPU-local scratch, published only by BPF_NOEXIST.
        core::ptr::write_volatile(&raw mut (*state).nat_ip, original.nat_ip);
        core::ptr::write_volatile(&raw mut (*state).nat2_ip, original.nat2_ip);
        core::ptr::write_volatile(&raw mut (*state).nat_port, original.nat_port);
        core::ptr::write_volatile(&raw mut (*state).nat2_port, original.nat2_port);
        core::ptr::write_volatile(&raw mut (*state).flags, original.flags);
        core::ptr::write_volatile(&raw mut (*state)._pad, original._pad);
        core::ptr::write_volatile(&raw mut (*state).packets, original.packets);
        core::ptr::write_volatile(&raw mut (*state).bytes, original.bytes);
        (*state).account(bytes);
        core::ptr::write_volatile(&raw mut (*state).last_seen_ns, bpf_ktime_get_ns());
        core::ptr::write_volatile(&raw mut (*state).age_ns, 0);
        match CONNTRACK.insert(key, &*state, BPF_NOEXIST as u64) {
            Ok(()) => 0,
            Err(error) => error,
        }
    }
}

/// The reverse entry a hairpin flow is about to publish, written by the caller
/// so the claim below fits BPF's five-argument limit and stays off its stack.
#[repr(C)]
struct HairpinClaim {
    key: FlowKey,
    state: FlowState,
}
#[map]
static HAIRPIN_SCRATCH: PerCpuArray<HairpinClaim> = PerCpuArray::with_max_entries(1, 0);

/// How many source ports a hairpin flow tries before refusing the connection.
const HAIRPIN_PROBES: u16 = 4;

/// DP-23 / DP-24: claim a unique source port for a hairpin (reflected) flow.
/// Hairpin SNAT rewrites every LAN client to the same address, so keeping the
/// client's port lets two clients that chose the same ephemeral port share one
/// server-side tuple, and the second overwrote the first's reverse entry.
/// The reverse entry (built in scratch; `key.dst_port` is the candidate) is published
/// with BPF_NOEXIST; an existing entry is reused only when it already belongs
/// to this very client endpoint. Returns the claimed port, or 0.
/// `flow` is the router-NAT forward key of the client's first packet.
#[inline(never)]
fn claim_hairpin_port(flow: &FlowKey, target: &PortFwd, control: u8) -> u16 {
    let Some(claim) = HAIRPIN_SCRATCH.get_ptr_mut(0) else {
        return 0;
    };
    let target_port = if target.port == 0 {
        flow.dst_port
    } else {
        target.port
    };
    let seed = napt_seed(flow.src_ip, target.ip, flow.src_port, target_port);
    unsafe {
        (*claim).key = FlowKey::new(
            ROUTER_NAT_POLICY,
            target.ip,
            target.snat_ip,
            target_port,
            0,
            flow.proto,
        );
        // Reverse: SNAT the server back to the public address, and un-DNAT
        // snat_ip:<claimed port> to the client's own address and port.
        (*claim).state =
            FlowState::reverse2(flow.dst_ip, flow.dst_port, flow.src_ip, flow.src_port);
        (*claim).state._pad = nat_lifetime::opening(flow.proto, control);
    }
    let mut i = 0u16;
    while i < HAIRPIN_PROBES {
        let candidate = unsafe {
            if i == 0 {
                (*claim).state.nat2_port
            } else {
                // `napt_port`, inline: a nested call would exceed the
                // forwarding tail's cumulative stack.
                32768 + (seed.wrapping_add(i as u32) & 0x7fff) as u16
            }
        };
        unsafe {
            (*claim).key.dst_port = candidate;
            (*claim).state.last_seen_ns = bpf_ktime_get_ns();
            if CONNTRACK
                .insert(&(*claim).key, &(*claim).state, BPF_NOEXIST as u64)
                .is_ok()
            {
                return candidate;
            }
            let own = match CONNTRACK.get(&(*claim).key) {
                Some(existing) => {
                    existing.flags == (*claim).state.flags
                        && existing.nat_ip == (*claim).state.nat_ip
                        && existing.nat_port == (*claim).state.nat_port
                        && existing.nat2_ip == (*claim).state.nat2_ip
                        && existing.nat2_port == (*claim).state.nat2_port
                }
                None => false,
            };
            if own && CONNTRACK.insert(&(*claim).key, &(*claim).state, 0).is_ok() {
                return candidate;
            }
        }
        i += 1;
    }
    0
}

#[repr(C)]
struct V6Decision {
    rule: u64,
    action: u32,
    counter: u32,
    ifindex: u32,
    off: u32,
    flags: u32,
}
#[map]
static V6_DECISION: PerCpuArray<V6Decision> = PerCpuArray::with_max_entries(1, 0);

// Full-width tuple construction must not compete with NAT/header work for
// the verifier's cumulative 512-byte stack budget.
#[map]
static CT_INGRESS6_KEY: PerCpuArray<FirewallKey> = PerCpuArray::with_max_entries(1, 0);
#[map]
static CT_EGRESS6_KEY: PerCpuArray<FirewallKey> = PerCpuArray::with_max_entries(1, 0);
#[map]
static CT_LOCAL4_KEY: PerCpuArray<FirewallKey> = PerCpuArray::with_max_entries(1, 0);
#[map]
static V6_EGRESS_HDR: PerCpuArray<[u8; 40]> = PerCpuArray::with_max_entries(1, 0);

/// The policy stage always fills this slot before tail-calling the state stage.
/// Only scalar verdict bits cross the boundary, not the verifier's rule-lookup
/// branches. The original egress epoch still fences both stages.
#[repr(C)]
struct V6EgressDecision {
    rule: u64,
    ifindex: u32,
    counter: u32,
    flags: u32,
    /// The walked upper-layer offset: where the state stage reads what it adds
    /// to the key, and the RELATED check the quote of an ICMPv6 error.
    off: u32,
}
const V6_EGRESS_STATEFUL: u32 = 1;
const V6_EGRESS_PASS: u32 = 2;
const V6_EGRESS_DEFAULT_DROP: u32 = 4;
const V6_EGRESS_LOG: u32 = 8;
const V6_EGRESS_READY: u32 = 16;
/// Refused by the policy's ICMP filter.
const V6_EGRESS_ICMP_DROP: u32 = 32;
/// [`V6_EGRESS_ICMP_DROP`] under a policy that keeps no state and does not drop
/// by default: errors pass all the same.
const V6_EGRESS_ERRORS: u32 = 64;
/// The blocklist names the source of a frame that arrived in a tunnel.
const V6_EGRESS_LISTED: u32 = 128;
/// What a listed source may still send: answers to a connection to it.
const V6_EGRESS_LISTED_ANSWERS: u32 = 256;
#[map]
static V6_EGRESS_DECISION: PerCpuArray<V6EgressDecision> = PerCpuArray::with_max_entries(1, 0);
/// The same decision for a frame XDP delivers into a port itself, between
/// [`velstra_guest_v6`] and [`velstra_guest_v6_state`]. A slot of its own: the
/// TC stages own the one above.
#[map]
static GUEST_V6_DECISION: PerCpuArray<V6EgressDecision> = PerCpuArray::with_max_entries(1, 0);

/// Stateful-firewall connection table: a flow (both directions) that the
/// firewall allowed, so replies are permitted even under deny-by-default. An LRU
/// map, populated and read entirely by the data plane.
#[map]
static FW_FLOWS: LruHashMap<FirewallKey, FirewallState> = LruHashMap::with_max_entries(65536, 0);

/// C20 captive portal: which policies are gated, and the appliance's own address
/// in each. Written when the configuration is applied. An entry only *matters*
/// for a policy whose [`ConfigFlags::PORTAL`] bit is set — the flag is what keeps
/// every ungated policy from paying for this lookup.
#[map]
static PORTAL_GATES: HashMap<PolicyId, PortalGate> = HashMap::with_max_entries(64, 0);

/// C20 captive portal: the devices currently admitted, keyed by
/// `(policy, MAC)`.
///
/// This is the one map in the data plane written by an *event* rather than by a
/// configuration — a person logging in — and it is deliberately a plain
/// `HashMap` rather than an LRU: an admitted session must end because its
/// deadline passed and the agent removed it, never because the table filled up
/// and evicted somebody mid-download. A full table refuses new logins, which is
/// visible and correct, instead of ending old ones invisibly.
#[map]
static PORTAL_CLIENTS: HashMap<PortalClientKey, u8> = HashMap::with_max_entries(4096, 0);

/// C20: which MAC an address was last seen with, on traffic addressed to the
/// portal.
///
/// The portal server knows its visitor by address; the gate is keyed by MAC.
/// This is where the two are joined, by the only party that sees both — see
/// `velstra_common::portal::PortalSeenKey` for why not the kernel's neighbour
/// table. An LRU, because it is a cache of something re-learned by the next
/// packet: losing an entry costs one retry of a login, never a session.
#[map]
static PORTAL_SEEN: LruHashMap<PortalSeenKey, [u8; 6]> = LruHashMap::with_max_entries(4096, 0);

/// Record the source MAC of a frame addressed to the portal.
///
/// Only ever called on the portal-bound path, which is DNS and a login page —
/// nothing that runs at line rate.
fn portal_learn(ctx: &XdpContext, key: &PortalSeenKey) {
    if let Ok(mac) = unsafe { ptr_at::<[u8; 6]>(ctx, O_ETH_SRC) } {
        let _ = PORTAL_SEEN.insert(key, unsafe { &*mac }, 0);
    }
}

/// Whether the device that sent this frame has been admitted to `policy_id`.
///
/// Split out of [`portal_admits`] so the source-MAC read and the map lookup
/// happen with one live map value and no packet pointer surviving the merge —
/// the shape that has repeatedly compiled, where carrying an `Option` out of a
/// lookup has repeatedly not.
fn portal_client_admitted(ctx: &XdpContext, policy_id: PolicyId) -> bool {
    let Ok(mac) = (unsafe { ptr_at::<[u8; 6]>(ctx, O_ETH_SRC) }) else {
        return false;
    };
    let key = PortalClientKey::new(policy_id, unsafe { *mac });
    unsafe { PORTAL_CLIENTS.get(&key) }.is_some()
}

/// The C20 gate for an IPv4 packet: may this sender talk *past* the appliance?
///
/// A policy whose portal bit is set but which has no gate entry admits
/// everything. The two are written together by one apply, so this only describes
/// the instant between them — and failing *open* there is the right way round: a
/// gate that has not been configured yet must not black-hole a zone.
fn portal_admits(ctx: &XdpContext, policy_id: PolicyId, meta: &PacketMeta) -> bool {
    let Some(gate) = (unsafe { PORTAL_GATES.get(&policy_id) }).copied() else {
        return true;
    };
    let to_portal = gate.is_portal4(meta.dst_addr);
    if to_portal {
        // The login is about to arrive over this very connection; remember which
        // device it came from while both halves are in front of us.
        portal_learn(ctx, &PortalSeenKey::v4(policy_id, meta.src_addr));
    }
    if gate_admits_unauthenticated(to_portal, meta.proto, meta.src_port, meta.dst_port, false) {
        return true;
    }
    portal_client_admitted(ctx, policy_id)
}

/// The C20 gate for an IPv6 packet. Same allow-set, same session — a device
/// admitted over IPv4 is admitted here by the very same `(policy, MAC)` entry,
/// which is the reason the key is a MAC (see `velstra_common::portal`).
fn portal_admits_v6(
    ctx: &XdpContext,
    policy_id: PolicyId,
    hdr: &[u8; Ipv6Hdr::LEN],
    meta: &PacketMeta,
) -> bool {
    let Some(gate) = (unsafe { PORTAL_GATES.get(&policy_id) }).copied() else {
        return true;
    };
    let dst: [u8; 16] = [
        hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31], hdr[32], hdr[33],
        hdr[34], hdr[35], hdr[36], hdr[37], hdr[38], hdr[39],
    ];
    let to_portal = gate.is_portal6(dst);
    if to_portal {
        let src: [u8; 16] = [
            hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15], hdr[16], hdr[17],
            hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
        ];
        // Refuse to learn from a v4-mapped source. IPv4 seen-keys live in that
        // range, so a wire-IPv6 packet claiming `::ffff:a.b.c.d` — which is
        // never a legitimate on-wire IPv6 source (RFC 4291 §2.5.5.2: it
        // represents an IPv4 node) — could otherwise write its MAC under a
        // victim's IPv4 key and be admitted by the victim's login.
        if !v6_source_is_v4_mapped(&src) {
            portal_learn(ctx, &PortalSeenKey::v6(policy_id, src));
        }
    }
    if gate_admits_unauthenticated(to_portal, meta.proto, meta.src_port, meta.dst_port, true) {
        return true;
    }
    portal_client_admitted(ctx, policy_id)
}

/// Phase 4 overlay endpoint for this host — a single-entry array holding the
/// [`OverlayConfig`]. Absent/disabled by default, so encap/decap never trigger
/// until the control plane writes it.
#[map]
static OVERLAY_CONFIG: Array<OverlayConfig> = Array::with_max_entries(1, 0);

/// Phase 4 ARP suppression table: `(vni, tenant IP)` → the MAC that answers for
/// it. Pushed by the controller; lets the host reply to a tenant's ARP locally
/// instead of flooding the overlay.
#[map]
static ARP_TABLE: HashMap<ArpKey, ArpEntry> = HashMap::with_max_entries(8192, 0);

/// B3 IPv6 Neighbor-Discovery suppression table: `(vni, tenant IPv6)` → the MAC
/// that answers for it (the value shape is the same [`ArpEntry`] the ARP table
/// uses). Pushed by the controller; lets the host reply to a tenant's Neighbor
/// Solicitation locally instead of flooding the overlay.
#[map]
static ND_TABLE: HashMap<NdKey, ArpEntry> = HashMap::with_max_entries(8192, 0);

/// Phase 4 overlay forwarding database: an **LPM trie** keyed by [`TunnelKey`]
/// (`vni` exact + inner-destination prefix) → the remote [`TunnelEndpoint`].
/// Longest-prefix matching lets one entry cover a whole remote subnet. Pushed by
/// the controller (Andromeda-style); a miss means the destination is local, so
/// the packet falls through to normal switching/routing.
#[map]
static OVERLAY_FDB: LpmTrie<TunnelKey, TunnelEndpoint> = LpmTrie::with_max_entries(8192, 0);

/// B1 per-MAC forwarding DB: exact-match `(vni, inner dst MAC)` → remote
/// [`TunnelEndpoint`]. Consulted before the L3 `OVERLAY_FDB` so a true L2
/// overlay bridges by destination MAC; a miss falls through to the L3 path.
#[map]
static MAC_FDB: HashMap<MacFdbKey, TunnelEndpoint> = HashMap::with_max_entries(8192, 0);

/// EVPN aliasing: the PEs a `(vni, MAC)` behind an all-active Ethernet Segment
/// is reachable through ([`AliasSet`]), next to its `MAC_FDB` entry toward the
/// PE that advertised it. A `MAC_FDB` hit with an entry here goes to the PE
/// [`alias_index`] picks for the inner flow; a miss keeps the `MAC_FDB` one.
/// Only read when the overlay config has [`OverlayConfig::aliases`].
#[map]
static MAC_ALIAS: HashMap<MacFdbKey, AliasSet> = HashMap::with_max_entries(MAC_ALIAS_ENTRIES, 0);

/// B7 **symmetric IRB** routing table: an LPM trie keyed by the *ingress* segment
/// plus an inner-destination prefix → the [`IrbEndpoint`] that says which remote
/// PE owns it, how to rewrite the inner Ethernet header and which **L3** VNI to
/// encapsulate with. Populated from the BGP EVPN type-5 (IP Prefix) routes the
/// controller learned, expanded to one entry per L2 segment of the tenant.
///
/// Consulted **before** the bridging FDBs and only for frames addressed to the
/// tenant's anycast gateway MAC: an IRB entry routes, the FDBs bridge.
#[map]
static IRB_ROUTES: LpmTrie<TunnelKey, IrbEndpoint> = LpmTrie::with_max_entries(8192, 0);

/// B9 per-host **SRv6** configuration: this node's tunnel-source identity (its
/// SRv6 source address + underlay MAC + MTU). One entry (index `0`); absent /
/// disabled means the SRv6 overlay is off. SRv6 and VXLAN/Geneve are mutually
/// exclusive per host — when this is enabled the `OVERLAY_CONFIG` is not.
#[map]
static SRV6_CONFIG: Array<Srv6Config> = Array::with_max_entries(1, 0);

/// B9 SRv6 per-MAC forwarding DB: exact-match `(vni, inner dst MAC)` → the remote
/// [`Srv6Endpoint`] (which `End.DT2U` service SID to encapsulate toward). The
/// SRv6 analogue of [`MAC_FDB`]; a miss means the destination is local or must be
/// flooded (`End.DT2M`, not yet head-end replicated), so the frame falls through.
#[map]
static SRV6_FDB: HashMap<MacFdbKey, Srv6Endpoint> = HashMap::with_max_entries(8192, 0);

/// B9 SRv6 **local-SID** table: every 128-bit service SID this node has
/// instantiated → the `(vni, behaviour)` it terminates into ([`Srv6LocalSid`]).
/// An arriving packet whose outer IPv6 destination is an exact-match key here is
/// decapsulated and its inner Ethernet frame bridged into the tenant. Pushed by
/// the control plane; a miss means the packet is not for one of our SIDs and
/// falls through to the ordinary IPv6 firewall path.
#[map]
static SRV6_LOCAL_SIDS: HashMap<Srv6SidKey, Srv6LocalSid> = HashMap::with_max_entries(8192, 0);

/// B9 SRv6 **trusted decap-peer set** (C2 analogue of [`VTEP_PEERS`]): the outer
/// IPv6 **source** (network order) of every remote peer this host accepts an
/// `End.DT2U` decap from — each peer's own `local_src`. A packet addressed to one
/// of our SIDs is decapsulated only when its outer source is in this set;
/// otherwise a host on the underlay could forge a frame to our SID and have its
/// inner Ethernet frame bridged into a tenant, past the firewall. Empty ⇒ no
/// source is trusted (fail-closed decap). Pushed by the control plane alongside
/// `SRV6_LOCAL_SIDS`.
#[map]
static SRV6_PEERS: HashMap<[u8; 16], u8> = HashMap::with_max_entries(8192, 0);

/// B9 SRv6 per-VNI **flood set**: `vni` → the [`Srv6FloodSet`] of remote
/// `End.DT2M` service SIDs a BUM frame on that segment must be head-end
/// replicated to. The SRv6 analogue of [`FLOOD_LIST`], consulted by the same TC
/// ingress `velstra_bum` classifier — which of the two it reads is decided by
/// which overlay this host has enabled, never by the frame.
///
/// The SIDs here are `End.DT2M`, **not** the `End.DT2U` SIDs [`SRV6_FDB`] holds:
/// RFC 9252 binds a SID to exactly one behaviour, so sending a flood copy to a
/// peer's unicast SID would have it bridged to one MAC instead of flooded.
#[map]
static SRV6_FLOOD_LIST: HashMap<u32, Srv6FloodSet> = HashMap::with_max_entries(4096, 0);

/// B9 SRv6 **symmetric-IRB** routes: longest-prefix `(vni, inner dst IP)` → the
/// remote [`Srv6IrbEndpoint`]. The SRv6 analogue of [`IRB_ROUTES`], and consulted
/// under the same gate — only for frames addressed to the tenant's anycast
/// gateway MAC, ahead of the bridging FDB.
///
/// The entry points at an `End.DT2U` SID derived from the tenant's **L3** VNI,
/// because RFC 9136 symmetric IRB puts a rewritten *Ethernet* frame on the wire
/// under the L3 VNI. The routed frame therefore decapsulates through exactly the
/// same `End.DT2U` leg a bridged one does. RFC 9252 §6 would use `End.DT4`/`DT6`
/// here; see `Srv6IrbEndpoint` for why this host model cannot terminate one yet
/// (a bare IP payload needs a per-tenant L3 device to land in the right VRF).
#[map]
static SRV6_IRB_ROUTES: LpmTrie<TunnelKey, Srv6IrbEndpoint> = LpmTrie::with_max_entries(8192, 0);

/// B2 per-VNI **flood set**: `vni` → the [`FloodSet`] of remote VTEPs a
/// broadcast/unknown-unicast/multicast (BUM) frame on that segment must be
/// head-end replicated to. Consulted by the TC ingress `velstra_bum` classifier
/// (XDP can only emit one action per packet, so BUM replication lives at the TC
/// layer where `bpf_clone_redirect` can fan a frame out to N underlay copies).
/// A miss or an empty set means "no remote flood targets" — the frame is left
/// for local delivery only. Pushed by the control plane (`program_overlay`).
#[map]
static FLOOD_LIST: HashMap<u32, FloodSet> = HashMap::with_max_entries(4096, 0);

/// B4b **local-MAC learning** table: `(vni, tenant source MAC)` → the tenant's
/// [`LocalMac`] (its bound IPv4). Populated **by the data plane itself** on the
/// firewall-allowed path for tenant ports (`vni != 0`), so the co-located agent
/// can read it out and advertise each local tenant MAC/IP to the Wren routing
/// daemon (which re-advertises them as type-2 EVPN routes to remote VTEPs). An
/// LRU map so it self-evicts silent MACs without any user-space pruning.
#[map]
static LOCAL_MACS: LruHashMap<LocalMacKey, LocalMac> = LruHashMap::with_max_entries(8192, 0);

/// Controller-bound destinations must work before a guest emits its first
/// packet, including immediately after an agent restart. Keep them separate
/// from learned entries so aging and EVPN learning cannot remove a binding.
#[map]
static LOCAL_PORTS: HashMap<LocalMacKey, u32> = HashMap::with_max_entries(8192, 0);

#[inline(always)]
fn local_destination(vni: u32, mac: [u8; 6]) -> u32 {
    let key = LocalMacKey::new(vni, mac);
    unsafe {
        LOCAL_PORTS
            .get(&key)
            .copied()
            .or_else(|| LOCAL_MACS.get(&key).map(|local| local.ifindex))
            .unwrap_or(0)
    }
}

/// The policy of a port an XDP stage is about to deliver into. `None` when the
/// port has no policy assigned or the assigned one is not programmed: what the
/// port allows is then unknown, and the caller must refuse the frame. The
/// permissive fallback other stages use would open the port instead.
#[inline(always)]
fn guest_policy(target: u32) -> Option<(PolicyId, GlobalConfig)> {
    let policy_id = unsafe { IFACE_POLICY.get(&target) }.copied()?;
    let cfg = unsafe { CONFIG.get(&policy_id) }.copied()?;
    Some((policy_id, cfg))
}

/// What user space says about the port behind `ifindex` (`PORT_*`); zero for an
/// interface it says nothing about.
#[inline(always)]
fn port_flags(ifindex: u32) -> u8 {
    unsafe { PORT_BINDINGS.get(&ifindex) }.map_or(0, |port| port.flags)
}

/// How the source of a packet that came in on `ifindex` is checked: as its policy
/// says, or stricter if the port asks for it.
#[inline(always)]
fn source_validation(cfg: &GlobalConfig, ifindex: u32) -> SourceValidation {
    let checks = unsafe { PORT_BINDINGS.get(&ifindex) }.map_or(0, |port| port.checks);
    cfg.source_validation().on_port(checks)
}

/// Whether a guest is behind `ifindex`, so that what leaves it enters the guest.
#[inline(always)]
fn guest_port(ifindex: u32) -> bool {
    port_flags(ifindex) & PORT_GUEST != 0
}

/// What connection state calls the port behind `ifindex`; zero if it has no
/// number. See [`PortNumber`].
#[inline(always)]
fn port_number(ifindex: u32) -> u32 {
    unsafe { PORT_NUMBERS.get(&ifindex) }.map_or(0, |port| port.number)
}

/// Whether these port flags hold a guest to the addresses it was given, in
/// either family. What cannot be read for an address then does not pass.
#[inline(always)]
fn guest_bound(flags: u8) -> bool {
    flags & PORT_GUEST != 0 && flags & (PORT_ENFORCE_V4 | PORT_ENFORCE_V6) != 0
}

/// Whether these port flags hold a guest to the IPv6 addresses it was given.
#[inline(always)]
fn guest_bound_v6(flags: u8) -> bool {
    flags & (PORT_GUEST | PORT_ENFORCE_V6) == PORT_GUEST | PORT_ENFORCE_V6
}

/// Whether the blocklist of a guest's policy names the source of a packet about
/// to enter the guest. The egress hook otherwise asks about destinations, and
/// on a guest port the destination is the guest itself.
#[inline(always)]
fn guest_lists_source(ifindex: u32, policy_id: PolicyId, source: [u8; 4]) -> bool {
    port_flags(ifindex) & PORT_BLOCKLIST != 0 && lists_source(policy_id, source)
}

/// Whether a policy's blocklist names this source.
#[inline(never)]
fn lists_source(policy_id: PolicyId, source: [u8; 4]) -> bool {
    BLOCKLIST
        .get(Key::new(
            ScopedAddr::FULL_PREFIX,
            ScopedAddr::new(policy_id, lpm_key_addr(source)),
        ))
        .is_some()
}

/// The IPv6 half of [`guest_lists_source`], from the fixed header.
#[inline(always)]
fn guest_lists_source_v6(ifindex: u32, policy_id: PolicyId, hdr: &[u8; 40]) -> bool {
    port_flags(ifindex) & PORT_BLOCKLIST != 0 && lists_source_v6(policy_id, hdr)
}

/// The IPv6 half of [`lists_source`], from the fixed header.
#[inline(never)]
fn lists_source_v6(policy_id: PolicyId, hdr: &[u8; 40]) -> bool {
    let source: [u8; 16] = [
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15], hdr[16], hdr[17],
        hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
    ];
    BLOCKLIST6
        .get(Key::new(
            ScopedAddr6::FULL_PREFIX,
            ScopedAddr6::new(policy_id, source),
        ))
        .is_some()
}

/// Whether a frame that is not IP by its type field may pass a guest port whose
/// policy can refuse something: link control, looked for behind up to two VLAN
/// tags. IP and ARP behind a tag are not: nothing was asked about them, and the
/// guest can take the tag off. Used in both directions and on every path.
#[inline(never)]
fn guest_frame_passes(data: usize, end: usize, type_or_len: u16) -> bool {
    let kind = behind_tags(data, end, type_or_len);
    if kind == type_or_len && kind <= velstra_common::IEEE_8023_MAX_LENGTH {
        return unparsed_frame_passes(data, end, kind);
    }
    // ARP is link control only where its claim can be checked: a host takes a
    // frame in VLAN 0 as an untagged one.
    ethertype_is_link_control(kind) && (kind == type_or_len || kind != ETHERTYPE_ARP)
}

/// The type of a frame behind up to two VLAN tags; a tag's own type if there
/// are more, or if the frame ends first.
#[inline(always)]
fn behind_tags(data: usize, end: usize, ether_type: u16) -> u16 {
    let mut kind = ether_type;
    let mut at = EthHdr::LEN;
    for _ in 0..2 {
        if !is_vlan_tag(kind) {
            break;
        }
        let head = conntrack::read_head4(data, end, at);
        if head == u64::MAX {
            break;
        }
        kind = ((head >> 16) as u16).swap_bytes();
        at += 4;
    }
    kind
}

/// XDP devmap delivery does not traverse the destination tap's TC egress
/// classifier. Apply its guest-ingress policy after overlay decapsulation and
/// before redirecting the inner frame into that tap.
#[inline(always)]
fn admit_decapped_guest(ctx: &XdpContext, target: u32) -> Result<bool, ()> {
    let Some((policy_id, cfg)) = guest_policy(target) else {
        return Ok(false);
    };
    let eth = unsafe { &*ptr_at::<EthHdr>(ctx, 0)? };
    let ethertype = u16::from_be(eth.ether_type);
    if ethertype == ETHERTYPE_IPV6 {
        // `velstra_guest_delivery` hands IPv6 to its own stages first.
        return Ok(false);
    }
    let policed = port_flags(target) & PORT_POLICED != 0;
    if ethertype != ETHERTYPE_IPV4 {
        // ARP and other link control remain usable. What cannot be judged stays
        // out of a port with a policy, and out of every port on a host that
        // refuses what it cannot parse.
        let (data, end) = (ctx.data(), ctx.data_end());
        let passes = if policed {
            guest_frame_passes(data, end, ethertype)
        } else {
            !fail_closed() || unparsed_frame_passes(data, end, ethertype)
        };
        // A zone of a router is no guest's port, but IP behind a VLAN tag
        // cannot be judged there either.
        if (policed || cfg.has_flag(ConfigFlags::REFUSES_LEAVING))
            && hides_ip(ethertype, behind_tags(data, end, ethertype))
        {
            bump(Counter::EgressTaggedDropped);
            bump(Counter::EgressDropped);
            return Ok(false);
        }
        return Ok(passes);
    }
    let ip = unsafe { &*ptr_at::<Ipv4Hdr>(ctx, EthHdr::LEN)? };
    let ihl = ip.ihl() as usize;
    if ip.version() != 4 || ihl < Ipv4Hdr::LEN {
        return Ok(!policed && !fail_closed());
    }
    let (src, dst, proto, total_len) = (ip.src_addr, ip.dst_addr, ip.proto, ip.tot_len());
    let (mut src_port, mut dst_port, mut icmp_type) = (0u16, 0u16, 0u8);
    if ip.frag_offset() == 0 && (proto == ip_proto::TCP || proto == ip_proto::UDP) {
        if let Ok(p) = unsafe { ptr_at::<[u8; 4]>(ctx, EthHdr::LEN + ihl) } {
            let p = unsafe { *p };
            src_port = u16::from_be_bytes([p[0], p[1]]);
            dst_port = u16::from_be_bytes([p[2], p[3]]);
        }
    } else if ip.frag_offset() == 0 && proto == ip_proto::ICMP {
        if let Ok(p) = unsafe { ptr_at::<[u8; 4]>(ctx, EthHdr::LEN + ihl) } {
            icmp_type = icmp_type_probe(unsafe { *p }[0]);
        }
    }
    let blocklisted = BLOCKLIST
        .get(Key::new(
            ScopedAddr::FULL_PREFIX,
            ScopedAddr::new(policy_id, lpm_key_addr(dst)),
        ))
        .is_some();
    let rule = rule_winner_v4(
        policy_id,
        proto,
        icmp_type,
        dst_port,
        target,
        lpm_key_addr(src),
        lpm_key_addr(dst),
        PORT_RULE_IN_ONLY | PORT_RULE_V6_ONLY,
    );
    let action = if port_rule_present(rule) {
        Some(port_rule_action(rule))
    } else {
        None
    };
    let verdict = decide_egress(
        &PacketMeta::new(src, dst, proto, src_port, dst_port, total_len),
        &cfg,
        blocklisted,
        action,
    );
    let Some(key) = CT_LOCAL4_KEY.get_ptr_mut(0) else {
        return Ok(false);
    };
    let key = unsafe { &mut *key };
    conntrack::write_key4(
        key,
        FlowKey::new(policy_id, src, dst, src_port, dst_port, proto),
        ctx.data(),
        ctx.data_end(),
        EthHdr::LEN + ihl,
    );
    let stateful = cfg.has_flag(ConfigFlags::STATEFUL)
        && matches!(proto, ip_proto::TCP | ip_proto::UDP | ip_proto::ICMP)
        && ihl == Ipv4Hdr::LEN
        && ip.frag_offset() == 0;
    let control = ct_control(ctx.data(), ctx.data_end(), EthHdr::LEN + ihl, proto);
    let ct = if stateful {
        ct_classify_egress(key, control, target)
    } else {
        0
    };
    let icmp_error = proto == ip_proto::ICMP && icmp_related::error_probe(icmp_type);
    let asked_for = ct == 1
        || stateful && verdict.counter == Counter::DroppedDefault && ct_dhcp_answer(key, target);
    // No port asked about the inner source yet: the frame entered this host
    // inside a tunnel, and only the outer source was looked up.
    let listed = lists_source(policy_id, src);
    let answer = listed && ct == 1 && ct_is_answer(key, control);
    let source_refused = blocklist_refuses_ingress(&cfg, listed, answer);
    let allowed = ct != 2
        && !source_refused
        && if icmp_error {
            admit_egress_icmp_error(verdict, &cfg, action, || {
                icmp_related::related_v4_guest(ctx, policy_id, ihl as u32, target)
            })
        } else {
            admit_established_egress_reply(verdict, asked_for)
        };
    let publication_failed =
        allowed && stateful && !icmp_error && ct_record(key, control, 0).failed();
    let allowed = allowed && !publication_failed;
    let reason = if publication_failed {
        bump(Counter::FirewallStateWriteFailed);
        Counter::FirewallStateWriteFailed
    } else if source_refused {
        Counter::DroppedBlocklist
    } else if allowed && verdict.action != Action::Pass {
        Counter::EstablishedAllowed
    } else {
        verdict.counter
    };
    observe(
        key,
        ((target as u64) << 32) | (ctx.data_end() - ctx.data()) as u64,
        rule,
        (!allowed as u64)
            | (((cfg.has_flag(ConfigFlags::LOG) || port_rule_logs(rule)) as u64) << 8)
            | (1 << 9)
            | ((reason as u64) << 16),
    );
    if !allowed {
        bump(Counter::EgressDropped);
        return Ok(false);
    }
    Ok(true)
}

/// Deliver an allowed tenant frame to another local port on the same VNI.
/// Remote FDB entries must not win over a controller-bound local destination
/// after a workload moves onto this host.
#[inline(always)]
fn try_local_delivery(ctx: &XdpContext, s: &ForwardScratch) -> Result<Option<u32>, ()> {
    let vni = s.vni;
    if vni == 0 {
        return Ok(None);
    }
    let mac = unsafe { *ptr_at::<[u8; 6]>(ctx, O_ETH_DST)? };
    // Learned MACs can outlive a migration. Only a current controller binding
    // may take precedence over a remote forwarding entry.
    let target = unsafe { LOCAL_PORTS.get(&LocalMacKey::new(vni, mac)) }
        .copied()
        .unwrap_or(0);
    if target == 0 || target == ingress::ifindex() {
        return Ok(None);
    }
    // Native XDP redirect bypasses the destination's TC egress hook. Apply
    // that hook's policy here before a frame can reach the guest.
    let Some((policy_id, cfg)) = guest_policy(target) else {
        return Ok(Some(xdp_action::XDP_DROP));
    };
    let blocklisted = BLOCKLIST
        .get(Key::new(
            ScopedAddr::FULL_PREFIX,
            ScopedAddr::new(policy_id, lpm_key_addr(s.dst_addr)),
        ))
        .is_some()
        | guest_lists_source(target, policy_id, s.src_addr);
    let (icmp_type, proto) = (s.icmp_type, s.proto);
    let rule = rule_winner_v4(
        policy_id,
        s.proto,
        icmp_type,
        s.dst_port,
        target,
        lpm_key_addr(s.src_addr),
        lpm_key_addr(s.dst_addr),
        PORT_RULE_IN_ONLY | PORT_RULE_V6_ONLY,
    );
    let rule_action = if port_rule_present(rule) {
        Some(port_rule_action(rule))
    } else {
        None
    };
    let ipv4 = unsafe { &*ptr_at::<Ipv4Hdr>(ctx, EthHdr::LEN)? };
    let meta = PacketMeta::new(
        s.src_addr,
        s.dst_addr,
        s.proto,
        s.src_port,
        s.dst_port,
        ipv4.tot_len(),
    );
    let Some(key) = CT_LOCAL4_KEY.get_ptr_mut(0) else {
        return Ok(Some(xdp_action::XDP_DROP));
    };
    let key = unsafe { &mut *key };
    conntrack::write_key4(
        key,
        FlowKey::new(
            policy_id, s.src_addr, s.dst_addr, s.src_port, s.dst_port, s.proto,
        ),
        ctx.data(),
        ctx.data_end(),
        EthHdr::LEN + s.ihl_bytes as usize,
    );
    let verdict = decide_egress(&meta, &cfg, blocklisted, rule_action);
    let stateful = cfg.has_flag(ConfigFlags::STATEFUL)
        && matches!(s.proto, ip_proto::TCP | ip_proto::UDP | ip_proto::ICMP)
        && s.ihl_bytes as usize == Ipv4Hdr::LEN;
    let control = ct_control(
        ctx.data(),
        ctx.data_end(),
        EthHdr::LEN + s.ihl_bytes as usize,
        s.proto,
    );
    let ct = if stateful {
        ct_classify_egress(key, control, target)
    } else {
        0
    };
    let icmp_error = proto == ip_proto::ICMP && icmp_related::error_probe(icmp_type);
    let asked_for = ct == 1
        || stateful && verdict.counter == Counter::DroppedDefault && ct_dhcp_answer(key, target);
    let allowed = ct != 2
        && if icmp_error {
            admit_egress_icmp_error(verdict, &cfg, rule_action, || {
                icmp_related::related_v4_guest(ctx, policy_id, s.ihl_bytes as u32, target)
            })
        } else {
            admit_established_egress_reply(verdict, asked_for)
        };
    let publication_failed =
        allowed && stateful && !icmp_error && ct_record(key, control, 0).failed();
    let allowed = allowed && !publication_failed;
    let reason = if publication_failed {
        bump(Counter::FirewallStateWriteFailed);
        Counter::FirewallStateWriteFailed
    } else if allowed && verdict.action != Action::Pass {
        Counter::EstablishedAllowed
    } else {
        verdict.counter
    };
    observe(
        key,
        ((target as u64) << 32) | (ctx.data_end() - ctx.data()) as u64,
        rule,
        (!allowed as u64)
            | (((cfg.has_flag(ConfigFlags::LOG) || port_rule_logs(rule)) as u64) << 8)
            | (1 << 9)
            | ((reason as u64) << 16),
    );
    if !allowed {
        bump(Counter::EgressDropped);
        return Ok(Some(xdp_action::XDP_DROP));
    }
    Ok(Some(ha_redirect(ctx, target)))
}

/// Phase 4 **trusted VTEP set** (C2): the outer source IPv4 (network order) of
/// every remote peer VTEP this host tunnels with. A UDP datagram on the tunnel
/// port is only decapsulated when its outer source is in this set **and** its
/// outer destination is our own VTEP — otherwise a tenant VM on a tap, or any
/// host on the underlay, could forge an encapsulated frame under an arbitrary
/// VNI and have it injected past the firewall. Pushed by the control plane
/// alongside `OVERLAY_FDB` (one entry per distinct remote VTEP).
#[map]
static VTEP_PEERS: HashMap<[u8; 4], u8> = HashMap::with_max_entries(8192, 0);

/// Per-CPU statistics, one slot per [`Counter`] variant.
#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(Counter::COUNT, 0);

/// Scratch space for the reverse-path [`bpf_fib_lookup`] parameter block.
///
/// The struct is 64 bytes, and holding it on the stack pushed the XDP program
/// past the verifier's 512-byte combined-frame limit — the program simply
/// stopped loading. A per-CPU slot costs no stack at all and is safe without
/// locking: an XDP program runs to completion on one CPU without preemption, so
/// the slot is filled and read within a single run.
#[map]
static FIB_SCRATCH: PerCpuArray<bpf_fib_lookup> = PerCpuArray::with_max_entries(1, 0);

/// This CPU's key slot for the per-port address lookup.
///
/// Same reasoning as [`FIB_SCRATCH`], for a much smaller struct: the entry
/// point's own frame is within a hundred bytes of the verifier's 512-byte
/// combined limit, so even eight bytes of key are worth not spending there.
#[map]
static PORT_KEY: PerCpuArray<PortAddr4> = PerCpuArray::with_max_entries(1, 0);

/// The IPv6 half of [`PORT_KEY`]. Twenty-four bytes rather than eight, and the
/// same reason applies three times over.
#[map]
static PORT_KEY6: PerCpuArray<PortAddr6> = PerCpuArray::with_max_entries(1, 0);

/// This CPU's zeroed [`bpf_fib_lookup`] slot, or `None` if the map is somehow
/// missing (in which case the caller must not claim the packet is spoofed).
#[inline(always)]
fn fib_scratch() -> Option<*mut bpf_fib_lookup> {
    let params = FIB_SCRATCH.get_ptr_mut(0)?;
    // The slot is reused every packet, so stale fields would leak from the last
    // lookup into this one.
    // Explicit fixed stores avoid LLVM lowering a known 64-byte clear to
    // the generic memset byte loop, multiplied across every verifier path.
    const _: () = assert!(core::mem::size_of::<bpf_fib_lookup>() == 64);
    let words = params.cast::<u64>();
    unsafe {
        core::ptr::write_volatile(words.add(0), 0);
        core::ptr::write_volatile(words.add(1), 0);
        core::ptr::write_volatile(words.add(2), 0);
        core::ptr::write_volatile(words.add(3), 0);
        core::ptr::write_volatile(words.add(4), 0);
        core::ptr::write_volatile(words.add(5), 0);
        core::ptr::write_volatile(words.add(6), 0);
        core::ptr::write_volatile(words.add(7), 0);
    };
    Some(params)
}

/// This CPU's scratch buffer for an outer VXLAN/Geneve header stack.
///
/// The same reasoning as [`FIB_SCRATCH`], and the same 512-byte ceiling — but
/// this one is why the data plane stopped loading at all on one machine and kept
/// loading on another. `Encap` is 56 bytes returned by value onto the caller's
/// frame, `Srv6Encap` 60; the encapsulation path is the deepest frame in the
/// program, and the verifier caps the **combined** depth of a call chain, not
/// each frame. A build whose inliner made slightly different choices therefore
/// tipped `velstra_forward` plus its uRPF leaf past 512, and the failure landed
/// on whoever had the other compiler.
///
/// Holding the header here costs one map lookup and takes those bytes off the
/// frame permanently, whatever the compiler decides to inline.
#[map]
static ENCAP_SCRATCH: PerCpuArray<[u8; OVERLAY_OUTER_LEN]> = PerCpuArray::with_max_entries(1, 0);

/// The SRv6 half of [`ENCAP_SCRATCH`]: 54 bytes of outer Ethernet + IPv6.
#[map]
static SRV6_ENCAP_SCRATCH: PerCpuArray<[u8; SRV6_L2_OUTER_LEN]> =
    PerCpuArray::with_max_entries(1, 0);

/// This CPU's copy of the fixed 40-byte IPv6 header.
///
/// The IPv6 path reads the header once and then hands `&hdr` to the SRv6 decap,
/// the portal, uRPF and the firewall, so it has to outlive every packet-pointer
/// invalidation along the way — which is why it was a copy in the first place.
/// Keeping that copy on the frame cost forty bytes of `velstra_main`, and
/// `velstra_main` plus its uRPF leaf is the deepest chain in the program: 392 + 120
/// is 512 exactly, the verifier's whole budget, with nothing left for a compiler
/// that lays out one frame differently. That is not a margin, it is a coincidence,
/// and it is why the data plane loaded under one toolchain and was refused under
/// another with `combined stack size of 2 calls is 528`.
#[map]
static V6_HDR_SCRATCH: PerCpuArray<[u8; Ipv6Hdr::LEN]> = PerCpuArray::with_max_entries(1, 0);

/// Everything the tail-called [`velstra_forward`] program needs from
/// [`try_velstra`]'s post-firewall state. A tail call replaces the running
/// program without passing arguments and does **not** carry the stack, so the
/// main program stashes this in the per-CPU [`SCRATCH`] slot and the forward
/// program reads it straight back.
///
/// Field order is large→small so the natural `#[repr(C)]` layout has **no
/// implicit padding**: the two `[u8; 4]`s (offsets 0..8), the four `u16`s
/// (8..16), the three `u32`s on 4-byte offsets (16, 20, 24), then the four `u8`s
/// filling 28..32. The value is copied in and out wholesale, so no padding byte
/// is ever read uninitialised.
///
/// The port-forward **target** is deliberately NOT carried here: the main program
/// only needs to know a forward *exists* (`has_port_forward`, to open the
/// firewall), while `try_port_forward` — which runs in [`velstra_forward`] — looks
/// the `PortFwd` up again from the same `(policy, proto, dport)`. Keeping a
/// `PortFwd` (an `Option`) live in the main program is what made LLVM emit the
/// fragile niche codegen the verifier rejected (`R3 !read_ok` on the None path);
/// reducing the main program to a bool eliminates it and shrinks the slot.
#[repr(C)]
#[derive(Clone, Copy)]
struct ForwardScratch {
    src_addr: [u8; 4],
    dst_addr: [u8; 4],
    checksum: u16,
    src_port: u16,
    dst_port: u16,
    /// The IPv4 header length in bytes; stored as `u16`, used back as `usize`.
    ihl_bytes: u16,
    policy_id: PolicyId,
    vni: u32,
    /// The firewall verdict's counter index ([`Counter::index`]); reconstructed
    /// with [`Counter::from_u32`] for the fall-through `bump`, so the exact
    /// counter `try_velstra` would have bumped is preserved.
    fw_counter: u32,
    icmp_type: u8,
    proto: u8,
    ttl: u8,
    /// A `bool` as `u8` (a plain `bool` across the scratch copy is avoided).
    has_port_forward: u8,
}

/// Per-CPU scratch carrying [`try_velstra`]'s post-firewall state across the tail
/// call into [`velstra_forward`] — a tail call cannot pass the stack, so this
/// single-slot per-CPU array is the hand-off. Per-CPU means no cross-CPU race:
/// the fill and the read run on the same CPU within one packet's processing.
#[map]
static SCRATCH: PerCpuArray<ForwardScratch> = PerCpuArray::with_max_entries(1, 0);

/// Kernel-produced IPv4 policy lookup result, consumed once by the state stage.
/// No packet pointer or verifier range proof crosses this boundary.
#[repr(C)]
struct V4StateScratch {
    epoch: u64,
    rule: u64,
    frame_len: u64,
    ifindex: u32,
    policy_id: PolicyId,
    vni: u32,
    cfg: GlobalConfig,
    src_addr: [u8; 4],
    dst_addr: [u8; 4],
    checksum: u16,
    src_port: u16,
    dst_port: u16,
    total_len: u16,
    ihl_bytes: u16,
    proto: u8,
    ttl: u8,
    icmp_type: u8,
    blocklisted: u8,
    local_dhcp: u8,
    valid: u8,
}

#[map]
static V4_STATE_SCRATCH: PerCpuArray<V4StateScratch> = PerCpuArray::with_max_entries(1, 0);

/// Separate from the full eight-slot transform table; no flow-map limit changes.
/// Slot 0: the state stage ([`velstra_v4_state`]); slot 1: its verdict stage
/// ([`velstra_v4_verdict`]).
#[map]
static V4_STATE_PROGS: ProgramArray = ProgramArray::with_max_entries(2, 0);

/// [`V4_STATE_PROGS`] slot of the verdict stage.
const V4_VERDICT_SLOT: u32 = 1;

#[inline(always)]
fn reset_v4_state() {
    if let Some(scratch) = V4_STATE_SCRATCH.get_ptr_mut(0) {
        // SAFETY: the map owns this CPU's slot. Volatile fixes handoff ordering,
        // not cross-CPU synchronization or a persistent session snapshot.
        unsafe { core::ptr::write_volatile(&raw mut (*scratch).valid, 0) };
    }
}

/// Destination tap selected by an overlay decapsulator. The guest policy runs
/// in a tail-called program with a fresh verifier stack.
#[map]
static GUEST_DELIVERY_TARGET: PerCpuArray<u32> = PerCpuArray::with_max_entries(1, 0);

/// Per-port send ceiling (roadmap B13), keyed by ingress ifindex.
///
/// A **byte** bucket: `rate` and `burst` are bytes per second and bytes, and a
/// frame spends its own length. The per-rule limiter next door counts packets;
/// the same [`RateBucket`] does both because the arithmetic is the same and only
/// the unit differs — which is the map's business, not the bucket's.
///
/// It limits what a port *sends into the box*, which is the direction a noisy
/// neighbour congests. A missing entry is no limit, so an unprogrammed port is
/// never throttled by an accident of ordering.
#[map]
static PORT_LIMITS: HashMap<u32, RateBucket> = HashMap::with_max_entries(4096, 0);

/// Tail-call jump table. Slot [`PROG_FORWARD`] holds [`velstra_forward`]; the
/// control plane populates it at load time (see `firewall.rs`).
#[map]
static VELSTRA_PROGS: ProgramArray = ProgramArray::with_max_entries(10, 0);

/// Index of [`velstra_forward`] in [`VELSTRA_PROGS`].
const PROG_FORWARD: u32 = 0;

/// Index of [`velstra_main`] in [`VELSTRA_PROGS`].
const PROG_MAIN: u32 = 1;
const PROG_RELATED: u32 = 7;

const PROG_GUEST_DELIVERY: u32 = 6;
/// The IPv6 rule and state stages behind [`velstra_guest_delivery`].
const PROG_GUEST_V6: u32 = 8;
const PROG_GUEST_V6_STATE: u32 = 9;
const NEED_GUEST_DELIVERY: u32 = u32::MAX - 1;

/// [`try_srv6_decap`]: this packet is not one to unwrap.
const SRV6_NO_DECAP: u32 = u32::MAX;
/// [`try_srv6_decap`]: a bounds check failed. Not to be confused with
/// [`NEED_GUEST_DELIVERY`], which it returns as well.
const SRV6_MALFORMED: u32 = u32::MAX - 2;

#[xdp]
pub fn velstra_guest_delivery(ctx: XdpContext) -> u32 {
    if !ha_permits(ingress::ifindex()) {
        return xdp_action::XDP_DROP;
    }
    if !configuration_ready() || !epoch::unchanged(epoch::snapshot()) {
        return xdp_action::XDP_DROP;
    }
    let Some(target) = GUEST_DELIVERY_TARGET.get(0).copied() else {
        return xdp_action::XDP_DROP;
    };
    if target == 0 {
        return xdp_action::XDP_DROP;
    }
    if let Ok(eth) = unsafe { ptr_at::<EthHdr>(&ctx, 0) }
        && u16::from_be(unsafe { (*eth).ether_type }) == ETHERTYPE_IPV6
    {
        unsafe { VELSTRA_PROGS.tail_call(&ctx, PROG_GUEST_V6) };
        return xdp_action::XDP_DROP;
    }
    if !matches!(admit_decapped_guest(&ctx, target), Ok(true)) {
        return xdp_action::XDP_DROP;
    }
    if !epoch::unchanged(epoch::snapshot()) {
        return xdp_action::XDP_DROP;
    }
    ha_redirect(&ctx, target)
}

/// The rule stage for an IPv6 frame delivered into a local port after
/// decapsulation: the same [`egress_rules_v6`] the port's TC egress hook runs,
/// because the redirect skips that hook. Anything it cannot decide is refused.
#[xdp]
pub fn velstra_guest_v6(ctx: XdpContext) -> u32 {
    if !ha_permits(ingress::ifindex())
        || !configuration_ready()
        || !epoch::unchanged(epoch::snapshot())
    {
        return xdp_action::XDP_DROP;
    }
    let Some(target) = GUEST_DELIVERY_TARGET.get(0).copied() else {
        return xdp_action::XDP_DROP;
    };
    match guest_rules_v6(&ctx, target) {
        Ok(true) => ha_redirect(&ctx, target),
        Ok(false) => {
            unsafe { VELSTRA_PROGS.tail_call(&ctx, PROG_GUEST_V6_STATE) };
            xdp_action::XDP_DROP
        }
        Err(()) => xdp_action::XDP_DROP,
    }
}

/// Fill the decision for [`velstra_guest_v6_state`]. `Ok(true)`: neighbour
/// discovery, which passes without one.
#[inline(always)]
fn guest_rules_v6(ctx: &XdpContext, target: u32) -> Result<bool, ()> {
    let decision = GUEST_V6_DECISION.get_ptr_mut(0).ok_or(())?;
    // No earlier packet's decision can be consumed after a parse failure.
    unsafe { (*decision).flags = 0 };
    let (policy_id, cfg) = guest_policy(target).ok_or(())?;
    let source = unsafe { ptr_at::<[u8; Ipv6Hdr::LEN]>(ctx, EthHdr::LEN)? };
    let slot = V6_HDR_SCRATCH.get_ptr_mut(0).ok_or(())?;
    // SAFETY: a bounds-checked packet read into this CPU's own map slot. The
    // outer header an SRv6 decapsulation left there is no longer needed.
    unsafe { *slot = *source };
    let hdr = unsafe { &*slot };
    let key = CT_INGRESS6_KEY.get_ptr_mut(0).ok_or(())?;
    let link_control = egress_rules_v6(
        ctx.data(),
        ctx.data_end(),
        hdr,
        target,
        policy_id,
        &cfg,
        unsafe { &mut *key },
        unsafe { &mut *decision },
    )?;
    // As for IPv4: no port asked about the inner source yet.
    let listed = lists_source_v6(policy_id, hdr) as u32;
    let answers = cfg.has_flag(ConfigFlags::BLOCKLIST_INGRESS_ONLY) as u32;
    unsafe {
        (*decision).flags |=
            listed * V6_EGRESS_LISTED | listed * answers * V6_EGRESS_LISTED_ANSWERS;
    }
    Ok(link_control)
}

/// The state stage behind [`velstra_guest_v6`], and the only one of the two
/// that delivers a policed IPv6 frame.
#[xdp]
pub fn velstra_guest_v6_state(ctx: XdpContext) -> u32 {
    let before = epoch::snapshot();
    if !ha_permits(ingress::ifindex()) || !epoch::unchanged(before) {
        return xdp_action::XDP_DROP;
    }
    let (Some(target), Some(slot), Some(key)) = (
        GUEST_DELIVERY_TARGET.get(0).copied(),
        GUEST_V6_DECISION.get_ptr_mut(0),
        CT_INGRESS6_KEY.get_ptr_mut(0),
    ) else {
        return xdp_action::XDP_DROP;
    };
    let decision = unsafe { core::ptr::read(slot) };
    // A decision is single-use and tied to the port it was made for.
    unsafe { (*slot).flags = 0 };
    if decision.flags & V6_EGRESS_READY == 0 || decision.ifindex != target {
        return xdp_action::XDP_DROP;
    }
    let key = unsafe { &mut *key };
    let policy = key.policy;
    let allowed = egress_state_v6(&decision, key, ctx.data(), ctx.data_end(), || {
        icmp_related::related_v6_xdp(&ctx, policy, decision.off, target, true)
    });
    if !allowed || !epoch::unchanged(before) {
        return xdp_action::XDP_DROP;
    }
    ha_redirect(&ctx, target)
}

/// XDP entry point: port security, then the datapath.
///
/// The split is not decoration. The datapath's own frame is 408 of the
/// verifier's 512 bytes, and a call chain's frames are summed against that one
/// limit — adding this check to it landed at 528 and was refused. Two
/// formulations before that failed differently and are worth not retrying:
/// inlining the check pushed the datapath past the inliner's threshold so it
/// became a subprogram, and the verifier rejects `tail_call is not allowed in
/// subprog`; keeping it out of line instead cost the sixteen bytes above.
///
/// A tail call starts a fresh stack frame, so the gate and the datapath each get
/// the full budget and neither constrains the other. It also puts identity
/// where it belongs semantically: the first question, before parsing, before
/// the firewall, before ARP.
#[xdp]
pub fn velstra(ctx: XdpContext) -> u32 {
    icmp_related::reset_xdp();
    if !ingress::enter(&ctx) {
        bump(Counter::DroppedDefault);
        return xdp_action::XDP_DROP;
    }
    if !ha_permits(ingress::ifindex()) {
        return xdp_action::XDP_DROP;
    }
    if !configuration_ready() {
        bump(Counter::DroppedDefault);
        return xdp_action::XDP_DROP;
    }
    if !epoch::enter() {
        return xdp_action::XDP_DROP;
    }

    if !link_layer::enter_xdp(&ctx) {
        return xdp_action::XDP_DROP;
    }

    // Before anything is judged: rules, addresses and tunnels are looked for behind
    // the Ethernet header.
    if !priority_tag::take_off(&ctx) {
        bump(Counter::Malformed);
        return xdp_action::XDP_DROP;
    }

    if !port_identity_ok(&ctx) {
        bump(Counter::DroppedNotYours);
        return xdp_action::XDP_DROP;
    }
    if !port_frame_ok(&ctx) {
        bump(Counter::DroppedDefault);
        return xdp_action::XDP_DROP;
    }
    // B13, and after identity on purpose: a frame nobody may send is not one to
    // spend a port's budget on, or a spoofing neighbour could exhaust the
    // ceiling of the port it is impersonating.
    if !port_rate_ok(&ctx) {
        bump(Counter::DroppedPortRate);
        return xdp_action::XDP_DROP;
    }
    // Does not return: RELATED classification has an independent verifier
    // budget, then hands the same packet to the normal policy program.
    let _ = unsafe { VELSTRA_PROGS.tail_call(&ctx, PROG_RELATED) };
    // Reached only if the jump table has no datapath in it — userspace loads it
    // before attaching, so this means something is badly wrong. A missing
    // authorization stage always fails closed, independently of parse policy.
    bump(Counter::Malformed);
    xdp_action::XDP_DROP
}

/// Classify RELATED independently of rule-prefix and ordinary state-machine
/// exploration. This handoff never skips the main program's explicit policy.
#[xdp]
pub fn velstra_related(ctx: XdpContext) -> u32 {
    let before = epoch::snapshot();
    if !ha_permits(ingress::ifindex()) || !configuration_ready() || !epoch::unchanged(before) {
        return xdp_action::XDP_DROP;
    }
    let policy = unsafe { IFACE_POLICY.get(&(ingress::ifindex())) }
        .copied()
        .unwrap_or(0);
    let cfg = unsafe { CONFIG.get(&policy) }
        .copied()
        .unwrap_or(GlobalConfig::DEFAULT);
    let related = cfg.has_flag(ConfigFlags::STATEFUL) && icmp_related::classify_xdp(&ctx, policy);
    if !epoch::unchanged(before) || !icmp_related::record_xdp(&ctx, before, related) {
        return xdp_action::XDP_DROP;
    }
    unsafe { VELSTRA_PROGS.tail_call(&ctx, PROG_MAIN) };
    xdp_action::XDP_DROP
}

/// The datapath proper, entered by tail call from [`velstra`] and never attached
/// to an interface directly.
///
/// Turns a parse failure into `XDP_PASS` (fail-open) or `XDP_DROP`
/// (fail-closed), per the host-wide [`FAIL_CLOSED`] flag, rather than aborting.
#[xdp]
pub fn velstra_main(ctx: XdpContext) -> u32 {
    reset_v4_state();
    if !ha_permits(ingress::ifindex()) {
        return xdp_action::XDP_DROP;
    }
    let before = epoch::snapshot();
    if before & 1 != 0 {
        return xdp_action::XDP_DROP;
    }
    let action = match try_velstra(&ctx) {
        Ok(NEED_GUEST_DELIVERY) => {
            unsafe { VELSTRA_PROGS.tail_call(&ctx, PROG_GUEST_DELIVERY) };
            xdp_action::XDP_DROP
        }
        Ok(action) => action,
        // A `ptr_at` bounds failure lands here. Count it, then either let the
        // packet through — a firewall should not black-hole traffic because of its
        // own parsing limits — or, when the operator has chosen a deny-by-default
        // posture, drop it: a packet the filter cannot parse is precisely the one
        // it must not admit. The `Malformed` counter records the event either way,
        // so the flag alone says which of the two happened.
        Err(()) => {
            bump(Counter::Malformed);
            if fail_closed() {
                xdp_action::XDP_DROP
            } else {
                xdp_action::XDP_PASS
            }
        }
    };
    if epoch::unchanged(before) {
        link_layer::finish_xdp(&ctx, action)
    } else {
        xdp_action::XDP_DROP
    }
}

/// Stateful IPv4 verdict and publication, with an independent verifier budget.
/// The main stage has already authenticated the source and selected the rule;
/// this stage never admits a packet without that one-shot, same-epoch handoff.
#[xdp]
pub fn velstra_v4_state(ctx: XdpContext) -> u32 {
    let Some(scratch) = V4_STATE_SCRATCH.get_ptr_mut(0) else {
        return xdp_action::XDP_DROP;
    };
    // Consume before any verdict, accounting, packet write or state publication.
    let valid = unsafe { core::ptr::read_volatile(&raw const (*scratch).valid) };
    unsafe { core::ptr::write_volatile(&raw mut (*scratch).valid, 0) };
    let s = unsafe { &*scratch };
    let before = s.epoch;
    // Re-prove the whole IPv4 header and declared datagram here. Truncated or
    // internally inconsistent lengths fail closed even in permissive policy;
    // valid options, fragments and trailing Ethernet padding remain allowed.
    if valid != 1
        || before != epoch::snapshot()
        || !epoch::unchanged(before)
        || !configuration_ready()
        || !ha_permits(ingress::ifindex())
        || s.ifindex != ingress::ifindex()
        || s.frame_len != (ctx.data_end() - ctx.data()) as u64
        || !(Ipv4Hdr::LEN as u16..=60).contains(&s.ihl_bytes)
        || s.ihl_bytes & 3 != 0
        || s.blocklisted > 1
        || s.local_dhcp > 1
        || ctx.data() + EthHdr::LEN + Ipv4Hdr::LEN > ctx.data_end()
        || ctx.data() + EthHdr::LEN + s.ihl_bytes as usize > ctx.data_end()
        || s.total_len < s.ihl_bytes
        || EthHdr::LEN as u64 + s.total_len as u64 > s.frame_len
    {
        return xdp_action::XDP_DROP;
    }
    let action = match try_velstra_v4_state(&ctx, s) {
        Ok(action) => action,
        Err(()) => {
            bump(Counter::Malformed);
            if fail_closed() {
                xdp_action::XDP_DROP
            } else {
                xdp_action::XDP_PASS
            }
        }
    };
    if epoch::unchanged(before) {
        link_layer::finish_xdp(&ctx, action)
    } else {
        xdp_action::XDP_DROP
    }
}

/// IPv6 firewall tail: independent verifier state and stack from IPv4/NAT.
#[xdp]
pub fn velstra_v6(ctx: XdpContext) -> u32 {
    if !ha_permits(ingress::ifindex()) {
        return xdp_action::XDP_DROP;
    }
    let before = epoch::snapshot();
    let action = match try_velstra_v6(&ctx) {
        Ok(NEED_GUEST_DELIVERY) => {
            unsafe { VELSTRA_PROGS.tail_call(&ctx, PROG_GUEST_DELIVERY) };
            xdp_action::XDP_DROP
        }
        Ok(action) => action,
        Err(()) => {
            bump(Counter::Malformed);
            if fail_closed() {
                xdp_action::XDP_DROP
            } else {
                xdp_action::XDP_PASS
            }
        }
    };
    if epoch::unchanged(before) {
        link_layer::finish_xdp(&ctx, action)
    } else {
        xdp_action::XDP_DROP
    }
}

/// Local delivery bypasses kernel TC, so enforce its full egress policy on a
/// fresh stack before redirecting to a controller-bound local tenant port.
#[xdp]
pub fn velstra_local(ctx: XdpContext) -> u32 {
    if !ha_permits(ingress::ifindex()) {
        return xdp_action::XDP_DROP;
    }
    let before = epoch::snapshot();
    let Some(s) = SCRATCH.get_ptr(0) else {
        return xdp_action::XDP_DROP;
    };
    let action = match try_local_delivery(&ctx, unsafe { &*s }) {
        Ok(Some(action)) => action,
        _ => xdp_action::XDP_DROP,
    };
    if epoch::unchanged(before) {
        link_layer::finish_xdp(&ctx, action)
    } else {
        xdp_action::XDP_DROP
    }
}

/// TC dispatcher: separate v4/v6 tail programs each have a fresh BPF stack.
/// A shared generation snapshot spans the dispatch and complete rule decision.
#[map]
static EGRESS_PROGS: ProgramArray = ProgramArray::with_max_entries(9, 0);

#[classifier]
pub fn velstra_egress(ctx: TcContext) -> i32 {
    icmp_related::reset_tc();
    if !ha_permits(unsafe { (*ctx.skb.skb).ifindex }) {
        return TC_ACT_SHOT as i32;
    }
    if !configuration_ready() {
        bump(Counter::DroppedDefault);
        return TC_ACT_SHOT as i32;
    }
    if !epoch::enter_egress() {
        return TC_ACT_SHOT as i32;
    }
    if egress_vlan::judged(&ctx) {
        return TC_ACT_OK as i32;
    }
    if !link_layer::enter_tc(&ctx) {
        return TC_ACT_SHOT as i32;
    }
    bump(Counter::TxPackets);
    let Ok(eth) = (unsafe { ptr_at_tc::<EthHdr>(&ctx, 0) }) else {
        return if fail_closed() {
            TC_ACT_SHOT as i32
        } else {
            TC_ACT_OK as i32
        };
    };
    let slot = if u16::from_be(unsafe { (*eth).ether_type }) == ETHERTYPE_IPV6 {
        1
    } else {
        6
    };
    let _ = unsafe { EGRESS_PROGS.tail_call(&ctx, slot) };
    // An unregistered tail is a broken firewall, never permission to bypass it.
    TC_ACT_SHOT as i32
}

#[classifier]
pub fn velstra_egress_v4(ctx: TcContext) -> i32 {
    if !ha_permits(unsafe { (*ctx.skb.skb).ifindex }) {
        return TC_ACT_SHOT as i32;
    }
    let before = epoch::egress_snapshot();
    let gate = egress_fragment_gate(&ctx);
    let action = match if gate >= 0 {
        Ok(gate)
    } else {
        try_egress(&ctx)
    } {
        Ok(action) => action,
        Err(()) => {
            bump(Counter::Malformed);
            if fail_closed() {
                TC_ACT_SHOT as i32
            } else {
                TC_ACT_OK as i32
            }
        }
    };
    if epoch::unchanged(before) {
        link_layer::finish_tc(&ctx, action)
    } else {
        TC_ACT_SHOT as i32
    }
}

/// The independent TC classification receipt is valid only for this packet and
/// original egress epoch. It does not carry XDP state across kernel routing.
#[classifier]
pub fn velstra_related_egress(ctx: TcContext) -> i32 {
    let index = unsafe { (*ctx.skb.skb).ifindex };
    let before = epoch::egress_snapshot();
    if !ha_permits(index) || !configuration_ready() || !epoch::unchanged(before) {
        return TC_ACT_SHOT as i32;
    }
    let policy = unsafe { IFACE_POLICY.get(&index) }.copied().unwrap_or(0);
    let cfg = unsafe { CONFIG.get(&policy) }
        .copied()
        .unwrap_or(GlobalConfig::DEFAULT);
    let related = cfg.has_flag(ConfigFlags::STATEFUL) && icmp_related::classify_tc(&ctx, policy);
    if !epoch::unchanged(before)
        || !icmp_related::record_tc(&ctx, before, icmp_related::CLASSIFIED, related)
    {
        return TC_ACT_SHOT as i32;
    }
    unsafe { EGRESS_PROGS.tail_call(&ctx, 0) };
    TC_ACT_SHOT as i32
}

/// Only phase2, issued after the complete v4 policy admitted this exact error,
/// can reach translation. Recompute live association and every checksum again.
#[classifier]
pub fn velstra_related_egress_apply(ctx: TcContext) -> i32 {
    let before = epoch::egress_snapshot();
    if !ha_permits(unsafe { (*ctx.skb.skb).ifindex })
        || !configuration_ready()
        || !epoch::unchanged(before)
        || !icmp_related::take_tc(&ctx, before, icmp_related::ADMITTED)
        || icmp_related::translate_tc(&ctx).is_err()
    {
        return TC_ACT_SHOT as i32;
    }
    if epoch::unchanged(before) {
        link_layer::finish_tc(&ctx, TC_ACT_OK as i32)
    } else {
        TC_ACT_SHOT as i32
    }
}

#[classifier]
pub fn velstra_egress_v6(ctx: TcContext) -> i32 {
    if !ha_permits(unsafe { (*ctx.skb.skb).ifindex }) {
        return TC_ACT_SHOT as i32;
    }
    let before = epoch::egress_snapshot();
    let action = try_egress_v6_inner(&ctx).unwrap_or(TC_ACT_SHOT as i32);
    if epoch::unchanged(before) {
        link_layer::finish_tc(&ctx, action)
    } else {
        TC_ACT_SHOT as i32
    }
}

/// Isolate the bounded IPv6 state machine from rule-prefix exploration. A
/// missing tail target or a changed policy/HA generation is always fail-closed.
#[classifier]
pub fn velstra_egress_v6_state(ctx: TcContext) -> i32 {
    if !ha_permits(unsafe { (*ctx.skb.skb).ifindex }) {
        return TC_ACT_SHOT as i32;
    }
    let before = epoch::egress_snapshot();
    if !epoch::unchanged(before) {
        return TC_ACT_SHOT as i32;
    }
    let action = try_egress_v6_state(&ctx).unwrap_or(TC_ACT_SHOT as i32);
    if epoch::unchanged(before) {
        link_layer::finish_tc(&ctx, action)
    } else {
        TC_ACT_SHOT as i32
    }
}

/// The IPv4 egress state stage (see [`try_egress_v4_state`]). A missing tail
/// target, a stale or foreign decision or a changed generation fails closed.
#[classifier]
pub fn velstra_egress_v4_state(ctx: TcContext) -> i32 {
    if !ha_permits(unsafe { (*ctx.skb.skb).ifindex }) {
        return TC_ACT_SHOT as i32;
    }
    let before = epoch::egress_snapshot();
    if !epoch::unchanged(before) {
        return TC_ACT_SHOT as i32;
    }
    let action = try_egress_v4_state(&ctx).unwrap_or(TC_ACT_SHOT as i32);
    if epoch::unchanged(before) {
        link_layer::finish_tc(&ctx, action)
    } else {
        TC_ACT_SHOT as i32
    }
}

/// Keep NAPT's bounded collision search independent of rule/conntrack branch
/// exploration. The original egress epoch survives the tail call: policy or HA
/// changes cannot turn an old admission into a rewrite under a new generation.
#[classifier]
pub fn velstra_masquerade(ctx: TcContext) -> i32 {
    if !ha_permits(unsafe { (*ctx.skb.skb).ifindex }) {
        return TC_ACT_SHOT as i32;
    }
    let before = epoch::egress_snapshot();
    if !epoch::unchanged(before) {
        return TC_ACT_SHOT as i32;
    }
    let action = try_masquerade(&ctx).unwrap_or(TC_ACT_SHOT as i32);
    if epoch::unchanged(before) {
        link_layer::finish_tc(&ctx, action)
    } else {
        TC_ACT_SHOT as i32
    }
}

// ===========================================================================
// B2 — BUM head-end replication (TC ingress classifier)
// ===========================================================================
//
// WHY A NEW TC-INGRESS HOOK (and not the XDP path or `velstra_egress`):
//
// A tenant that sends a broadcast/unknown-unicast/multicast (BUM) frame needs
// ONE VXLAN-encapsulated copy delivered to EACH remote VTEP in its VNI's flood
// set. XDP is 1-packet-in → 1-action-out: it physically cannot fan one frame
// into N copies. The kernel's only clone primitive on the packet path is
// `bpf_clone_redirect`, which is a **TC**-layer helper (`TcContext`), so
// replication has to live at TC.
//
// A tenant frame from the VM traverses, in order: XDP ingress (`velstra` →
// `try_encap`) → TC ingress → the bridge/stack. `try_encap` already consumes
// KNOWN unicast (a MAC_FDB / OVERLAY_FDB hit encapsulates + `XDP_REDIRECT`s the
// single copy, so it never reaches TC). Only BUM and truly-local frames fall
// through XDP to TC ingress — exactly the frames this hook must replicate. So
// the clean seam is a NEW `clsact` **ingress** classifier on the tenant tap
// (`velstra_bum`): it sees the BUM frame, `clone_redirect`s N encapsulated
// copies onto the underlay, and returns `TC_ACT_OK` so the original is still
// delivered locally. (`velstra_egress` is the wrong seam — it is TC *egress*,
// the delivery-*to*-the-VM direction, and it filters, it does not replicate.)
//
// Replication saves the complete inner frame in per-CPU memory, grows the skb
// at its tail, and writes each outer header plus the saved inner frame. After
// cloning, the original bytes and length are restored for local delivery.
// `adjust_room(MAC)` is unsuitable here: it refuses ARP and inserts room AFTER
// the original Ethernet header, which a store at offset zero then destroys.
// Only BUM traffic takes this copy path; known unicast remains on XDP.

/// Full Ethernet frame, including jumbo frames up to 16 KiB. Per-CPU
/// values must stay below the kernel allocator's 32 KiB ceiling. Known
/// unicast does not use this buffer.
#[map]
static BUM_FRAME: PerCpuArray<[u8; 16384]> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn save_bum_frame(ctx: &TcContext, len: u32) -> Result<*mut [u8; 16384], ()> {
    if len < EthHdr::LEN as u32 || len > 16384 {
        return Err(());
    }
    let frame = BUM_FRAME.get_ptr_mut(0).ok_or(())?;
    // SAFETY: frame is this CPU's map value; len is bounded by its capacity.
    if unsafe { bpf_skb_load_bytes(ctx.skb.skb.cast(), 0, frame.cast(), len) } != 0 {
        return Err(());
    }
    Ok(frame)
}

#[inline(always)]
fn grow_bum_frame(ctx: &TcContext, frame: *mut [u8; 16384], len: u32, outer: u32) -> bool {
    // change_tail supports non-IP Ethernet frames, including ARP. The saved
    // bytes include the inner Ethernet header and any padding.
    if unsafe { bpf_skb_change_tail(ctx.skb.skb, len + outer, 0) } != 0 {
        return false;
    }
    if unsafe { bpf_skb_store_bytes(ctx.skb.skb.cast(), outer, frame.cast(), len, 0) } != 0 {
        return false;
    }
    true
}

#[inline(always)]
fn restore_bum_frame(ctx: &TcContext, frame: *mut [u8; 16384], len: u32) -> i32 {
    // Never release a partially restored tunnel packet into the tenant bridge.
    if unsafe { bpf_skb_store_bytes(ctx.skb.skb.cast(), 0, frame.cast(), len, 0) } != 0
        || unsafe { bpf_skb_change_tail(ctx.skb.skb, len, 0) } != 0
    {
        return TC_ACT_SHOT as i32;
    }
    TC_ACT_OK as i32
}

/// TC **ingress** entry point for B2 BUM head-end replication. Attached on
/// tenant taps (`clsact` ingress). Delegates to [`try_bum`]; any parse/helper
/// failure fails open (`TC_ACT_OK`) so a BUM frame is never black-holed here —
/// worst case it just isn't replicated. A failed restoration drops the packet
/// rather than leaking a partially rewritten frame into the local segment.
#[classifier]
pub fn velstra_bum(ctx: TcContext) -> i32 {
    if !ha_permits(unsafe { (*ctx.skb.skb).ifindex }) {
        return TC_ACT_SHOT as i32;
    }
    if !configuration_ready() {
        bump(Counter::DroppedDefault);
        return TC_ACT_SHOT as i32;
    }
    if !epoch::enter_bum() {
        return TC_ACT_SHOT as i32;
    }
    let action = match try_bum(&ctx) {
        Ok(action) => action,
        Err(()) => TC_ACT_OK as i32,
    };
    if epoch::bum_unchanged() {
        action
    } else {
        TC_ACT_SHOT as i32
    }
}

/// Head-end replicate a tenant BUM frame to every remote VTEP in its VNI's
/// flood set. See the module-level block above for the design and the
/// replication notes. Clones are extra copies; the original frame is restored
/// for local delivery, or dropped if that restoration fails.
#[inline(always)]
fn try_bum(ctx: &TcContext) -> Result<i32, ()> {
    // Ingress VNI is the tap's segment — the same `IFACE_VNI` map the XDP encap
    // path keys on. A non-tenant port (vni 0) never floods.
    let ifindex = unsafe { (*ctx.skb.skb).ifindex };
    let vni = unsafe { IFACE_VNI.get(&ifindex) }.copied().unwrap_or(0);
    if vni == 0 {
        return Ok(TC_ACT_OK as i32);
    }

    // The inner destination MAC (frame offset 0) classifies the frame; read it
    // once for whichever overlay handles it.
    let dst_mac = unsafe { *ptr_at_tc::<[u8; 6]>(ctx, O_ETH_DST)? };

    // Which overlay this host runs decides which unicast FDB proves "already
    // handled by XDP" and which flood set holds the targets. The two are mutually
    // exclusive by construction (`Srv6Config` is enabled only when `OverlayConfig`
    // is not), so this is a dispatch, not a fallthrough: reading the wrong pair
    // would either re-flood a frame XDP already encapsulated or flood none at all.
    let ocfg = overlay_config();
    if ocfg.is_enabled() {
        return bum_vxlan(ctx, &ocfg, vni, dst_mac);
    }
    let scfg = srv6_config();
    if scfg.is_enabled() {
        return bum_srv6(ctx, &scfg, vni, dst_mac);
    }
    // No overlay at all — nothing to encapsulate toward.
    Ok(TC_ACT_OK as i32)
}

/// Head-end replicate a BUM frame over **VXLAN/Geneve** to every remote VTEP in
/// its VNI's [`FLOOD_LIST`] set.
#[inline(always)]
fn bum_vxlan(ctx: &TcContext, ocfg: &OverlayConfig, vni: u32, dst_mac: [u8; 6]) -> Result<i32, ()> {
    // Classify BUM by the inner destination MAC:
    //   * broadcast  (ff:ff:ff:ff:ff:ff) — has bit 0 of octet 0 set, so it is
    //     caught by the multicast test;
    //   * multicast  (octet0 & 1 == 1);
    //   * unknown-unicast — a MAC_FDB miss for this (vni, dst MAC).
    // A KNOWN unicast (MAC_FDB hit) is not BUM and was already handled by XDP
    // `try_encap`; leave it alone.
    let is_multicast = dst_mac[0] & 1 == 1;
    let is_bum = is_multicast || unsafe { MAC_FDB.get(&MacFdbKey::new(vni, dst_mac)) }.is_none();
    if !is_bum {
        return Ok(TC_ACT_OK as i32);
    }

    // The flood set for this segment. A miss or an empty set ⇒ nothing to do.
    // Hold a *reference* into the map value — the whole `FloodSet` is 260 bytes,
    // far too large to copy onto the 512-byte BPF stack; we index it in place and
    // copy out only one 16-byte `TunnelEndpoint` per iteration.
    let flood = match unsafe { FLOOD_LIST.get(&vni) } {
        Some(f) => f,
        None => return Ok(TC_ACT_OK as i32),
    };
    let count = flood.count;
    if count == 0 {
        return Ok(TC_ACT_OK as i32);
    }

    // The inner frame length (whole L2 frame becomes the tunnel payload), read
    // BEFORE any room grow. Drop-silently (leave for local delivery) if encap
    // would exceed the underlay MTU — mirrors the XDP encap MTU guard.
    let frame_len = ctx.len();
    // Preserve the save helper's rejection before this length is spilled
    // across map lookups: the skb copy helper cannot accept a zero length.
    if frame_len < EthHdr::LEN as u32 {
        return Err(());
    }
    if frame_len > 16384 {
        return Ok(TC_ACT_OK as i32);
    }
    let inner_len = frame_len as u16;
    if inner_len > ocfg.max_inner_len() {
        return Ok(TC_ACT_OK as i32);
    }
    // Coarse outer-UDP entropy: a BUM frame carries no single L4 flow to hash,
    // so we spread only by (vni, dst MAC). Refine at load-iterate if underlay
    // ECMP distribution matters for flood traffic.
    let entropy = vni ^ ((dst_mac[4] as u32) << 8) ^ (dst_mac[5] as u32);

    let frame = save_bum_frame(ctx, frame_len)?;
    let mut grown = false;
    let mut i: usize = 0;
    while i < MAX_FLOOD_VTEPS {
        if i as u32 >= count {
            break;
        }
        // `.get` (not `[]`) keeps the verifier off any panic/bounds path.
        let ep = match flood.vteps.get(i) {
            Some(e) => *e,
            None => break,
        };

        // Build this VTEP's full outer stack (correct checksum included).
        let encap = build_encap(ocfg, &ep, vni, inner_len, entropy);

        // Make room exactly once, on the first copy.
        if !grown {
            if !grow_bum_frame(ctx, frame, frame_len, OVERLAY_OUTER_LEN as u32) {
                return Ok(restore_bum_frame(ctx, frame, frame_len));
            }
            grown = true;
        }

        // Overwrite the outer stack for this VTEP, then clone+redirect the copy
        // onto the underlay. `store`/`clone_redirect` are skb helpers (handle a
        // non-linear skb), so no direct-pointer bounds dance is needed.
        if !epoch::bum_unchanged() {
            return Ok(TC_ACT_SHOT as i32);
        }
        if ha_permits(ep.out_ifindex)
            && ctx.store(0, &encap.headers, 0).is_ok()
            && ctx.clone_redirect(ep.out_ifindex, 0).is_ok()
        {
            bump(Counter::BumReplicated);
        }

        i += 1;
    }

    // Restore the original bytes and length for local delivery.
    if grown {
        return Ok(restore_bum_frame(ctx, frame, frame_len));
    }

    Ok(TC_ACT_OK as i32)
}

/// B9 head-end replicate a BUM frame over **SRv6** to every remote `End.DT2M`
/// service SID in its VNI's [`SRV6_FLOOD_LIST`] set.
///
/// Structurally identical to [`bum_vxlan`] — grow the room once, re-store the
/// outer stack per copy, `clone_redirect`, shrink back — because the constraint
/// that shaped that design is the same one: XDP is one-packet-in/one-action-out,
/// so replication has to happen at TC where `bpf_clone_redirect` exists. Only
/// three things differ, and each is load-bearing:
///
/// * the "already handled by XDP" test reads [`SRV6_FDB`], not `MAC_FDB`;
/// * the outer stack is [`SRV6_L2_OUTER_LEN`] bytes, not [`OVERLAY_OUTER_LEN`];
/// * the endpoints hold `End.DT2M` SIDs, so each copy is *flooded* by the
///   receiving host rather than bridged to one MAC.
#[inline(always)]
fn bum_srv6(ctx: &TcContext, scfg: &Srv6Config, vni: u32, dst_mac: [u8; 6]) -> Result<i32, ()> {
    // Same three-way BUM classification as the VXLAN branch, but against the SRv6
    // unicast FDB: a MAC the SRv6 FDB knows was already encapsulated by XDP
    // `try_srv6_encap` and must not be flooded on top of that.
    let is_multicast = dst_mac[0] & 1 == 1;
    let is_bum = is_multicast || unsafe { SRV6_FDB.get(&MacFdbKey::new(vni, dst_mac)) }.is_none();
    if !is_bum {
        return Ok(TC_ACT_OK as i32);
    }

    // The flood set for this segment. A miss or an empty set ⇒ nothing to do.
    // Hold a *reference* into the map value — the whole `Srv6FloodSet` is 452
    // bytes, far past the 512-byte BPF stack; we index it in place and copy out
    // only one 28-byte `Srv6Endpoint` per iteration.
    let flood = match unsafe { SRV6_FLOOD_LIST.get(&vni) } {
        Some(f) => f,
        None => return Ok(TC_ACT_OK as i32),
    };
    let count = flood.count;
    if count == 0 {
        return Ok(TC_ACT_OK as i32);
    }

    // The inner frame length (whole L2 frame becomes the tunnel payload), read
    // BEFORE any room grow. Leave for local delivery if encap would exceed the
    // underlay MTU — mirrors the XDP encap MTU guard.
    let frame_len = ctx.len();
    // Keep the same lower bound at the caller and the copy helper so a
    // spilled length retains its nonzero verifier range across map lookups.
    if frame_len < EthHdr::LEN as u32 {
        return Err(());
    }
    if frame_len > 16384 {
        return Ok(TC_ACT_OK as i32);
    }
    let inner_len = frame_len as u16;
    if inner_len > scfg.max_inner_len() {
        return Ok(TC_ACT_OK as i32);
    }
    // Coarse flow-label entropy: a BUM frame carries no single L4 flow to hash,
    // so we spread only by (vni, dst MAC) — the same coarseness the VXLAN branch
    // accepts for the same reason.
    let entropy = vni ^ ((dst_mac[4] as u32) << 8) ^ (dst_mac[5] as u32);

    let frame = save_bum_frame(ctx, frame_len)?;
    let mut grown = false;
    let mut i: usize = 0;
    while i < MAX_FLOOD_VTEPS {
        if i as u32 >= count {
            break;
        }
        // `.get` (not `[]`) keeps the verifier off any panic/bounds path.
        let ep = match flood.endpoints.get(i) {
            Some(e) => *e,
            None => break,
        };

        // Build this peer's full outer stack. IPv6 has no header checksum, so
        // unlike the VXLAN branch there is nothing to repair between copies.
        let encap = build_srv6_encap(&scfg.local_src, &scfg.local_mac, &ep, inner_len, entropy);

        // Make room exactly once, on the first copy.
        if !grown {
            if !grow_bum_frame(ctx, frame, frame_len, SRV6_L2_OUTER_LEN as u32) {
                return Ok(restore_bum_frame(ctx, frame, frame_len));
            }
            grown = true;
        }

        // Overwrite the outer stack for this peer, then clone+redirect the copy
        // onto the underlay.
        if !epoch::bum_unchanged() {
            return Ok(TC_ACT_SHOT as i32);
        }
        if ha_permits(ep.out_ifindex)
            && ctx.store(0, &encap.headers, 0).is_ok()
            && ctx.clone_redirect(ep.out_ifindex, 0).is_ok()
        {
            bump(Counter::Srv6BumReplicated);
        }

        i += 1;
    }

    // Restore the original bytes and length for local delivery.
    if grown {
        return Ok(restore_bum_frame(ctx, frame, frame_len));
    }

    Ok(TC_ACT_OK as i32)
}

/// Increment a per-CPU counter by one. Infallible and lock-free.
#[inline(always)]
fn bump(counter: Counter) {
    add(counter, 1);
}

/// Bump a counter given by its index ([`Counter::index`]), for a counter that
/// crossed a tail call as a number: decoding it back into a `Counter` would
/// fork the verifier once per variant. An index out of range bumps nothing.
#[inline(always)]
fn bump_index(index: u32) {
    if let Some(slot) = STATS.get_ptr_mut(index) {
        // SAFETY: as in `add`.
        unsafe { *slot += 1 };
    }
}

/// Add `n` to a per-CPU counter.
#[inline(always)]
fn add(counter: Counter, n: u64) {
    if let Some(slot) = STATS.get_ptr_mut(counter.index()) {
        // SAFETY: `get_ptr_mut` returned a valid pointer into this CPU's slot;
        // per-CPU maps are not shared, so no other context races this write.
        unsafe { *slot += n };
    }
}

/// Bounds-checked pointer into the packet at `offset`.
///
/// Returns `Err(())` unless the whole `T` lies within `[data, data_end)`. The
/// explicit check is also what the eBPF verifier requires before any packet
/// dereference.
#[inline(always)]
unsafe fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = core::mem::size_of::<T>();
    if start + offset + len > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

/// DP-22 for a frame the IP classifier does not parse (`data..end` is the
/// frame, `type_or_len` its host-order type/length field): whether a
/// fail-closed host still admits it. A field above 1500 is an EtherType,
/// judged by [`ethertype_passes_unfiltered`]; one of at most 1500 is an IEEE
/// 802.3 length, and the 802.2 LLC header after it is judged by
/// [`velstra_common::llc_passes_unfiltered`] — that is how IS-IS and the spanning tree pass.
/// A length frame too short to hold an LLC header is refused.
#[inline(always)]
fn unparsed_frame_passes(data: usize, end: usize, type_or_len: u16) -> bool {
    if type_or_len > velstra_common::IEEE_8023_MAX_LENGTH {
        return ethertype_passes_unfiltered(type_or_len);
    }
    let llc_at = data + EthHdr::LEN;
    if llc_at + 3 > end {
        return false;
    }
    // SAFETY: the three bytes at `llc_at` lie inside the frame (checked above).
    let llc = unsafe { core::ptr::read_unaligned(llc_at as *const [u8; 3]) };
    velstra_common::llc_passes_unfiltered(type_or_len, llc)
}

/// [`ptr_at`] for the TC (skb) context. The same bounds-check pattern, against
/// the linear portion of the socket buffer (`data..data_end`) — which always
/// holds the small headers the firewall reads.
#[inline(always)]
unsafe fn ptr_at_tc<T>(ctx: &TcContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = core::mem::size_of::<T>();
    if start + offset + len > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

/// Dispatch a counter index to `$line(label)` for every verdict reason, so
/// the label each call logs is a constant (see [`log_v4_drop`]). The list of
/// reasons is checked against [`VERDICT_REASONS`] at compile time, at every use.
macro_rules! for_each_verdict_reason {
    ($index:expr, $line:expr, $fallback:ident) => {
        for_each_verdict_reason!(@arms $index, $line, $fallback;
            PassedDefault, PassedRule, DroppedDefault, DroppedBlocklist, DroppedRule,
            DroppedIcmp, DroppedRateLimit, Rejected, EstablishedAllowed,
            FirewallStateWriteFailed)
    };
    (@arms $index:expr, $line:expr, $fallback:ident; $($reason:ident),*) => {{
        const _: () = {
            let listed = [$(Counter::$reason),*];
            assert!(listed.len() == VERDICT_REASONS.len());
            let mut i = 0;
            while i < listed.len() {
                assert!(listed[i].index() == VERDICT_REASONS[i].index());
                i += 1;
            }
        };
        let line = $line;
        match $index {
            $(i if i == Counter::$reason.index() => line(Counter::$reason.label()),)*
            _ => line(Counter::$fallback.label()),
        }
    }};
}

/// Phase B egress firewall. Mirrors the Phase 1 ingress firewall in
/// [`try_velstra`], but runs at TC **egress** and matches on the **destination**
/// (the source is always "us" on the way out): the per-policy CIDR blocklist is
/// applied to the *destination* address, port rules to the destination port, plus
/// the ICMP filter and default action — all via the shared [`decide`]. The policy
/// is selected by the **egress** interface (`IFACE_POLICY`), so a tap delivering
/// to a tenant VM is filtered against that tenant's rules.
///
/// On a stateful policy an allowed flow is recorded in `FW_FLOWS` (both
/// directions) so the *reply*, arriving at the XDP ingress hook, is permitted —
/// this is what makes replies to **host-originated** connections work, the gap
/// the ingress-only stateful firewall could not cover. IPv6 uses the sibling
/// tail program so its full-width keys have an independent stack.
#[inline(always)]
fn try_egress(ctx: &TcContext) -> Result<i32, ()> {
    let eth: *const EthHdr = unsafe { ptr_at_tc(ctx, 0)? };
    let ethertype = u16::from_be(unsafe { (*eth).ether_type });
    if ethertype != ETHERTYPE_IPV4 {
        if port_flags(unsafe { (*ctx.skb.skb).ifindex }) & PORT_POLICED != 0
            && !guest_frame_passes(ctx.data(), ctx.data_end(), ethertype)
        {
            bump(Counter::EgressDropped);
            return Ok(TC_ACT_SHOT as i32);
        }
        // DP-22, the egress half of the ingress rule above.
        if fail_closed() && !unparsed_frame_passes(ctx.data(), ctx.data_end(), ethertype) {
            return Ok(TC_ACT_SHOT as i32);
        }
        return Ok(TC_ACT_OK as i32);
    }
    let ipv4: *const Ipv4Hdr = unsafe { ptr_at_tc(ctx, EthHdr::LEN)? };
    let ipv4 = unsafe { &*ipv4 };
    let ihl_bytes = ipv4.ihl() as usize;
    if ipv4.version() != 4 || ihl_bytes < Ipv4Hdr::LEN {
        if port_flags(unsafe { (*ctx.skb.skb).ifindex }) & PORT_POLICED != 0 {
            bump(Counter::EgressDropped);
            return Ok(TC_ACT_SHOT as i32);
        }
        return Ok(TC_ACT_OK as i32);
    }
    let proto = ipv4.proto;
    let src_addr = ipv4.src_addr;
    let dst_addr = ipv4.dst_addr;

    // Ports only from the first fragment; a non-first fragment's bytes there are
    // payload, not L4 (M1 — see the ingress path and `parse_frame`).
    let (mut src_port, mut dst_port) = (0u16, 0u16);
    let mut icmp_type = 0u8;
    if (proto == ip_proto::TCP || proto == ip_proto::UDP) && ipv4.frag_offset() == 0 {
        if let Ok(ports) = unsafe { ptr_at_tc::<[u8; 4]>(ctx, EthHdr::LEN + ihl_bytes) } {
            let ports = unsafe { *ports };
            src_port = u16::from_be_bytes([ports[0], ports[1]]);
            dst_port = u16::from_be_bytes([ports[2], ports[3]]);
        }
    } else if proto == ip_proto::ICMP && ipv4.frag_offset() == 0 {
        // See the ingress path: four bytes, because one does not verify.
        if let Ok(head) = unsafe { ptr_at_tc::<[u8; 4]>(ctx, EthHdr::LEN + ihl_bytes) } {
            // Biased to match how a rule's type constraint is stored: key 0 is
            // reserved for "any type", so echo-reply (type 0) needs a slot of
            // its own. See `icmp_type_key`.
            icmp_type = icmp_type_probe(unsafe { *head }[0]);
        }
    }

    // Egress policy is keyed by the *egress* interface index.
    let ifindex = unsafe { (*ctx.skb.skb).ifindex };

    // Masquerade takes over a packet leaving a masquerade (WAN) interface,
    // *before* and *instead of* the egress firewall: a router's outbound traffic
    // must leave even though the WAN zone's ingress posture is deny-by-default,
    // so the egress firewall's drop logic must not apply here.
    let nat_ip = unsafe { MASQUERADE.get(&ifindex) }.copied();
    // Until complete-datagram NAT is implemented, neither a first fragment nor
    // a later payload fragment may enter the port-based masquerade tails. In
    // particular, ICMP's unsupported-fragment fallback must not emit the LAN
    // source unchanged. Preserve ordinary local/public fragments and non-NAT
    // routing; this is containment, not advertised fragmented NAT support.
    // DP-05: later fragments were translated or refused by
    // `egress_fragment_gate` before this function; a first fragment carries its
    // L4 header and is translated by the ordinary NAT tails below.
    // Packet-mutating helpers invalidate verifier packet pointers. Inspect the
    // fragment header above before this helper can change the skb. Accepted
    // SYNs still advertise the clamped MSS before policy/NAT dispatch.
    clamp_mss_egress(ctx, ihl_bytes, proto, ifindex);
    // A masquerade uplink without an address keeps its entry, unaddressed, so
    // that nothing leaves it un-translated: only the box's own DHCP client
    // (source 0.0.0.0) may still go out, to get the address back. See
    // `velstra_common::UNADDRESSED`.
    if unaddressed_uplink_drops(nat_ip, src_addr) {
        bump(Counter::EgressDropped);
        return Ok(TC_ACT_SHOT as i32);
    }

    let policy_id = unsafe { IFACE_POLICY.get(&ifindex) }.copied().unwrap_or(0);
    let cfg = unsafe { CONFIG.get(&policy_id) }
        .copied()
        .unwrap_or(GlobalConfig::DEFAULT);

    // Blocklist matches the DESTINATION on egress ("don't talk to these"),
    // unless it is ingress-only and names sources alone (DP-15).
    let blocklisted = blocklist_refuses_egress(
        &cfg,
        BLOCKLIST
            .get(Key::new(
                ScopedAddr::FULL_PREFIX,
                ScopedAddr::new(policy_id, lpm_key_addr(dst_addr)),
            ))
            .is_some(),
    ) | guest_lists_source(ifindex, policy_id, src_addr);
    // Both address dimensions, each collapsed to a scalar at the call — see
    // `lookup_port_rule` for why an `Option` must not survive to this merge.
    // The egress hook: a rule scoped to arriving traffic does not apply here, and
    // one scoped to IPv6 cannot — this path is IPv4 only.
    let rule = rule_winner_v4(
        policy_id,
        proto,
        icmp_type,
        dst_port,
        ifindex,
        lpm_key_addr(src_addr),
        lpm_key_addr(dst_addr),
        PORT_RULE_IN_ONLY | PORT_RULE_V6_ONLY,
    );
    let rule_action = if port_rule_present(rule) {
        Some(port_rule_action(rule))
    } else {
        None
    };
    let meta = PacketMeta::new(
        src_addr,
        dst_addr,
        proto,
        src_port,
        dst_port,
        ipv4.tot_len(),
    );
    let verdict = decide_egress(&meta, &cfg, blocklisted, rule_action);
    let Some(decision) = V4_EGRESS_DECISION.get_ptr_mut(0) else {
        return Ok(TC_ACT_SHOT as i32);
    };
    let generation = epoch::egress_snapshot();
    if !epoch::unchanged(generation) {
        return Ok(TC_ACT_SHOT as i32);
    }
    // SAFETY: this CPU's own slot. Written in full, `ready` last; the state
    // stage consumes it before using any field.
    unsafe {
        *decision = V4EgressDecision {
            epoch: generation,
            rule,
            policy: policy_id,
            ifindex,
            flags: cfg.flags,
            counter: verdict.counter as u32,
            action: verdict.action.as_u32(),
            len: (ctx.data_end() - ctx.data()) as u32,
            src: src_addr,
            dst: dst_addr,
            nat_ip: nat_ip.unwrap_or([0; 4]),
            src_port,
            dst_port,
            ihl: ihl_bytes as u16,
            proto,
            icmp_type,
            nat: nat_ip.is_some() as u8,
            ready: 0,
        };
        core::ptr::write_volatile(&raw mut (*decision).ready, 1);
        EGRESS_PROGS.tail_call(ctx, 8);
    }
    // An unregistered state stage is a broken firewall, never a bypass.
    Ok(TC_ACT_SHOT as i32)
}

/// The IPv4 egress policy verdict, handed from [`try_egress`] to the state
/// stage across a tail call. Single-use, tied to the egress interface, the
/// frame length and the egress generation it was decided under.
#[repr(C)]
struct V4EgressDecision {
    epoch: u64,
    rule: u64,
    policy: PolicyId,
    ifindex: u32,
    flags: u32,
    counter: u32,
    action: u32,
    len: u32,
    src: [u8; 4],
    dst: [u8; 4],
    nat_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    ihl: u16,
    proto: u8,
    icmp_type: u8,
    nat: u8,
    ready: u8,
}

#[map]
static V4_EGRESS_DECISION: PerCpuArray<V4EgressDecision> = PerCpuArray::with_max_entries(1, 0);

/// Connection state, RELATED errors, the drop and the NAT dispatch for a
/// packet leaving on IPv4, after [`try_egress`] decided the policy verdict.
///
/// A separate program for the verifier, the same split IPv6 egress has: in one
/// program every combination of the parse, MASQUERADE, blocklist, rule-trie and
/// verdict branches carried the whole state machine and NAT tail with it, and
/// `velstra_egress_v4` reached 938,411 of the 1,000,000-instruction limit on
/// 6.18. Behaviour is unchanged; only the verifier's exploration is split.
#[inline(always)]
fn try_egress_v4_state(ctx: &TcContext) -> Result<i32, ()> {
    let slot = V4_EGRESS_DECISION.get_ptr_mut(0).ok_or(())?;
    // Consume before any verdict, accounting, state publication or rewrite.
    let ready = unsafe { core::ptr::read_volatile(&raw const (*slot).ready) };
    unsafe { core::ptr::write_volatile(&raw mut (*slot).ready, 0) };
    let a = unsafe { &*slot };
    let ifindex = unsafe { (*ctx.skb.skb).ifindex };
    if ready != 1
        || a.ifindex != ifindex
        || a.epoch != epoch::egress_snapshot()
        || !epoch::unchanged(a.epoch)
        || a.len != (ctx.data_end() - ctx.data()) as u32
        || !(Ipv4Hdr::LEN as u16..=60).contains(&a.ihl)
    {
        return Err(());
    }
    let cfg = GlobalConfig {
        default_action: 0,
        flags: a.flags,
    };
    let rule = a.rule;
    let proto = a.proto;
    let icmp_type = a.icmp_type;
    let ihl_bytes = a.ihl as usize;
    let src_addr = a.src;
    let dst_addr = a.dst;
    let src_port = a.src_port;
    let dst_port = a.dst_port;
    let nat_ip = if a.nat != 0 { Some(a.nat_ip) } else { None };
    let verdict = Verdict {
        action: Action::from_u32(a.action),
        counter: Counter::from_u32(a.counter).unwrap_or(Counter::EgressDropped),
    };
    let stateful = nat_ip.is_none()
        && cfg.has_flag(ConfigFlags::STATEFUL)
        && matches!(proto, ip_proto::TCP | ip_proto::UDP | ip_proto::ICMP)
        && ihl_bytes == Ipv4Hdr::LEN;
    let mut fwkey = ct_key4(
        FlowKey::new(a.policy, src_addr, dst_addr, src_port, dst_port, proto),
        ctx.data(),
        ctx.data_end(),
        EthHdr::LEN + ihl_bytes,
    );
    ct_router_normalize(&mut fwkey);
    let control = ct_control(ctx.data(), ctx.data_end(), EthHdr::LEN + ihl_bytes, proto);
    let ct = if stateful {
        ct_classify_egress(&fwkey, control, ifindex)
    } else {
        0
    };
    let established_for_guest = cfg.has_flag(ConfigFlags::EGRESS_DEFAULT_DROP)
        && (ct == 1
            || stateful
                && verdict.counter == Counter::DroppedDefault
                && ct_dhcp_answer(&fwkey, ifindex));
    let icmp_error = proto == ip_proto::ICMP && icmp_related::error_probe(icmp_type);
    let rule_action = if port_rule_present(rule) {
        Some(port_rule_action(rule))
    } else {
        None
    };
    let related = icmp_error
        && cfg.has_flag(ConfigFlags::STATEFUL)
        && icmp_related::take_tc(ctx, epoch::egress_snapshot(), icmp_related::CLASSIFIED);
    let allowed = ct != 2
        && if icmp_error {
            admit_egress_icmp_error(verdict, &cfg, rule_action, || related)
        } else {
            admit_established_egress_reply(verdict, established_for_guest)
        };
    let publication_failed =
        allowed && stateful && !icmp_error && ct_record(&fwkey, control, 0).failed();
    let allowed = allowed && !publication_failed;
    let reason = if publication_failed {
        bump(Counter::FirewallStateWriteFailed);
        Counter::FirewallStateWriteFailed
    } else {
        verdict.counter
    };
    let logged = cfg.has_flag(ConfigFlags::LOG) || port_rule_logs(rule);
    observe(
        &fwkey,
        ((ifindex as u64) << 32) | (ctx.data_end() - ctx.data()) as u64,
        rule,
        (!allowed as u64) | ((logged as u64) << 8) | (1 << 9) | ((reason as u64) << 16),
    );

    // On egress we can't bounce a RST back the way the XDP ingress path does, so
    // an active reject degrades to a silent drop here.
    if !allowed {
        bump(Counter::EgressDropped);
        // The policy-wide log flag, or this rule's own per-rule log bit.
        let want_log = cfg.has_flag(ConfigFlags::LOG) || port_rule_logs(rule);
        if want_log {
            log_egress_drop(ctx, dst_addr, proto, dst_port, reason.index());
        }
        return Ok(TC_ACT_SHOT as i32);
    }

    if icmp_error {
        // Errors never open or refresh connection state. An explicit allow
        // still permits ordinary unassociated/non-NAT ICMP, unchanged; disabling
        // statefulness disables the exception, not the operator's allow rule.
        if related {
            if !icmp_related::record_tc(ctx, epoch::egress_snapshot(), icmp_related::ADMITTED, true)
            {
                return Ok(TC_ACT_SHOT as i32);
            }
            unsafe { EGRESS_PROGS.tail_call(ctx, 7) };
            return Ok(TC_ACT_SHOT as i32);
        }
        // An unrelated error cannot be translated: refuse it on a masquerade
        // uplink instead of leaking an inside source (DP-04).
        if nat_ip.is_some_and(|public| !masquerade_source_exempt(ifindex, src_addr, public)) {
            bump(Counter::EgressDropped);
            bump(Counter::EgressNatUnsupportedDropped);
            return Ok(TC_ACT_SHOT as i32);
        }
        return Ok(TC_ACT_OK as i32);
    }
    // A port-forward/hairpin source must still be the real peer while the
    // kernel routes it. XDP left the SNAT decision here; consume it only AFTER
    // the egress policy and BEFORE a generic masquerade could allocate a new
    // port for the already tracked destination-NAT connection.
    if deferred_nat::contains(&FlowKey::new(
        0, src_addr, dst_addr, src_port, dst_port, proto,
    )) {
        let _ = unsafe { EGRESS_PROGS.tail_call(ctx, 3) };
        return Ok(TC_ACT_SHOT as i32);
    }

    if nat_ip.is_some() {
        if proto == ip_proto::ICMP {
            let _ = unsafe { EGRESS_PROGS.tail_call(ctx, 2) };
            return Ok(TC_ACT_SHOT as i32);
        }
        let _ = unsafe { EGRESS_PROGS.tail_call(ctx, 4) };
        return Ok(TC_ACT_SHOT as i32);
    }

    Ok(TC_ACT_OK as i32)
}

/// The egress drop log line, in a frame of its own. aya-log serialises every
/// argument with its own bounds checks; inlined, that code was explored once
/// per verifier path reaching the drop, i.e. for every combination of the
/// policy, state and NAT branches above it. As a sub-program it is verified
/// once per distinct caller state at the call.
///
/// The reason is dispatched to one constant label per verdict reason, as on
/// ingress ([`log_v4_drop`]): a computed `&str` is copied byte by byte, and
/// that one argument cost the verifier more than the rest of the line.
#[inline(never)]
fn log_egress_drop(ctx: &TcContext, dst_addr: [u8; 4], proto: u8, dst_port: u16, reason: u32) {
    for_each_verdict_reason!(
        reason,
        |label| egress_drop_line(ctx, dst_addr, proto, dst_port, label),
        DroppedRule
    );
}

/// One EGRESS DROP line; always inlined, so `reason` is the constant each arm
/// of `for_each_verdict_reason` passes.
#[inline(always)]
fn egress_drop_line(
    ctx: &TcContext,
    dst_addr: [u8; 4],
    proto: u8,
    dst_port: u16,
    reason: &'static str,
) {
    info!(
        ctx,
        "EGRESS DROP -> {}.{}.{}.{} proto={} dport={} reason={}",
        dst_addr[0],
        dst_addr[1],
        dst_addr[2],
        dst_addr[3],
        proto,
        dst_port,
        reason,
    );
}

/// How many ephemeral ports the masquerade NAPT probe tries before refusing a
/// new flow. Small and bounded to keep the egress path within the verifier's
/// complexity budget. Candidate mixing is shared with the host regression tests.
const NAPT_PROBES: u16 = 8;

#[inline(always)]
fn try_masquerade(ctx: &TcContext) -> Result<i32, ()> {
    let ip: [u8; 20] = ctx.load(EthHdr::LEN).map_err(|_| ())?;
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    let proto = ip[9];
    if ip[0] >> 4 != 4 || ihl < Ipv4Hdr::LEN {
        return Ok(TC_ACT_OK as i32);
    }
    let ifindex = unsafe { (*ctx.skb.skb).ifindex };
    let wan_ip = unsafe { MASQUERADE.get(&ifindex) }.copied().ok_or(())?;
    if !matches!(proto, ip_proto::TCP | ip_proto::UDP) {
        // GRE, ESP, SCTP, 6in4 and other protocols without ports: address-
        // only translation, never an untranslated inside source (DP-04).
        return Ok(generic_nat::egress(ctx, ifindex, wan_ip));
    }
    let ports: [u8; 4] = ctx.load(EthHdr::LEN + ihl).map_err(|_| ())?;
    let policy = unsafe { IFACE_POLICY.get(&ifindex) }.copied().unwrap_or(0);
    masquerade_egress(
        ctx,
        ihl,
        policy,
        [ip[12], ip[13], ip[14], ip[15]],
        [ip[16], ip[17], ip[18], ip[19]],
        u16::from_be_bytes([ports[0], ports[1]]),
        u16::from_be_bytes([ports[2], ports[3]]),
        proto,
        wan_ip,
        ifindex,
    )
}

/// Search the whole candidate window for existing state BEFORE considering a
/// free slot. Otherwise an expired earlier collision silently changes an
/// established flow's public port. A second bounded compatibility search lets
/// an upgraded owner use the actual port replicated by the deployed allocator.
#[inline(never)]
fn existing_napt_port(
    flow: &FlowKey,
    origin: [u8; 4],
    wan_ip: [u8; 4],
    layout: &CgnatLayout,
    seed: u32,
) -> u16 {
    let now = unsafe { bpf_ktime_get_ns() };
    let timeouts = conntrack::timeouts();
    napt_find_existing(flow.src_ip, seed, layout, |candidate| {
        let key = FlowKey::new(
            flow.policy,
            flow.dst_ip,
            wan_ip,
            flow.dst_port,
            candidate,
            flow.proto,
        );
        if let Some(state) = unsafe { CONNTRACK.get(&key) }.copied() {
            if napt_binding_matches(&state, origin, flow.src_port)
                && !state.expired(flow.proto, now, timeouts)
            {
                return true;
            }
        }
        false
    })
}

#[inline(always)]
fn account_masquerade_binding(key: &FlowKey, origin: [u8; 4], port: u16, bytes: u64) -> bool {
    let Some(entry) = CONNTRACK.get_ptr_mut(key) else {
        return false;
    };
    // Validate and account immediately, with no map helper between the owner
    // check and the write. This does not make LRU lifetime/accounting atomic.
    unsafe {
        if !napt_binding_matches(&*entry, origin, port) {
            return false;
        }
        (*entry).account(bytes);
        (*entry).last_seen_ns = bpf_ktime_get_ns();
        (*entry).age_ns = 0;
    }
    true
}

/// Keep the replicated allocator's exact eight-candidate claim semantics in
/// its own frame, so standalone loop callbacks fit the combined BPF stack.
#[inline(never)]
fn claim_legacy_napt(
    flow: &FlowKey,
    origin: [u8; 4],
    public: [u8; 4],
    layout: &CgnatLayout,
    bytes: u64,
) -> u32 {
    let seed = napt_seed(flow.src_ip, flow.dst_ip, flow.src_port, flow.dst_port);
    let fwd = FlowState::masquerade(origin, flow.src_port);
    for i in 0..NAPT_PROBES {
        let cand = layout
            .candidate(flow.src_ip, seed, i)
            .unwrap_or_else(|| napt_port(seed, i));
        let key = FlowKey::new(
            flow.policy,
            flow.dst_ip,
            public,
            flow.dst_port,
            cand,
            flow.proto,
        );
        let claim = napt_claim(
            napt_slot(unsafe { CONNTRACK.get(&key) }, origin, flow.src_port),
            || match claim_masquerade_nat(&key, &fwd, bytes) {
                0 => Ok(()),
                error => Err(error),
            },
            || {
                matches!(
                    napt_slot(unsafe { CONNTRACK.get(&key) }, origin, flow.src_port),
                    velstra_common::NaptSlot::Owned
                )
            },
        );
        match claim {
            velstra_common::NaptClaim::Existing => {
                if account_masquerade_binding(&key, origin, flow.src_port, bytes) {
                    return cand as u32;
                }
            }
            velstra_common::NaptClaim::Inserted => return cand as u32 | napt_domain::INSERTED,
            velstra_common::NaptClaim::Busy => {}
            velstra_common::NaptClaim::Failed => return napt_domain::FAILED,
        }
    }
    0
}

/// [`routed_reply`] for a packet that answers no routed connection.
const NO_ROUTED_REPLY: i32 = -1;

/// What to do with a packet that answers a routed connection: it leaves as it is.
///
/// [`masquerade_egress`] asks twice. Not inlined, and the key is built in the
/// scratch slot: with one on its stack for each question, that function and those
/// it calls need more than the 512 bytes the kernel allows.
#[inline(never)]
fn routed_reply(flow: &FlowKey, control: u8, fragment_word: u16, ip_id: u16) -> i32 {
    if !ct_is_routed_reply4(flow, control) {
        return NO_ROUTED_REPLY;
    }
    if ct_record_wire4(flow, control, 0).failed() {
        bump(Counter::FirewallStateWriteFailed);
        bump(Counter::EgressDropped);
        return TC_ACT_SHOT as i32;
    }
    // Its later fragments leave untranslated too: record the identity.
    let (src, dst) = (
        u32::from_ne_bytes(flow.src_ip),
        u32::from_ne_bytes(flow.dst_ip),
    );
    let meta = frag_nat::meta(flow.proto, frag_nat::HOOK_EGRESS, fragment_word, ip_id, 0);
    frag_nat::note_first(src, dst, meta, src, dst);
    TC_ACT_OK as i32
}

/// Phase 4b **masquerade** (source NAT + NAPT). A packet leaving a masquerade
/// interface has its source rewritten to that interface's public `wan_ip` and its
/// source port to a per-flow-unique WAN port, so a private network reaches the
/// internet behind one address. A reverse `CONNTRACK` entry (keyed on the
/// allocated WAN port) is recorded so the reply — arriving at the XDP ingress hook
/// — is DNAT'd back to the original client:port by [`try_load_balance`]'s conntrack
/// path (shared map), and an `FW_FLOWS` entry lets that reply through the WAN
/// zone's deny-by-default ingress posture. Only TCP/UDP over a 20-byte IPv4 header
/// are masqueraded (the 5-tuple conntrack needs ports + constant L4 offsets);
/// anything else, or a packet sourced from this interface (except HA WireGuard sync),
/// passes unchanged. In particular, routing-control TCP sessions must retain
/// their configured source address when the shared SNAT VIP differs from it.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn masquerade_egress(
    ctx: &TcContext,
    ihl_bytes: usize,
    policy_id: PolicyId,
    src_addr: [u8; 4],
    dst_addr: [u8; 4],
    src_port: u16,
    dst_port: u16,
    proto: u8,
    wan_ip: [u8; 4],
    egress_ifindex: u32,
) -> Result<i32, ()> {
    // `try_egress` already counted this packet in TxPackets before dispatching
    // here; the masquerade path reports its own outcome via EgressMasqueraded, so
    // it must not bump TxPackets again (that double-counted every masqueraded
    // packet against the plain egress total).
    if (proto != ip_proto::TCP && proto != ip_proto::UDP) || ihl_bytes < Ipv4Hdr::LEN {
        return Ok(TC_ACT_OK as i32);
    }
    // IPv4 options are honoured: every L4 access below is offset by the real
    // header length through skb helpers (DP-04). Identification and fragment
    // word key the later fragments of a fragmented datagram (DP-05).
    let ident: [u8; 4] = ctx.load(O_IP_ID).map_err(|_| ())?;
    let fragment_word = u16::from_be_bytes([ident[2], ident[3]]);
    let ip_id = u16::from_be_bytes([ident[0], ident[1]]);
    // TCP control flags and packet length are unchanged by address/port SNAT.
    // Read packet context only before helper calls/rewrite: LLVM must not keep
    // a modified ctx-field pointer alive across the allocation/SNAT paths.
    let data = ctx.data();
    let end = ctx.data_end();
    let control = ct_control(data, end, EthHdr::LEN + ihl_bytes, proto);
    let bytes = (end - data) as u64;
    let index = egress_ifindex.to_ne_bytes();
    let local_key = [
        index[0],
        index[1],
        index[2],
        index[3],
        src_addr[0],
        src_addr[1],
        src_addr[2],
        src_addr[3],
    ];
    let local_source = unsafe { LOCAL_EGRESS_ADDRS.get(&local_key) }.is_some();
    let local_wg = local_source
        && proto == ip_proto::UDP
        && unsafe { HA_IFACES.get(&egress_ifindex) }.is_some()
        && unsafe { HA_WG_PORTS.get(&src_port) }.is_some();
    if src_addr == wan_ip || (local_source && !local_wg) {
        let key = FirewallKey::ipv4(FlowKey::new(
            policy_id, src_addr, dst_addr, src_port, dst_port, proto,
        ));
        if ct_record(&key, control, 0).failed() {
            bump(Counter::FirewallStateWriteFailed);
            bump(Counter::EgressDropped);
            return Ok(TC_ACT_SHOT as i32);
        }
        return Ok(TC_ACT_OK as i32);
    }

    // A plain routed reply is not a new inside-originated NAT connection. In
    // particular, SNAT of its SYN/ACK changes both endpoint and port, provoking
    // a peer RST. Keep intentional HA WireGuard VIP translation unchanged.
    if !local_wg {
        let flow = FlowKey::new(policy_id, src_addr, dst_addr, src_port, dst_port, proto);
        let verdict = routed_reply(&flow, control, fragment_word, ip_id);
        if verdict != NO_ROUTED_REPLY {
            return Ok(verdict);
        }
    }

    // NAPT (port address translation). Allocate a WAN source port unique to this
    // client flow so replies to (wan_ip, wan_port) demux back to the right client:
    // two internal hosts sending from the same source port to the same destination
    // would otherwise share one reverse conntrack key and misroute each other's
    // replies (pure SNAT without PAT). Probe a small window of ephemeral ports
    // seeded by the flow hash. Existing state wins over a free earlier candidate
    // and over a new allocator's preferred port. Only a NEW flow takes a free
    // slot; exhaustion drops rather than stealing another client's mapping.
    // `masquerade` rather than `forward`: the rewrite is identical (restore the
    // destination on the reply), but the entry additionally records that its NAT
    // target is the client that *originated* the connection — the only place that
    // fact exists, since the entry is keyed on the reply's addresses.
    let reply_target = if local_wg { wan_ip } else { src_addr };
    let seed = napt_seed(src_addr, dst_addr, src_port, dst_port);
    // Deterministic CGNAT: when this egress carries a port-block layout, every
    // candidate stays inside the block that belongs to `src_addr`. That is what
    // lets an operator attribute a WAN port to an internal address by arithmetic
    // instead of by logging every translation. Copied out of the map immediately —
    // a disabled default keeps the plain spread.
    let layout = match unsafe { CGNAT.get(&egress_ifindex) } {
        Some(l) => *l,
        None => CgnatLayout::default(),
    };
    let flow = FlowKey::new(policy_id, src_addr, dst_addr, src_port, dst_port, proto);
    // Standalone: the flow's own probe window first (PERF-02). An established
    // flow stops at its binding; a new one has proved there is none, so the
    // claim below need not search again.
    let standalone = napt_domain::enabled();
    let mut wan_port = if standalone {
        napt_domain::existing(&flow, wan_ip, &layout)
    } else {
        0
    };
    if wan_port == 0 {
        wan_port = existing_napt_port(&flow, reply_target, wan_ip, &layout, seed);
    }
    if wan_port == 0 {
        wan_port = existing_napt_port(
            &flow,
            reply_target,
            wan_ip,
            &layout,
            legacy_napt_seed(src_addr, dst_addr, src_port, dst_port),
        );
    }
    let mut existing = false;
    let mut inserted = false;
    if wan_port != 0 {
        let key = FlowKey::new(policy_id, dst_addr, wan_ip, dst_port, wan_port, proto);
        existing = account_masquerade_binding(&key, reply_target, src_port, bytes);
        if !existing {
            // A map change invalidated the earlier existing-binding search.
            // Do not overwrite the current owner of that public tuple.
            wan_port = 0;
        }
    }
    // DP-08: only a connection opener may allocate. A non-SYN TCP segment with
    // no binding (an ACK/XMAS/NULL flood, or a flow whose binding is gone)
    // must not evict other clients' bindings from the shared LRU map.
    // The HA window may have placed the binding beyond the eight candidates
    // searched above, so look it up read-only first; the standalone window
    // was searched in full already.
    if wan_port == 0 && proto == ip_proto::TCP && !FirewallState::is_opener(proto, control) {
        let found = if standalone {
            0
        } else {
            napt_domain::existing_window(&flow, wan_ip, &layout, napt_domain::HA_WINDOW)
        };
        let key = FlowKey::new(policy_id, dst_addr, wan_ip, dst_port, found, proto);
        if found == 0 || !account_masquerade_binding(&key, reply_target, src_port, bytes) {
            bump(Counter::NatOpenerRequired);
            bump(Counter::EgressDropped);
            return Ok(TC_ACT_SHOT as i32);
        }
        wan_port = found;
        existing = true;
    }
    // A lookup can miss an entry that is just being replaced. Asked again only
    // here, where a connection gets its first binding: a reply must not get one.
    if wan_port == 0 && !local_wg && proto == ip_proto::UDP {
        let verdict = routed_reply(&flow, control, fragment_word, ip_id);
        if verdict != NO_ROUTED_REPLY {
            return Ok(verdict);
        }
    }
    if wan_port == 0 {
        let result = if standalone {
            napt_domain::allocate(&flow, wan_ip, &layout, bytes)
        } else {
            // DP-26: the exact legacy eight-candidate claim first (identical
            // semantics for mixed-version peers); only when all eight are
            // busy, the larger HA window instead of a deterministic refusal.
            // An HA WireGuard VIP flow (origin is the VIP) keeps the legacy
            // claim: the window keys bindings on the packet's own source.
            let legacy = claim_legacy_napt(&flow, reply_target, wan_ip, &layout, bytes);
            if legacy != 0 || reply_target != src_addr {
                legacy
            } else {
                napt_domain::allocate_window(&flow, wan_ip, &layout, bytes, napt_domain::HA_WINDOW)
            }
        };
        if result & napt_domain::FAILED != 0 {
            bump(Counter::EgressNatClaimFailed);
            bump(Counter::EgressDropped);
            return Ok(TC_ACT_SHOT as i32);
        }
        wan_port = result as u16;
        inserted = result & napt_domain::INSERTED != 0;
        existing = wan_port != 0 && !inserted;
    }

    // The reply (remote -> wan_ip:wan_port) seen at XDP ingress: DNAT its
    // destination back to the original client:client_port. The conntrack key is
    // that reply 5-tuple (keyed on the allocated wan_port); the stored forward
    // state carries the client address+port the reply is restored to.
    if wan_port == 0 {
        // Exhaustion must not steal another client's reverse mapping.
        bump(Counter::EgressNatNoCandidate);
        bump(Counter::EgressDropped);
        return Ok(TC_ACT_SHOT as i32);
    }
    let rkey = FlowKey::new(policy_id, dst_addr, wan_ip, dst_port, wan_port, proto);
    let rewritten = if existing || inserted {
        snat_tc_at(
            ctx,
            EthHdr::LEN + ihl_bytes,
            src_addr,
            wan_ip,
            src_port,
            wan_port,
            proto,
        )
        .is_ok()
    } else {
        false
    };
    // Translation and reverse state are published together. A failed rewrite
    // must not leave a private source on the wire, and a new binding that
    // never left the host must not DNAT a later unsolicited packet.
    match masquerade_commit(existing, inserted, rewritten) {
        velstra_common::MasqueradeCommit::Translated => {}
        velstra_common::MasqueradeCommit::DropAndForget => {
            let _ = CONNTRACK.remove(&rkey);
            bump(Counter::EgressDropped);
            return Ok(TC_ACT_SHOT as i32);
        }
        velstra_common::MasqueradeCommit::Drop => {
            bump(Counter::EgressDropped);
            return Ok(TC_ACT_SHOT as i32);
        }
    }
    // …and let that reply pass the WAN zone's deny-by-default stateful firewall.
    if ct_seed_reply(&rkey, control).failed()
        || ct_record_wire4(
            &FlowKey::new(policy_id, wan_ip, dst_addr, wan_port, dst_port, proto),
            control,
            0,
        )
        .failed()
    {
        // SNAT has changed this skb, but it has not left this hook. Retain
        // partial state: deleting by key here would not be a safe rollback.
        bump(Counter::FirewallStateWriteFailed);
        bump(Counter::EgressDropped);
        return Ok(TC_ACT_SHOT as i32);
    }
    nat_lifetime_update(&rkey, control, inserted);
    frag_nat::note_first(
        u32::from_ne_bytes(src_addr),
        u32::from_ne_bytes(dst_addr),
        frag_nat::meta(proto, frag_nat::HOOK_EGRESS, fragment_word, ip_id, 0),
        u32::from_ne_bytes(wan_ip),
        u32::from_ne_bytes(dst_addr),
    );
    bump(Counter::EgressMasqueraded);
    Ok(TC_ACT_OK as i32)
}

/// NPTv6 (RFC 6296) **egress** source translation on the TC egress hook: if this
/// egress interface carries an NPTv6 rule and the packet's IPv6 source matches the
/// internal prefix, rewrite it to the external prefix in place. Checksum-neutral —
/// the [`Npt66`] adjustment keeps the one's-complement address sum invariant, so
/// the L4 checksum (and `skb->csum`) stay valid with a plain store (no
/// `BPF_F_RECOMPUTE_CSUM`). Fails open (`TC_ACT_OK`) so non-NPTv6 v6 traffic and a
/// too-short frame pass untouched.
#[inline(always)]
fn npt66_egress_v6(ctx: &TcContext) -> Result<i32, ()> {
    let ifindex = unsafe { (*ctx.skb.skb).ifindex };
    let Some(rule) = (unsafe { NPTV6.get(&ifindex) }).copied() else {
        return Ok(TC_ACT_OK as i32);
    };
    // The IPv6 source sits at a constant offset (Ethernet + 8 bytes into the v6
    // header). Read it, and bail out cleanly on a truncated frame.
    let src_off = EthHdr::LEN + 8;
    let src: [u8; 16] = match ctx.load(src_off) {
        Ok(s) => s,
        Err(_) => return Ok(TC_ACT_OK as i32),
    };
    if !rule.matches_internal(&src) {
        return Ok(TC_ACT_OK as i32);
    }
    let new_src = rule.translate_out(src);
    if ctx.store(src_off, &new_src, 0).is_err() {
        return Ok(TC_ACT_OK as i32);
    }
    npt66_related_quote_out(ctx, &rule);
    Ok(TC_ACT_OK as i32)
}

/// The egress twin of [`npt66_related_quote_in`]: an ICMPv6 error the inside
/// host sends out quotes the packet it received, addressed to its INTERNAL
/// address; the outside sent that packet to the external one and would not
/// recognise the quote. Checksum-neutral, constant offsets, and only for an
/// error directly behind the fixed IPv6 header.
#[inline(always)]
fn npt66_related_quote_out(ctx: &TcContext, rule: &Npt66) {
    const NEXT_HEADER: usize = EthHdr::LEN + 6;
    const ICMP: usize = EthHdr::LEN + Ipv6Hdr::LEN;
    const QUOTED_DST: usize = ICMP + ICMPV6_ERROR_QUOTE + 24;
    let Ok(next) = ctx.load::<u8>(NEXT_HEADER) else {
        return;
    };
    let Ok(kind) = ctx.load::<u8>(ICMP) else {
        return;
    };
    if next != ip_proto::ICMPV6 || !(1..=4).contains(&kind) {
        return;
    }
    let Ok(quoted) = ctx.load::<[u8; 16]>(QUOTED_DST) else {
        return;
    };
    if rule.matches_internal(&quoted) {
        let _ = ctx.store(QUOTED_DST, &rule.translate_out(quoted), 0);
    }
}

/// Rewrite the IPv4 **source** address to `new_src` in the skb and repair the
/// IPv4 + L4 checksums via the kernel's incremental csum helpers (which also fix
/// `skb->csum`, the correct way to mutate a forwarded packet at TC). Assumes a
/// 20-byte IPv4 header, so the L4 checksum offset is a constant — the caller
/// guarantees it.
#[inline(always)]
fn snat_tc(
    ctx: &TcContext,
    old_src: [u8; 4],
    new_src: [u8; 4],
    old_port: u16,
    new_port: u16,
    proto: u8,
) -> Result<(), ()> {
    snat_tc_at(ctx, O_L4, old_src, new_src, old_port, new_port, proto)
}

/// [`snat_tc`] for an L4 header at `l4` (an IPv4 header with options). The
/// skb helpers take runtime offsets, so no constant-offset proof is needed.
#[inline(always)]
fn snat_tc_at(
    ctx: &TcContext,
    l4: usize,
    old_src: [u8; 4],
    new_src: [u8; 4],
    old_port: u16,
    new_port: u16,
    proto: u8,
) -> Result<(), ()> {
    // `bpf_l3/l4_csum_replace` take the changed field as a native-endian integer
    // whose in-memory bytes are the on-the-wire (network-order) bytes — i.e. the
    // packet's address/port bytes read in native order. `from_ne_bytes` of the
    // on-wire bytes does exactly that; `from_be_bytes` would byte-swap and corrupt
    // the checksum.
    let from = u32::from_ne_bytes(old_src) as u64;
    let to = u32::from_ne_bytes(new_src) as u64;
    let l4_csum_off = if proto == ip_proto::TCP {
        l4 + 16
    } else {
        l4 + 6
    };
    // RFC 768: a UDP checksum that computes to zero is sent as 0xFFFF, because
    // zero means "no checksum" (DP-42).
    let mangled = if proto == ip_proto::UDP {
        BPF_F_MARK_MANGLED_0 as u64
    } else {
        0
    };

    // A UDP datagram with a zero checksum has L4 checksums disabled — leave it.
    let cur_l4: [u8; 2] = ctx.load(l4_csum_off).map_err(|_| ())?;
    let l4_active = !(proto == ip_proto::UDP && cur_l4 == [0, 0]);
    if l4_active {
        // BPF_F_PSEUDO_HDR | size(4): the L4 checksum covers the IP pseudo-header,
        // so a source-address change must update it too.
        ctx.l4_csum_replace(
            l4_csum_off,
            from,
            to,
            (BPF_F_PSEUDO_HDR as u64) | mangled | 4,
        )
        .map_err(|_| ())?;
    }
    ctx.l3_csum_replace(O_IP_CSUM, from, to, 4)
        .map_err(|_| ())?;
    ctx.store(O_IP_SRC, &new_src, 0).map_err(|_| ())?;
    // NAPT source-port rewrite. The port is part of the L4 segment the checksum
    // covers but NOT the pseudo-header, so its delta is a plain 2-byte update (no
    // BPF_F_PSEUDO_HDR). Pass the on-wire (big-endian) port bytes as a native int,
    // mirroring the address handling above.
    if old_port != new_port {
        if l4_active {
            let pfrom = u16::from_ne_bytes(old_port.to_be_bytes()) as u64;
            let pto = u16::from_ne_bytes(new_port.to_be_bytes()) as u64;
            ctx.l4_csum_replace(l4_csum_off, pfrom, pto, mangled | 2)
                .map_err(|_| ())?;
        }
        ctx.store(l4, &new_port.to_be_bytes(), 0).map_err(|_| ())?;
    }
    Ok(())
}

// Constant byte offsets into an Ethernet + 20-byte-IPv4 (+ TCP/UDP) frame. The
// forwarding/NAT paths write through these so the verifier sees *constant*
// offsets from a single, freshly bounds-checked `data` pointer — the only
// pattern the eBPF verifier reliably accepts for packet writes.
const O_ETH_DST: usize = 0; //                 Ethernet destination MAC
const O_ETH_SRC: usize = 6; //                 Ethernet source MAC
const O_IP: usize = EthHdr::LEN; //         14: IPv4 header start
const O_IP_TOS: usize = O_IP + 1; //       15: DSCP + ECN
const O_IP_TOTLEN: usize = O_IP + 2; //     16: IPv4 total length
const O_IP_ID: usize = O_IP + 4; //         18: IPv4 identification
const O_IP_FRAG: usize = O_IP + 6; //       20: IPv4 flags + fragment offset
const O_IP_TTL: usize = O_IP + 8; //        22: IPv4 TTL
const O_IP_PROTO: usize = O_IP + 9; //      23: IPv4 protocol
const O_IP_CSUM: usize = O_IP + 10; //      24: IPv4 header checksum
const O_IP_SRC: usize = O_IP + 12; //       26: IPv4 source address
const O_IP_DST: usize = O_IP + 16; //       30: IPv4 destination address
const O_L4: usize = O_IP + Ipv4Hdr::LEN; // 34: L4 header start (requires IHL=20)
const O_L4_SPORT: usize = O_L4; //          34: TCP/UDP source port
const O_L4_DPORT: usize = O_L4 + 2; //      36: TCP/UDP destination port
const O_TCP_SEQ: usize = O_L4 + 4; //       38: TCP sequence number
const O_TCP_ACK: usize = O_L4 + 8; //       42: TCP acknowledgement number
const O_TCP_OFF: usize = O_L4 + 12; //      46: TCP data offset + reserved
const O_TCP_FLAGS: usize = O_L4 + 13; //    47: TCP flags
const O_TCP_WIN: usize = O_L4 + 14; //      48: TCP window
const O_TCP_CSUM: usize = O_L4 + 16; //     50: TCP checksum
const O_TCP_URG: usize = O_L4 + 18; //      52: TCP urgent pointer
const O_UDP_CSUM: usize = O_L4 + 6; //      40: UDP checksum

// Constant byte offsets for the B3 IPv6 Neighbor-Discovery suppression writes
// (Ethernet + fixed 40-byte IPv6 header). The ICMPv6 Neighbor Advertisement is
// written over the solicitation body in place.
const O_IP6_PLEN: usize = O_IP + 4; //      18: IPv6 payload length
const O_IP6_SRC: usize = O_IP + 8; //       22: IPv6 source address
const O_IP6_DST: usize = O_IP + 24; //      38: IPv6 destination address
const O_ND_MSG: usize = EthHdr::LEN + Ipv6Hdr::LEN; // 54: ICMPv6 message start

/// Write a [`Nat`] rewrite's IPv4 address/port and repaired IPv4 checksum at
/// their constant offsets. `reverse` selects the **source** fields (SNAT) over
/// the **destination** fields (DNAT). The L4 checksum is written separately by
/// the caller (its offset is protocol-specific). `data` must already be
/// bounds-checked by the caller to cover the L4 header.
#[inline(always)]
unsafe fn write_l3_nat(data: usize, nat: &Nat, reverse: bool) {
    unsafe {
        *((data + O_IP_CSUM) as *mut [u8; 2]) = nat.new_ip_checksum.to_be_bytes();
        if reverse {
            *((data + O_IP_SRC) as *mut [u8; 4]) = nat.new_ip;
            if nat.rewrite_port {
                *((data + O_L4_SPORT) as *mut [u8; 2]) = nat.new_port.to_be_bytes();
            }
        } else {
            *((data + O_IP_DST) as *mut [u8; 4]) = nat.new_ip;
            if nat.rewrite_port {
                *((data + O_L4_DPORT) as *mut [u8; 2]) = nat.new_port.to_be_bytes();
            }
        }
    }
}

/// Apply a [`Nat`] to the packet: one fresh bounds check (per protocol, so the
/// furthest byte is a constant) followed by constant-offset writes. Returns
/// `Err` if the packet is too short to carry the L4 checksum.
#[inline(always)]
fn apply_nat(ctx: &XdpContext, nat: &Nat, reverse: bool, proto: u8) -> Result<(), ()> {
    let data = ctx.data();
    let data_end = ctx.data_end();
    unsafe {
        if proto == ip_proto::TCP {
            if data + O_TCP_CSUM + 2 > data_end {
                return Err(());
            }
            write_l3_nat(data, nat, reverse);
            if nat.rewrite_l4_checksum {
                *((data + O_TCP_CSUM) as *mut [u8; 2]) = nat.new_l4_checksum.to_be_bytes();
            }
        } else {
            if data + O_UDP_CSUM + 2 > data_end {
                return Err(());
            }
            write_l3_nat(data, nat, reverse);
            if nat.rewrite_l4_checksum {
                *((data + O_UDP_CSUM) as *mut [u8; 2]) = nat.new_l4_checksum.to_be_bytes();
            }
        }
    }
    Ok(())
}

/// Parse and classify one packet. Mirrors `velstra_common::parse::parse_frame`
/// (its unit-tested reference implementation) but on raw, verifier-friendly
/// pointers.
/// Whether this frame's source MAC is the one its port was given.
///
/// Its own function returning a plain `bool` on purpose. Holding the map's
/// `Option<&PortBinding>` across the rest of `try_velstra` made LLVM give that
/// function an aggregate return — `{ i32, i32 }` — which the BPF backend
/// refuses outright. Two small lookups on a bound port cost less than an hour
/// spent reading "aggregate returns are not supported".
/// Whether this frame is coming from the identity its port was given (B12).
///
/// uRPF already asks whether a source address is *routable* back out of the
/// interface it arrived on. That is a different question: two guests on one
/// subnet both pass it while impersonating each other, because both their
/// addresses route there perfectly. This asks whether the sender is who its tap
/// says it is — keyed by ingress ifindex, the one thing in the frame a guest
/// cannot forge.
///
/// Reads the headers itself rather than taking them from the caller, so the
/// caller stays the tiny function it has to be.
/// Out of line, and the comment that used to sit here said the opposite.
///
/// It was written before the gate was split from the datapath: back then this
/// ran inside the program that tail-calls, and a bpf2bpf subprogram beside a
/// tail call is the combination the kernel restricts — the datapath loaded and
/// forwarded nothing. The split gave the gate its own program and its own
/// 512-byte budget, after which `inline(never)` is what keeps this check's
/// locals out of the caller's frame. The attribute has been right since; the
/// comment had not caught up.
#[inline(never)]
fn port_identity_ok(ctx: &XdpContext) -> bool {
    let ingress_if = ingress::ifindex();
    let Some(bound) = (unsafe { PORT_BINDINGS.get(&ingress_if) }) else {
        // No binding: not a tenant port, and not our question.
        return true;
    };
    let flags = bound.flags;
    let Ok(eth) = (unsafe { ptr_at::<EthHdr>(ctx, 0) }) else {
        return true;
    };
    if flags & PORT_ENFORCE_MAC != 0 && unsafe { (*eth).src_addr } != bound.mac {
        return false;
    }
    let ether_type = u16::from_be(unsafe { (*eth).ether_type });
    // Neither a tag nor an LLC header may hide an address from the checks below.
    // The receiver can take them off. Those for VLAN 0 are gone already.
    if flags & PORT_GUEST != 0
        && (is_vlan_tag(ether_type) || ether_type <= velstra_common::IEEE_8023_MAX_LENGTH)
    {
        if !guest_bound(flags) {
            return true;
        }
        let (data, end) = (ctx.data(), ctx.data_end());
        let kind = behind_tags(data, end, ether_type);
        if kind <= velstra_common::IEEE_8023_MAX_LENGTH {
            return kind == ether_type && unparsed_frame_passes(data, end, kind);
        }
        return !is_vlan_tag(kind)
            && !matches!(kind, ETHERTYPE_IPV4 | ETHERTYPE_IPV6 | ETHERTYPE_ARP);
    }
    // What an ARP message says about its sender's hardware address counts, not
    // the frame's source.
    if ether_type == ETHERTYPE_ARP
        && flags & PORT_GUEST != 0
        && flags & PORT_ENFORCE_MAC != 0
        && !unsafe { ptr_at::<[u8; 6]>(ctx, EthHdr::LEN + 8) }
            .is_ok_and(|sender| unsafe { *sender } == bound.mac)
    {
        return false;
    }

    // IPv6, and it was not enforced at all until now. `PORT_ENFORCE_V6` was
    // computed by the control plane, written into the binding, imported here —
    // and never read. So a port that declared IPv6 addresses reported source
    // enforcement it did not have, and a workload could claim any IPv6 address
    // it liked. A check that says it is in force and is not is worse than no
    // check, because nobody goes looking.
    if flags & PORT_ENFORCE_V6 != 0 && ether_type == ETHERTYPE_IPV6 {
        return v6_source_bound(ctx, ingress_if, flags);
    }

    if flags & PORT_ENFORCE_V4 == 0 {
        return true;
    }
    // The address a packet comes from, or the one an ARP message says is here:
    // both 28 and 26 bytes into the frame hold it as four plain bytes.
    let at = if ether_type == ETHERTYPE_IPV4 {
        EthHdr::LEN + 12
    } else if ether_type == ETHERTYPE_ARP && flags & PORT_GUEST != 0 {
        EthHdr::LEN + 14
    } else {
        return true;
    };
    let Ok(src) = (unsafe { ptr_at::<[u8; 4]>(ctx, at) }) else {
        return true;
    };
    let src = unsafe { *src };
    // A guest with no address yet must be able to ask for one: `0.0.0.0` is what
    // DHCP discovery carries, and refusing it would mean a bound port could
    // never obtain the address that makes it valid.
    if src == [0u8; 4] {
        return true;
    }
    // The key goes in a per-CPU slot rather than on the stack. Eight bytes
    // sounds like nothing, but this subprogram's frame adds to the entry
    // point's along the same call chain, and that sum is what the verifier
    // measures against 512.
    let Some(key) = PORT_KEY.get_ptr_mut(0) else {
        return true;
    };
    unsafe {
        (*key).ifindex = ingress_if;
        (*key).addr = u32::from_ne_bytes(src);
        PORT_ADDRS_V4.get(&*key).is_some()
    }
}

/// Whether this frame's IPv6 source is one this port was given.
///
/// Split out of [`port_identity_ok`] for readability and **inlined back into
/// it**, which is not a contradiction: the split is for whoever reads this, and
/// the attribute is for the verifier.
///
/// `inline(never)` here does not load. A packet pointer does not survive the
/// boundary into a *nested* bpf2bpf subprogram — `port_identity_ok` is already
/// one, and reading the header inside a second produced
///
///     R2 pointer arithmetic on pkt_end prohibited
///
/// with a stack depth of `8+8+0+8`, so it was never about the 512-byte budget.
/// Inlined, the read happens in the frame that already owns the pointers, and
/// the twenty-four byte key still goes in a per-CPU slot so nothing lands on the
/// stack that does not have to.
#[inline(always)]
fn v6_source_bound(ctx: &XdpContext, ingress_if: u32, flags: u8) -> bool {
    // The address is at offset 8 of the fixed header. Read as raw bytes rather
    // than through `Ipv6Hdr`, whose `in6_addr` unions this program avoids
    // everywhere else for the same reason.
    let Ok(src) = (unsafe { ptr_at::<[u8; 16]>(ctx, EthHdr::LEN + 8) }) else {
        return true;
    };
    let src = unsafe { *src };
    // The unspecified address is what duplicate-address detection sends before a
    // workload has an address at all. Refusing it would mean a bound port could
    // never acquire the address that makes it valid — the same reason `0.0.0.0`
    // is let through on the v4 path. What it may ask for is `nd_claim_ok`'s
    // question.
    if src == [0u8; 16] {
        return true;
    }
    // Link-local (`fe80::/10`): a host makes this address up for itself, and
    // neighbour discovery does not work without one. A guest's port is asked
    // whether the address is somebody else's; without a MAC, or without a guest,
    // there is nobody to tell apart.
    if (flags & PORT_GUEST == 0 || flags & PORT_ENFORCE_MAC == 0)
        && src[0] == 0xfe
        && (src[1] & 0xc0) == 0x80
    {
        return true;
    }
    let Some(key) = PORT_KEY6.get_ptr_mut(0) else {
        return true;
    };
    unsafe {
        (*key).ifindex = ingress_if;
        (*key)._pad = [0; 4];
        (*key).addr = src;
    }
    address_may_be_used(ingress_if)
}

/// Whether the port may use the IPv6 address in [`PORT_KEY6`]: one it was given,
/// or a link-local one that is nobody else's.
///
/// How a host forms its link-local address is up to the host: from its MAC
/// (RFC 4291 appendix A), or at random (RFC 7217, RFC 8981). The first kind
/// names the MAC, so it belongs to whoever has that MAC, known here or not. Of
/// the second kind only those the control plane lists are known to belong to
/// somebody, a gateway for example. With `strict_link_local` none is allowed but
/// the one the port's MAC gives, which is among the addresses it was given.
#[inline(never)]
fn address_may_be_used(ingress_if: u32) -> bool {
    let Some(key) = PORT_KEY6.get(0) else {
        return false;
    };
    if unsafe { PORT_ADDRS_V6.get(key) }.is_some() {
        return true;
    }
    let Some(bound) = (unsafe { PORT_BINDINGS.get(&ingress_if) }) else {
        return false;
    };
    let addr = &key.addr;
    if bound.flags & PORT_STRICT_LINK_LOCAL != 0
        || addr[0] != 0xfe
        || addr[1] & 0xc0 != 0x80
        || (addr[11] == 0xff && addr[12] == 0xfe)
    {
        return false;
    }
    let vni = unsafe { IFACE_VNI.get(&ingress_if) }.copied().unwrap_or(0);
    let known = NdKey::new(vni, *addr);
    !unsafe { ND_TABLE.get(&known) }.is_some_and(|owner| owner.mac != bound.mac)
}

/// Whether a neighbour discovery message from this port is about an address the
/// port was given: the target of an advertisement ("this is mine"), and of a
/// solicitation without a source, which is how a host claims a new address.
///
/// The IPv6 source of the first is already checked, and need not be the target.
/// `probe` is the biased ICMPv6 type, `off` where the message starts.
#[inline(never)]
fn nd_claim_ok(ctx: &XdpContext, ingress_if: u32, off: usize, probe: u8) -> bool {
    let flags = port_flags(ingress_if);
    // Who routes for the network is the operator's decision, not a guest's.
    if flags & (PORT_GUEST | PORT_ROUTER) == PORT_GUEST
        && (probe == icmp_type_probe(ICMPV6_ROUTER_ADVERT)
            || probe == icmp_type_probe(ICMPV6_REDIRECT))
    {
        return false;
    }
    if !guest_bound_v6(flags) {
        return true;
    }
    let solicits = probe == icmp_type_probe(ICMPV6_NEIGHBOR_SOLICIT);
    if !solicits && probe != icmp_type_probe(ICMPV6_NEIGHBOR_SOLICIT + 1) {
        return true;
    }
    if solicits {
        let Some(hdr) = V6_HDR_SCRATCH.get(0) else {
            return false;
        };
        let mut source = 0u8;
        for at in 8..24 {
            source |= hdr[at];
        }
        if source != 0 {
            return true;
        }
    }
    let Some(key) = PORT_KEY6.get_ptr_mut(0) else {
        return false;
    };
    unsafe {
        (*key).ifindex = ingress_if;
        (*key)._pad = [0; 4];
        if bpf_xdp_load_bytes(ctx.ctx, off as u32 + 8, (&raw mut (*key).addr).cast(), 16) != 0 {
            return false;
        }
    }
    address_may_be_used(ingress_if)
}

/// Whether this port belongs to a guest that is not marked as a router. Such a
/// guest hands out no addresses and routes to its neighbours, see
/// [`steers_ipv4`].
#[inline(never)]
fn guest_may_not_steer(ingress_if: u32) -> bool {
    port_flags(ingress_if) & (PORT_GUEST | PORT_ROUTER) == PORT_GUEST
}

/// Whether the gate lets a frame that is neither IP nor ARP go on: always,
/// unless the port's policy can refuse something and this is not link control
/// (see [`guest_frame_passes`]).
#[inline(never)]
fn port_frame_ok(ctx: &XdpContext) -> bool {
    let Ok(eth) = (unsafe { ptr_at::<EthHdr>(ctx, 0) }) else {
        return true;
    };
    let kind = u16::from_be(unsafe { (*eth).ether_type });
    matches!(kind, ETHERTYPE_IPV4 | ETHERTYPE_IPV6 | ETHERTYPE_ARP)
        || port_flags(ingress::ifindex()) & PORT_POLICED == 0
        || guest_frame_passes(ctx.data(), ctx.data_end(), kind)
}

/// Whether this port may send this frame, spending its length from the port's
/// bucket (roadmap B13).
///
/// Out of line for the same reason [`port_identity_ok`] is: the gate must stay
/// small enough that its body inlines into the generated entry point, or the
/// tail call below it lands in a subprogram and the verifier refuses it.
#[inline(never)]
fn port_rate_ok(ctx: &XdpContext) -> bool {
    let ingress_if = ingress::ifindex();
    let Some(ptr) = PORT_LIMITS.get_ptr_mut(&ingress_if) else {
        // No ceiling on this port, which is every port nobody set one on.
        return true;
    };
    // SAFETY: the pointer is a valid, exclusive reference to this map value for
    // the duration of this program run. Shared across CPUs and updated without
    // synchronisation for the reason `rate_limits_allow` gives: two packets
    // racing may spend the same token, which costs a small overshoot and never
    // an under-count, and a per-CPU map would multiply every limit by the core
    // count — a ceiling that silently means something else on every machine.
    let bucket = unsafe { &mut *ptr };
    let frame_len = (ctx.data_end() - ctx.data()) as u32;
    let now = unsafe { bpf_ktime_get_ns() };
    bucket.take_n(now, frame_len)
}

#[inline(always)]
fn try_velstra(ctx: &XdpContext) -> Result<u32, ()> {
    let frame_len = (ctx.data_end() - ctx.data()) as u64;
    bump(Counter::RxPackets);
    add(Counter::RxBytes, frame_len);

    // --- Ethernet -----------------------------------------------------------
    let eth: *const EthHdr = unsafe { ptr_at(ctx, 0)? };

    // Port security (B12) is **not** here. It runs in the gate program, before
    // the tail call that reaches this one, which is what gives it its own
    // verifier budget — see `velstra` and `port_identity_ok`. This comment used
    // to say it happened at this line, and an `ingress_ifindex` nobody read sat
    // under it as evidence: both were left behind when the check moved, and a
    // comment describing a check that is somewhere else is how somebody removes
    // it twice or adds it back a second time.
    //
    // `EtherType` constants in `network-types` are stored already byte-swapped,
    // so we normalise the wire value to host order and compare against our own
    // host-order constant. (The previous code double-swapped and never matched.)
    let ethertype = u16::from_be(unsafe { (*eth).ether_type });
    if ethertype != ETHERTYPE_IPV4 {
        // IPv6 gets its own stateless firewall path (blocklist + ICMPv6 + port
        // rules + default).
        if ethertype == ETHERTYPE_IPV6 {
            let _ = unsafe { VELSTRA_PROGS.tail_call(ctx, 2) };
            return Ok(xdp_action::XDP_DROP);
        }
        // ARP on a tenant port may be answered locally (overlay suppression).
        if ethertype == ETHERTYPE_ARP {
            return try_arp(ctx);
        }
        bump(Counter::NonIpv4);
        if is_vlan_tag(ethertype) {
            ingress::saw_tag();
        }
        // DP-22: fail-closed means what the filter cannot classify is not
        // admitted. Link control and encapsulations classified again on their
        // own interface still pass; see `unparsed_frame_passes`.
        if fail_closed() && !unparsed_frame_passes(ctx.data(), ctx.data_end(), ethertype) {
            return Ok(xdp_action::XDP_DROP);
        }
        return Ok(xdp_action::XDP_PASS);
    }

    // --- IPv4 ---------------------------------------------------------------
    let ipv4: *const Ipv4Hdr = unsafe { ptr_at(ctx, EthHdr::LEN)? };
    let ipv4 = unsafe { &*ipv4 };
    // `network_types::Ipv4Hdr::ihl()` already returns the header length in
    // *bytes* (it does the `* 4` internally) — do NOT multiply again.
    let ihl_bytes = ipv4.ihl() as usize;
    if ipv4.version() != 4 || ihl_bytes < Ipv4Hdr::LEN {
        bump(Counter::Malformed);
        return Ok(if fail_closed() {
            xdp_action::XDP_DROP
        } else {
            xdp_action::XDP_PASS
        });
    }

    let proto = ipv4.proto;
    let src_addr = ipv4.src_addr;
    let dst_addr = ipv4.dst_addr;
    let ttl = ipv4.ttl;

    // The address half of port security. Separate from the MAC half above
    // because a port can legitimately have one and not the other: during a
    // migration, or before IPAM has assigned anything, enforcing addresses that
    // were never given would black-hole the guest rather than protect anybody
    // from it.
    let checksum = ipv4.checksum();

    // DP-05: a later fragment of a datagram whose first fragment was
    // translated (an inbound NAT reply) gets the same address rewrite and is
    // routed by the kernel. It has no L4 header for policy to judge; its
    // datagram was admitted with the first fragment.
    //
    // Not one that the source check below refuses, here and for DP-04.
    if u16::from_be_bytes(ipv4.frags) & 0x1fff != 0
        && !portless_is_spoofed(ctx, src_addr, dst_addr, proto)
        && frag_nat::ingress_later(
            ctx,
            u32::from_ne_bytes(src_addr),
            u32::from_ne_bytes(dst_addr),
            frag_nat::meta(proto, 0, 0, u16::from_be_bytes(ipv4.id), checksum),
        )
    {
        return Ok(xdp_action::XDP_PASS);
    }
    // DP-04: the reply of an address-only (portless protocol) masquerade.
    if !matches!(proto, ip_proto::TCP | ip_proto::UDP | ip_proto::ICMP)
        && u16::from_be_bytes(ipv4.frags) & 0x1fff == 0
        && !portless_is_spoofed(ctx, src_addr, dst_addr, proto)
        && generic_nat::ingress(
            ctx,
            u32::from_ne_bytes(src_addr),
            u32::from_ne_bytes(dst_addr),
            proto as u32 | (checksum as u32) << 16,
        )
    {
        return Ok(xdp_action::XDP_PASS);
    }

    // --- L4 ports (TCP/UDP, best effort, first fragment only) ---------------
    // Only the first fragment (offset 0) carries the L4 header; a non-first
    // fragment's bytes there are payload, so reading them as ports would allow
    // fragmentation firewall evasion and NAT payload corruption. Leaving ports
    // at 0 means no `(proto, port)` rule, service, port-forward or conntrack
    // entry can match, so the fragment is neither misclassified nor rewritten
    // (M1 — mirrors `velstra_common::parse::parse_frame`).
    let (mut src_port, mut dst_port) = (0u16, 0u16);
    // ICMP's first header byte is its type, where TCP and UDP carry a source
    // port. A rule may name one, so it is read here under the same first-fragment
    // guard: a later fragment's bytes are payload, and treating them as a type
    // would let a rule be evaded by fragmenting.
    let mut icmp_type = 0u8;
    if (proto == ip_proto::TCP || proto == ip_proto::UDP) && ipv4.frag_offset() == 0 {
        // The L4 header begins after the variable-length IPv4 header. We only
        // need the first four bytes (source + destination port).
        if let Ok(ports) = unsafe { ptr_at::<[u8; 4]>(ctx, EthHdr::LEN + ihl_bytes) } {
            let ports = unsafe { *ports };
            src_port = u16::from_be_bytes([ports[0], ports[1]]);
            dst_port = u16::from_be_bytes([ports[2], ports[3]]);
        }
    } else if proto == ip_proto::ICMP && ipv4.frag_offset() == 0 {
        // The same four bytes the ports path reads, of which only the first is
        // the type. A one-byte read is refused here: the bounds check the
        // compiler emits for it establishes no readable *range* on a pointer
        // whose offset is variable ("invalid access to packet, off=0 size=1,
        // r=0"), while the four-byte form the ports already use does. An ICMP
        // header is eight bytes, so four is always there — and when it is not,
        // `ptr_at` fails and the type stays 0, which means "any type", exactly
        // as a truncated TCP header leaves the ports at 0.
        if let Ok(head) = unsafe { ptr_at::<[u8; 4]>(ctx, EthHdr::LEN + ihl_bytes) } {
            // Biased to match how a rule's type constraint is stored: key 0 is
            // reserved for "any type", so echo-reply (type 0) needs a slot of
            // its own. See `icmp_type_key`.
            icmp_type = icmp_type_probe(unsafe { *head }[0]);
        }
    }

    // --- Phase 4: overlay decapsulation -------------------------------------
    // A UDP datagram addressed to our tunnel port is one of our own
    // encapsulated frames. Strip the outer headers and let the kernel deliver
    // the inner frame (e.g. to a local tenant tap via the host bridge).
    //
    // Not if a tenant sends it. To us it may not send any, and one to somebody
    // else is ordinary UDP inside its segment (see `tenant`).
    let ocfg = overlay_config();
    if proto == ip_proto::UDP
        && is_overlay_dport(&ocfg, dst_port)
        && (dst_addr == ocfg.local_vtep_ip || !tenant::is_port(ingress::ifindex()))
    {
        // C2: authenticate the tunnel BEFORE stripping any header. Decap only a
        // datagram that is (a) actually addressed to our own VTEP and (b) sourced
        // from a known peer VTEP, and (c) not sent by a tenant, who may have or
        // claim that address. Without this, a tenant VM on a tap or any host
        // on the underlay could forge an encapsulated frame under an arbitrary
        // VNI and have the kernel bridge inject its inner frame past the firewall
        // — a full multi-tenant + firewall bypass.
        let from_known_vtep = unsafe { VTEP_PEERS.get(&src_addr) }.is_some();
        if dst_addr != ocfg.local_vtep_ip || !from_known_vtep || tenant::is_port(ingress::ifindex())
        {
            if dst_addr == ocfg.local_vtep_ip && from_known_vtep {
                tenant::note_refused(ingress::ifindex());
            }
            bump(Counter::OverlayDropUntrusted);
            return Ok(xdp_action::XDP_DROP);
        }
        // EVPN multihoming: a host with Ethernet Segments hands the sender on
        // to the segment filter (`segment`); 0 tags nothing.
        let es_tag = if ocfg.tags_es() {
            u32::from_ne_bytes(src_addr)
        } else {
            0
        };
        let result = try_decap(ctx, ihl_bytes, es_tag);
        return if result == u32::MAX {
            Err(())
        } else {
            Ok(result)
        };
    }

    let meta = PacketMeta::new(
        src_addr,
        dst_addr,
        proto,
        src_port,
        dst_port,
        ipv4.tot_len(),
    );

    // --- Per-policy firewall lookups ----------------------------------------
    // The packet's ingress interface selects its policy (tenant); absent any
    // mapping it falls into policy 0, the default. All firewall lookups are then
    // scoped by that policy id, so one program enforces many tenants' rules.
    let ifindex = ingress::ifindex();
    let policy_id = unsafe { IFACE_POLICY.get(&ifindex) }.copied().unwrap_or(0);
    // The overlay segment is independent of the firewall policy (a port's
    // security group vs. its virtual network). `0` ⇒ local-only, no encap.
    let vni = unsafe { IFACE_VNI.get(&ifindex) }.copied().unwrap_or(0);

    let cfg = unsafe { CONFIG.get(&policy_id) }
        .copied()
        .unwrap_or(GlobalConfig::DEFAULT);

    if steers_ipv4(proto, dst_port, icmp_type) && guest_may_not_steer(ifindex) {
        bump(Counter::DroppedNotYours);
        return Ok(xdp_action::XDP_DROP);
    }

    // --- Source validation (uRPF, RFC 3704) ---------------------------------
    // Runs ahead of every other verdict: a packet whose source cannot be the
    // sender is not worth matching rules against, and the answer does not depend
    // on any of them.
    let local_dhcp = proto == ip_proto::UDP
        && src_port == 67
        && dst_port == 68
        && local_dhcp_reply(ctx, ifindex, ihl_bytes);
    let rpf = source_validation(&cfg, ifindex);
    if rpf != SourceValidation::Disabled
        && !local_dhcp
        && source_is_spoofed(ctx, &meta, ifindex, rpf == SourceValidation::Strict)
    {
        bump(Counter::DroppedSpoofed);
        if cfg.has_flag(ConfigFlags::LOG) {
            info!(ctx, "DROP spoofed source proto={}", proto);
        }
        return Ok(xdp_action::XDP_DROP);
    }

    // --- C20: the captive portal gate ---------------------------------------
    // Ahead of the rules, because on a gated zone the question "has this device
    // logged in" precedes every question the rules ask, and behind source
    // validation, because a packet whose source cannot be the sender is not
    // worth asking about at all.
    if cfg.has_flag(ConfigFlags::PORTAL) && !portal_admits(ctx, policy_id, &meta) {
        bump(Counter::DroppedPortal);
        if cfg.has_flag(ConfigFlags::LOG) {
            info!(
                ctx,
                "DROP portal {}.{}.{}.{} proto={} dport={}",
                src_addr[0],
                src_addr[1],
                src_addr[2],
                src_addr[3],
                proto,
                dst_port,
            );
        }
        return Ok(xdp_action::XDP_DROP);
    }

    let blocklisted = BLOCKLIST
        .get(Key::new(
            ScopedAddr::FULL_PREFIX,
            ScopedAddr::new(policy_id, lpm_key_addr(src_addr)),
        ))
        .is_some();
    // A verdict on the sender's hardware address, if this policy has one for it.
    // Read from the Ethernet header, which is always there — unlike an IP source,
    // a MAC cannot be spoofed past the first switch, which is the whole reason to
    // match on it.
    let mac_rule = match unsafe { ptr_at::<[u8; 6]>(ctx, 6) } {
        Ok(mac) => {
            let key = ScopedMac::new(policy_id, unsafe { *mac });
            unsafe { MAC_RULES.get(&key) }.copied().unwrap_or(0)
        }
        Err(_) => 0,
    };
    let rule = rule_winner_v4(
        policy_id,
        proto,
        icmp_type,
        dst_port,
        ifindex,
        lpm_key_addr(src_addr),
        lpm_key_addr(dst_addr),
        PORT_RULE_OUT_ONLY | PORT_RULE_V6_ONLY,
    );
    // A MAC verdict outranks a port rule: it names the device, which is the more
    // specific statement of the two.
    let rule = if port_rule_present(mac_rule) {
        mac_rule
    } else {
        rule
    };
    let Some(scratch) = V4_STATE_SCRATCH.get_ptr_mut(0) else {
        return Ok(xdp_action::XDP_DROP);
    };
    let before = epoch::snapshot();
    if !epoch::unchanged(before) {
        reset_v4_state();
        return Ok(xdp_action::XDP_DROP);
    }
    // Fixed scalar stores avoid an overlap-checking aggregate memcpy. Publish
    // valid last; the target consumes it before using any field. The original
    // packet and configuration epoch remain unchanged across this tail call.
    unsafe {
        core::ptr::write_volatile(&raw mut (*scratch).valid, 0);
        core::ptr::write_volatile(&raw mut (*scratch).epoch, before);
        core::ptr::write_volatile(&raw mut (*scratch).rule, rule);
        core::ptr::write_volatile(&raw mut (*scratch).frame_len, frame_len);
        core::ptr::write_volatile(&raw mut (*scratch).ifindex, ifindex);
        core::ptr::write_volatile(&raw mut (*scratch).policy_id, policy_id);
        core::ptr::write_volatile(&raw mut (*scratch).vni, vni);
        core::ptr::write_volatile(&raw mut (*scratch).cfg.default_action, cfg.default_action);
        core::ptr::write_volatile(&raw mut (*scratch).cfg.flags, cfg.flags);
        core::ptr::write_volatile(&raw mut (*scratch).src_addr, src_addr);
        core::ptr::write_volatile(&raw mut (*scratch).dst_addr, dst_addr);
        core::ptr::write_volatile(&raw mut (*scratch).checksum, checksum);
        core::ptr::write_volatile(&raw mut (*scratch).src_port, src_port);
        core::ptr::write_volatile(&raw mut (*scratch).dst_port, dst_port);
        core::ptr::write_volatile(&raw mut (*scratch).total_len, meta.total_len);
        core::ptr::write_volatile(&raw mut (*scratch).ihl_bytes, ihl_bytes as u16);
        core::ptr::write_volatile(&raw mut (*scratch).proto, proto);
        core::ptr::write_volatile(&raw mut (*scratch).ttl, ttl);
        core::ptr::write_volatile(&raw mut (*scratch).icmp_type, icmp_type);
        core::ptr::write_volatile(&raw mut (*scratch).blocklisted, blocklisted as u8);
        core::ptr::write_volatile(&raw mut (*scratch).local_dhcp, local_dhcp as u8);
        core::ptr::write_volatile(&raw mut (*scratch).valid, 1);
        V4_STATE_PROGS.tail_call(ctx, 0);
    }
    reset_v4_state();
    bump(Counter::Malformed);
    Ok(xdp_action::XDP_DROP)
}

/// The IPv4 firewall's log lines, each in a frame of its own (see
/// `log_egress_drop`): inlined, aya-log's per-argument serialisation was
/// explored once per verifier path reaching it, and the ALLOW line sits on the
/// path every admitted packet continues along.
///
/// The reason arrives as its counter index. Each reason a verdict can carry
/// ([`VERDICT_REASONS`]) has its own `info!` call naming a constant label:
/// aya-log copies a `&str` of unknown length byte by byte, and one line with a
/// computed label cost the verifier about 210,000 instructions.
#[inline(never)]
fn log_v4_drop(ctx: &XdpContext, src_addr: [u8; 4], proto: u8, dst_port: u16, reason: u32) {
    for_each_verdict_reason!(
        reason,
        |label| drop_line(ctx, src_addr, proto, dst_port, label),
        DroppedRule
    );
}

/// One DROP line; always inlined, so `reason` is the constant each arm of
/// `for_each_verdict_reason` passes.
#[inline(always)]
fn drop_line(ctx: &XdpContext, src_addr: [u8; 4], proto: u8, dst_port: u16, reason: &'static str) {
    info!(
        ctx,
        "DROP {}.{}.{}.{} proto={} dport={} reason={}",
        src_addr[0],
        src_addr[1],
        src_addr[2],
        src_addr[3],
        proto,
        dst_port,
        reason,
    );
}

#[inline(never)]
fn log_v4_reject(ctx: &XdpContext, src_addr: [u8; 4], proto: u8, dst_port: u16) {
    info!(
        ctx,
        "REJECT {}.{}.{}.{} proto={} dport={}",
        src_addr[0],
        src_addr[1],
        src_addr[2],
        src_addr[3],
        proto,
        dst_port,
    );
}

/// The ALLOW line; the reason is decoded as for [`log_v4_drop`].
#[inline(never)]
fn log_v4_allow(ctx: &XdpContext, src_addr: [u8; 4], proto: u8, dst_port: u16, reason: u32) {
    for_each_verdict_reason!(
        reason,
        |label| allow_line(ctx, src_addr, proto, dst_port, label),
        PassedRule
    );
}

/// One ALLOW line; always inlined, so `reason` is the constant each arm of
/// `for_each_verdict_reason` passes.
#[inline(always)]
fn allow_line(ctx: &XdpContext, src_addr: [u8; 4], proto: u8, dst_port: u16, reason: &'static str) {
    info!(
        ctx,
        "ALLOW {}.{}.{}.{} proto={} dport={} reason={}",
        src_addr[0],
        src_addr[1],
        src_addr[2],
        src_addr[3],
        proto,
        dst_port,
        reason,
    );
}

#[inline(always)]
fn try_velstra_v4_state(ctx: &XdpContext, s: &V4StateScratch) -> Result<u32, ()> {
    let src_addr = s.src_addr;
    let dst_addr = s.dst_addr;
    let checksum = s.checksum;
    let src_port = s.src_port;
    let dst_port = s.dst_port;
    let ihl_bytes = s.ihl_bytes as usize;
    let proto = s.proto;
    let ttl = s.ttl;
    let icmp_type = s.icmp_type;
    let ifindex = s.ifindex;
    let policy_id = s.policy_id;
    let vni = s.vni;
    let cfg = s.cfg;
    let listed = s.blocklisted != 0;
    let local_dhcp = s.local_dhcp != 0;
    let rule = s.rule;
    let total_len = s.total_len;
    // A configured port-forward for this destination port implicitly opens the
    // firewall (the DNAT + reply SNAT run in `velstra_forward` / the conntrack
    // path). The main program only needs to know one *exists* — a bare `bool`,
    // never the `PortFwd` value. Materialising the `Option<PortFwd>` here and
    // carrying it to the consumer kept a map-value pointer niche live across a
    // merge point; under this function's register pressure LLVM lowered it to a
    // bitwise-OR on that pointer ("R1 |= on pointer") and, after the tail-call
    // split changed register allocation, to an uninitialised read on the None
    // path ("R3 !read_ok"). `port_forward_exists` returns a plain bool from the
    // map-lookup discriminant, so no map-value pointer is ever live here;
    // `try_port_forward` re-looks-up the target with a fresh stack downstream.
    let has_port_forward = port_forward_exists(policy_id, proto, dst_port, dst_addr, ifindex);

    // Stateful firewall: track allowed TCP/UDP flows so replies are permitted in
    // either direction, even under deny-by-default. The blocklist still wins.
    let stateful = cfg.has_flag(ConfigFlags::STATEFUL)
        && (proto == ip_proto::TCP || proto == ip_proto::UDP || proto == ip_proto::ICMP)
        && ihl_bytes == Ipv4Hdr::LEN;
    // ICMP is keyed by type rather than by ports it does not have — the same
    // shape the egress hook records, so the reply to something this box sent
    // finds its entry and a fresh request does not.
    let (key_sport, key_dport) = if proto == ip_proto::ICMP {
        (0, icmp_type as u16)
    } else {
        (src_port, dst_port)
    };
    let fkey = FlowKey::new(policy_id, src_addr, dst_addr, key_sport, key_dport, proto);
    let mut fwkey = ct_key4(fkey, ctx.data(), ctx.data_end(), EthHdr::LEN + ihl_bytes);
    ct_router_normalize(&mut fwkey);
    let control = ct_control(ctx.data(), ctx.data_end(), EthHdr::LEN + ihl_bytes, proto);
    // Resets only: their TCP checksum is verified where wire checksums are
    // complete (XDP ingress), before any state may be torn down (DP-03).
    ct_verify_reset(ctx.data(), ctx.data_end(), EthHdr::LEN + ihl_bytes, control);
    // A cookie-protected ACK is authenticated downstream by the SYN proxy.
    // Requiring a SYN-ACK in FW_FLOWS here would drop it before verification:
    // the proxy answered that SYN with XDP_TX, outside the ordinary hooks.
    let proxied = proto == ip_proto::TCP && synproxy_cfg(policy_id, dst_port).is_some();
    let cookie_ack = proxied && control & tcp_flags::ACK != 0;
    // A bare SYN the forwarding tail answers with a cookie (the conditions of
    // `try_synproxy`) never reaches the server and opens nothing: its state is
    // written at cookie-ACK admission (`ct_cookie_admitted`). Recording it
    // here let a SYN flood — the attack the proxy exists for — fill FW_FLOWS
    // with one NEW pair per spoofed tuple, evicting idle protected
    // connections' state, and with it (through the agent's splice sweep)
    // their splices.
    let cookie_syn = proxied
        && control & (tcp_flags::SYN | tcp_flags::ACK | tcp_flags::RST | tcp_flags::FIN)
            == tcp_flags::SYN
        && ihl_bytes == Ipv4Hdr::LEN
        && !link_layer::raw_ip(ifindex)
        && syn_secret().is_some();
    let ct = if stateful && !cookie_ack {
        ct_classify(&fwkey, control)
    } else {
        0
    };
    let established = ct == 1;
    let related = stateful
        && proto == ip_proto::ICMP
        && icmp_related::error_probe(icmp_type)
        && icmp_related::take_xdp(ctx, epoch::snapshot());
    // DP-15: under an ingress-only blocklist a listed source may still answer.
    // The responder-direction lookup runs only for a listed packet of such a
    // policy, so the blocklist costs nothing more for every other packet.
    let answer = listed
        && cfg.has_flag(ConfigFlags::BLOCKLIST_INGRESS_ONLY)
        && (related || established && ct_is_answer(&fwkey, control));
    let blocklisted = blocklist_refuses_ingress(&cfg, listed, answer);

    // Decode the pure policy verdict after state classification. All operands
    // were copied from this handoff before map reads; no packet/map/helper
    // ordering changes. Keeping verdict branches out of ct_classify reduces
    // the verifier's cross-product of policy and TCP-state paths.
    let meta = PacketMeta::new(src_addr, dst_addr, proto, src_port, dst_port, total_len);
    let rule_action = if port_rule_present(rule) {
        Some(port_rule_action(rule))
    } else {
        None
    };
    let verdict = decide(&meta, &cfg, blocklisted, rule_action);
    // Per-rule logging: this rule's own log bit, and the effective flag combining
    // it with the policy-wide log. `rule_log` alone gates logging of *allowed*
    // traffic so a globally-logging policy doesn't start logging every pass.
    let rule_log = port_rule_logs(rule);
    let want_log = cfg.has_flag(ConfigFlags::LOG) || rule_log;

    // Per-rule rate limit (C15). Consulted only for a rule that carries a slot and
    // only for a NEW flow: an established connection whose packets each cost a
    // token would stall mid-transfer, which is throttling the wrong thing — the
    // limit exists to bound how fast new connections are *accepted*. A blocklisted
    // or already-denied packet never reaches the bucket, so a flood of traffic the
    // firewall drops anyway cannot spend another rule's budget.
    let limit_slot = port_rule_limit(rule);
    let rate_limited = limit_slot != 0
        && !established
        && !blocklisted
        && verdict.action == Action::Pass
        && !rate_limits_allow(limit_slot);

    // The firewall's final action, and the counter explaining it. The order is
    // `stateful_verdict`'s, shared with IPv6 and unit-tested on the host:
    // explicit denies, blocklists and rate limits win; `block-icmp` refuses new
    // ICMP but not an echo reply or a RELATED error (DP-10/DP-C07); local
    // bootstrap traffic, established/related flows and port-forwards pass.
    // DP-34: TCP/UDP with IPv4 options cannot be tracked, proxied or NATed, so
    // a stateful policy refuses it rather than judging it statelessly.
    let options_refused =
        !local_dhcp && ipv4_options_refused(cfg.has_flag(ConfigFlags::STATEFUL), proto, ihl_bytes);
    let final_verdict = stateful_verdict(
        verdict,
        rule as u32,
        StateFacts {
            invalid: ct == 2 || options_refused,
            established,
            related,
            blocklisted,
            rate_limited,
            local_bootstrap: local_dhcp,
            port_forward: has_port_forward,
            icmp_blocked: cfg.has_flag(ConfigFlags::DROP_ICMP) && proto == ip_proto::ICMP,
        },
    );
    // The verdict is final here, unless its state cannot be written. Everything
    // after it — the drop or reject, the allow log, MAC learning and the forwarding
    // hand-off — runs in the verdict stage: a program of its own, so the verifier
    // explores it once instead of once per path through the classification above
    // (see `velstra_v4_verdict`). For the same reason the verdict goes into the slot
    // before the state is written: the verifier then follows the writing once, and
    // not once for each verdict and each reason for it.
    let Some(slot) = V4_VERDICT.get_ptr_mut(0) else {
        bump(Counter::Malformed);
        return Ok(xdp_action::XDP_DROP);
    };
    let record = final_verdict.action == Action::Pass && !local_dhcp && stateful && !cookie_syn;
    // SAFETY: this CPU's own slot. Written in full, `ready` last; the verdict
    // stage consumes it before using any field.
    unsafe {
        *slot = V4Verdict {
            epoch: s.epoch,
            frame_len: s.frame_len,
            ifindex,
            policy_id,
            vni,
            flags: cfg.flags,
            action: final_verdict.action.as_u32(),
            counter: final_verdict.counter.index(),
            src_addr,
            dst_addr,
            checksum,
            src_port,
            dst_port,
            ihl_bytes: ihl_bytes as u16,
            proto,
            ttl,
            icmp_type,
            want_log: want_log as u8,
            rule_log: rule_log as u8,
            established: established as u8,
            local_dhcp: local_dhcp as u8,
            has_port_forward: has_port_forward as u8,
            ready: 0,
        };
    }
    if record
        && (!(proto == ip_proto::ICMP && icmp_related::error_probe(icmp_type))
            && ct_record(&fwkey, control, ifindex).failed()
            || fwkey.policy == ROUTER_NAT_POLICY
                && policy_id != ROUTER_NAT_POLICY
                && ct_record_wire4(&fkey, control, ifindex).failed())
    {
        bump(Counter::DroppedRule);
        // SAFETY: as above.
        unsafe {
            core::ptr::write_volatile(&raw mut (*slot).action, Action::Drop.as_u32());
            core::ptr::write_volatile(
                &raw mut (*slot).counter,
                Counter::FirewallStateWriteFailed.index(),
            );
        }
    }
    // SAFETY: as above.
    let (action, counter) = unsafe {
        (
            core::ptr::read_volatile(&raw const (*slot).action),
            core::ptr::read_volatile(&raw const (*slot).counter),
        )
    };
    observe(
        &fwkey,
        ((ifindex as u64) << 32) | (ctx.data_end() - ctx.data()) as u64,
        rule,
        action as u64 | ((want_log as u64) << 8) | ((counter as u64) << 16),
    );
    // SAFETY: as above.
    unsafe {
        core::ptr::write_volatile(&raw mut (*slot).ready, 1);
        V4_STATE_PROGS.tail_call(ctx, V4_VERDICT_SLOT);
    }
    // An unregistered verdict stage is a broken firewall, never a bypass.
    bump(Counter::Malformed);
    Ok(xdp_action::XDP_DROP)
}

/// The IPv4 ingress verdict, handed from [`try_velstra_v4_state`] to
/// [`velstra_v4_verdict`] across a tail call. Single-use and tied to the epoch,
/// the ingress interface and the frame length it was decided for.
#[repr(C)]
struct V4Verdict {
    epoch: u64,
    frame_len: u64,
    ifindex: u32,
    policy_id: PolicyId,
    vni: u32,
    flags: u32,
    action: u32,
    counter: u32,
    src_addr: [u8; 4],
    dst_addr: [u8; 4],
    checksum: u16,
    src_port: u16,
    dst_port: u16,
    ihl_bytes: u16,
    proto: u8,
    ttl: u8,
    icmp_type: u8,
    want_log: u8,
    rule_log: u8,
    established: u8,
    local_dhcp: u8,
    has_port_forward: u8,
    ready: u8,
}

// The layout `tests/v4_state_handoff_probe.py` reads (size and `ready`).
const _: () =
    assert!(size_of::<V4Verdict>() == 72 && core::mem::offset_of!(V4Verdict, ready) == 64);

#[map]
static V4_VERDICT: PerCpuArray<V4Verdict> = PerCpuArray::with_max_entries(1, 0);

/// The IPv4 ingress verdict stage: the drop or reject, the allow log, MAC
/// learning and the hand-off to the forwarding transforms, once
/// [`velstra_v4_state`] has decided and recorded the verdict.
///
/// A separate program for the verifier, the split IPv4 egress already has. In
/// one program every path through rule selection, connection state, rate
/// limits and the verdict carried this tail with it: `velstra_v4_state`
/// exceeded the 1,000,000-instruction limit on Linux 7.0, while the
/// classification alone verifies in about 53,000. Behaviour is unchanged; a
/// missing stage, or a stale or foreign verdict, fails closed.
#[xdp]
pub fn velstra_v4_verdict(ctx: XdpContext) -> u32 {
    let Some(slot) = V4_VERDICT.get_ptr_mut(0) else {
        return xdp_action::XDP_DROP;
    };
    // Consume before any verdict, accounting, packet write or forwarding.
    let ready = unsafe { core::ptr::read_volatile(&raw const (*slot).ready) };
    unsafe { core::ptr::write_volatile(&raw mut (*slot).ready, 0) };
    let v = unsafe { &*slot };
    let before = v.epoch;
    if ready != 1
        || before != epoch::snapshot()
        || !epoch::unchanged(before)
        || !configuration_ready()
        || !ha_permits(ingress::ifindex())
        || v.ifindex != ingress::ifindex()
        || v.frame_len != (ctx.data_end() - ctx.data()) as u64
        || !(Ipv4Hdr::LEN as u16..=60).contains(&v.ihl_bytes)
        || v.ihl_bytes & 3 != 0
        || v.counter >= Counter::COUNT
        || ctx.data() + EthHdr::LEN + v.ihl_bytes as usize > ctx.data_end()
    {
        return xdp_action::XDP_DROP;
    }
    let action = match try_velstra_v4_verdict(&ctx, v) {
        Ok(action) => action,
        Err(()) => {
            bump(Counter::Malformed);
            if fail_closed() {
                xdp_action::XDP_DROP
            } else {
                xdp_action::XDP_PASS
            }
        }
    };
    if epoch::unchanged(before) {
        link_layer::finish_xdp(&ctx, action)
    } else {
        xdp_action::XDP_DROP
    }
}

/// Everything after the IPv4 ingress verdict; see [`velstra_v4_verdict`].
#[inline(always)]
fn try_velstra_v4_verdict(ctx: &XdpContext, v: &V4Verdict) -> Result<u32, ()> {
    let action = Action::from_u32(v.action);
    // The counter stays an index (validated by the caller): see `bump_index`.
    let fw_counter = v.counter;
    let want_log = v.want_log != 0;
    let rule_log = v.rule_log != 0;
    let established = v.established != 0;
    let local_dhcp = v.local_dhcp != 0;
    let has_port_forward = v.has_port_forward != 0;
    let ifindex = v.ifindex;
    let policy_id = v.policy_id;
    let vni = v.vni;
    let src_addr = v.src_addr;
    let dst_addr = v.dst_addr;
    let checksum = v.checksum;
    let src_port = v.src_port;
    let dst_port = v.dst_port;
    let ihl_bytes = v.ihl_bytes as usize;
    let proto = v.proto;
    let ttl = v.ttl;
    let icmp_type = v.icmp_type;

    // Phase 1: a firewall drop is final.
    if action == Action::Drop {
        bump_index(fw_counter);
        if want_log {
            log_v4_drop(ctx, src_addr, proto, dst_port, fw_counter);
        }
        return Ok(xdp_action::XDP_DROP);
    }

    // Phase 3: an active reject answers the sender — a TCP RST (or a drop for
    // non-TCP) bounced back out the ingress interface — instead of black-holing.
    if action == Action::Reject {
        if want_log {
            log_v4_reject(ctx, src_addr, proto, dst_port);
        }
        // A segment too short to answer still matched a reject rule: refuse it
        // anyway. Letting the parse failure reach the fail-open default turned a
        // reject rule into a pass for a truncated TCP header (DP-33).
        return match reject_packet(
            ctx, ihl_bytes, src_addr, dst_addr, src_port, dst_port, proto,
        ) {
            Ok(action) => Ok(action),
            Err(()) => {
                bump(Counter::Malformed);
                Ok(xdp_action::XDP_DROP)
            }
        };
    }

    if local_dhcp {
        bump_index(fw_counter);
        // No NAT/overlay forwarding or conntrack entry for the broadcast tuple.
        // The persistent HA TC guard still fences the local stack when needed.
        return Ok(xdp_action::XDP_PASS);
    }

    // Per-rule logging of allowed traffic: a rule with `log = true` records each
    // new (non-established) flow it admits. Gated on the rule's own bit so a
    // policy that logs globally still only logs drops/rejects, not every pass.
    // Nothing past this point logs: the forwarding, NAT and encapsulation fast
    // paths run once per packet of an admitted flow, and a line per packet on a
    // busy WAN flooded the journal until the box stalled.
    if rule_log && action == Action::Pass && !established {
        log_v4_allow(ctx, src_addr, proto, dst_port, fw_counter);
    }

    // B4b: learn this tenant's source MAC → IPv4 on the firewall-allowed path so
    // the agent can advertise it to the local routing daemon (EVPN type-2). Only
    // on a tenant segment (`vni != 0`); the overlay/underlay port (`vni == 0`) is
    // never learned, and decapped tunnel traffic already returned via `try_decap`
    // above, so it can't reach here either. IPv4 only — `src_addr` is the parsed
    // v4 source (v6 learning is out of scope for now). Verifier-simple: one
    // constant-offset read at `O_ETH_SRC` (== 6, freshly bounds-checked by
    // `ptr_at`) followed by a single LRU map insert — no loops, no data-dependent
    // offsets. Refresh-on-every-frame is fine: the LRU keeps active MACs and ages
    // out silent ones.
    if vni != 0
        && let Ok(src_mac) = unsafe { ptr_at::<[u8; 6]>(ctx, O_ETH_SRC) }
    {
        let key = LocalMacKey::new(vni, unsafe { *src_mac });
        // Anti-spoof: the first port to claim a `(vni, MAC)` owns it. Without this
        // any tenant could source-spoof a neighbour's MAC and the agent would
        // advertise the neighbour's address as reachable via the attacker —
        // poisoning EVPN across the fabric. Refuse the *binding* only; the frame
        // still forwards, so this cannot black-hole traffic. A refused frame never
        // refreshes the LRU, so a workload that genuinely moved ports is re-learned
        // once the stale owner ages out.
        match unsafe { LOCAL_MACS.get(&key) } {
            Some(bound) if bound.ifindex != ifindex => bump(Counter::MacLearnSpoof),
            _ => {
                let _ = LOCAL_MACS.insert(&key, &LocalMac::new(src_addr, ifindex), 0);
            }
        }
    }

    // Hand the forwarding transforms (encap / DNAT / LB / route) to a tail-called
    // program so they run with a fresh 512-byte stack — the main program is at the
    // BPF stack ceiling, leaving no room to grow the datapath (e.g. SRv6). Carry
    // the post-firewall state through a per-CPU scratch slot; a tail call cannot
    // pass the stack. Behaviour is identical to running the phases inline.
    let scratch = ForwardScratch {
        src_addr,
        dst_addr,
        checksum,
        src_port,
        dst_port,
        ihl_bytes: ihl_bytes as u16,
        policy_id,
        vni,
        fw_counter,
        icmp_type,
        proto,
        ttl,
        has_port_forward: has_port_forward as u8,
    };
    if let Some(dst) = SCRATCH.get_ptr_mut(0) {
        // SAFETY: `get_ptr_mut` returned a valid pointer into this CPU's slot;
        // per-CPU maps are not shared, so nothing else races this write.
        unsafe { *dst = scratch };
    }
    // `tail_call` does not return on success — control jumps into `velstra_forward`
    // and never comes back (this aya build types it as returning `()`, not a
    // `Result`). It falls through to the lines below only if the slot is
    // unpopulated: a load-time misconfiguration, since userspace always sets it.
    // A missing transform would bypass configured NAT/routing; fail closed.
    if proto == ip_proto::ICMP {
        let _ = unsafe { VELSTRA_PROGS.tail_call(ctx, 5) };
        return Ok(xdp_action::XDP_DROP);
    }
    unsafe {
        VELSTRA_PROGS.tail_call(ctx, PROG_FORWARD);
    }
    bump(Counter::Malformed);
    Ok(xdp_action::XDP_DROP)
}

/// Tail-call target for the IPv4 forwarding transforms — Phase 4 overlay encap,
/// Phase 3a port-forward DNAT, Phase 3 load-balancer DNAT/SNAT, and Phase 2
/// routing. Split out of [`try_velstra`] so it runs with a fresh 512-byte BPF
/// stack: the main program (parse + decap-auth + firewall + MAC-learn) already
/// sits at the stack ceiling, leaving no headroom to grow the datapath. Behaviour
/// is byte-for-byte identical to running these phases inline; only the stack
/// frame is fresh. All inputs arrive via the per-CPU [`SCRATCH`] slot the main
/// program filled immediately before tail-calling.
#[xdp]
pub fn velstra_forward(ctx: XdpContext) -> u32 {
    if !ha_permits(ingress::ifindex()) {
        return xdp_action::XDP_DROP;
    }
    let before = epoch::snapshot();
    if before & 1 != 0 {
        return xdp_action::XDP_DROP;
    }
    let action = match try_velstra_forward(&ctx) {
        Ok(action) => action,
        // Preserve the pre-split fail-open behaviour exactly. When these phases
        // ran inline in `try_velstra`, a helper `?` bounds failure propagated to
        // the `velstra` entry wrapper, which counts it and PASSes (a firewall must
        // never black-hole traffic over its own parse error). Keep that verdict
        // here rather than aborting.
        Err(()) => {
            bump(Counter::Malformed);
            if fail_closed() {
                xdp_action::XDP_DROP
            } else {
                xdp_action::XDP_PASS
            }
        }
    };
    if epoch::unchanged(before) {
        link_layer::finish_xdp(&ctx, action)
    } else {
        xdp_action::XDP_DROP
    }
}

/// [`encap_phase`]: no overlay wanted this frame; continue locally.
const ENCAP_MISS: u32 = u32::MAX;
/// [`encap_phase`]: a bounds check failed (the caller's `Err(())`).
const ENCAP_MALFORMED: u32 = u32::MAX - 1;
/// [`encap_phase`]: the MTU guard refused the frame; the low 16 bits carry the
/// tenant MTU to announce ([`encap_too_big`]). The caller answers it with
/// `pmtu::frag_needed`, so that subprogram's frame stacks on
/// `velstra_forward`'s alone and not on `encap_phase`'s as well: all three
/// together were 576 bytes, past the verifier's 512.
const ENCAP_TOO_BIG: u32 = 0x4000_0000;
/// The upper half of an [`encap_phase`] result that marks [`ENCAP_TOO_BIG`];
/// no XDP action and neither other sentinel has these bits.
const ENCAP_TOO_BIG_MASK: u32 = 0xffff_0000;

/// The [`encap_phase`] result for a frame the MTU guard refused, announcing
/// `mtu` to a sender that may be told.
#[inline(always)]
const fn encap_too_big(mtu: u16) -> u32 {
    ENCAP_TOO_BIG | mtu as u32
}

/// Phase 4, overlay encapsulation, as its own BPF function: the SRv6 path
/// (B9) when the host runs that wire format — a tenant frame whose inner
/// destination MAC resolves to a remote End.DT2U service SID is wrapped in
/// outer Ethernet + IPv6 — and otherwise VXLAN/Geneve when this tenant's inner
/// destination lives on another host. Either redirects onto the underlay; a
/// miss means "local" and returns [`ENCAP_MISS`], a frame too big for the
/// underlay [`ENCAP_TOO_BIG`].
///
/// Out of line for the verifier's combined-stack limit: inlined, the outer
/// headers it builds sat in `velstra_forward`'s frame, and that frame plus
/// the deepest NAT call chain reached 544 bytes, which Linux 6.6 refuses.
/// A subprogram cannot return a `Result`, hence the two sentinels.
#[inline(never)]
fn encap_phase(ctx: &XdpContext, s: &ForwardScratch, ttl: u8, ip_checksum: u16) -> u32 {
    let srv6 = try_srv6_encap(
        ctx,
        &srv6_config(),
        s.vni,
        s.src_addr,
        s.dst_addr,
        s.src_port,
        s.dst_port,
        s.proto,
        ttl,
        ip_checksum,
    );
    match srv6 {
        Ok(Some(action)) => return action,
        Ok(None) => {}
        Err(()) => return ENCAP_MALFORMED,
    }
    match try_encap(
        ctx,
        &overlay_config(),
        s.vni,
        s.src_addr,
        s.dst_addr,
        s.src_port,
        s.dst_port,
        s.proto,
        ttl,
        ip_checksum,
    ) {
        Ok(Some(action)) => action,
        Ok(None) => ENCAP_MISS,
        Err(()) => ENCAP_MALFORMED,
    }
}

#[inline(always)]
fn try_velstra_forward(ctx: &XdpContext) -> Result<u32, ()> {
    let s = match SCRATCH.get_ptr(0) {
        // SAFETY: a valid pointer into this CPU's private scratch slot, just
        // written by `try_velstra` before the tail call. Helpers below do not
        // overwrite SCRATCH and the BPF invocation cannot migrate CPUs. Borrow
        // it rather than copying it into an already large forwarding frame:
        // Linux 6.6 rejected that frame plus its callees at 544 stack bytes.
        Some(p) => unsafe { &*p },
        // Only reachable if the per-CPU scratch map is absent (it never is).
        None => return Ok(xdp_action::XDP_PASS),
    };
    let ihl_bytes = s.ihl_bytes as usize;

    // C15: SYN proxy. Runs before every transform below, because the client's
    // handshake is answered here without the server ever hearing about it, and
    // because the ACK that admits a connection leaves as a SYN which the
    // port-forward and routing phases below then treat as any other new flow.
    //
    // The SCRATCH copy of the IP header predates the proxy. When it rewrites the
    // admitting ACK into a SYN, the header's TTL and checksum are new, and every
    // stage below that patches the header incrementally must start from the
    // packet as it now is: a stale base made the port-forward's DNAT emit a SYN
    // with a wrong header checksum, which the kernel then dropped (DP-31).
    let mut ttl = s.ttl;
    let mut ip_checksum = s.checksum;
    if !link_layer::raw_ip(ingress::ifindex()) {
        match try_synproxy(
            ctx,
            ihl_bytes,
            s.policy_id,
            s.src_addr,
            s.dst_addr,
            s.src_port,
            s.dst_port,
            s.proto,
            s.has_port_forward != 0,
        )? {
            SynProxyStep::Answered => return Ok(xdp_action::XDP_TX),
            SynProxyStep::Dropped => return Ok(xdp_action::XDP_DROP),
            SynProxyStep::Opened => {
                ttl = unsafe { *ptr_at::<u8>(ctx, O_IP_TTL)? };
                ip_checksum = u16::from_be_bytes(unsafe { *ptr_at::<[u8; 2]>(ctx, O_IP_CSUM)? });
            }
            SynProxyStep::Continue => {}
        }
    }

    if s.vni != 0 {
        let mac = unsafe { *ptr_at::<[u8; 6]>(ctx, O_ETH_DST)? };
        let target = unsafe { LOCAL_PORTS.get(&LocalMacKey::new(s.vni, mac)) }
            .copied()
            .unwrap_or(0);
        if target != 0 && target != ingress::ifindex() {
            let _ = unsafe { VELSTRA_PROGS.tail_call(ctx, 3) };
            return Ok(xdp_action::XDP_DROP);
        }
    }

    // Phase 4: overlay encapsulation (SRv6, then VXLAN/Geneve), out of line —
    // see `encap_phase`.
    match encap_phase(ctx, s, ttl, ip_checksum) {
        ENCAP_MISS if tenant::is_own_tunnel(s.proto, s.dst_port) => {
            bump(Counter::OverlayDropUntrusted);
            return Ok(xdp_action::XDP_DROP);
        }
        ENCAP_MISS => {}
        ENCAP_MALFORMED => return Err(()),
        refused if refused & ENCAP_TOO_BIG_MASK == ENCAP_TOO_BIG => {
            return Ok(pmtu::frag_needed(ctx, refused as u16));
        }
        action => return Ok(action),
    }

    // Phase 3a: DNAT port-forward. A new inbound flow to a forwarded port is
    // rewritten to its internal host here; established flows and the reply path
    // are handled by the conntrack path in try_load_balance below (shared
    // CONNTRACK map), so this only fires once per connection. The main program
    // only stashed a bool (that a forward exists); the target itself is re-looked
    // up here with a fresh stack — see [`ForwardScratch`] for why it isn't carried.
    if s.has_port_forward != 0
        && let Some(target) = lookup_port_forward(s.policy_id, s.proto, s.dst_port)
    {
        if let Some(action) = try_port_forward(
            ctx,
            ihl_bytes,
            s.src_addr,
            s.dst_addr,
            s.src_port,
            s.dst_port,
            s.proto,
            ip_checksum,
            target,
        )? {
            return Ok(action);
        }
    }

    // Phase 3: load balancer / DNAT. A matching service rewrites the packet to a
    // backend and we PASS it for the kernel to route there.
    if let Some(action) = try_load_balance(
        ctx,
        ihl_bytes,
        s.policy_id,
        s.src_addr,
        s.dst_addr,
        s.src_port,
        s.dst_port,
        s.proto,
        ip_checksum,
    )? {
        return Ok(action);
    }

    // Raw-IP links have no L2 next-hop header. Let the kernel FIB route the
    // classified and NAT-translated packet, including its TC egress policy.
    if link_layer::raw_ip(ingress::ifindex()) {
        bump(Counter::from_u32(s.fw_counter).unwrap_or(Counter::PassedRule));
        return Ok(xdp_action::XDP_PASS);
    }

    // Phase 2: routing. A matching route takes over; otherwise fall through.
    let route = ROUTES
        .get(Key::new(
            ScopedAddr::FULL_PREFIX,
            ScopedAddr::new(s.policy_id, lpm_key_addr(s.dst_addr)),
        ))
        .copied();
    match plan_forward(ttl, ip_checksum, s.proto, route) {
        ForwardOutcome::Pass => {}
        ForwardOutcome::TtlExceeded => {
            bump(Counter::ForwardTtlExceeded);
            return Ok(xdp_action::XDP_DROP);
        }
        ForwardOutcome::Redirect(rewrite) => return forward(ctx, rewrite),
    }

    // Nothing took over: honour the firewall's pass decision. Reconstruct the
    // exact counter `try_velstra` resolved from its firewall verdict; the sentinel
    // fallback is unreachable (the stored value is always a real `Counter`).
    bump(Counter::from_u32(s.fw_counter).unwrap_or(Counter::PassedRule));
    Ok(xdp_action::XDP_PASS)
}

/// How many IPv6 extension headers the firewall walks before giving up. RFC 8200
/// §4.1 expects each header to occur once (Destination Options at most twice), so a
/// legitimate packet needs a handful — and the cap is what makes this a *bounded*
/// loop the eBPF verifier will accept.
const MAX_IPV6_EXT_HDRS: usize = 8;

/// Where an IPv6 extension-header walk ended up.
struct Ipv6Upper {
    /// The upper-layer protocol the chain resolves to — or, if the walk could not
    /// finish, the extension header it stopped on.
    proto: u8,
    /// Offset of that header within the frame.
    off: usize,
    /// Whether an L4 header really sits at `off`. False behind a non-first fragment,
    /// where those bytes are payload rather than ports.
    l4_present: bool,
}

/// Walk the extension-header chain from the fixed header's `first` next-header to
/// the upper-layer protocol.
///
/// This is what keeps extension headers from being a firewall bypass. Classifying a
/// packet by the *fixed* header's next-header means a Hop-by-Hop or
/// Destination-Options header placed in front of TCP reads as an unknown protocol
/// with no ports — so no port rule and no ICMPv6 rule matches, and under a
/// `default-action accept` policy the packet is passed on that basis alone.
///
/// A chain this cannot resolve — deeper than [`MAX_IPV6_EXT_HDRS`], or truncated —
/// returns the extension header the walk stopped on. That matches no rule, so the
/// packet falls to the policy's **default action** rather than being classified as
/// something harmless: a drop under `default-action drop`, and under
/// `default-action accept` a pass, which is that posture's own choice.
#[inline(always)]
fn walk_ipv6_ext(ctx: &XdpContext, first: u8) -> Ipv6Upper {
    walk_ipv6_ext_raw(ctx.data(), ctx.data_end(), first)
}

#[inline(always)]
fn walk_ipv6_ext_raw(data: usize, end: usize, first: u8) -> Ipv6Upper {
    let mut proto = first;
    let mut off = EthHdr::LEN + Ipv6Hdr::LEN;
    let mut l4_present = true;
    for _ in 0..MAX_IPV6_EXT_HDRS {
        if !is_ipv6_ext(proto) {
            break;
        }
        // Every walkable header starts with its next-header and length bytes; for the
        // Fragment header the two after those hold the fragment offset.
        let head = conntrack::read_head4(data, end, off);
        if head == u64::MAX {
            break;
        }
        let h = (head as u32).to_le_bytes();
        // The offset is the top 13 bits of that field; a non-zero one means this is
        // not the first fragment, so it carries no L4 header. Keep resolving the
        // protocol — a proto rule still applies — but never read ports out of
        // payload. This is the IPv6 twin of the IPv4 path's `frag_offset()` guard.
        if proto == ip_proto::FRAGMENT && u16::from_be_bytes([h[2], h[3]]) & 0xFFF8 != 0 {
            l4_present = false;
        }
        off += ipv6_ext_len(proto, h[1]);
        proto = h[0];
    }
    Ipv6Upper {
        proto,
        off,
        l4_present,
    }
}

/// IPv6 firewall path: a dual-stack mirror of the IPv4 firewall in
/// [`try_velstra`], covering the **blocklist, ICMPv6 filter, port rules and
/// default policy** — scoped by the same per-interface `policy_id`.
///
/// IPv6 connection state shares the timed TCP/UDP/echo state machine with IPv4.
/// Allowed packets pass to the kernel for IPv6 FIB forwarding. The extension-header chain **is** walked
/// ([`walk_ipv6_ext`]), so rules see the real upper-layer protocol rather than
/// whatever header happens to come first.
#[inline(always)]
fn try_velstra_v6(ctx: &XdpContext) -> Result<u32, ()> {
    // The fixed 40-byte IPv6 header, copied out in one bounds-checked read — into
    // this CPU's slot rather than onto the frame (see `V6_HDR_SCRATCH`). We read
    // raw bytes rather than `Ipv6Hdr` to sidestep its `in6_addr` unions.
    //
    // A copy at all, rather than a borrow of the packet, because the readers below
    // outlive the packet pointer: `try_srv6_decap` calls `bpf_xdp_adjust_head`.
    let src: *const [u8; Ipv6Hdr::LEN] = unsafe { ptr_at(ctx, EthHdr::LEN)? };
    let Some(slot) = V6_HDR_SCRATCH.get_ptr_mut(0) else {
        return Ok(xdp_action::XDP_PASS);
    };
    // SAFETY: `src` is a bounds-checked pointer to 40 live packet bytes and
    // `slot` is this CPU's own map slot; per-CPU maps are not shared.
    unsafe { *slot = *src };
    let hdr = unsafe { &*slot };

    // B9: SRv6 decapsulation (End.DT2U unicast or End.DT2M flood — both carry an
    // inner Ethernet frame and strip identically here; the difference between
    // them is entirely at the head end). If this packet's IPv6 destination is a
    // service SID we instantiated, strip the outer Ethernet+IPv6 and hand the
    // inner Ethernet frame to the kernel bridge (deliver by inner MAC). Runs
    // before the firewall — the SID match is the authorization (we only ever
    // instantiate our own SIDs). A miss falls through to the IPv6 firewall below.
    let decap = try_srv6_decap(ctx, hdr);
    if decap == SRV6_MALFORMED {
        return Err(());
    }
    if decap != SRV6_NO_DECAP {
        return Ok(decap);
    }

    // payload length @4..6 (big-endian), next-header @6, addresses @8 and @24.
    let payload_len = u16::from_be_bytes([hdr[4], hdr[5]]);
    let next_hdr = hdr[6];

    // B3: on a tenant port, a Neighbor Solicitation for a known address is
    // answered locally (ND suppression). A miss / non-NS falls through to the
    // firewall below, so ICMPv6 is still filtered and policed as before.
    if next_hdr == ip_proto::ICMPV6 {
        if let Some(action) = try_nd(ctx)? {
            return Ok(action);
        }
    }
    let src_addr: [u8; 16] = [
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15], hdr[16], hdr[17],
        hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
    ];

    // --- Upper layer: walk the extension-header chain, then read L4 ports ----
    // `proto` from here on is the RESOLVED upper-layer protocol, not the fixed
    // header's next-header — that distinction is the whole point of the walk.
    let upper = walk_ipv6_ext(ctx, next_hdr);
    let proto = upper.proto;
    // A node on the way may take a routing header off, and then the next one sees
    // the frame at once. What is behind a chain without an end cannot be told: it is
    // for nobody (address 0), so it leaves no tenant's port.
    let unfollowed = is_ipv6_ext(proto);
    if unfollowed || proto == velstra_common::srv6::IPPROTO_ETHERNET {
        let to = if unfollowed {
            0
        } else {
            let to = unsafe { *ptr_at::<[u8; 6]>(ctx, O_ETH_DST)? };
            u64::from_le_bytes([to[0], to[1], to[2], to[3], to[4], to[5], 0, 0])
        };
        if tenant::srv6_leaves(ingress::ifindex(), to) {
            bump(Counter::Srv6DropUntrusted);
            return Ok(xdp_action::XDP_DROP);
        }
    }
    // What the rules cannot be asked about does not leave a guest whose policy
    // can refuse something: a chain not followed to its end, or one that ends
    // before the ports.
    let mut judged = !is_ipv6_ext(proto);
    let (mut src_port, mut dst_port) = (0u16, 0u16);
    // ICMPv6's type byte sits where TCP's source port would: same read, same
    // reason, and `l4_present` is what says the chain ended in a real header
    // rather than in a fragment.
    let mut icmp_type = 0u8;
    // Neighbour Discovery / MLD: admitted ahead of every policy stage below
    // the source check (DP-10). Decided here, while the type and code are in
    // hand; acted on once source validation has run.
    let mut link_control = false;
    if upper.l4_present && (proto == ip_proto::TCP || proto == ip_proto::UDP) {
        if let Ok(ports) = unsafe { ptr_at::<[u8; 4]>(ctx, upper.off) } {
            let ports = unsafe { *ports };
            src_port = u16::from_be_bytes([ports[0], ports[1]]);
            dst_port = u16::from_be_bytes([ports[2], ports[3]]);
        } else {
            judged = false;
        }
    } else if upper.l4_present && proto == ip_proto::ICMPV6 {
        // Four bytes, not one — and on this path it is not a preference: the
        // offset is walked, so its `var_off` is wide, and a one-byte read there
        // is exactly what the verifier refused.
        if let Ok(head) = unsafe { ptr_at::<[u8; 4]>(ctx, upper.off) } {
            let head = unsafe { *head };
            // Biased to match how a rule's type constraint is stored: key 0 is
            // reserved for "any type", so echo-reply (type 0) needs a slot of
            // its own. See `icmp_type_key`.
            icmp_type = icmp_type_probe(head[0]);
            link_control = icmpv6_link_control(head[0], head[1], hdr[7], &src_addr);
        }
    }

    // IPv6 addresses do not fit `PacketMeta`'s IPv4 fields, but `decide` only
    // reads `proto`/`dst_port` plus the `blocklisted`/`rule` inputs computed
    // below, so zero placeholders are harmless. The blocklist verdict comes from
    // the real IPv6 source, and source validation reads the real header.
    let meta = PacketMeta::new([0; 4], [0; 4], proto, src_port, dst_port, payload_len);

    let ifindex = ingress::ifindex();
    let port = port_flags(ifindex);
    if !judged && (port & PORT_POLICED != 0 || guest_bound(port)) {
        bump(Counter::DroppedDefault);
        return Ok(xdp_action::XDP_DROP);
    }
    if steers_ipv6(proto, dst_port) && guest_may_not_steer(ifindex) {
        bump(Counter::DroppedNotYours);
        return Ok(xdp_action::XDP_DROP);
    }
    // --- Per-policy firewall lookups (same policy space as IPv4) -------------
    let policy_id = unsafe { IFACE_POLICY.get(&ifindex) }.copied().unwrap_or(0);
    let cfg = unsafe { CONFIG.get(&policy_id) }
        .copied()
        .unwrap_or(GlobalConfig::DEFAULT);
    // Source validation, ahead of every other verdict (see the IPv4 path).
    let rpf = source_validation(&cfg, ifindex);
    if rpf != SourceValidation::Disabled
        && source_is_spoofed_v6(ctx, hdr, &meta, ifindex, rpf == SourceValidation::Strict)
    {
        bump(Counter::DroppedSpoofed);
        if cfg.has_flag(ConfigFlags::LOG) {
            info!(ctx, "DROP6 spoofed source proto={}", proto);
        }
        return Ok(xdp_action::XDP_DROP);
    }

    // DP-10: IPv6's ARP. Ahead of the portal (an unadmitted guest still has to
    // resolve the gateway that serves the portal), the blocklist, the rules,
    // `block-icmp` and state, and without creating any — see
    // `icmpv6_link_control` for the exact shapes and why they are safe.
    if link_control {
        if !nd_claim_ok(ctx, ifindex, upper.off, icmp_type) {
            bump(Counter::DroppedNotYours);
            return Ok(xdp_action::XDP_DROP);
        }
        bump(Counter::PassedRule);
        return Ok(xdp_action::XDP_PASS);
    }
    // Nothing but neighbour discovery has a use for a packet without a source,
    // and a bound port must not send one from an address it was not given.
    if src_addr == [0; 16] && guest_bound_v6(port_flags(ifindex)) {
        bump(Counter::DroppedNotYours);
        return Ok(xdp_action::XDP_DROP);
    }

    // C20: the same gate and the same session as the IPv4 path. Without this a
    // dual-stacked guest zone would hand every unadmitted device a working IPv6
    // path around the portal, which is not a gap in the feature — it is the
    // feature not existing.
    if cfg.has_flag(ConfigFlags::PORTAL) && !portal_admits_v6(ctx, policy_id, hdr, &meta) {
        bump(Counter::DroppedPortal);
        if cfg.has_flag(ConfigFlags::LOG) {
            info!(ctx, "DROP6 portal proto={} dport={}", proto, dst_port);
        }
        return Ok(xdp_action::XDP_DROP);
    }

    let blocklisted = BLOCKLIST6
        .get(Key::new(
            ScopedAddr6::FULL_PREFIX,
            ScopedAddr6::new(policy_id, src_addr),
        ))
        .is_some();
    // Both address dimensions, in the v6 tries only (DP-11). A rule that names
    // no address is programmed into these tries as `::/0` as well as into the
    // v4 tries as `0.0.0.0/0`, so it applies to both families as it reads.
    // Asking the v4 tries with an address of `0` instead made every v4 prefix
    // containing 0.0.0.0 — the `0.0.0.0/8` bogon, a `0.0.0.0/1` accept — apply
    // to all IPv6 as well, and it out-ranked the IPv6 rules by prefix length.
    let rule = rule_winner_v6(
        policy_id,
        proto,
        icmp_type,
        dst_port,
        ifindex,
        hdr,
        PORT_RULE_OUT_ONLY | PORT_RULE_V4_ONLY,
    );
    // DP-19: a MAC verdict names the device, which outranks a port rule — the
    // same order the IPv4 path keeps, so a device blocked by MAC is not let
    // back in over SLAAC.
    let mac_rule = match unsafe { ptr_at::<[u8; 6]>(ctx, 6) } {
        Ok(mac) => {
            let key = ScopedMac::new(policy_id, unsafe { *mac });
            unsafe { MAC_RULES.get(&key) }.copied().unwrap_or(0)
        }
        Err(_) => 0,
    };
    let rule = if port_rule_present(mac_rule) {
        mac_rule
    } else {
        rule
    };
    let rule_action = if port_rule_present(rule) {
        Some(port_rule_action(rule))
    } else {
        None
    };

    let verdict = decide(&meta, &cfg, blocklisted, rule_action);

    let stateful = cfg.has_flag(ConfigFlags::STATEFUL)
        && upper.l4_present
        && matches!(proto, ip_proto::TCP | ip_proto::UDP | ip_proto::ICMPV6);
    let Some(key_slot) = CT_INGRESS6_KEY.get_ptr_mut(0) else {
        return Ok(xdp_action::XDP_DROP);
    };
    let fwkey = unsafe { &mut *key_slot };
    fwkey.policy = policy_id;
    fwkey.src = [
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15], hdr[16], hdr[17],
        hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
    ];
    fwkey.dst = [
        hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31], hdr[32], hdr[33],
        hdr[34], hdr[35], hdr[36], hdr[37], hdr[38], hdr[39],
    ];
    fwkey.src_port = src_port;
    fwkey.dst_port = dst_port;
    fwkey.proto = proto;
    fwkey.family = 6;
    fwkey._pad = [0; 2];
    let Some(decision) = V6_DECISION.get_ptr_mut(0) else {
        return Ok(xdp_action::XDP_DROP);
    };
    unsafe {
        (*decision).rule = rule;
        (*decision).action = verdict.action.as_u32();
        (*decision).counter = verdict.counter.index();
        (*decision).ifindex = ifindex;
        (*decision).off = upper.off as u32;
        let icmp_blocked = cfg.has_flag(ConfigFlags::DROP_ICMP) && proto == ip_proto::ICMPV6;
        (*decision).flags = stateful as u32
            | ((blocklisted as u32) << 1)
            | (((cfg.has_flag(ConfigFlags::LOG) || port_rule_logs(rule)) as u32) << 2)
            | ((icmp_blocked as u32) << 3)
            | ((cfg.has_flag(ConfigFlags::BLOCKLIST_INGRESS_ONLY) as u32) << 4);
    }
    let _ = unsafe { VELSTRA_PROGS.tail_call(ctx, 4) };
    Ok(xdp_action::XDP_DROP)
}

/// Keep rule-trie branching independent of timed-state and telemetry branching
/// so the verifier does not have to explore their Cartesian product.
#[xdp]
pub fn velstra_v6_state(ctx: XdpContext) -> u32 {
    if !ha_permits(ingress::ifindex()) {
        return xdp_action::XDP_DROP;
    }
    let before = epoch::snapshot();
    if !epoch::unchanged(before) {
        return xdp_action::XDP_DROP;
    }
    let action = try_velstra_v6_state(&ctx).unwrap_or(xdp_action::XDP_DROP);
    if epoch::unchanged(before) {
        link_layer::finish_xdp(&ctx, action)
    } else {
        xdp_action::XDP_DROP
    }
}

#[inline(always)]
fn try_velstra_v6_state(ctx: &XdpContext) -> Result<u32, ()> {
    let slot = CT_INGRESS6_KEY.get_ptr_mut(0).ok_or(())?;
    let fwkey = unsafe { &mut *slot };
    let decision = V6_DECISION.get(0).ok_or(())?;
    let rule = decision.rule;
    let off = decision.off as usize;
    let ifindex = decision.ifindex;
    let stateful = decision.flags & 1 != 0;
    let listed = decision.flags & 2 != 0;
    let want_log = decision.flags & 4 != 0;
    let icmp_blocked = decision.flags & 8 != 0;
    let blocklist_ingress_only = decision.flags & 16 != 0;
    let base_action = Action::from_u32(decision.action);
    let base_counter = Counter::from_u32(decision.counter).unwrap_or(Counter::DroppedDefault);
    let proto = fwkey.proto;
    let dst_port = fwkey.dst_port;
    ct_key6(fwkey, ctx.data(), ctx.data_end(), off);
    // The connection is tracked under the INTERNAL address on both hooks: the
    // egress hook records a flow before NPTv6 rewrites its source, so a reply
    // must be looked up (and recorded) by the address it is about to be
    // translated back to — not the external one it arrived with, which no flow
    // carries and which left every TCP reply "new" and the next segment out
    // invalid.
    if stateful {
        npt66_ct_internal_dst(fwkey, ifindex);
    }
    let control = ct_control(ctx.data(), ctx.data_end(), off, proto);
    let ct = if stateful {
        ct_classify(fwkey, control)
    } else {
        0
    };
    // DP-21: an ICMPv6 error about a tracked connection — Packet Too Big above
    // all — is RELATED. `dst_port` holds the ICMPv6 type here (`ct_key6`), so
    // only the four error types pay for the check.
    let related = stateful
        && proto == ip_proto::ICMPV6
        && (1..=4).contains(&fwkey.dst_port)
        && icmp_related::related_v6_xdp(ctx, fwkey.policy, off as u32, ifindex, false);
    // DP-15: an ingress-only blocklist lets a listed source answer (see IPv4).
    // The policy verdict from the rule stage already says "blocklisted"; the
    // state facts below are what decide, and an answer passes as established.
    let answer =
        listed && blocklist_ingress_only && (related || ct == 1 && ct_is_answer(fwkey, control));
    let blocklisted = listed && !answer;
    // DP-20: the per-rule rate limit, for a new flow only — as on IPv4.
    let limit_slot = port_rule_limit(rule);
    let rate_limited = limit_slot != 0
        && ct != 1
        && !blocklisted
        && base_action == Action::Pass
        && !rate_limits_allow(limit_slot);
    let verdict = stateful_verdict(
        Verdict {
            action: base_action,
            counter: base_counter,
        },
        rule as u32,
        StateFacts {
            invalid: ct == 2,
            established: ct == 1,
            related,
            blocklisted,
            rate_limited,
            icmp_blocked,
            ..StateFacts::default()
        },
    );
    let (action, counter) = (verdict.action, verdict.counter);
    let (action, counter) = if action == Action::Pass
        && stateful
        && !related
        && ct_record(fwkey, control, ifindex).failed()
    {
        bump(Counter::DroppedRule);
        (Action::Drop, Counter::FirewallStateWriteFailed)
    } else {
        (action, counter)
    };
    observe(
        fwkey,
        ((ifindex as u64) << 32) | (ctx.data_end() - ctx.data()) as u64,
        rule,
        action.as_u32() as u64 | (((want_log) as u64) << 8) | ((counter as u64) << 16),
    );
    bump(counter);
    if action == Action::Reject && !link_layer::raw_ip(ifindex) {
        if proto == ip_proto::TCP {
            return Ok(reject_v6::tcp(ctx, off));
        }
        if proto == ip_proto::UDP {
            return Ok(reject_v6::udp(ctx, off));
        }
    }
    if action != Action::Pass {
        if want_log {
            info!(
                ctx,
                "DROP6 proto={} dport={} reason={}",
                proto,
                dst_port,
                counter.index(),
            );
        }
        return Ok(xdp_action::XDP_DROP);
    }
    // NPTv6 (RFC 6296) ingress: on a boundary interface, an inbound packet whose
    // destination matches the external prefix is rewritten back to the internal
    // prefix (checksum-neutral). A no-op when this interface has no rule or the
    // destination doesn't match.
    npt66_ingress_v6(ctx, ifindex)?;
    if related {
        npt66_related_quote_in(ctx, ifindex, off);
    }
    Ok(xdp_action::XDP_PASS)
}

/// IPv6 egress applies the same rule scope and bounded connection state as
/// ingress, including for traffic originated on the appliance itself.
#[inline(always)]
fn try_egress_v6_inner(ctx: &TcContext) -> Result<i32, ()> {
    let decision_slot = V6_EGRESS_DECISION.get_ptr_mut(0).ok_or(())?;
    // No earlier packet's decision can be consumed after a parse failure.
    unsafe { (*decision_slot).flags = 0 };
    let source = unsafe { ptr_at_tc::<[u8; 40]>(ctx, EthHdr::LEN)? };
    let slot = V6_EGRESS_HDR.get_ptr_mut(0).ok_or(())?;
    unsafe {
        *slot = *source;
    }
    let hdr = unsafe { &*slot };
    let ifindex = unsafe { (*ctx.skb.skb).ifindex };
    // A departing SYN advertises the link's MSS ceiling, as on IPv4. It may
    // rewrite the packet, so it runs before the rule stage takes its pointers.
    clamp_mss_egress_v6(ctx, hdr[6], ifindex);
    let policy_id = unsafe { IFACE_POLICY.get(&ifindex) }.copied().unwrap_or(0);
    let cfg = unsafe { CONFIG.get(&policy_id) }
        .copied()
        .unwrap_or(GlobalConfig::DEFAULT);
    let key = CT_EGRESS6_KEY.get_ptr_mut(0).ok_or(())?;
    let link_control = egress_rules_v6(
        ctx.data(),
        ctx.data_end(),
        hdr,
        ifindex,
        policy_id,
        &cfg,
        unsafe { &mut *key },
        unsafe { &mut *decision_slot },
    )?;
    let listed = guest_lists_source_v6(ifindex, policy_id, hdr) as u32;
    unsafe { (*decision_slot).flags |= listed * V6_EGRESS_LISTED };
    if link_control {
        return Ok(TC_ACT_OK as i32);
    }
    if !epoch::unchanged(epoch::egress_snapshot()) {
        return Ok(TC_ACT_SHOT as i32);
    }
    let _ = unsafe { EGRESS_PROGS.tail_call(ctx, 5) };
    Ok(TC_ACT_SHOT as i32)
}

/// The rules an IPv6 packet leaving `ifindex` has to satisfy, written to
/// `decision` and `key` for the state stage. `Ok(true)` means neighbour
/// discovery or MLD, which passes without a decision.
///
/// Shared by the TC egress hook and by the XDP delivery that skips it, so that
/// a port has one IPv6 policy whichever way a packet reaches it.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn egress_rules_v6(
    data: usize,
    end: usize,
    hdr: &[u8; 40],
    ifindex: u32,
    policy_id: PolicyId,
    cfg: &GlobalConfig,
    fwkey: &mut FirewallKey,
    decision: &mut V6EgressDecision,
) -> Result<bool, ()> {
    if hdr[0] >> 4 != 6 {
        return Err(());
    }
    let upper = walk_ipv6_ext_raw(data, end, hdr[6]);
    let proto = upper.proto;
    // No rule can be asked about a chain that was not followed to its end, so
    // no rule admits it into a guest with a policy.
    if is_ipv6_ext(proto) && port_flags(ifindex) & PORT_POLICED != 0 {
        return Err(());
    }
    let (mut src_port, mut dst_port) = (0u16, 0u16);
    let mut icmp_type = 0u8;
    if upper.l4_present && matches!(proto, ip_proto::TCP | ip_proto::UDP) {
        let ports = (data + upper.off) as *const [u8; 4];
        if ports as usize + 4 > end {
            return Err(());
        }
        // SAFETY: the four bytes were just proven to lie inside the frame.
        let ports = unsafe { *ports };
        src_port = u16::from_be_bytes([ports[0], ports[1]]);
        dst_port = u16::from_be_bytes([ports[2], ports[3]]);
    } else if upper.l4_present && proto == ip_proto::ICMPV6 {
        let head = conntrack::read_head4(data, end, upper.off);
        if head == u64::MAX {
            return Err(());
        }
        // DP-10: the box's own neighbour discovery and MLD leave whatever the
        // zone's egress rules say. The source is viewed in place in the header
        // copy rather than copied onto this frame.
        let src = unsafe { &*(hdr.as_ptr().add(8) as *const [u8; 16]) };
        if icmpv6_link_control(head as u8, (head >> 8) as u8, hdr[7], src) {
            return Ok(true);
        }
        icmp_type = icmp_type_probe(head as u8);
    }
    let destination: [u8; 16] = [
        hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31], hdr[32], hdr[33],
        hdr[34], hdr[35], hdr[36], hdr[37], hdr[38], hdr[39],
    ];
    // DP-15: an ingress-only blocklist names sources, never destinations.
    let blocklisted = blocklist_refuses_egress(
        cfg,
        BLOCKLIST6
            .get(Key::new(
                ScopedAddr6::FULL_PREFIX,
                ScopedAddr6::new(policy_id, destination),
            ))
            .is_some(),
    );
    // The v6 tries only; see the ingress path for why the v4 tries must not be
    // asked about an IPv6 packet (DP-11).
    let rule = rule_winner_v6(
        policy_id,
        proto,
        icmp_type,
        dst_port,
        ifindex,
        hdr,
        PORT_RULE_IN_ONLY | PORT_RULE_V4_ONLY,
    );
    let rule_action = if port_rule_present(rule) {
        Some(port_rule_action(rule))
    } else {
        None
    };
    let meta = PacketMeta::new(
        [0; 4],
        [0; 4],
        proto,
        src_port,
        dst_port,
        u16::from_be_bytes([hdr[4], hdr[5]]),
    );
    let verdict = decide_egress(&meta, cfg, blocklisted, rule_action);
    let stateful = cfg.has_flag(ConfigFlags::STATEFUL)
        && upper.l4_present
        && matches!(proto, ip_proto::TCP | ip_proto::UDP | ip_proto::ICMPV6);
    fwkey.policy = policy_id;
    fwkey.src = [
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15], hdr[16], hdr[17],
        hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
    ];
    fwkey.dst = [
        hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31], hdr[32], hdr[33],
        hdr[34], hdr[35], hdr[36], hdr[37], hdr[38], hdr[39],
    ];
    fwkey.src_port = src_port;
    fwkey.dst_port = dst_port;
    fwkey.proto = proto;
    fwkey.family = 6;
    fwkey._pad = [0; 2];
    decision.rule = rule;
    decision.ifindex = ifindex;
    decision.counter = verdict.counter as u32;
    decision.off = upper.off as u32;
    // Arithmetic instead of branches: every `if` here would double the paths
    // the verifier follows out of the rule lookups above.
    // The filter comes before the rule, so a refusing rule is asked for here.
    let refused = port_rule_present(rule) & (port_rule_action(rule) as u32 != Action::Pass as u32);
    let icmp_dropped = ((verdict.counter as u32 == Counter::DroppedIcmp as u32) & !refused) as u32;
    let keeps_errors = !cfg.has_flag(ConfigFlags::STATEFUL | ConfigFlags::EGRESS_DEFAULT_DROP);
    decision.flags = V6_EGRESS_READY
        | (icmp_dropped * V6_EGRESS_ICMP_DROP)
        | (icmp_dropped * keeps_errors as u32 * V6_EGRESS_ERRORS)
        | (stateful as u32 * V6_EGRESS_STATEFUL)
        | ((verdict.action as u32 == Action::Pass as u32) as u32 * V6_EGRESS_PASS)
        | ((verdict.counter as u32 == Counter::DroppedDefault as u32) as u32
            * V6_EGRESS_DEFAULT_DROP)
        | ((cfg.has_flag(ConfigFlags::LOG) | port_rule_logs(rule)) as u32 * V6_EGRESS_LOG);
    Ok(false)
}

#[inline(always)]
fn try_egress_v6_state(ctx: &TcContext) -> Result<i32, ()> {
    let slot = V6_EGRESS_DECISION.get_ptr_mut(0).ok_or(())?;
    let decision = unsafe { core::ptr::read(slot) };
    // A decision is single-use and tied to this physical egress interface.
    unsafe { (*slot).flags = 0 };
    let ifindex = unsafe { (*ctx.skb.skb).ifindex };
    if decision.flags & V6_EGRESS_READY == 0 || decision.ifindex != ifindex {
        return Err(());
    }
    let key_slot = CT_EGRESS6_KEY.get_ptr_mut(0).ok_or(())?;
    let fwkey = unsafe { &mut *key_slot };
    let policy = fwkey.policy;
    let allowed = egress_state_v6(&decision, fwkey, ctx.data(), ctx.data_end(), || {
        icmp_related::related_v6_tc(ctx, policy, decision.off, ifindex)
    });
    if !allowed {
        return Ok(TC_ACT_SHOT as i32);
    }
    npt66_egress_v6(ctx)
}

/// Whether the packet behind `decision` may leave, once connection state is
/// known, recording and accounting it. Shared like [`egress_rules_v6`];
/// `is_related` asks whether it is an ICMPv6 error about a tracked connection.
#[inline(always)]
fn egress_state_v6(
    decision: &V6EgressDecision,
    fwkey: &mut FirewallKey,
    data: usize,
    end: usize,
    is_related: impl FnOnce() -> bool,
) -> bool {
    let flags = decision.flags;
    // Read here rather than in the rule stage, where the reads multiplied with
    // every rule lookup's outcome and took the verifier past its limit.
    ct_key6(fwkey, data, end, decision.off as usize);
    let control = ct_control(data, end, decision.off as usize, fwkey.proto);
    let stateful = flags & V6_EGRESS_STATEFUL != 0;
    let ct = if stateful {
        ct_classify_egress(fwkey, control, decision.ifindex)
    } else {
        0
    };
    // A guest-bound ICMPv6 error about the guest's own connection overrides the
    // tap's default drop exactly as its established traffic does — the IPv6
    // twin of the IPv4 egress RELATED path (DP-21). Only asked where it could
    // change the answer.
    let default_dropped = flags & V6_EGRESS_PASS == 0 && flags & V6_EGRESS_DEFAULT_DROP != 0;
    let icmp_error = fwkey.proto == ip_proto::ICMPV6 && (1..=4).contains(&fwkey.dst_port);
    let related = (default_dropped || flags & V6_EGRESS_ICMP_DROP != 0)
        && stateful
        && ct != 1
        && icmp_error
        && is_related();
    let source_refused = flags & V6_EGRESS_LISTED != 0
        && !(flags & V6_EGRESS_LISTED_ANSWERS != 0 && ct == 1 && ct_is_answer(fwkey, control));
    let allowed = ct != 2
        && !source_refused
        && (flags & V6_EGRESS_PASS != 0
            || (flags & V6_EGRESS_DEFAULT_DROP != 0
                && (ct == 1 || stateful && ct_dhcp_answer(fwkey, decision.ifindex)))
            // Without connection state every error may be about the guest's own.
            || (icmp_error && flags & V6_EGRESS_ERRORS != 0)
            || related);
    let publication_failed =
        allowed && stateful && !icmp_error && ct_record(fwkey, control, 0).failed();
    let allowed = allowed && !publication_failed;
    let reason = if publication_failed {
        bump(Counter::FirewallStateWriteFailed);
        Counter::FirewallStateWriteFailed as u32
    } else if source_refused {
        Counter::DroppedBlocklist as u32
    } else {
        decision.counter
    };
    observe(
        fwkey,
        ((decision.ifindex as u64) << 32) | (end - data) as u64,
        decision.rule,
        (!allowed as u64)
            | (((flags & V6_EGRESS_LOG != 0) as u64) << 8)
            | (1 << 9)
            | ((reason as u64) << 16),
    );
    if !allowed {
        bump(Counter::EgressDropped);
    }
    allowed
}

/// NPTv6 (RFC 6296) **ingress** destination translation on the XDP hook: if this
/// interface carries an NPTv6 rule and the packet's IPv6 destination matches the
/// external prefix, rewrite it back to the internal prefix in place (constant
/// offset, one freshly bounds-checked write). Checksum-neutral, so no L4 fix-up.
///
/// Kept out of line (`inline(never)`) so its 36-byte rule copy + address locals
/// live in their own BPF stack frame rather than inflating the main program's.
#[inline(never)]
fn npt66_ingress_v6(ctx: &XdpContext, ifindex: u32) -> Result<(), ()> {
    let Some(rule) = (unsafe { NPTV6.get(&ifindex) }) else {
        return Ok(());
    };
    // IPv6 destination @ Ethernet + 24 bytes into the v6 header.
    let off = EthHdr::LEN + 24;
    let dst: [u8; 16] = unsafe { *ptr_at::<[u8; 16]>(ctx, off)? };
    if !rule.matches_external(&dst) {
        return Ok(());
    }
    let new_dst = rule.translate_in(dst);
    let data = ctx.data();
    let data_end = ctx.data_end();
    if data + off + 16 > data_end {
        return Err(());
    }
    unsafe {
        *((data + off) as *mut [u8; 16]) = new_dst;
    }
    Ok(())
}

/// The quoted packet inside an admitted ICMPv6 error, translated back the way
/// [`npt66_ingress_v6`] translates the envelope: the inside host sent it from
/// its internal address, the error quotes the external one, and a quote naming
/// an address the host does not hold matches none of its sockets — so a Packet
/// Too Big was delivered and then ignored, and path-MTU discovery still
/// black-holed behind NPTv6. Checksum-neutral like every NPTv6 rewrite: the
/// quoted address is part of the ICMPv6 checksum, and the translation keeps
/// the one's-complement sum of an address unchanged.
///
/// Only an error directly behind the fixed IPv6 header (`off` 54) is
/// rewritten, at constant offsets; one carried behind extension headers is
/// admitted but left as it arrived.
#[inline(never)]
fn npt66_related_quote_in(ctx: &XdpContext, ifindex: u32, off: usize) {
    const QUOTED_SRC: usize = EthHdr::LEN + Ipv6Hdr::LEN + ICMPV6_ERROR_QUOTE + 8;
    if off != EthHdr::LEN + Ipv6Hdr::LEN {
        return;
    }
    let Some(rule) = (unsafe { NPTV6.get(&ifindex) }) else {
        return;
    };
    let data = ctx.data();
    if data + QUOTED_SRC + 16 > ctx.data_end() {
        return;
    }
    let quoted = unsafe { *((data + QUOTED_SRC) as *const [u8; 16]) };
    if rule.matches_external(&quoted) {
        unsafe { *((data + QUOTED_SRC) as *mut [u8; 16]) = rule.translate_in(quoted) };
    }
}

/// Rewrite a conntrack key's destination from the external to the internal
/// NPTv6 prefix when `ifindex` carries a rule and the destination matches — the
/// key-side twin of [`npt66_ingress_v6`]. Out of line for the same stack reason;
/// the key is the per-CPU scratch slot, changed in place.
#[inline(never)]
fn npt66_ct_internal_dst(key: &mut FirewallKey, ifindex: u32) {
    let Some(rule) = (unsafe { NPTV6.get(&ifindex) }) else {
        return;
    };
    if rule.matches_external(&key.dst) {
        key.dst = rule.translate_in(key.dst);
    }
}

/// `family` values for [`bpf_fib_lookup`] (`AF_INET` / `AF_INET6` — the kernel's
/// own numbers, which no header exports to a BPF program).
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

// `BPF_FIB_LKUP_RET_NOT_FWDED` is the only completed lookup that proves a
// unicast DHCPv4 destination is local. Keep the shared classifier on that code.
const _: () =
    assert!(BPF_FIB_LKUP_RET_NOT_FWDED as u32 == velstra_common::DHCP_FIB_NOT_FORWARDED as u32);

/// Narrow local-control admission, never a forwarding exception. Initial
/// acquisition requests broadcast replies; renewals may address the NIC's
/// already-owned IPv4. The FIB check prevents stale address metadata from
/// admitting a datagram which has become routable through the appliance.
#[inline(never)]
fn local_dhcp_reply(ctx: &XdpContext, ifindex: u32, ihl: usize) -> bool {
    let Some(mac) = (unsafe { DHCP_CLIENTS.get(&ifindex) }).copied() else {
        return false;
    };
    let Ok(ip) = (unsafe { ptr_at::<[u8; 20]>(ctx, EthHdr::LEN) }) else {
        return false;
    };
    let ip = unsafe { &*ip };
    let length = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let frame_len = ctx.data_end() - ctx.data();
    if length + EthHdr::LEN > frame_len {
        return false;
    }
    let Ok(udp) = (unsafe { ptr_at::<[u8; 8]>(ctx, EthHdr::LEN + ihl) }) else {
        return false;
    };
    let Ok(bootp) = (unsafe { ptr_at::<[u8; 240]>(ctx, EthHdr::LEN + ihl + 8) }) else {
        return false;
    };
    if !velstra_common::dhcpv4_reply_matches(ip, unsafe { &*udp }, unsafe { &*bootp }, &mac) {
        return false;
    }
    let dst = [ip[16], ip[17], ip[18], ip[19]];
    if dst == [255, 255, 255, 255] {
        return true;
    }
    let index = ifindex.to_ne_bytes();
    let key = [
        index[0], index[1], index[2], index[3], dst[0], dst[1], dst[2], dst[3],
    ];
    if unsafe { LOCAL_EGRESS_ADDRS.get(&key) }.is_none() {
        return false;
    }
    let Some(params) = fib_scratch() else {
        return false;
    };
    unsafe {
        (*params).family = AF_INET;
        (*params).l4_protocol = ip_proto::UDP;
        (*params).sport = 67u16.to_be();
        (*params).dport = 68u16.to_be();
        (*params).__bindgen_anon_1.tot_len = length as u16;
        (*params).ifindex = ifindex;
        (*params).__bindgen_anon_3.ipv4_src = u32::from_ne_bytes([ip[12], ip[13], ip[14], ip[15]]);
        (*params).__bindgen_anon_4.ipv4_dst = u32::from_ne_bytes(dst);
    }
    let rc = unsafe {
        fib_lookup(
            ctx.ctx.cast(),
            params,
            core::mem::size_of::<bpf_fib_lookup>() as i32,
            0,
        )
    };
    // Only NOT_FWDED is a completed lookup of a non-unicast (local) route.
    // FWD_DISABLED is returned before lookup when ingress forwarding is off.
    velstra_common::dhcp_fib_is_local(rc)
}

/// Source-address validation (uRPF, RFC 3704) for IPv4. Returns `true` when the
/// packet should be dropped as spoofed.
///
/// The question is answered by the **kernel's own FIB**, not a table of our own:
/// `bpf_fib_lookup` is handed the packet's addresses swapped, so its answer is
/// "if we replied to this sender, which interface would the reply leave by?".
/// Strict validation requires that to be the interface the packet arrived on —
/// the BCP 38 rule, which stops a neighbour on one link from claiming an address
/// that belongs to another. Loose validation only requires that an answer exists.
///
/// Two things are deliberately *not* treated as spoofed:
///
/// * **A `0.0.0.0` source**, which is how a DHCP client asks for its first
///   address. Linux's own `rp_filter` exempts it, and validating it here would
///   make a DHCP server unreachable the moment an operator turned this on — the
///   sort of breakage that gets a security feature switched back off. Nothing is
///   lost: a source that cannot be replied to cannot be used to reflect anything.
/// * **A packet the helper could not answer for** (a negative return). Failing
///   closed on a question we failed to *ask* would drop traffic for a reason no
///   counter could explain.
///
/// Kept out of line so the 64-byte `bpf_fib_lookup` parameter block gets its own
/// BPF stack frame rather than inflating the main program's, which is already
/// close to the verifier's 512-byte limit.
#[inline(never)]
fn source_is_spoofed(ctx: &XdpContext, meta: &PacketMeta, ifindex: u32, strict: bool) -> bool {
    let src = meta.src_addr;
    if src == [0, 0, 0, 0] {
        return false;
    }
    // Addresses that can never legitimately *send*: loopback, multicast
    // (224.0.0.0/4) and the limited broadcast. A route back to them may well
    // exist, so the FIB alone would let them through.
    if src[0] == 127 || src[0] & 0xf0 == 0xe0 || src == [255, 255, 255, 255] {
        return true;
    }

    let Some(params) = fib_scratch() else {
        return false;
    };
    unsafe {
        (*params).family = AF_INET;
        (*params).l4_protocol = meta.proto;
        // Ports are swapped with the addresses: policy routing rules and
        // multipath hashing both look at them, and we are asking about the
        // *reply*.
        (*params).sport = meta.dst_port.to_be();
        (*params).dport = meta.src_port.to_be();
        // `tot_len` stays 0, for no check against the MTU of the route: a generic
        // hook sees merged TCP segments, and "too big" says nothing about the source.
        (*params).ifindex = ifindex;
        (*params).__bindgen_anon_3.ipv4_src = u32::from_ne_bytes(meta.dst_addr);
        (*params).__bindgen_anon_4.ipv4_dst = u32::from_ne_bytes(src);
    }

    fib_says_spoofed(ctx, params, ifindex, strict)
}

/// The source check of [`try_velstra`] for a packet whose ports cannot be seen, or
/// that has none, asked before its address is translated back.
#[inline(never)]
fn portless_is_spoofed(ctx: &XdpContext, src: [u8; 4], dst: [u8; 4], proto: u8) -> bool {
    let ifindex = ingress::ifindex();
    let policy = unsafe { IFACE_POLICY.get(&ifindex) }.copied().unwrap_or(0);
    let cfg = unsafe { CONFIG.get(&policy) };
    let rpf = source_validation(cfg.unwrap_or(&GlobalConfig::DEFAULT), ifindex);
    rpf != SourceValidation::Disabled
        && source_is_spoofed(
            ctx,
            &PacketMeta::new(src, dst, proto, 0, 0, 0),
            ifindex,
            rpf == SourceValidation::Strict,
        )
}

/// Source-address validation for IPv6 — the mirror of [`source_is_spoofed`],
/// reading the addresses straight out of the fixed header (`src` at 8, `dst` at
/// 24) so the caller need not lift two 16-byte addresses into its own frame.
///
/// **Link-local sources (`fe80::/10`) are exempt.** They are not routable by
/// definition, so uRPF has nothing to say about them, and Neighbor Discovery,
/// Router Advertisement and DHCPv6 all speak from one — validating them would
/// take the interface down rather than protect it. The unspecified address
/// (`::`) is exempt for the same reason `0.0.0.0` is: duplicate-address
/// detection sends from it.
///
/// Takes the `PacketMeta` the IPv6 path already builds purely for its
/// `proto`/port fields — its address fields are zero there and unused here. A
/// BPF function may take at most five arguments, which is exactly what is left
/// once the header and the context are passed.
// Inline the IPv6 check to avoid carrying a second address-heavy frame
// underneath the main datapath on kernels with a 512-byte combined limit.
#[inline(always)]
fn source_is_spoofed_v6(
    ctx: &XdpContext,
    hdr: &[u8; Ipv6Hdr::LEN],
    meta: &PacketMeta,
    ifindex: u32,
    strict: bool,
) -> bool {
    // The packet's source address, as the four words the helper wants.
    let src = [
        u32::from_ne_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]),
        u32::from_ne_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]),
        u32::from_ne_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]),
        u32::from_ne_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]),
    ];
    // fe80::/10 — link-local, exempt (see above).
    if hdr[8] == 0xfe && hdr[9] & 0xc0 == 0x80 {
        return false;
    }
    if src[0] == 0 && src[1] == 0 && src[2] == 0 {
        // `::` is duplicate-address detection and passes; `::1` is loopback and
        // can never legitimately send.
        return src[3] != 0;
    }
    // ff00::/8 — multicast is a destination, never a source.
    if hdr[8] == 0xff {
        return true;
    }

    let Some(params) = fib_scratch() else {
        return false;
    };
    unsafe {
        (*params).family = AF_INET6;
        (*params).l4_protocol = meta.proto;
        (*params).sport = meta.dst_port.to_be();
        (*params).dport = meta.src_port.to_be();
        (*params).ifindex = ifindex;
        // Swapped: the lookup's source is the packet's destination (offset 24)
        // and its destination is the packet's source (offset 8).
        //
        // The helper finds no route from a link-local or a multicast address,
        // whatever the other one is. Neighbor Discovery sends to both from a
        // global address, so the question is asked without a source then. Rules
        // and routes that depend on our address have no say for these.
        let link_local = hdr[24] == 0xfe && hdr[25] & 0xc0 == 0x80;
        if !link_local && hdr[24] != 0xff {
            (*params).__bindgen_anon_3.ipv6_src = [
                u32::from_ne_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]),
                u32::from_ne_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]),
                u32::from_ne_bytes([hdr[32], hdr[33], hdr[34], hdr[35]]),
                u32::from_ne_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]),
            ];
        }
        (*params).__bindgen_anon_4.ipv6_dst = src;
    }

    fib_says_spoofed(ctx, params, ifindex, strict)
}

/// Run a prepared reverse-path [`bpf_fib_lookup`] and turn its answer into a
/// verdict. Shared by both address families so the "what counts as routable"
/// rule is written down once.
#[inline(always)]
fn fib_says_spoofed(
    ctx: &XdpContext,
    params: *mut bpf_fib_lookup,
    ifindex: u32,
    strict: bool,
) -> bool {
    let rc = unsafe {
        fib_lookup(
            ctx.ctx as *mut _,
            params,
            core::mem::size_of::<bpf_fib_lookup>() as i32,
            0,
        )
    };
    // Negative means the helper itself refused the question (unsupported family,
    // bad length). Fail open — see the note on [`source_is_spoofed`].
    if rc < 0 {
        return false;
    }
    // `FWD_DISABLED` is the FIB declining the question, not answering it: the
    // helper does a *forwarding* lookup and refuses one on an interface where IP
    // forwarding is off. Reading that as "spoofed" would black-hole every packet
    // on a box that only terminates traffic — the worst possible way for a
    // security feature to fail, so it fails open like any other refusal.
    if rc as u32 == BPF_FIB_LKUP_RET_FWD_DISABLED {
        return false;
    }
    // `NO_NEIGH` means the route was found but its next hop has no resolved
    // neighbour yet. An unresolved ARP/ND entry says nothing about whether the
    // source is routable, and the egress interface is filled in either way.
    let ret = rc as u32;
    if ret != BPF_FIB_LKUP_RET_SUCCESS && ret != BPF_FIB_LKUP_RET_NO_NEIGH {
        return true;
    }
    strict && unsafe { (*params).ifindex } != ifindex
}

/// Phase 4 **ARP suppression**: answer a tenant's ARP request locally from
/// `ARP_TABLE` (pushed by the controller) and bounce the reply back out the same
/// interface (`XDP_TX`), so the broadcast never floods the overlay.
///
/// Only requests on a tenant port (its `IFACE_VNI != 0`) for a *known* address
/// are answered; anything else (unknown target, non-tenant port, a reply) is
/// passed through untouched, preserving normal ARP as a fallback.
#[inline(always)]
fn try_arp(ctx: &XdpContext) -> Result<u32, ()> {
    // The neighbor tables serve both wire formats. SRv6 disables the UDP
    // overlay configuration, but still needs local ARP/ND answers.
    if !OVERLAY_CONFIG.get(0).is_some_and(|c| c.is_enabled())
        && !SRV6_CONFIG.get(0).is_some_and(|c| c.is_enabled())
    {
        return Ok(xdp_action::XDP_PASS);
    }
    let ifindex = ingress::ifindex();
    let vni = unsafe { IFACE_VNI.get(&ifindex) }.copied().unwrap_or(0);
    if vni == 0 {
        return Ok(xdp_action::XDP_PASS);
    }

    // The 28-byte ARP payload sits right after the 14-byte Ethernet header.
    let arp: *const [u8; 28] = unsafe { ptr_at(ctx, EthHdr::LEN)? };
    let arp = unsafe { *arp };
    // oper @6, sender hw @8, sender proto @14, target proto @24 (see RFC 826).
    if u16::from_be_bytes([arp[6], arp[7]]) != ARP_REQUEST {
        return Ok(xdp_action::XDP_PASS);
    }
    let sha = [arp[8], arp[9], arp[10], arp[11], arp[12], arp[13]];
    let spa = [arp[14], arp[15], arp[16], arp[17]];
    let tpa = [arp[24], arp[25], arp[26], arp[27]];

    // Only answer addresses the controller told us about; else let it flood.
    let entry = match unsafe { ARP_TABLE.get(&ArpKey::new(vni, tpa)) } {
        Some(entry) => *entry,
        None => return Ok(xdp_action::XDP_PASS),
    };
    let reply = plan_arp_reply(sha, spa, tpa, entry.mac);

    // Rewrite the request into its reply in place, then bounce it (XDP_TX). All
    // writes go through one freshly bounds-checked pointer at constant offsets.
    let data = ctx.data();
    let data_end = ctx.data_end();
    if data + EthHdr::LEN + 28 > data_end {
        return Err(());
    }
    const O_ARP: usize = EthHdr::LEN;
    unsafe {
        *((data + O_ETH_DST) as *mut [u8; 6]) = reply.eth_dst;
        *((data + O_ETH_SRC) as *mut [u8; 6]) = reply.eth_src;
        *((data + O_ARP + 6) as *mut [u8; 2]) = (ARP_REPLY).to_be_bytes();
        *((data + O_ARP + 8) as *mut [u8; 6]) = reply.sha;
        *((data + O_ARP + 14) as *mut [u8; 4]) = reply.spa;
        *((data + O_ARP + 18) as *mut [u8; 6]) = reply.tha;
        *((data + O_ARP + 24) as *mut [u8; 4]) = reply.tpa;
    }
    bump(Counter::ArpSuppressed);
    Ok(xdp_action::XDP_TX)
}

/// B3 **IPv6 Neighbor-Discovery suppression**: the IPv6 mirror of [`try_arp`].
/// Answer a tenant's ICMPv6 Neighbor Solicitation locally from `ND_TABLE`
/// (pushed by the controller) with a synthesised Neighbor Advertisement bounced
/// back out the same interface (`XDP_TX`), so the solicitation never floods the
/// overlay.
///
/// Returns `Ok(Some(XDP_TX))` when a Neighbor Advertisement was synthesised, and
/// `Ok(None)` for anything not suppressible here (overlay off, non-tenant port,
/// not an NS, an unknown target, or too small) so the caller falls through to
/// the normal IPv6 firewall path.
///
/// **Size discipline:** the NA needs a 32-byte ICMPv6 message (24-byte NA header
/// + an 8-byte Target-Link-Layer-Address option). A solicited NS from a real
/// host always carries a Source-Link-Layer-Address option, so its ICMPv6 payload
/// is already ≥ 32 bytes — we therefore answer **in place** only when the IPv6
/// payload length is ≥ 32, overwriting that region with the 32-byte NA and never
/// growing the packet (no `bpf_xdp_adjust_tail`), which keeps the write
/// verifier-simple. A shorter NS (no SLLA option) is passed through untouched.
#[inline(always)]
fn try_nd(ctx: &XdpContext) -> Result<Option<u32>, ()> {
    // The neighbor tables serve both wire formats. SRv6 disables the UDP
    // overlay configuration, but still needs local ARP/ND answers.
    if !OVERLAY_CONFIG.get(0).is_some_and(|c| c.is_enabled())
        && !SRV6_CONFIG.get(0).is_some_and(|c| c.is_enabled())
    {
        return Ok(None);
    }
    let ifindex = ingress::ifindex();
    let vni = unsafe { IFACE_VNI.get(&ifindex) }.copied().unwrap_or(0);
    if vni == 0 {
        return Ok(None);
    }

    // The fixed 40-byte IPv6 header: payload length @4..6, next-header @6, the
    // soliciting host's source address @8..24.
    let hdr: *const [u8; Ipv6Hdr::LEN] = unsafe { ptr_at(ctx, EthHdr::LEN)? };
    let hdr = unsafe { *hdr };
    if hdr[6] != ip_proto::ICMPV6 {
        return Ok(None);
    }
    // Only answer in place when the NS body (with its SLLA option) is ≥ 32 bytes,
    // so the 32-byte NA fits exactly where it was — see the size note above.
    let payload_len = u16::from_be_bytes([hdr[4], hdr[5]]);
    if (payload_len as usize) < ND_NA_MSG_LEN {
        return Ok(None);
    }
    let ns_src_ip: [u8; 16] = [
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15], hdr[16], hdr[17],
        hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
    ];

    // The ICMPv6 message begins right after the fixed IPv6 header. We need the
    // type (@0) and, for an NS, the target address (@8..24 — a 4-byte ICMPv6
    // header + 4 reserved bytes, then the 16-byte target).
    let icmp6: *const [u8; 24] = unsafe { ptr_at(ctx, EthHdr::LEN + Ipv6Hdr::LEN)? };
    let icmp6 = unsafe { *icmp6 };
    if icmp6[0] != ICMPV6_NEIGHBOR_SOLICIT {
        return Ok(None);
    }
    let target: [u8; 16] = [
        icmp6[8], icmp6[9], icmp6[10], icmp6[11], icmp6[12], icmp6[13], icmp6[14], icmp6[15],
        icmp6[16], icmp6[17], icmp6[18], icmp6[19], icmp6[20], icmp6[21], icmp6[22], icmp6[23],
    ];

    // Only answer addresses the controller told us about; else let it flood.
    let entry = match unsafe { ND_TABLE.get(&NdKey::new(vni, target)) } {
        Some(entry) => *entry,
        None => return Ok(None),
    };

    // The requester's Ethernet source becomes the NA's L2 destination.
    let eth_src: *const [u8; 6] = unsafe { ptr_at(ctx, O_ETH_SRC)? };
    let ns_src_mac = unsafe { *eth_src };
    let reply = plan_na_reply(target, entry.mac, ns_src_mac, ns_src_ip);

    // Rewrite the solicitation into its advertisement in place, then bounce it
    // (XDP_TX). All writes go through one freshly bounds-checked pointer at
    // constant offsets. `payload_len ≥ 32` guarantees the frame covers @54..86.
    let data = ctx.data();
    let data_end = ctx.data_end();
    if data + O_ND_MSG + ND_NA_MSG_LEN > data_end {
        return Err(());
    }
    unsafe {
        *((data + O_ETH_DST) as *mut [u8; 6]) = reply.eth_dst;
        *((data + O_ETH_SRC) as *mut [u8; 6]) = reply.eth_src;
        // Pin the IPv6 payload length to the 32-byte NA so a longer NS body can't
        // leave trailing bytes outside the (checksummed) advertisement.
        *((data + O_IP6_PLEN) as *mut [u8; 2]) = (ND_NA_MSG_LEN as u16).to_be_bytes();
        *((data + O_IP6_SRC) as *mut [u8; 16]) = reply.ipv6_src;
        *((data + O_IP6_DST) as *mut [u8; 16]) = reply.ipv6_dst;
        *((data + O_ND_MSG) as *mut [u8; ND_NA_MSG_LEN]) = reply.na_msg;
    }
    bump(Counter::NdSuppressed);
    Ok(Some(xdp_action::XDP_TX))
}

/// Whether this host runs **fail-closed**: an unparseable packet is dropped rather
/// than passed. Reads the single-slot [`FAIL_CLOSED`] flag; absent (the control
/// plane never wrote it) means fail-open, preserving the historical behaviour.
#[inline(always)]
fn fail_closed() -> bool {
    FAIL_CLOSED.get(0).copied().unwrap_or(0) != 0
}

/// Read this host's [`OverlayConfig`] from the single-entry array map, falling
/// back to the disabled default when the control plane has not written one.
#[inline(always)]
fn overlay_config() -> OverlayConfig {
    OVERLAY_CONFIG
        .get(0)
        .copied()
        .unwrap_or(OverlayConfig::DISABLED)
}

/// Read this host's [`Srv6Config`] out of the single-slot `SRV6_CONFIG` map,
/// falling back to the disabled default when the control plane has not written
/// one.
#[inline(always)]
fn srv6_config() -> Srv6Config {
    SRV6_CONFIG.get(0).copied().unwrap_or(Srv6Config::DISABLED)
}

/// B9 SRv6 **decapsulation** (`End.DT2U`): if the outer IPv6 destination of an
/// arriving packet is a service SID this node instantiated, strip the outer
/// Ethernet + IPv6 stack and redirect known unicast directly to its local tap.
/// Unknown/BUM traffic falls back to the kernel network stack.
///
/// Returns `Ok(Some(action))` when it took over the packet, or `Ok(None)` to
/// fall through (SRv6 disabled / not one of our SIDs / a non-`End.DT2U` SID).
#[inline(never)]
fn try_srv6_decap(ctx: &XdpContext, hdr: &[u8; Ipv6Hdr::LEN]) -> u32 {
    match try_srv6_decap_inner(ctx, hdr) {
        Ok(Some(action)) => action,
        Ok(None) => SRV6_NO_DECAP,
        Err(()) => SRV6_MALFORMED,
    }
}

#[inline(always)]
fn try_srv6_decap_inner(ctx: &XdpContext, hdr: &[u8; Ipv6Hdr::LEN]) -> Result<Option<u32>, ()> {
    // Cheap gate first, reading the enabled flag *through* the map pointer so the
    // 28-byte `Srv6Config` is never copied onto this (already deep) stack frame.
    if !SRV6_CONFIG.get(0).map(|c| c.is_enabled()).unwrap_or(false) {
        return Ok(None);
    }
    // The 16-byte outer IPv6 destination is already contiguous in `hdr` at offset
    // 24; view it as the `Srv6SidKey` *in place* (both are `[u8; 16]`, align 1) so
    // the map lookup needs no on-stack key buffer at all — critical for staying
    // under the verifier's combined-stack limit when this leaf is reached from the
    // deep IPv6 firewall frame. Only the behaviour field is read back through the
    // value pointer (no `Srv6LocalSid` copy).
    // SAFETY: `hdr` is a live 40-byte array; bytes 24..40 are in bounds, and the
    // byte-array key has alignment 1 so the reinterpret is always well-aligned.
    let key = unsafe { &*(hdr.as_ptr().add(24) as *const Srv6SidKey) };
    let (vni, behavior) = match unsafe { SRV6_LOCAL_SIDS.get(key) } {
        Some(l) => (l.vni, l.behavior),
        None => return Ok(None),
    };
    // Both L2 behaviours decapsulate identically *here*: the difference between
    // End.DT2U and End.DT2M is entirely a head-end one (one copy to one SID, vs
    // one copy to every SID in the flood set — see `try_bum`). On this, the
    // receiving side, each arrives as one packet carrying one Ethernet frame, and
    // the bridge does the rest. Refusing End.DT2M here — as this did before the
    // flood set existed — silently black-holes every ARP, ND and DHCP frame in an
    // SRv6 fabric, which is a segment that looks configured and cannot resolve.
    // An L3 behaviour (End.DT4/DT6) is *not* accepted, and refusing it is the
    // correct failure: its inner payload is a bare IP packet, so the fixed strip
    // below would hand the bridge a corrupt frame. Terminating one properly needs a
    // per-tenant L3 device this host model does not have yet, so a peer that
    // advertises only End.DT4 is unreachable *loudly* (the frame falls through to
    // the firewall and is dropped) rather than mis-bridged.
    if behavior != velstra_common::srv6::behavior::END_DT2U
        && behavior != velstra_common::srv6::behavior::END_DT2M
    {
        return Ok(None);
    }
    // Reduced End.DT2U encap carries the inner Ethernet frame directly after the
    // outer IPv6 header, flagged by IPv6 Next Header 143 (Ethernet). Refuse to decap
    // a packet to our SID whose outer next-header is anything else (an SRH, or an
    // upper-layer protocol) — stripping the fixed outer stack off such a packet
    // would hand a corrupt "inner" frame to the bridge. The next-header sits at
    // offset 6 of the already-bounds-checked 40-byte outer IPv6 header.
    if hdr[6] != velstra_common::srv6::IPPROTO_ETHERNET {
        return Ok(None);
    }
    // C2 source auth: this is now a confirmed End.DT2U decap candidate for one of
    // our SIDs. Decapsulate only when its outer IPv6 source is a trusted peer —
    // otherwise a host on the underlay could forge a frame to our SID and have its
    // inner Ethernet frame bridged into a tenant, past the firewall (the SRv6
    // analogue of the VTEP_PEERS gate on the VXLAN path). The 16-byte outer source
    // sits at offset 8 of the bounds-checked outer IPv6 header; view it in place
    // (byte array, align 1) so no key is built on this already-deep stack frame.
    // SAFETY: `hdr` is a live 40-byte array; bytes 8..24 are in bounds.
    let outer_src = unsafe { &*(hdr.as_ptr().add(8) as *const [u8; 16]) };
    if unsafe { SRV6_PEERS.get(outer_src) }.is_none() {
        bump(Counter::Srv6DropUntrusted);
        return Ok(Some(xdp_action::XDP_DROP));
    }
    // Nor does a tenant's packet get in, who may have or claim that address.
    if tenant::is_port(ingress::ifindex()) {
        tenant::note_refused(ingress::ifindex());
        bump(Counter::Srv6DropUntrusted);
        return Ok(Some(xdp_action::XDP_DROP));
    }
    // Copy the learned destination ifindex out before adjust_head invalidates
    // both packet and map pointers. A miss retains the kernel-stack fallback for
    // BUM traffic and bridge-based installations.
    let local_ifindex = unsafe {
        ptr_at::<[u8; 6]>(ctx, SRV6_L2_OUTER_LEN + O_ETH_DST)
            .ok()
            .map(|mac| local_destination(vni, *mac))
            .unwrap_or(0)
    };
    if !ingress::may_unwrap(local_ifindex) {
        bump(Counter::OverlayDropChecksum);
        return Ok(Some(xdp_action::XDP_DROP));
    }
    // Strip outer Ethernet (14) + IPv6 (40) = SRV6_L2_OUTER_LEN. The inner frame
    // is an Ethernet frame, left for the kernel bridge to deliver by inner MAC.
    // SAFETY: `ctx.ctx` is the live `xdp_md`; a positive delta only shrinks the
    // packet. A non-zero return means the kernel refused — pass the frame as-is.
    if unsafe { bpf_xdp_adjust_head(ctx.ctx, SRV6_L2_OUTER_LEN as i32) } != 0 {
        bump(Counter::Malformed);
        return Ok(Some(xdp_action::XDP_PASS));
    }
    bump(Counter::Srv6Decap);
    if local_ifindex != 0 {
        if let Some(target) = GUEST_DELIVERY_TARGET.get_ptr_mut(0) {
            unsafe { *target = local_ifindex };
            return Ok(Some(NEED_GUEST_DELIVERY));
        }
        return Ok(Some(xdp_action::XDP_DROP));
    }
    Ok(Some(xdp_action::XDP_PASS))
}

/// B9 SRv6 **encapsulation** (headend, `End.DT2U`): if the inner destination MAC
/// of a tenant frame resolves to a remote service SID, prepend the outer
/// Ethernet + IPv6 stack (reduced encap — a single SID in the IPv6 destination,
/// no SRH) and redirect it onto the underlay.
///
/// Returns `Ok(Some(action))` when it took over the packet (or
/// [`encap_too_big`] when the MTU guard refused it), or `Ok(None)` to fall
/// through (no SRv6 FDB entry / SRv6 disabled — treated as local).
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn try_srv6_encap(
    ctx: &XdpContext,
    scfg: &Srv6Config,
    vni: u32,
    src_addr: [u8; 4],
    dst_addr: [u8; 4],
    src_port: u16,
    dst_port: u16,
    proto: u8,
    ttl: u8,
    ip_checksum: u16,
) -> Result<Option<u32>, ()> {
    // No SRv6 overlay configured, or the ingress port is not on a tenant segment.
    if !scfg.is_enabled() || vni == 0 {
        return Ok(None);
    }
    // Read the inner dst MAC now, before any `bpf_xdp_adjust_head` grows the head:
    // both the IRB gate and the SRv6 FDB need it, and after the grow its offset
    // moves.
    let inner_dst_mac = unsafe { *ptr_at::<[u8; 6]>(ctx, O_ETH_DST)? };

    // Symmetric IRB, ahead of the bridging FDB and under the same gate the VXLAN
    // path uses: an inner destination matching a routed prefix of this tenant
    // **and** addressed at L2 to the tenant's anycast gateway is inter-subnet
    // traffic. Without the gateway-MAC gate a frame between two hosts of one
    // segment that merely matches a remote prefix would be routed, and arrive
    // with the wrong MACs.
    // The 44-byte `Srv6IrbEndpoint` is held as a *reference* into the map value and
    // never copied onto this frame: `try_srv6_encap` and `try_encap` are both
    // inlined into `try_velstra`, so their locals sum against one 512-byte budget,
    // and a by-value copy here is what pushes it over. Only the two small
    // aggregates actually needed downstream (`Srv6Endpoint`, `IrbRewrite`) land on
    // the stack.
    let irb = match SRV6_IRB_ROUTES.get(&Key::new(
        TunnelKey::FULL_PREFIX,
        TunnelKey::new(vni, lpm_key_addr(dst_addr)),
    )) {
        Some(irb) if irb.gateway_mac == inner_dst_mac => Some(irb),
        _ => None,
    };

    // Either route (IRB) or bridge (SRv6 FDB). In the routed case the endpoint is
    // the **L3** VNI's End.DT2U SID — RFC 9136 symmetric IRB puts a rewritten
    // Ethernet frame on the wire under the L3 VNI, so the SRv6 twin of a VXLAN
    // "encapsulate with the L3 VNI" is "encapsulate toward the L3 VNI's SID".
    // Keep every payload field initialized across the bridge/routed merge.
    // An Option's unused payload can otherwise become an uninitialized BPF
    // register spill under the forwarding frame's register pressure.
    let (ep, rewrite, routed): (Srv6Endpoint, IrbRewrite, bool) = match irb {
        Some(irb) => {
            // Routing decrements the TTL, so a packet that cannot survive the hop
            // is dropped here — before anything is rewritten or encapsulated.
            let Some(rw) = plan_srv6_irb(irb, ttl, ip_checksum, proto) else {
                bump(Counter::ForwardTtlExceeded);
                return Ok(Some(xdp_action::XDP_DROP));
            };
            (irb.endpoint(), rw, true)
        }
        // Bridge by the inner destination MAC (End.DT2U unicast). A miss means
        // local delivery or a BUM frame (End.DT2M flood, replicated at the TC
        // layer by `try_bum`) — fall through unchanged.
        None => match unsafe { SRV6_FDB.get(&MacFdbKey::new(vni, inner_dst_mac)) } {
            Some(ep) => (
                *ep,
                IrbRewrite {
                    inner_dst_mac: [0; 6],
                    inner_src_mac: [0; 6],
                    new_ttl: 0,
                    new_checksum: 0,
                },
                false,
            ),
            None => return Ok(None),
        },
    };

    // Entropy for the outer IPv6 flow label: hash the inner flow so the underlay
    // spreads tunnels across ECMP paths while pinning each flow to one path.
    let entropy = session_hash(src_addr, src_port, proto) ^ ((dst_port as u32) << 16);
    let inner_len = (ctx.data_end() - ctx.data()) as u16;

    // MTU guard: the outer IPv6 header adds 40 bytes; if the result would exceed
    // the underlay MTU, drop loudly rather than emit a frame the underlay silently
    // black-holes, and tell a DF sender the MTU that does fit (`underlay_mtu - 54`
    // for the inner IP packet) with ICMP Fragmentation Needed — see `pmtu`.
    if inner_len > scfg.max_inner_len() {
        bump(Counter::OverlayTooBig);
        return Ok(Some(encap_too_big(scfg.inner_ip_mtu())));
    }

    // Per-CPU slot rather than this frame: see `SRV6_ENCAP_SCRATCH`.
    let Some(scratch) = SRV6_ENCAP_SCRATCH.get_ptr_mut(0) else {
        return Err(());
    };
    // SAFETY: this CPU's own slot; per-CPU maps are not shared.
    write_srv6_encap(
        unsafe { &mut *scratch },
        &scfg.local_src,
        &scfg.local_mac,
        &ep,
        inner_len,
        entropy,
    );
    let out_ifindex = ep.out_ifindex;

    // Grow the head by exactly the outer stack length.
    // SAFETY: negative delta adds headroom; checked for failure below.
    if unsafe { bpf_xdp_adjust_head(ctx.ctx, -(SRV6_L2_OUTER_LEN as i32)) } != 0 {
        bump(Counter::Malformed);
        return Ok(Some(xdp_action::XDP_PASS));
    }

    // Write the outer headers as one fixed-size store at constant offset 0,
    // through a freshly bounds-checked pointer (the verifier-friendly pattern).
    let data = ctx.data();
    let data_end = ctx.data_end();
    if data + SRV6_L2_OUTER_LEN > data_end {
        return Err(());
    }
    // SAFETY: the bounds check above proves all `SRV6_L2_OUTER_LEN` bytes from
    // `data` are within the (now larger) packet; `scratch` is this CPU's slot.
    unsafe {
        *(data as *mut [u8; SRV6_L2_OUTER_LEN]) = *scratch;
    }

    // Apply the routed rewrite to the *inner* frame, which the head grow just
    // shifted `SRV6_L2_OUTER_LEN` bytes further in. Identical in shape to the
    // VXLAN path bar the constant, and for the same reasons: the offsets stay
    // compile-time constants (what the verifier needs to accept the writes), and
    // doing it after the grow means a refused grow never leaves a locally-passed
    // frame with a half-applied rewrite.
    if routed {
        let rw = rewrite;
        const I_ETH_DST: usize = SRV6_L2_OUTER_LEN + O_ETH_DST;
        const I_ETH_SRC: usize = SRV6_L2_OUTER_LEN + O_ETH_SRC;
        const I_IP_TTL: usize = SRV6_L2_OUTER_LEN + O_IP_TTL;
        const I_IP_CSUM: usize = SRV6_L2_OUTER_LEN + O_IP_CSUM;
        // Furthest byte touched is the inner IPv4 checksum at I_IP_CSUM..+2.
        if data + I_IP_CSUM + 2 > data_end {
            return Err(());
        }
        // SAFETY: the bounds check above proves every byte written below is
        // inside the packet; all four offsets are compile-time constants.
        unsafe {
            *((data + I_ETH_DST) as *mut [u8; 6]) = rw.inner_dst_mac;
            *((data + I_ETH_SRC) as *mut [u8; 6]) = rw.inner_src_mac;
            *((data + I_IP_TTL) as *mut u8) = rw.new_ttl;
            *((data + I_IP_CSUM) as *mut [u8; 2]) = rw.new_checksum.to_be_bytes();
        }
        bump(Counter::IrbRouted);
    }

    bump(Counter::Srv6Encap);
    // Redirect onto the underlay; an absent devmap entry aborts (the control
    // plane mirrors every overlay egress ifindex into `TX_PORTS`).
    Ok(Some(ha_redirect(ctx, out_ifindex)))
}

/// Phase 4 **decapsulation**: validate the inner VNI, then strip the outer
/// Ethernet/IPv4/UDP/shim headers of a tunnel packet and `XDP_PASS` the inner
/// frame to the kernel stack.
///
/// The shim's 24-bit VNI is read (and enforced) BEFORE anything is stripped:
/// tenant isolation at the decap boundary requires that a peer VTEP may only
/// inject into a segment this host actually serves. VTEP authentication upstream
/// (`local_vtep_ip` + `VTEP_PEERS`) proves the outer source is a known peer, but
/// its outer IPv4 is spoofable and a trusted peer serves many tenants; without
/// this check any such sender could push an inner frame under an arbitrary VNI
/// and have the kernel bridge deliver it into whatever local segment its inner
/// MAC matched. So an inner VNI absent from [`LOCAL_VNIS`] is dropped.
///
/// `bpf_xdp_adjust_head` with a positive delta removes `delta` bytes from the
/// front of the packet. We remove exactly the outer stack — `eth + ihl + udp +
/// shim` — which for our own (option-less) encapsulation equals
/// [`OVERLAY_OUTER_LEN`].
///
/// `es_tag` is the outer source VTEP (`u32::from_ne_bytes`) when this host
/// attaches to an EVPN Ethernet Segment, else `0`: a frame left to the kernel
/// bridge then carries it in XDP metadata (see `segment`).
#[inline(never)]
fn try_decap(ctx: &XdpContext, ihl_bytes: usize, es_tag: u32) -> u32 {
    try_decap_inner(ctx, ihl_bytes, es_tag).unwrap_or(u32::MAX)
}

#[inline(always)]
fn try_decap_inner(ctx: &XdpContext, ihl_bytes: usize, es_tag: u32) -> Result<u32, ()> {
    // The VXLAN/Geneve shim follows eth + IPv4(ihl) + UDP(8); its VNI is bytes 4..7
    // (`decode_vni`). Read it through a bounds-checked pointer before any header is
    // stripped.
    let shim = unsafe { *ptr_at::<[u8; 8]>(ctx, EthHdr::LEN + ihl_bytes + 8)? };
    let vni = decode_vni(shim);
    // Admit the inner frame only into a segment this host serves. (The looked-up
    // value reserves a per-VNI bridge ifindex for a future dedicated-bridge demux;
    // today every served VNI shares the kernel bridge, so the value is unused.)
    if unsafe { LOCAL_VNIS.get(&vni) }.is_none() {
        bump(Counter::OverlayDropVni);
        return Ok(xdp_action::XDP_DROP);
    }

    let delta = (EthHdr::LEN + ihl_bytes + 8 + 8) as i32;
    // Resolve a learned local destination before adjust_head invalidates packet
    // and map pointers. This lets a bridge-free host redirect the inner frame
    // straight to its tenant tap. A miss falls back to XDP_PASS for BUM and for
    // installations that intentionally use a kernel bridge.
    let local_ifindex = unsafe {
        ptr_at::<[u8; 6]>(ctx, delta as usize + O_ETH_DST)
            .ok()
            .map(|mac| local_destination(vni, *mac))
            .unwrap_or(0)
    };
    if !ingress::may_unwrap(local_ifindex) {
        bump(Counter::OverlayDropChecksum);
        return Ok(xdp_action::XDP_DROP);
    }
    // SAFETY: `ctx.ctx` is the live `xdp_md`; a positive delta only shrinks the
    // packet. A non-zero return means the kernel refused — pass the frame as-is.
    if unsafe { bpf_xdp_adjust_head(ctx.ctx, delta) } != 0 {
        bump(Counter::Malformed);
        return Ok(xdp_action::XDP_PASS);
    }
    bump(Counter::OverlayDecap);
    if local_ifindex != 0 {
        if let Some(target) = GUEST_DELIVERY_TARGET.get_ptr_mut(0) {
            unsafe { *target = local_ifindex };
            return Ok(NEED_GUEST_DELIVERY);
        }
        return Ok(xdp_action::XDP_DROP);
    }
    if es_tag != 0 {
        segment::tag_source(ctx, es_tag.to_ne_bytes());
    }
    Ok(xdp_action::XDP_PASS)
}

/// Phase 4 **encapsulation**: if the inner destination of a tenant frame lives on
/// a remote VTEP, prepend the VXLAN/Geneve outer stack and redirect it onto the
/// underlay.
///
/// B7: a frame a tenant addressed to its **anycast gateway MAC** is *routed*
/// here rather than bridged — the inner Ethernet header is rewritten toward the
/// remote PE's Router's MAC, the TTL is decremented and the frame is
/// encapsulated with the tenant's **L3** VNI (symmetric IRB).
///
/// Returns `Ok(Some(action))` when it took over the packet (redirected, or passed
/// after a failed head-grow, or [`encap_too_big`] when the MTU guard refused
/// it), or `Ok(None)` to fall through (no FDB entry / the overlay is disabled —
/// the destination is treated as local).
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn try_encap(
    ctx: &XdpContext,
    ocfg: &OverlayConfig,
    vni: u32,
    src_addr: [u8; 4],
    dst_addr: [u8; 4],
    src_port: u16,
    dst_port: u16,
    proto: u8,
    ttl: u8,
    ip_checksum: u16,
) -> Result<Option<u32>, ()> {
    // No overlay configured, or the ingress port is not on a tenant segment.
    if !ocfg.is_enabled() || vni == 0 {
        return Ok(None);
    }
    // Read the inner dst MAC now, before any `bpf_xdp_adjust_head` grows the
    // head: both the IRB gate and the MAC FDB need it, and after the head grows
    // its offset moves.
    let inner_dst_mac = unsafe { *ptr_at::<[u8; 6]>(ctx, O_ETH_DST)? };

    // B7 symmetric IRB, ahead of both bridging FDBs: an inner destination that
    // matches a routed prefix of this tenant **and** is addressed at L2 to the
    // tenant's anycast gateway is inter-subnet traffic. The gateway-MAC gate is
    // what keeps ordinary bridged traffic that merely happens to match a remote
    // prefix on the bridging path — without it a frame between two hosts of the
    // same segment could be routed, arriving with the wrong MACs.
    let irb = match IRB_ROUTES.get(&Key::new(
        TunnelKey::FULL_PREFIX,
        TunnelKey::new(vni, lpm_key_addr(dst_addr)),
    )) {
        Some(irb) if irb.gateway_mac == inner_dst_mac => Some(*irb),
        _ => None,
    };

    // Either route (IRB) or bridge (MAC FDB, then the L3 FDB) — and in the routed
    // case encapsulate with the tenant's L3 VNI instead of the ingress segment's.
    // Initialize the bridge payload too: an unused Option payload can become
    // an uninitialized register spill across helpers in this inlined frame.
    let (ep, encap_vni, rewrite, routed): (TunnelEndpoint, u32, IrbRewrite, bool) = match irb {
        Some(irb) => {
            // Routing decrements the TTL, so a packet that cannot survive the hop
            // is dropped here — before anything is rewritten or encapsulated.
            let Some(rw) = plan_irb(&irb, ttl, ip_checksum, proto) else {
                bump(Counter::ForwardTtlExceeded);
                return Ok(Some(xdp_action::XDP_DROP));
            };
            (irb.tunnel_endpoint(), irb.l3_vni, rw, true)
        }
        None => {
            // B1: a true L2 overlay bridges by the inner destination MAC. Try the
            // MAC FDB first; on a miss fall through to the L3 (inner-IP) FDB.
            let ep = match unsafe { MAC_FDB.get(&MacFdbKey::new(vni, inner_dst_mac)) } {
                Some(ep) if ocfg.aliases() => {
                    // A fragment hashes without its ports (`alias_flow`), so
                    // every fragment of a datagram takes the same PE.
                    let fragment = unsafe { *ptr_at::<[u8; 2]>(ctx, O_IP_FRAG)? };
                    let flow = alias_flow(
                        src_addr,
                        dst_addr,
                        src_port,
                        dst_port,
                        proto,
                        u16::from_be_bytes(fragment),
                    );
                    *aliased_endpoint(vni, inner_dst_mac, ep, flow)
                }
                Some(ep) => *ep,
                None => {
                    // Longest-prefix match on `(vni, inner dst)`: one entry can
                    // cover a whole remote subnet. A miss means it is local.
                    let key = Key::new(
                        TunnelKey::FULL_PREFIX,
                        TunnelKey::new(vni, lpm_key_addr(dst_addr)),
                    );
                    match OVERLAY_FDB.get(&key) {
                        Some(ep) => *ep,
                        None => return Ok(None),
                    }
                }
            };
            (
                ep,
                vni,
                IrbRewrite {
                    inner_dst_mac: [0; 6],
                    inner_src_mac: [0; 6],
                    new_ttl: 0,
                    new_checksum: 0,
                },
                false,
            )
        }
    };

    // Entropy for the outer UDP source port: hash the inner flow so the underlay
    // spreads tunnels across ECMP paths while pinning each flow to one path.
    let entropy = session_hash(src_addr, src_port, proto) ^ ((dst_port as u32) << 16);
    let inner_len = (ctx.data_end() - ctx.data()) as u16;

    // MTU guard: encapsulating would add the outer headers; if the result would
    // exceed the underlay MTU, drop loudly (a counter) rather than emit a frame
    // the underlay silently black-holes, and tell a DF sender the MTU that does
    // fit with ICMP Fragmentation Needed — see `pmtu`. Operators should still
    // size the tenant interface MTU to `underlay_mtu - 50` (the inner IP packet;
    // the frame limit is `underlay_mtu - 36`) or enable jumbo frames on the
    // underlay: a packet without DF can only be dropped.
    if inner_len > ocfg.max_inner_len() {
        bump(Counter::OverlayTooBig);
        return Ok(Some(encap_too_big(ocfg.inner_ip_mtu())));
    }

    // Built into a per-CPU slot, never onto this frame: see `ENCAP_SCRATCH`.
    // The map pointer survives the head grow below, which a packet pointer does
    // not, so the header is composed first and copied in afterwards.
    let Some(scratch) = ENCAP_SCRATCH.get_ptr_mut(0) else {
        return Err(());
    };
    // SAFETY: `get_ptr_mut` returned this CPU's own slot; per-CPU maps are not
    // shared, so nothing else can be writing it.
    write_encap(
        unsafe { &mut *scratch },
        ocfg,
        &ep,
        encap_vni,
        inner_len,
        entropy,
    );
    let out_ifindex = ep.out_ifindex;

    // Grow the head by exactly the outer stack length.
    // SAFETY: negative delta adds headroom; checked for failure below.
    if unsafe { bpf_xdp_adjust_head(ctx.ctx, -(OVERLAY_OUTER_LEN as i32)) } != 0 {
        bump(Counter::Malformed);
        return Ok(Some(xdp_action::XDP_PASS));
    }

    // Write the outer headers as one fixed-size store at constant offset 0,
    // through a freshly bounds-checked pointer (the verifier-friendly pattern).
    let data = ctx.data();
    let data_end = ctx.data_end();
    if data + OVERLAY_OUTER_LEN > data_end {
        return Err(());
    }
    // SAFETY: the bounds check above proves all `OVERLAY_OUTER_LEN` bytes from
    // `data` are within the (now larger) packet; `scratch` is this CPU's slot.
    unsafe {
        *(data as *mut [u8; OVERLAY_OUTER_LEN]) = *scratch;
    }

    // B7: apply the routed rewrite to the *inner* frame, which the head grow just
    // shifted `OVERLAY_OUTER_LEN` bytes further in — the offsets stay compile-time
    // constants, which is what the verifier needs to accept the writes. Doing it
    // here rather than before the grow means a refused grow (handled above) never
    // leaves a locally-passed frame with a half-applied rewrite.
    if routed {
        let rw = rewrite;
        const I_ETH_DST: usize = OVERLAY_OUTER_LEN + O_ETH_DST;
        const I_ETH_SRC: usize = OVERLAY_OUTER_LEN + O_ETH_SRC;
        const I_IP_TTL: usize = OVERLAY_OUTER_LEN + O_IP_TTL;
        const I_IP_CSUM: usize = OVERLAY_OUTER_LEN + O_IP_CSUM;
        // Furthest byte touched is the inner IPv4 checksum at I_IP_CSUM..+2.
        if data + I_IP_CSUM + 2 > data_end {
            return Err(());
        }
        // SAFETY: the bounds check above proves every byte written below is
        // inside the packet; all four offsets are compile-time constants.
        unsafe {
            *((data + I_ETH_DST) as *mut [u8; 6]) = rw.inner_dst_mac;
            *((data + I_ETH_SRC) as *mut [u8; 6]) = rw.inner_src_mac;
            *((data + I_IP_TTL) as *mut u8) = rw.new_ttl;
            *((data + I_IP_CSUM) as *mut [u8; 2]) = rw.new_checksum.to_be_bytes();
        }
        bump(Counter::IrbRouted);
    }

    bump(Counter::OverlayEncap);
    // Redirect onto the underlay; an absent devmap entry aborts (the control
    // plane mirrors every overlay egress ifindex into `TX_PORTS`).
    Ok(Some(ha_redirect(ctx, out_ifindex)))
}

/// EVPN aliasing: the endpoint for a `MAC_FDB` hit on a host with aliasing
/// on. With a [`MAC_ALIAS`] set for `(vni, mac)`, the PE [`alias_index`] picks for
/// `flow` ([`alias_flow`]); otherwise `fdb`, the PE that advertised the MAC.
///
/// The flow includes the inner destination, so a CE that routes for many
/// destinations spreads by destination too. Every path yields an endpoint: no
/// `Option` payload is left unwritten. It returns a reference into the map
/// value rather than a copy: `encap_phase`'s frame sits on the
/// `velstra_forward` -> `encap_phase` -> `ha_redirect` chain, which must stay
/// within the verifier's 512-byte combined stack, and a second endpoint copy
/// pushed it over with Sentinel's toolchain.
#[inline(always)]
fn aliased_endpoint(vni: u32, mac: [u8; 6], fdb: &TunnelEndpoint, flow: u32) -> &TunnelEndpoint {
    // A key of its own rather than the MAC_FDB lookup's: keeping that one
    // alive across both lookups cost `encap_phase` stack it does not have.
    let Some(set) = (unsafe { MAC_ALIAS.get(&MacFdbKey::new(vni, mac)) }) else {
        return fdb;
    };
    let ep = match alias_index(set, flow) {
        0 => &set.eps[0],
        1 => &set.eps[1],
        2 => &set.eps[2],
        3 => &set.eps[3],
        _ => return fdb,
    };
    bump(Counter::OverlayAliased);
    ep
}

/// Phase 3 load balancer. Looks the packet's `(dst, dport, proto)` up in
/// [`SERVICES`], picks a backend by source hash, and DNAT-rewrites the packet in
/// place. Returns `Ok(Some(XDP_PASS))` when it rewrote the packet (the kernel
/// then routes it to the backend), or `Ok(None)` to fall through to routing.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn try_load_balance(
    ctx: &XdpContext,
    ihl_bytes: usize,
    policy_id: PolicyId,
    src_addr: [u8; 4],
    dst_addr: [u8; 4],
    src_port: u16,
    dst_port: u16,
    proto: u8,
    ip_checksum: u16,
) -> Result<Option<u32>, ()> {
    // Only L4 protocols with ports are load balanced.
    if proto != ip_proto::TCP && proto != ip_proto::UDP {
        return Ok(None);
    }
    // The NAT fast path requires a standard 20-byte IPv4 header (no options) so
    // every L4 offset is a compile-time constant — which is what lets the eBPF
    // verifier accept the packet writes. Real XDP load balancers make the same
    // assumption; option-bearing packets simply fall through to routing.
    if ihl_bytes != Ipv4Hdr::LEN {
        return Ok(None);
    }

    // The current L4 checksum (constant offset, header is fixed at 20 bytes).
    let l4_csum_off = if proto == ip_proto::TCP {
        O_TCP_CSUM
    } else {
        O_UDP_CSUM
    };
    let old_l4 = {
        let ptr: *const [u8; 2] = unsafe { ptr_at(ctx, l4_csum_off)? };
        u16::from_be_bytes(unsafe { *ptr })
    };
    // TCP flags drive the binding lifetime (DP-07).
    let control = if proto == ip_proto::TCP {
        unsafe { *ptr_at::<u8>(ctx, O_TCP_FLAGS)? }
    } else {
        0
    };

    // 1. Established flow? Conntrack tells us the NAT target and direction.
    // The lookup also *accounts* the packet to the entry it hit, which is the
    // only place that can: by the time userspace reads the table the packet is
    // long gone. See `account_flow`.
    let bytes = (ctx.data_end() - ctx.data()) as u64;
    let fkey = FlowKey::new(policy_id, src_addr, dst_addr, src_port, dst_port, proto);
    let mut ct_state = account_flow(&fkey, bytes, control);
    let mut router_namespace = policy_id == ROUTER_NAT_POLICY;
    // Router NAT (port-forward) records its conntrack under the policy-independent
    // namespace, since its forward and reply enter through different zones' policies
    // (see [`ROUTER_NAT_POLICY`]). Fall back to it after the tenant-scoped miss —
    // skipped when the packet is already in that namespace (the lookup above was it).
    if ct_state.is_none() && policy_id != ROUTER_NAT_POLICY {
        let gkey = FlowKey::new(
            ROUTER_NAT_POLICY,
            src_addr,
            dst_addr,
            src_port,
            dst_port,
            proto,
        );
        ct_state = account_flow(&gkey, bytes, control);
        router_namespace = ct_state.is_some();
    }
    if let Some(state) = ct_state {
        let reverse = state.is_reverse();
        let (old_ip, old_port) = if reverse {
            (src_addr, src_port)
        } else {
            (dst_addr, dst_port)
        };
        let nat = plan_nat(
            old_ip,
            old_port,
            state.nat_ip,
            state.nat_port,
            ip_checksum,
            old_l4,
            proto,
        );
        let defer_primary = reverse && router_namespace;
        if !defer_primary {
            apply_nat(ctx, &nat, reverse, proto)?;
        }
        let mut final_dst = if reverse { dst_addr } else { nat.new_ip };
        let mut final_dport = if reverse { dst_port } else { nat.new_port };
        // Hairpin (NAT reflection): a second rewrite on the OPPOSITE address of the
        // same packet — SNAT the source on a forward flow, un-DNAT the destination
        // on the reply — chaining its checksum onto the primary rewrite's. Ordinary
        // single-NAT flows have `has_second() == false`, so the common path pays one
        // predictable branch.
        if state.has_second() {
            let (old2_ip, old2_port) = if reverse {
                (dst_addr, dst_port)
            } else {
                (src_addr, src_port)
            };
            let nat2 = plan_nat(
                old2_ip,
                old2_port,
                state.nat2_ip,
                state.nat2_port,
                if defer_primary {
                    ip_checksum
                } else {
                    nat.new_ip_checksum
                },
                if defer_primary {
                    old_l4
                } else {
                    nat.new_l4_checksum
                },
                proto,
            );
            if !reverse && router_namespace {
                let key = FlowKey::new(0, src_addr, final_dst, src_port, final_dport, proto);
                if !deferred_nat::queue(&key, nat2.new_ip, nat2.new_port) {
                    return Ok(Some(xdp_action::XDP_DROP));
                }
            } else {
                apply_nat(ctx, &nat2, !reverse, proto)?;
                if reverse {
                    final_dst = nat2.new_ip;
                    final_dport = nat2.new_port;
                }
            }
        }
        if defer_primary {
            let key = FlowKey::new(0, src_addr, final_dst, src_port, final_dport, proto);
            if !deferred_nat::queue(&key, nat.new_ip, nat.new_port) {
                return Ok(Some(xdp_action::XDP_DROP));
            }
        } else if !state.has_second() {
            // A reply has its source translated, a forward flow its destination.
            let new_side = if reverse { frag_nat::NOTE_NEW_SRC } else { 0 };
            frag_nat::note_first_xdp(
                ctx.data(),
                ctx.data_end(),
                u32::from_ne_bytes(src_addr) as u64 | (proto as u64) << 32 | new_side,
                u32::from_ne_bytes(dst_addr),
                u32::from_ne_bytes(nat.new_ip),
            );
        }
        bump(if reverse {
            Counter::LbReverse
        } else {
            Counter::LbEstablished
        });
        return Ok(Some(xdp_action::XDP_PASS));
    }

    // 2. New connection to a service VIP?
    let Some(service) =
        (unsafe { SERVICES.get(ServiceKey::new(policy_id, dst_addr, dst_port, proto)) }).copied()
    else {
        return Ok(None);
    };
    if service.backend_count == 0 {
        bump(Counter::LbNoBackend);
        return Ok(None);
    }

    // The port is dropped from the hash for a service that binds a client to a
    // backend, so its second connection lands where the first did. `hash_port`
    // is the one place that decides, because a data plane with the choice at
    // each call site is one that gets it right on three paths and wrong on the
    // fourth.
    let hash = session_hash(src_addr, service.hash_port(src_port), proto);
    let index = service.backend_start + select_backend(hash, service.backend_count);
    let Some(backend) = BACKENDS.get(index).copied() else {
        return Ok(None);
    };

    // Record both directions so this and the reply path stay consistent. The
    // reverse key is what a reply looks like: backend -> client.
    //
    // The two inserts can't be one atomic operation (they are two independent
    // BPF-map keys), so we order them to self-heal a partial failure (M2):
    // insert the **reverse** entry first and only create the **forward** entry —
    // which is what makes step 1 above take the established fast path — once the
    // reverse insert succeeded. If the reverse insert fails (a full LRU), the
    // forward entry is not written either, so the next packet of this flow still
    // falls through to this "new connection" branch and retries *both*. Because
    // `session_hash` is deterministic the retry picks the same backend, so the
    // pair stays consistent — the flow self-heals within a retransmit instead of
    // waiting for LRU eviction. A stray reverse entry with no forward is inert
    // (nothing sends backend -> client until a forward flow exists).
    let backend_port = if backend.port == 0 {
        dst_port
    } else {
        backend.port
    };
    // Which conntrack namespace this flow is tracked in. A router service's pool
    // answers through a different zone than the VIP was reached from, so its reply
    // arrives under another policy and would never find a policy-scoped entry; it
    // uses the policy-independent namespace port-forwards already use. A
    // multi-tenant service keeps the ingress policy, which is what stops two
    // tenants' identical 5-tuples from sharing state. See
    // [`service_flags::ROUTER_NAT`].
    let router_nat = service.is_router_nat();
    let ct_policy = if router_nat {
        ROUTER_NAT_POLICY
    } else {
        policy_id
    };
    let rkey = FlowKey::new(
        ct_policy,
        backend.ip,
        src_addr,
        backend_port,
        src_port,
        proto,
    );
    let lifetime = nat_lifetime::opening(proto, control);
    if publish_nat(
        &rkey,
        u32::from_ne_bytes(dst_addr),
        nat_ports(dst_port, 0),
        0,
        nat_meta(FlowState::REVERSE | NAT_CLAIM, lifetime, 0),
    ) {
        // The forward key differs from the lookup key at the top of this function
        // only in its namespace (that lookup already falls back to the router-NAT
        // one, so it finds this entry on the next packet either way).
        let mut fwd_key = fkey;
        fwd_key.policy = ct_policy;
        // The packet in hand is this flow's first, and it is a forward one — so
        // the forward entry starts at one packet rather than at zero. Without
        // this every flow's count is short by its own opening packet, which is
        // exactly the packet an operator looks for when a connection fails.
        let _ = publish_nat(
            &fwd_key,
            u32::from_ne_bytes(backend.ip),
            nat_ports(backend.port, 0),
            0,
            nat_meta(0, lifetime, bytes),
        );
        if router_nat {
            if ct_router_open(&fwd_key, control).failed() {
                bump(Counter::FirewallStateWriteFailed);
                bump(Counter::DroppedRule);
                return Ok(Some(xdp_action::XDP_DROP));
            }
        }
    } else {
        // The reply tuple belongs to a live foreign flow (or the map refused
        // the write): DNAT without a reverse entry would hand that flow's
        // replies to the wrong client. Refuse; a retransmission retries.
        bump(Counter::DroppedRule);
        return Ok(Some(xdp_action::XDP_DROP));
    }
    // Clear the backend's reply through its own zone's stateful firewall, which on
    // a deny-by-default internal zone would otherwise drop it before the rewrite
    // above is ever reached. The entry goes under the policy that reply *arrives*
    // on — supplied by the control plane, which knows which zone owns the pool's
    // segment — because "is this flow admitted" is a per-policy question, unlike
    // the direction-agnostic "what rewrite does it need" that conntrack answers.
    // `0` means the control plane could not derive it; the reply then depends on the
    // internal zone's outbound posture, which an ordinary configuration permits.
    if router_nat && service.reply_policy != 0 {
        let mut akey = rkey;
        akey.policy = service.reply_policy;
        if ct_seed_reply(&akey, control).failed() {
            bump(Counter::FirewallStateWriteFailed);
            bump(Counter::DroppedRule);
            return Ok(Some(xdp_action::XDP_DROP));
        }
    }

    // DNAT this first packet to the chosen backend.
    let nat = plan_nat(
        dst_addr,
        dst_port,
        backend.ip,
        backend.port,
        ip_checksum,
        old_l4,
        proto,
    );
    apply_nat(ctx, &nat, false, proto)?;
    bump(Counter::LoadBalanced);
    Ok(Some(xdp_action::XDP_PASS))
}

/// DNAT a **new** inbound flow to its configured port-forward target. Mirrors the
/// new-connection branch of [`try_load_balance`] but for a 1:1 forward (no
/// backend pool): rewrite the destination to the internal host, and record a
/// `CONNTRACK` forward entry (so later packets DNAT) plus a reverse entry (so the
/// internal host's reply SNATs its source back to us). The reverse flow is also
/// recorded in `FW_FLOWS` so it passes a deny-by-default internal zone. Returns
/// `None` for a flow already in conntrack (handled by [`try_load_balance`]).
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn try_port_forward(
    ctx: &XdpContext,
    ihl_bytes: usize,
    src_addr: [u8; 4],
    dst_addr: [u8; 4],
    src_port: u16,
    dst_port: u16,
    proto: u8,
    ip_checksum: u16,
    target: PortFwd,
) -> Result<Option<u32>, ()> {
    if (proto != ip_proto::TCP && proto != ip_proto::UDP) || ihl_bytes != Ipv4Hdr::LEN {
        return Ok(None);
    }
    // Hairpin (NAT reflection) guard: a reflection entry programmed under an
    // internal zone's policy carries `match_dst` = the box's public address, so it
    // must only fire for an internal client dialling the public IP — never for
    // internal-to-internal traffic to the same port. Plain appliance DNAT also
    // requires a real local address; transit Fabric rules can opt out.
    let local = !target.requires_local_destination()
        || local_ipv4_destination(ingress::ifindex(), dst_addr);
    if !target.matches_destination(dst_addr, local) {
        return Ok(None);
    }
    // When set, also SNAT the source to `snat_ip` so the internal server's reply
    // routes back through the box (else it would answer the client directly with
    // its real address and the client would drop the unexpected source).
    let hairpin = target.snat_ip != [0u8; 4];
    // Router NAT keys its conntrack under the policy-independent namespace so the
    // reply — which enters through the internal zone's (different) policy — still
    // matches. See [`ROUTER_NAT_POLICY`].
    let fkey = FlowKey::new(
        ROUTER_NAT_POLICY,
        src_addr,
        dst_addr,
        src_port,
        dst_port,
        proto,
    );
    // Only a live translation can defer to try_load_balance. Physical expiry
    // entries are retained by account_flow; treating mere presence as live
    // would strand this configured forward forever after its idle timeout.
    // Re-admission uses the existing policy-authorized publication below; this
    // is not an atomic repair of that paired publication or its writer races.
    if nat_binding_live(&fkey) {
        return Ok(None);
    }
    // DP-08: a forwarded port admits new TCP connections, not arbitrary
    // segments. A spoofed ACK flood must not insert bindings that evict the
    // shared LRU map's live entries.
    let control = if proto == ip_proto::TCP {
        unsafe { *ptr_at::<u8>(ctx, O_TCP_FLAGS)? }
    } else {
        0
    };
    if proto == ip_proto::TCP && !FirewallState::is_opener(proto, control) {
        bump(Counter::NatOpenerRequired);
        bump(Counter::DroppedRule);
        return Ok(Some(xdp_action::XDP_DROP));
    }

    let l4_csum_off = if proto == ip_proto::TCP {
        O_TCP_CSUM
    } else {
        O_UDP_CSUM
    };
    let old_l4 = {
        let ptr: *const [u8; 2] = unsafe { ptr_at(ctx, l4_csum_off)? };
        u16::from_be_bytes(unsafe { *ptr })
    };
    let target_port = if target.port == 0 {
        dst_port
    } else {
        target.port
    };

    // Reverse first, then forward — a partial-failure self-heal (M2, see
    // try_load_balance): the forward entry (which makes the conntrack fast path
    // in try_load_balance fire) is only created once the reverse entry exists, so
    // a full-table failure leaves neither and the next packet retries both.
    // Reverse: the reply (internal host -> client) SNATs its source back to the
    // original destination (our public ip:port). A hairpin flow's reply goes to
    // snat_ip on a source port claimed for this client (DP-23), and its reverse
    // entry also un-DNATs that port back to the client's own address and port.
    let (reply_dst, reply_port, reverse_ready) = if hairpin {
        let port = claim_hairpin_port(&fkey, &target, control);
        if port == 0 {
            bump(Counter::EgressNatNoCandidate);
            bump(Counter::DroppedRule);
            return Ok(Some(xdp_action::XDP_DROP));
        }
        (target.snat_ip, port, true)
    } else {
        let rkey = FlowKey::new(
            ROUTER_NAT_POLICY,
            target.ip,
            src_addr,
            target_port,
            src_port,
            proto,
        );
        let published = publish_nat(
            &rkey,
            u32::from_ne_bytes(dst_addr),
            nat_ports(dst_port, 0),
            0,
            nat_meta(
                FlowState::REVERSE | NAT_CLAIM,
                nat_lifetime::opening(proto, control),
                0,
            ),
        );
        (src_addr, src_port, published)
    };
    let rkey = FlowKey::new(
        ROUTER_NAT_POLICY,
        target.ip,
        reply_dst,
        target_port,
        reply_port,
        proto,
    );
    if !reverse_ready {
        // As in try_load_balance: never DNAT without our own reverse entry.
        bump(Counter::DroppedRule);
        return Ok(Some(xdp_action::XDP_DROP));
    }
    {
        // Forward: rewrite subsequent packets of this flow. The packet in hand is
        // this flow's first and travels forward, so the entry opens with it
        // already accounted rather than losing it.
        // A hairpin forward also SNATs src -> snat_ip:<claimed port>.
        let (second_ip, second_port) = if hairpin {
            (u32::from_ne_bytes(target.snat_ip), reply_port)
        } else {
            (0, 0)
        };
        let _ = publish_nat(
            &fkey,
            u32::from_ne_bytes(target.ip),
            nat_ports(target.port, second_port),
            second_ip,
            nat_meta(
                0,
                nat_lifetime::opening(proto, control),
                (ctx.data_end() - ctx.data()) as u64,
            ),
        );
        if ct_router_open(&fkey, control).failed() {
            bump(Counter::FirewallStateWriteFailed);
            bump(Counter::DroppedRule);
            return Ok(Some(xdp_action::XDP_DROP));
        }
    }
    // Clear the reply through the internal zone's stateful firewall. The entry goes
    // under the policy that reply *arrives* on, not the router-NAT namespace the
    // conntrack entries use: the firewall asks a per-policy question ("is this flow
    // admitted here"), so it looks the flow up under the arriving packet's own
    // policy and cannot search a second namespace — see the comment on
    // `established` in `try_velstra`. `0` means the control plane could not derive
    // the zone owning `target.ip`; the reply then relies on the internal zone's
    // outbound posture, which an ordinary configuration permits.
    if target.reply_policy != 0 {
        let mut akey = rkey;
        akey.policy = target.reply_policy;
        if ct_seed_reply(&akey, control).failed() {
            bump(Counter::FirewallStateWriteFailed);
            bump(Counter::DroppedRule);
            return Ok(Some(xdp_action::XDP_DROP));
        }
    }

    // DNAT this first packet; a hairpin flow additionally SNATs the source, its
    // checksum chained onto the DNAT's repaired checksums.
    let nat = plan_nat(
        dst_addr,
        dst_port,
        target.ip,
        target.port,
        ip_checksum,
        old_l4,
        proto,
    );
    apply_nat(ctx, &nat, false, proto)?;
    if hairpin {
        let key = FlowKey::new(0, src_addr, nat.new_ip, src_port, nat.new_port, proto);
        if !deferred_nat::queue(&key, target.snat_ip, reply_port) {
            return Ok(Some(xdp_action::XDP_DROP));
        }
    }
    bump(Counter::LoadBalanced);
    Ok(Some(xdp_action::XDP_PASS))
}

/// Offset of the first TCP option byte, valid only for a 20-byte TCP header.
const O_TCP_OPT: usize = O_TCP_URG + 2; // 54

/// The MSS a client advertised, read at a **fixed** offset.
///
/// A SYN's options are a variable-length list, and walking one means a loop the
/// verifier has to bound and a chain of data-dependent offsets — the pattern
/// this program deliberately avoids everywhere else. It is also unnecessary:
/// every mainstream stack puts the MSS option first, immediately after the
/// twenty fixed bytes, because it is the option that must not be missed. So the
/// probe looks exactly there and nowhere else.
///
/// A SYN that puts something else first simply reads as "no MSS advertised" and
/// gets the conservative default. That is a throughput choice for an unusual
/// client, never a correctness one — which is what makes the shortcut safe.
#[inline(always)]
fn client_mss(ctx: &XdpContext) -> Option<u16> {
    let data_off = unsafe { *ptr_at::<u8>(ctx, O_TCP_OFF).ok()? };
    if (data_off >> 4) < 6 {
        return None;
    }
    let opt = unsafe { *ptr_at::<[u8; 4]>(ctx, O_TCP_OPT).ok()? };
    // Kind 2 (maximum segment size), length 4.
    if opt[0] != 2 || opt[1] != 4 {
        return None;
    }
    Some(u16::from_be_bytes([opt[2], opt[3]]))
}

/// Write a synthesised TCP segment over the packet in hand.
///
/// The addresses and ports are the ones to *write*, so the caller decides
/// whether the segment faces back the way the packet came or continues onward.
/// `reflect` additionally swaps the Ethernet addresses, which is what makes an
/// `XDP_TX` land back at the sender.
///
/// The frame is never shortened: the IP total length is set to the synthesised
/// segment's, and any trailing bytes of a longer original are ignored by the
/// receiver — the same trick [`reject_packet`] uses. It *is* grown when a
/// four-byte MSS option will not fit, which is the ordinary case for a bare ACK.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn write_synth(
    ctx: &XdpContext,
    plan: TcpSynth,
    new_src: [u8; 4],
    new_dst: [u8; 4],
    new_sport: u16,
    new_dport: u16,
    reflect: bool,
) -> Result<(), ()> {
    let want_mss = plan.mss.is_some();
    // A bare ACK is 54 bytes and an MSS option needs four more. Growing the tail
    // invalidates every packet pointer, so it happens before anything is read.
    if want_mss && ctx.data() + O_TCP_OPT + 4 > ctx.data_end() {
        let grow = (O_TCP_OPT + 4).saturating_sub(ctx.data_end() - ctx.data()) as i32;
        if unsafe { bpf_xdp_adjust_tail(ctx.ctx, grow) } != 0 {
            return Err(());
        }
    }

    let (eth_dst, eth_src) = if reflect {
        (unsafe { *ptr_at::<[u8; 6]>(ctx, O_ETH_DST)? }, unsafe {
            *ptr_at::<[u8; 6]>(ctx, O_ETH_SRC)?
        })
    } else {
        ([0u8; 6], [0u8; 6])
    };

    let data = ctx.data();
    let data_end = ctx.data_end();
    if data + O_TCP_OPT + 4 > data_end {
        return Err(());
    }
    // SAFETY: the check above proves every byte through the first option word is
    // in bounds; all writes below are at constant offsets from one pointer.
    unsafe {
        if reflect {
            *((data + O_ETH_DST) as *mut [u8; 6]) = eth_src;
            *((data + O_ETH_SRC) as *mut [u8; 6]) = eth_dst;
        }
        *((data + O_IP_SRC) as *mut [u8; 4]) = new_src;
        *((data + O_IP_DST) as *mut [u8; 4]) = new_dst;
        // The synthesized header's checksum covers TOS zero, not the incoming
        // packet's DSCP/ECN. Leaving it in place makes the reply invalid.
        *((data + O_IP_TOS) as *mut u8) = 0;
        *((data + O_IP_TOTLEN) as *mut [u8; 2]) = plan.total_len.to_be_bytes();
        *((data + O_IP_ID) as *mut [u8; 2]) = [0, 0];
        *((data + O_IP_FRAG) as *mut [u8; 2]) = [0, 0];
        *((data + O_IP_TTL) as *mut u8) = 64;
        *((data + O_IP_PROTO) as *mut u8) = ip_proto::TCP;
        *((data + O_IP_CSUM) as *mut [u8; 2]) = plan.ip_checksum.to_be_bytes();
        *((data + O_L4_SPORT) as *mut [u8; 2]) = new_sport.to_be_bytes();
        *((data + O_L4_DPORT) as *mut [u8; 2]) = new_dport.to_be_bytes();
        *((data + O_TCP_SEQ) as *mut [u8; 4]) = plan.seq.to_be_bytes();
        *((data + O_TCP_ACK) as *mut [u8; 4]) = plan.ack.to_be_bytes();
        *((data + O_TCP_OFF) as *mut u8) = plan.data_offset << 4;
        *((data + O_TCP_FLAGS) as *mut u8) = plan.flags;
        *((data + O_TCP_WIN) as *mut [u8; 2]) = plan.window.to_be_bytes();
        *((data + O_TCP_CSUM) as *mut [u8; 2]) = plan.tcp_checksum.to_be_bytes();
        *((data + O_TCP_URG) as *mut [u8; 2]) = [0, 0];
        // The option area is written whether or not it is used: leaving a
        // stale four bytes there would be read as an option by the receiver
        // when `data_offset` says six, and as padding when it says five.
        let opt: [u8; 4] = match plan.mss {
            Some(m) => [2, 4, (m >> 8) as u8, m as u8],
            None => [0; 4],
        };
        *((data + O_TCP_OPT) as *mut [u8; 4]) = opt;
    }
    Ok(())
}

/// Rewrite a 32-bit TCP header field (sequence or acknowledgement) and repair
/// the segment's checksum, both at constant offsets.
#[inline(always)]
fn write_tcp_u32(ctx: &XdpContext, offset: usize, old: u32, new: u32) -> Result<(), ()> {
    if old == new {
        return Ok(());
    }
    let check = u16::from_be_bytes(unsafe { *ptr_at::<[u8; 2]>(ctx, O_TCP_CSUM)? });
    let repaired = csum_replace_u32(check, old, new);
    let data = ctx.data();
    if data + O_TCP_URG + 2 > ctx.data_end() {
        return Err(());
    }
    // SAFETY: bounds proved above; both offsets are constants inside the header.
    unsafe {
        *((data + offset) as *mut [u8; 4]) = new.to_be_bytes();
        *((data + O_TCP_CSUM) as *mut [u8; 2]) = repaired.to_be_bytes();
    }
    Ok(())
}

/// What [`try_synproxy`] did with a segment.
///
/// Every variant is a bare tag, so `Result<SynProxyStep, ()>` is one word that
/// each return path writes whole. It used to carry the XDP action in
/// `Done(u32)`: a tag plus a payload register only the `Done` paths wrote,
/// which LLVM was free to copy before testing the tag. The verifier refuses
/// any read of a register no path has written ("R3 !read_ok"), and
/// `velstra_forward` built with the nightly-2025-06-15 frontend and LLVM 21's
/// bpf-linker did exactly that.
enum SynProxyStep {
    /// Forward it through the ordinary path: not a proxied segment, or one
    /// whose TCP sequence fields were translated in place.
    Continue,
    /// The ACK that proved the client was rewritten into the SYN that opens
    /// the server's connection. Its IP header is new — TTL, identification,
    /// length and checksum — so the stages after the proxy must read it from
    /// the packet, not from the copy taken before.
    Opened,
    /// Answered here: the reply leaves through the ingress port (`XDP_TX`).
    Answered,
    /// Dropped here.
    Dropped,
}

/// C15 **SYN proxy**. See [`SynProxyStep`] for the outcomes.
///
/// Both directions of a proxied connection pass through here, distinguished by
/// which end of the packet carries the protected port. Everything else is
/// untouched: a port with no proxy configured costs one failed hash lookup.
/// `forwarded` says a port-forward applies to the packet, so the server answers
/// from the port it forwards to rather than the one the client dialled.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn try_synproxy(
    ctx: &XdpContext,
    ihl_bytes: usize,
    policy_id: PolicyId,
    src_addr: [u8; 4],
    dst_addr: [u8; 4],
    src_port: u16,
    dst_port: u16,
    proto: u8,
    forwarded: bool,
) -> Result<SynProxyStep, ()> {
    // Only TCP over a plain 20-byte IPv4 header: every offset below is a
    // compile-time constant, which is what the verifier accepts.
    if proto != ip_proto::TCP || ihl_bytes != Ipv4Hdr::LEN {
        return Ok(SynProxyStep::Continue);
    }
    let Some(secret) = syn_secret() else {
        return Ok(SynProxyStep::Continue);
    };

    // The two directions are resolved one after the other, never together, and
    // each result is copied out of the map before the next lookup happens. Two
    // live lookups of the *same* map across a merge point is precisely what LLVM
    // folds into a bitwise-OR on a map-value pointer — which the verifier
    // rejects outright (`R7 pointer |= pointer prohibited`). The same trap is
    // documented on `port_forward_exists`, and the same discipline answers it.
    // The client's half is scoped to the policy its SYN arrives under (DP-31);
    // the server's half arrives under the server's policy, so it asks whether
    // any policy proxies the port.
    if let Some(cfg) = synproxy_cfg(policy_id, dst_port) {
        let flags = unsafe { *ptr_at::<u8>(ctx, O_TCP_FLAGS)? };
        let seq = u32::from_be_bytes(unsafe { *ptr_at::<[u8; 4]>(ctx, O_TCP_SEQ)? });
        let ack = u32::from_be_bytes(unsafe { *ptr_at::<[u8; 4]>(ctx, O_TCP_ACK)? });
        // Both halves key the connection by the port the SERVER uses, the one
        // its packets carry on the way back: the client's when a forward keeps
        // it, the forward's target when it remaps one (8080 -> 80).
        let service_port = if forwarded {
            server_port(policy_id, dst_port)
        } else {
            dst_port
        };
        return synproxy_client(
            ctx,
            secret,
            cfg,
            src_addr,
            dst_addr,
            src_port,
            dst_port,
            service_port,
            flags,
            seq,
            ack,
        );
    }
    if !synproxy_protects(src_port) {
        return Ok(SynProxyStep::Continue);
    }
    let flags = unsafe { *ptr_at::<u8>(ctx, O_TCP_FLAGS)? };
    let seq = u32::from_be_bytes(unsafe { *ptr_at::<[u8; 4]>(ctx, O_TCP_SEQ)? });
    synproxy_server(
        ctx, policy_id, src_addr, dst_addr, src_port, dst_port, flags, seq,
    )
}

/// The port a server behind the port-forward for `port` answers from: the
/// forward's target port, or `port` itself when the forward keeps it. Only the
/// port is read out of the map value — copying the whole forward would cost
/// the forwarding tail stack it does not have — and it leaves as a plain
/// scalar, so no map-value pointer outlives the lookup (see the note in
/// [`try_synproxy`]).
#[inline(always)]
fn server_port(policy: PolicyId, port: u16) -> u16 {
    let key = ScopedPortKey::new(policy, ip_proto::TCP, port);
    match unsafe { PORT_FORWARDS.get(key) } {
        Some(target) if target.port != 0 => target.port,
        _ => port,
    }
}

/// The proxy configured for a port for clients arriving under `policy`,
/// copied out of the map immediately.
#[inline(always)]
fn synproxy_cfg(policy: PolicyId, port: u16) -> Option<SynProxyCfg> {
    unsafe { SYNPROXY.get(&SynProxyKey::tcp(policy, port)) }.copied()
}

/// Whether any policy proxies a port — the server's half. A plain bool from
/// the lookup discriminant, so no map-value pointer outlives the call. See the
/// note in [`try_synproxy`] for why that matters.
#[inline(always)]
fn synproxy_protects(port: u16) -> bool {
    unsafe { SYNPROXY.get(&SynProxyKey::server_side(port)) }.is_some()
}

/// The client-facing half: answer a SYN with a cookie, admit an ACK that
/// returns a valid one, and translate the acknowledgements of an admitted
/// connection into the server's sequence space. `service_port` is the port
/// the server's half will see (see [`server_port`]); the cookie stays bound to
/// the port the client dialled.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn synproxy_client(
    ctx: &XdpContext,
    secret: [u64; 2],
    cfg: SynProxyCfg,
    src_addr: [u8; 4],
    dst_addr: [u8; 4],
    src_port: u16,
    dst_port: u16,
    service_port: u16,
    flags: u8,
    seq: u32,
    ack: u32,
) -> Result<SynProxyStep, ()> {
    let epoch = epoch_of(unsafe { bpf_ktime_get_ns() });

    // A bare SYN is answered, never forwarded, and costs no state at all. This
    // is the entire defence: a flood of these buys the attacker one reply each.
    if flags & tcp_flags::SYN != 0 && flags & tcp_flags::ACK == 0 {
        let advertised = client_mss(ctx).unwrap_or(cfg.mss);
        let cookie = make_cookie(
            secret, src_addr, dst_addr, src_port, dst_port, epoch, advertised,
        );
        let plan = plan_syn_ack(src_addr, dst_addr, src_port, dst_port, seq, cookie, cfg.mss);
        write_synth(ctx, plan, dst_addr, src_addr, dst_port, src_port, true)?;
        bump(Counter::SynproxyChallenged);
        return Ok(SynProxyStep::Answered);
    }

    let key = syn_flow_key(src_addr, src_port, service_port);
    if let Some(flow) = unsafe { SYN_FLOWS.get(&key) }.copied() {
        if !flow.is_spliced() {
            // The server has not answered yet, so there is no sequence space to
            // translate into. Dropping is right: TCP retransmits, and by then
            // the splice is done. Forwarding untranslated would corrupt it.
            return Ok(SynProxyStep::Dropped);
        }
        let translated = translate_to_server(ack, flow.delta);
        write_tcp_u32(ctx, O_TCP_ACK, ack, translated)?;
        return Ok(SynProxyStep::Continue);
    }

    // No state: this must be the ACK that completes the handshake we faked.
    if flags & tcp_flags::ACK == 0 || flags & tcp_flags::SYN != 0 {
        bump(Counter::SynproxyRejected);
        return Ok(SynProxyStep::Dropped);
    }
    let cookie = ack.wrapping_sub(1);
    let Some(mss) = check_cookie(
        secret, src_addr, dst_addr, src_port, dst_port, epoch, cookie,
    ) else {
        bump(Counter::SynproxyRejected);
        return Ok(SynProxyStep::Dropped);
    };

    // The client is real. Open the connection to the server by turning this very
    // ACK into the SYN it stands for — carrying the client's own initial
    // sequence number, so only the server's direction ever needs translating.
    let client_isn = seq.wrapping_sub(1);
    let _ = SYN_FLOWS.insert(&key, &SynFlow::pending(cookie, client_isn), 0);
    let policy = unsafe { IFACE_POLICY.get(&(ingress::ifindex())) }
        .copied()
        .unwrap_or(0);
    if ct_cookie_admitted(
        &FlowKey::new(
            policy,
            src_addr,
            dst_addr,
            src_port,
            dst_port,
            ip_proto::TCP,
        ),
        ingress::ifindex(),
    )
    .failed()
    {
        // Pending SYN state may remain. Fail closed rather than deleting a key
        // another packet may already own; transactional recovery is separate.
        bump(Counter::FirewallStateWriteFailed);
        bump(Counter::SynproxyRejected);
        return Ok(SynProxyStep::Dropped);
    }
    let plan = plan_server_syn(src_addr, dst_addr, src_port, dst_port, client_isn, mss);
    write_synth(ctx, plan, src_addr, dst_addr, src_port, dst_port, false)?;
    bump(Counter::SynproxyAdmitted);
    // Fall through: the ordinary path forwards this SYN, applying whatever
    // destination NAT and routing the configuration calls for.
    Ok(SynProxyStep::Opened)
}

/// The server-facing half: complete the handshake the server thinks it is
/// having, and translate its sequence numbers back into the space the client
/// was promised. `policy` is the one the server's packet arrived under.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn synproxy_server(
    ctx: &XdpContext,
    policy: PolicyId,
    src_addr: [u8; 4],
    dst_addr: [u8; 4],
    src_port: u16,
    dst_port: u16,
    flags: u8,
    seq: u32,
) -> Result<SynProxyStep, ()> {
    // Here the client is the packet's *destination*.
    let key = syn_flow_key(dst_addr, dst_port, src_port);
    let Some(mut flow) = unsafe { SYN_FLOWS.get(&key) }.copied() else {
        return Ok(SynProxyStep::Continue);
    };

    if flags & tcp_flags::SYN != 0 && flags & tcp_flags::ACK != 0 {
        // The server chose its own initial sequence number; record how far it
        // sits from the cookie the client was given, and finish the handshake
        // on the client's behalf. The SYN-ACK itself goes no further — the
        // client was answered long ago.
        if !flow.is_spliced() {
            flow.splice(seq);
            let _ = SYN_FLOWS.insert(&key, &flow, 0);
            bump(Counter::SynproxySpliced);
        }
        // The ACK below never crosses an egress hook, so the state the
        // server's own packets are judged by learns of it here. Without this
        // the connection stays half-open for the firewall until the client
        // sends something, and a server that speaks first is refused. Fail
        // closed as the client half does: the server retransmits its SYN-ACK.
        if ct_synproxy_acked(&FlowKey::new(
            policy,
            src_addr,
            dst_addr,
            src_port,
            dst_port,
            ip_proto::TCP,
        ))
        .failed()
        {
            bump(Counter::FirewallStateWriteFailed);
            return Ok(SynProxyStep::Dropped);
        }
        let plan = plan_server_ack(src_addr, dst_addr, src_port, dst_port, seq, flow.client_isn);
        write_synth(ctx, plan, dst_addr, src_addr, dst_port, src_port, true)?;
        return Ok(SynProxyStep::Answered);
    }

    if flow.is_spliced() {
        let translated = translate_to_client(seq, flow.delta);
        write_tcp_u32(ctx, O_TCP_SEQ, seq, translated)?;
    }
    Ok(SynProxyStep::Continue)
}

/// Phase 3 **reject**: actively refuse a packet. For a TCP segment, rewrite the
/// frame in place into a RST aimed back at the sender and `XDP_TX` it, so the
/// peer gets an immediate "connection refused" instead of a timeout. Non-TCP (or
/// option-bearing) packets drop instead — an ICMP destination-unreachable
/// response is a follow-up. A packet that is itself a RST is dropped without
/// reply, to avoid two rejecting firewalls trading RSTs forever.
///
/// The RST's sequence/ack/flags and checksums come from the pure, unit-tested
/// [`plan_tcp_rst`]; this only swaps the L2/L3/L4 endpoints and writes the
/// computed fields at constant offsets through one freshly bounds-checked
/// pointer. The frame keeps its length, see [`answer`].
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn reject_packet(
    ctx: &XdpContext,
    ihl_bytes: usize,
    src_addr: [u8; 4],
    dst_addr: [u8; 4],
    src_port: u16,
    dst_port: u16,
    proto: u8,
) -> Result<u32, ()> {
    // Reject needs a standard 20-byte IPv4 header (no options) to rewrite.
    if ihl_bytes != Ipv4Hdr::LEN {
        bump(Counter::Rejected);
        return Ok(xdp_action::XDP_DROP);
    }
    // Non-TCP is answered with an ICMP port-unreachable (UDP only; ICMP and other
    // protocols drop, to avoid ICMP-error-to-error loops and amplification).
    if proto != ip_proto::TCP {
        return reject_icmp_unreachable(ctx, src_addr, dst_addr, proto);
    }

    // Read the incoming TCP fields + IP total length (each bounds-checked).
    let in_seq = u32::from_be_bytes(unsafe { *ptr_at::<[u8; 4]>(ctx, O_TCP_SEQ)? });
    let in_ack = u32::from_be_bytes(unsafe { *ptr_at::<[u8; 4]>(ctx, O_TCP_ACK)? });
    let data_off = unsafe { *ptr_at::<u8>(ctx, O_TCP_OFF)? };
    let in_flags = unsafe { *ptr_at::<u8>(ctx, O_TCP_FLAGS)? };
    let total_len = u16::from_be_bytes(unsafe { *ptr_at::<[u8; 2]>(ctx, O_IP_TOTLEN)? });

    // Never answer a RST with a RST.
    if in_flags & tcp_flags::RST != 0 {
        bump(Counter::Rejected);
        return Ok(xdp_action::XDP_DROP);
    }

    // Sequence space the sender consumed: payload + 1 per SYN/FIN.
    let tcp_hdr_len = ((data_off >> 4) as u16) * 4;
    let payload_len = total_len.saturating_sub(Ipv4Hdr::LEN as u16 + tcp_hdr_len) as u32;
    let syn = (in_flags & tcp_flags::SYN != 0) as u32;
    let fin = (in_flags & tcp_flags::FIN != 0) as u32;
    let seg_len = payload_len + syn + fin;

    let rst = plan_tcp_rst(
        src_addr, dst_addr, src_port, dst_port, in_seq, in_ack, in_flags, seg_len,
    );

    // The original MACs, to swap them on the response.
    let eth_dst = unsafe { *ptr_at::<[u8; 6]>(ctx, O_ETH_DST)? };
    let eth_src = unsafe { *ptr_at::<[u8; 6]>(ctx, O_ETH_SRC)? };

    if answer::is_refused_merged(ctx) {
        bump(Counter::Rejected);
        return Ok(xdp_action::XDP_DROP);
    }

    // Rewrite the frame in place into the RST, through one freshly bounds-checked
    // pointer at constant offsets (the verifier-friendly packet-write pattern).
    let data = ctx.data();
    let data_end = ctx.data_end();
    if data + O_TCP_URG + 2 > data_end {
        return Ok(xdp_action::XDP_DROP);
    }
    // SAFETY: the check above proves all bytes through the TCP urgent pointer
    // (offset 54) are in-bounds; every write below is at a constant offset.
    unsafe {
        // Ethernet: swap source/destination.
        *((data + O_ETH_DST) as *mut [u8; 6]) = eth_src;
        *((data + O_ETH_SRC) as *mut [u8; 6]) = eth_dst;
        // IPv4: swap addresses, fix length/ttl/proto/checksum, clear id+frag.
        *((data + O_IP_SRC) as *mut [u8; 4]) = dst_addr;
        *((data + O_IP_DST) as *mut [u8; 4]) = src_addr;
        // plan_tcp_rst computes a fresh TOS-zero IPv4 header. Do not retain the
        // rejected SYN's DSCP/ECN under that checksum (OSQA-169).
        *((data + O_IP_TOS) as *mut u8) = 0;
        *((data + O_IP_TOTLEN) as *mut [u8; 2]) = 40u16.to_be_bytes();
        *((data + O_IP_ID) as *mut [u8; 2]) = [0, 0];
        *((data + O_IP_FRAG) as *mut [u8; 2]) = [0, 0];
        *((data + O_IP_TTL) as *mut u8) = 64;
        *((data + O_IP_PROTO) as *mut u8) = ip_proto::TCP;
        *((data + O_IP_CSUM) as *mut [u8; 2]) = rst.ip_checksum.to_be_bytes();
        // TCP: swap ports, new seq/ack/flags, zero window/urgent, data offset 5.
        *((data + O_L4_SPORT) as *mut [u8; 2]) = dst_port.to_be_bytes();
        *((data + O_L4_DPORT) as *mut [u8; 2]) = src_port.to_be_bytes();
        *((data + O_TCP_SEQ) as *mut [u8; 4]) = rst.seq.to_be_bytes();
        *((data + O_TCP_ACK) as *mut [u8; 4]) = rst.ack.to_be_bytes();
        *((data + O_TCP_OFF) as *mut u8) = 5 << 4;
        *((data + O_TCP_FLAGS) as *mut u8) = rst.flags;
        *((data + O_TCP_WIN) as *mut [u8; 2]) = [0, 0];
        *((data + O_TCP_CSUM) as *mut [u8; 2]) = rst.tcp_checksum.to_be_bytes();
        *((data + O_TCP_URG) as *mut [u8; 2]) = [0, 0];
    }
    bump(Counter::Rejected);
    Ok(xdp_action::XDP_TX)
}

/// Answer a rejected **UDP** packet with an ICMP destination-unreachable /
/// port-unreachable (type 3, code 3), reflected back out the ingress interface.
///
/// The response quotes the offending packet's IP header + first 8 bytes in the
/// ICMP body. They move from [14..42] to [42..70], and the fresh Ethernet + IP +
/// ICMP headers take their place. A frame shorter than the response grows by these
/// headers, and none shrinks, see [`answer`]. Non-UDP protocols (including ICMP,
/// to avoid error-to-error loops) drop.
#[inline(always)]
fn reject_icmp_unreachable(
    ctx: &XdpContext,
    src_addr: [u8; 4],
    dst_addr: [u8; 4],
    proto: u8,
) -> Result<u32, ()> {
    if proto != ip_proto::UDP {
        bump(Counter::Rejected);
        return Ok(xdp_action::XDP_DROP);
    }

    // The original MACs, read before we overwrite them.
    let eth_dst = unsafe { *ptr_at::<[u8; 6]>(ctx, O_ETH_DST)? };
    let eth_src = unsafe { *ptr_at::<[u8; 6]>(ctx, O_ETH_SRC)? };
    let plan = plan_icmp_unreachable(src_addr, dst_addr);
    let (new_src, new_dst) = (dst_addr, src_addr);

    if answer::is_refused_merged(ctx) {
        bump(Counter::Rejected);
        return Ok(xdp_action::XDP_DROP);
    }
    let quote = unsafe { *ptr_at::<[u8; ICMP_UNREACH_QUOTE]>(ctx, O_IP)? };
    if answer::fits(ctx, ICMP_UNREACH_FRAME, ICMP_UNREACH_PREPEND).is_err() {
        bump(Counter::Malformed);
        return Ok(xdp_action::XDP_DROP);
    }

    // Full response: eth(14) + IP(20) + ICMP(8) + quote(28) = 70 bytes. One
    // bounds check, then every write is at a constant offset through `data`.
    let data = ctx.data();
    let data_end = ctx.data_end();
    if data + ICMP_UNREACH_FRAME > data_end {
        return Ok(xdp_action::XDP_DROP);
    }
    // SAFETY: the check proves all 70 bytes from `data` are in-bounds.
    unsafe {
        *((data + O_IP + ICMP_UNREACH_PREPEND) as *mut [u8; ICMP_UNREACH_QUOTE]) = quote;
        // Ethernet [0..14]: swap the original MACs; IPv4 ethertype.
        *((data + O_ETH_DST) as *mut [u8; 6]) = eth_src;
        *((data + O_ETH_SRC) as *mut [u8; 6]) = eth_dst;
        *((data + O_IP - 2) as *mut [u8; 2]) = ETHERTYPE_IPV4.to_be_bytes();
        // IPv4 [14..34]: version/IHL, zeroed DSCP/len/id/frag, TTL, ICMP, csum,
        // swapped addresses.
        *((data + O_IP) as *mut u8) = 0x45;
        *((data + O_IP + 1) as *mut u8) = 0;
        *((data + O_IP_TOTLEN) as *mut [u8; 2]) = ICMP_UNREACH_TOTAL_LEN.to_be_bytes();
        *((data + O_IP_ID) as *mut [u8; 2]) = [0, 0];
        *((data + O_IP_FRAG) as *mut [u8; 2]) = [0, 0];
        *((data + O_IP_TTL) as *mut u8) = 64;
        *((data + O_IP_PROTO) as *mut u8) = ip_proto::ICMP;
        *((data + O_IP_CSUM) as *mut [u8; 2]) = plan.ip_checksum.to_be_bytes();
        *((data + O_IP_SRC) as *mut [u8; 4]) = new_src;
        *((data + O_IP_DST) as *mut [u8; 4]) = new_dst;
        // ICMP [34..42]: type, code, checksum placeholder, unused.
        *((data + O_L4) as *mut u8) = icmp::DEST_UNREACHABLE;
        *((data + O_L4 + 1) as *mut u8) = icmp::PORT_UNREACHABLE;
        *((data + O_L4 + 2) as *mut [u8; 2]) = [0, 0];
        *((data + O_L4 + 4) as *mut [u8; 4]) = [0, 0, 0, 0];
    }
    // ICMP checksum over its 8-byte header + the 28-byte embedded body [34..70].
    // SAFETY: [34..70] is within the 70 bytes proven in-bounds above.
    let message = unsafe { *((data + O_L4) as *const [u8; 36]) };
    let csum = icmp_checksum(&message);
    // SAFETY: the checksum field [36..38] is within the same proven bounds.
    unsafe {
        *((data + O_L4 + 2) as *mut [u8; 2]) = csum.to_be_bytes();
    }

    bump(Counter::Rejected);
    Ok(xdp_action::XDP_TX)
}

/// Apply a [`Rewrite`] to the packet in place and redirect it out of the target
/// interface. Writes go through one freshly bounds-checked `data` pointer at
/// constant offsets (the verifier-friendly packet-write pattern).
#[inline(always)]
fn forward(ctx: &XdpContext, rewrite: Rewrite) -> Result<u32, ()> {
    let data = ctx.data();
    let data_end = ctx.data_end();

    unsafe {
        if let Some(new_ttl) = rewrite.new_ttl {
            // Router mode: rewrite L2 addresses + IPv4 TTL + header checksum.
            // Furthest byte touched is the IPv4 checksum at O_IP_CSUM..+2.
            if data + O_IP_CSUM + 2 > data_end {
                return Err(());
            }
            *((data + O_ETH_DST) as *mut [u8; 6]) = rewrite.dst_mac;
            *((data + O_ETH_SRC) as *mut [u8; 6]) = rewrite.src_mac;
            *((data + O_IP_TTL) as *mut u8) = new_ttl;
            *((data + O_IP_CSUM) as *mut [u8; 2]) = rewrite.new_checksum.to_be_bytes();
        } else {
            // Switch mode: rewrite the L2 addresses only (bytes 0..12).
            if data + O_ETH_SRC + 6 > data_end {
                return Err(());
            }
            *((data + O_ETH_DST) as *mut [u8; 6]) = rewrite.dst_mac;
            *((data + O_ETH_SRC) as *mut [u8; 6]) = rewrite.src_mac;
        }
    }

    bump(Counter::Forwarded);
    // `redirect` returns `XDP_REDIRECT` on success; if the devmap has no entry
    // for this ifindex we abort (the control plane always mirrors live routes).
    Ok(ha_redirect(ctx, rewrite.out_ifindex))
}

/// Look up the packed `PORT_RULES` value for `(policy, proto, dst_port)` and the
/// packet's `src` address ([`lpm_key_addr`] form). The trie matches the fixed
/// `(policy, proto, dport)` head exactly and the source longest-prefix, so a rule
/// with a specific source outranks a `from any` rule on the same port; pass `src`
/// as `0` to match only source-less (`/0`) rules. Decode with `port_rule_action`
/// (low byte), `port_rule_logs` (bit 8) and `port_rule_bits`.
///
/// Returns `0` — not `Option` — for a miss, which `port_rule_present` distinguishes
/// from a real all-zero rule. A plain scalar is what makes it safe to consult this
/// **and** [`lookup_dst_rule`] for the same packet: two `Option`s carried from two
/// map lookups to a merge point let LLVM fold their map-value pointers into one
/// and null-check once, which the verifier rejects (see [`lookup_port_forward`]).
#[inline(always)]
fn lookup_port_rule(
    policy_id: PolicyId,
    proto: u8,
    icmp_type: u8,
    dst_port: u16,
    ifindex: u32,
    src: u32,
) -> u64 {
    match PORT_RULES.get(Key::new(
        ScopedSrcPortKey::FULL_PREFIX,
        ScopedSrcPortKey::with_ifindex(
            policy_id,
            proto,
            icmp_type,
            // A typed rule is keyed at port 0: ICMP has no ports.
            if icmp_type == 0 { dst_port } else { 0 },
            ifindex,
            src,
        ),
    )) {
        Some(value) => *value,
        None => 0,
    }
}

/// Scratch slots for the IPv6 rule keys.
///
/// A `Key<ScopedSrcPortKey6>` is 28 bytes, and two of them on the stack push the
/// IPv6 path's frame past what the verifier will accept once the bpf-to-bpf call
/// chain is summed:
///
///   combined stack size of 2 calls is 592. Too large
///   stack depth 480+32+0+0+0+112+40
///
/// The v4 keys are 16 bytes and fit; the v6 ones do not. Building them in a
/// per-CPU map instead takes them off the stack entirely — the same escape
/// hatch `FIB_SCRATCH` uses, and the reason `get` taking `impl Borrow<Key<K>>`
/// matters here.
#[map]
static RULE6_SRC_SCRATCH: PerCpuArray<Key<ScopedSrcPortKey6>> = PerCpuArray::with_max_entries(1, 0);

#[map]
static RULE6_DST_SCRATCH: PerCpuArray<Key<ScopedDstPortKey6>> = PerCpuArray::with_max_entries(1, 0);

/// The IPv6 counterpart of [`lookup_port_rule`]. `0` for a miss, for the same
/// reason: two `Option`s carried to one merge point let LLVM fold their map-value
/// pointers together, which the verifier rejects.
#[inline(always)]
fn lookup_port_rule6(
    policy_id: PolicyId,
    proto: u8,
    icmp_type: u8,
    dst_port: u16,
    ifindex: u32,
    hdr: &[u8; 40],
) -> u64 {
    let Some(slot) = RULE6_SRC_SCRATCH.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: `get_ptr_mut` gave us this CPU's own slot for the duration of the
    // program run; it is written in full before it is read.
    let key = unsafe { &mut *slot };
    key.prefix_len = ScopedSrcPortKey6::FULL_PREFIX;
    key.data.policy_id = policy_id;
    key.data.proto = proto;
    key.data.icmp_type = icmp_type;
    key.data.ifindex = ifindex;
    key.data.port = dst_port;
    key.data.src = [
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15], hdr[16], hdr[17],
        hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
    ];
    match PORT_RULES6.get(&*key) {
        Some(value) => *value,
        None => 0,
    }
}

/// The IPv6 counterpart of [`lookup_dst_rule`].
///
/// Takes the fixed header rather than an address: materialising the destination
/// as a `[u8; 16]` local costs 16 bytes of the caller's frame, and on this path
/// that is the difference between a program the verifier loads and one it does
/// not. Copied straight from the header into the map slot instead.
#[inline(always)]
fn lookup_dst_rule6(
    policy_id: PolicyId,
    proto: u8,
    icmp_type: u8,
    dst_port: u16,
    ifindex: u32,
    hdr: &[u8; 40],
) -> u64 {
    let Some(slot) = RULE6_DST_SCRATCH.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: as above.
    let key = unsafe { &mut *slot };
    key.prefix_len = ScopedDstPortKey6::FULL_PREFIX;
    key.data.policy_id = policy_id;
    key.data.proto = proto;
    key.data.icmp_type = icmp_type;
    key.data.ifindex = ifindex;
    key.data.port = dst_port;
    key.data.dst = [
        hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31], hdr[32], hdr[33],
        hdr[34], hdr[35], hdr[36], hdr[37], hdr[38], hdr[39],
    ];
    match DST_RULES6.get(&*key) {
        Some(value) => *value,
        None => 0,
    }
}

/// The furthest into the options the MSS is looked for. TCP allows 40 bytes of
/// options; every sender in practice puts the MSS first, and a bound is what the
/// verifier requires in any case.
const MAX_TCP_OPTS: usize = 10;

/// Clamp the MSS a departing SYN advertises, if this interface has a limit.
///
/// Only a SYN carries the option, and only the first IPv4 fragment carries the
/// TCP header at all. `ihl` is required to be 20 for the same reason the NAT path
/// requires it — the offsets below are computed from a fixed header, and an IPv4
/// option would move everything. Packets with IP options keep their MSS; they are
/// vanishingly rare and silently rewriting the wrong bytes would be worse.
///
/// Written with `bpf_skb_store_bytes` rather than a pointer, so the variable
/// option offset never becomes a packet-pointer the verifier has to bound, and
/// the checksum is fixed with `bpf_l4_csum_replace` from the two values.
///
/// A sub-program, not inlined: its option walk forks the verifier's state at
/// every option, and inlined into `try_egress` each of those states carried
/// the rest of the egress program with it.
#[inline(never)]
fn clamp_mss_egress(ctx: &TcContext, ihl_bytes: usize, proto: u8, ifindex: u32) {
    if proto != ip_proto::TCP || ihl_bytes != Ipv4Hdr::LEN {
        return;
    }
    let Some(limit) = (unsafe { MSS_CLAMP.get(&ifindex) }).copied() else {
        return;
    };
    clamp_mss_at(ctx, O_L4, limit);
}

/// The IPv6 form of [`clamp_mss_egress`]: a SYN leaving on an interface with
/// an MSS ceiling advertises at most that ceiling less the 20 bytes the IPv6
/// header is longer than IPv4's ([`ipv6_mss_ceiling`]). Before this a PPPoE
/// uplink clamped IPv4 and left every IPv6 connection to discover the smaller
/// MTU by path-MTU discovery — the failure clamping exists to avoid.
///
/// Only a TCP header directly behind the fixed IPv6 header is clamped; a SYN
/// carrying extension headers is left as it is, the way an IPv4 SYN with
/// options is.
#[inline(never)]
fn clamp_mss_egress_v6(ctx: &TcContext, next_header: u8, ifindex: u32) {
    if next_header != ip_proto::TCP {
        return;
    }
    let Some(limit) = (unsafe { MSS_CLAMP.get(&ifindex) }).copied() else {
        return;
    };
    clamp_mss_at(ctx, EthHdr::LEN + Ipv6Hdr::LEN, ipv6_mss_ceiling(limit));
}

/// Lower the MSS option of the TCP SYN whose header starts at `l4` to `limit`.
/// Shared by both families; every read and write is a helper call taking the
/// offset as a value, so the walk never holds a packet pointer.
#[inline(never)]
fn clamp_mss_at(ctx: &TcContext, l4: usize, limit: u16) {
    // Byte 13 of the TCP header holds the flags; byte 12's top nibble is the data
    // offset in 32-bit words, which is where the options end.
    let Ok(head) = ctx.load::<[u8; 2]>(l4 + 12) else {
        return;
    };
    const TCP_SYN: u8 = 0x02;
    if head[1] & TCP_SYN == 0 {
        return;
    }
    let doff = (head[0] >> 4) as usize * 4;
    // 20: the fixed TCP header; anything beyond it is options.
    if doff <= 20 {
        return; // no options at all
    }
    let opts_end = l4 + doff;
    let mut off = l4 + 20;
    for _ in 0..MAX_TCP_OPTS {
        if off + 1 > opts_end {
            return;
        }
        // Four bytes, never one: the option's kind and length are the first two,
        // and a one-byte read at a variable offset establishes no readable range
        // on the pointer. That refusal is the same one the ICMP type hit, and it
        // reappeared here only once this function grew — the option walk verified
        // on its own and stopped verifying under the register pressure the rule
        // lookups added. The narrow read was always the fragile one.
        // `bpf_skb_load_bytes`, not a packet pointer. Two pointer forms were
        // refused here before this one: a `[u8; 4]` (LLVM re-derives the pointer
        // per byte, and the second access carries no range) and a `u32` (the
        // bounds check does not survive the register spill the loop forces —
        // "size=4 … r=0", with a stack store sitting between check and use).
        //
        // A helper load takes the variable offset as a value and copies into a
        // local, so there is no packet pointer for the verifier to lose track
        // of. It is what the masquerade path already uses for the same reason,
        // and what `ctx.store` below is the counterpart of.
        let Ok(word) = ctx.load::<u32>(off) else {
            return;
        };
        let word = u32::from_be(word);
        let kind = (word >> 24) as u8;
        let opt_len = ((word >> 16) & 0xff) as u8;
        match kind {
            // End of option list.
            0 => return,
            // A single-byte no-op pad; step one and keep looking.
            1 => {
                off += 1;
                continue;
            }
            // Maximum Segment Size: kind 2, length 4, then the value.
            2 => {
                if opt_len != 4 {
                    return;
                }
                let current = (word & 0xffff) as u16;
                // Only ever downward. A clamp that raised the MSS would be
                // advertising room the path does not have.
                if current <= limit {
                    return;
                }
                if ctx.store(off + 2, &limit.to_be_bytes(), 0).is_err() {
                    return;
                }
                // The option is part of the TCP payload for checksum purposes,
                // so this is an L4 replace. The helper takes the two values as
                // the bytes sit in the packet (`__be16`), not as MSS numbers:
                // passing those wrote a wrong checksum on every clamped SYN
                // (DP-09). `mss_clamp_csum_operands` is the one place that
                // conversion lives, and it is model-tested on the host.
                let (from, to) = mss_clamp_csum_operands(current, limit);
                let _ = ctx.l4_csum_replace(l4 + 16, from, to, 2);
                bump(Counter::MssClamped);
                return;
            }
            _ => {
                // Every other option is length-prefixed. A length below two would
                // not advance, and a walk that does not advance is a loop the
                // verifier is right to refuse.
                let len = opt_len as usize;
                if len < 2 {
                    return;
                }
                off += len;
            }
        }
    }
}

/// The winning rule for a packet, asking the typed tries first.
///
/// ICMP carries a type where TCP carries ports, and a rule may name one. A typed
/// rule is a different entry in the same trie — the type lives in the byte that
/// used to be padding — so finding it needs its own lookup, and a plain `icmp`
/// rule still has to be found when no typed one matches. Hence twice, and only
/// on the ICMP path: `icmp_type` is `0` for everything else, and the first
/// lookup pair is then skipped entirely.
///
/// Returns a plain `u32` rather than an `Option` for the reason
/// [`lookup_port_rule`] gives: two map-value pointers reaching one merge point
/// is what the verifier refuses.
#[inline(always)]
fn rule_winner_v4(
    policy_id: PolicyId,
    proto: u8,
    icmp_type: u8,
    dst_port: u16,
    ifindex: u32,
    src: u32,
    dst: u32,
    exclude: u32,
) -> u64 {
    // A rule scoped to *this* link first: naming the interface is the more
    // specific statement, so it outranks the same rule written for the zone.
    if ifindex != 0 {
        let scoped = port_rule_winner(
            lookup_port_rule(policy_id, proto, icmp_type, dst_port, ifindex, src),
            lookup_dst_rule(policy_id, proto, icmp_type, dst_port, ifindex, dst),
        );
        if port_rule_present(scoped) && !port_rule_excluded(scoped, exclude) {
            return scoped;
        }
    }
    if icmp_type != 0 {
        let typed = port_rule_winner(
            lookup_port_rule(policy_id, proto, icmp_type, 0, 0, src),
            lookup_dst_rule(policy_id, proto, icmp_type, 0, 0, dst),
        );
        if port_rule_present(typed) && !port_rule_excluded(typed, exclude) {
            return typed;
        }
    }
    let found = port_rule_winner(
        lookup_port_rule(policy_id, proto, 0, dst_port, 0, src),
        lookup_dst_rule(policy_id, proto, 0, dst_port, 0, dst),
    );
    // A rule scoped to the other family or the other direction is not a match
    // here. Zero is what "no rule" already means, so nothing downstream changes.
    if port_rule_excluded(found, exclude) {
        0
    } else {
        found
    }
}

/// The IPv6 counterpart of [`rule_winner_v4`].
#[inline(always)]
fn rule_winner_v6(
    policy_id: PolicyId,
    proto: u8,
    icmp_type: u8,
    dst_port: u16,
    ifindex: u32,
    hdr: &[u8; 40],
    exclude: u32,
) -> u64 {
    if ifindex != 0 {
        let scoped = port_rule_winner(
            lookup_port_rule6(policy_id, proto, icmp_type, dst_port, ifindex, hdr),
            lookup_dst_rule6(policy_id, proto, icmp_type, dst_port, ifindex, hdr),
        );
        if port_rule_present(scoped) && !port_rule_excluded(scoped, exclude) {
            return scoped;
        }
    }
    if icmp_type != 0 {
        let typed = port_rule_winner(
            lookup_port_rule6(policy_id, proto, icmp_type, 0, 0, hdr),
            lookup_dst_rule6(policy_id, proto, icmp_type, 0, 0, hdr),
        );
        if port_rule_present(typed) && !port_rule_excluded(typed, exclude) {
            return typed;
        }
    }
    let found = port_rule_winner(
        lookup_port_rule6(policy_id, proto, 0, dst_port, 0, hdr),
        lookup_dst_rule6(policy_id, proto, 0, dst_port, 0, hdr),
    );
    if port_rule_excluded(found, exclude) {
        0
    } else {
        found
    }
}

/// Spend one token from the rule's rate bucket, returning whether the packet may
/// proceed. `slot` is the 1-based index from the rule's packed value; `0` (no
/// limit) must not reach here.
///
/// All the arithmetic lives in [`RateBucket::take`], which is unit-tested on the
/// host — this only turns the map slot into a `&mut` and reads the clock. A slot
/// the control plane never programmed reads as all-zero, whose `rate == 0` allows,
/// so a half-applied config cannot black-hole traffic.
#[inline(always)]
fn rate_limits_allow(slot: u32) -> bool {
    let Some(ptr) = RULE_LIMITS.get_ptr_mut(slot) else {
        return true;
    };
    // SAFETY: `get_ptr_mut` returned a valid, exclusive pointer to this array
    // slot's value for the duration of this program run. The bucket is shared
    // across CPUs and updated without synchronisation: two packets racing may
    // each spend the same token, which costs a small overshoot of the configured
    // rate and never an under-count. A per-CPU map would remove the race at the
    // price of multiplying every limit by the core count — i.e. a limit that
    // silently means something else on every machine.
    let bucket = unsafe { &mut *ptr };
    let now = unsafe { bpf_ktime_get_ns() };
    bucket.take(now)
}

/// The destination-address counterpart of [`lookup_port_rule`]: the packed
/// `DST_RULES` value for `(policy, proto, dst_port)` and the packet's `dst`
/// address. Pass `dst` as `0` on a non-IPv4 packet to match only rules with no
/// destination constraint. `0` for a miss, for the reason given above.
#[inline(always)]
fn lookup_dst_rule(
    policy_id: PolicyId,
    proto: u8,
    icmp_type: u8,
    dst_port: u16,
    ifindex: u32,
    dst: u32,
) -> u64 {
    match DST_RULES.get(Key::new(
        ScopedDstPortKey::FULL_PREFIX,
        ScopedDstPortKey::with_ifindex(
            policy_id,
            proto,
            icmp_type,
            if icmp_type == 0 { dst_port } else { 0 },
            ifindex,
            dst,
        ),
    )) {
        Some(value) => *value,
        None => 0,
    }
}

/// The DNAT target for an inbound `(policy, proto, dport)`, if a port-forward is
/// configured for it. SAFETY as in [`lookup_port_rule`] — copied out at once.
///
/// The explicit `match ... Some(v) => Some(*v)` (instead of `.copied()`) forces
/// the map value to be loaded out of `PORT_FORWARDS` into an owned `PortFwd`
/// here, so the raw `Option<&PortFwd>` map-value pointer dies at this `match`.
/// The caller (`try_velstra`) must then *immediately* collapse the returned
/// `Option<PortFwd>` into plain scalars (`unwrap_or` + a `bool`) rather than
/// carrying the `Option` across its long live range — see the note there. That
/// combination stops LLVM, under the register pressure `try_velstra` carries
/// after the added `MAC_FDB`/`LOCAL_MACS` map work, from keeping the pointer
/// niche live and lowering the `Option<&PortFwd>` -> `Option<PortFwd>` niche
/// transition to a bitwise-OR on the map-value pointer, which the kernel
/// verifier rejects ("R1 bitwise operator |= on pointer prohibited"). This must
/// stay `#[inline(always)]`: a separate BPF sub-program frame would push the
/// combined bpf-to-bpf stack past the 512-byte `MAX_BPF_STACK` ceiling.
#[inline(always)]
fn lookup_port_forward(policy_id: PolicyId, proto: u8, dst_port: u16) -> Option<PortFwd> {
    let key = ScopedPortKey::new(policy_id, proto, dst_port);
    match unsafe { PORT_FORWARDS.get(key) } {
        Some(v) => Some(*v),
        None => None,
    }
}

/// Whether a port-forward is configured for `(policy, proto, dst_port)` — the
/// bool the main program needs to open the firewall, without materialising the
/// `PortFwd` value. Returning a plain bool from the lookup discriminant keeps any
/// map-value pointer from being live at a merge point in `try_velstra`, which is
/// what triggered the verifier's pointer-OR / `R3 !read_ok` rejections; the
/// actual target is fetched by [`lookup_port_forward`] in `velstra_forward`.
#[inline(always)]
fn port_forward_exists(
    policy_id: PolicyId,
    proto: u8,
    dst_port: u16,
    destination: [u8; 4],
    ifindex: u32,
) -> bool {
    let key = ScopedPortKey::new(policy_id, proto, dst_port);
    let Some(target) = (unsafe { PORT_FORWARDS.get(key) }) else {
        return false;
    };
    if target.match_dst != [0; 4] && target.match_dst != destination {
        return false;
    }
    if !target.requires_local_destination() {
        return true;
    }
    local_ipv4_destination(ifindex, destination)
}

#[inline(always)]
fn local_ipv4_destination(ifindex: u32, destination: [u8; 4]) -> bool {
    let index = ifindex.to_ne_bytes();
    let local_key = [
        index[0],
        index[1],
        index[2],
        index[3],
        destination[0],
        destination[1],
        destination[2],
        destination[3],
    ];
    unsafe { LOCAL_EGRESS_ADDRS.get(&local_key) }.is_some()
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // XDP programs cannot unwind; the verifier also rejects real panics. This
    // is unreachable in practice but required to satisfy `no_std`.
    loop {}
}

/// Dual licence marker required by the kernel to load programs that call
/// GPL-only BPF helpers (e.g. those behind `aya-log`).
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

// Shortest Path Bridging (IEEE 802.1aq). Declared last on purpose: an aya-log
// record carries the line it was logged from, so a module declared above would
// shift every later line and change the bytes of existing programs that log.
mod spb;

// For ports without a valid configuration. Last for the same reason.
mod closed;
