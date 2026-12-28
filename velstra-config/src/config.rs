//! Declarative firewall configuration.
//!
//! Operators describe the desired policy in a small TOML file; this module
//! parses it ([`FileConfig`]) and resolves it into the concrete map contents
//! the data plane consumes ([`RuntimeConfig`]). Keeping parsing and validation
//! here means the `run` and `validate` subcommands share exactly one code path,
//! and a bad config is rejected *before* we touch the kernel.
//!
//! ## Example
//!
//! ```toml
//! default_action = "pass"   # "pass" or "drop"
//! drop_icmp      = true      # refuse new inbound ICMP (answers, related errors, ND pass)
//! log      = false     # emit an aya-log line per drop (costly)
//! source_validation = "strict"  # uRPF: "disable" (default), "loose", "strict"
//!
//! # Dual-stack: IPv4 and IPv6 CIDRs share one list (`:` ⇒ IPv6).
//! blocklist = ["10.0.0.0/8", "203.0.113.7", "2001:db8::/32"]
//!
//! [[port_rule]]
//! proto  = "tcp"
//! port   = 22
//! action = "drop"
//! ```

use std::{
    collections::BTreeSet,
    fmt,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use velstra_common::{
    Action, Backend, CgnatLayout, Cidr4, Cidr6, ConfigFlags, GENEVE_PORT, GlobalConfig,
    MAX_BLOCKLIST, MAX_RULE_LIMITS, Npt66, PORT_RULE_IN_ONLY, PORT_RULE_OUT_ONLY,
    PORT_RULE_V4_ONLY, PORT_RULE_V6_ONLY, PolicyId, PortKey, PortalGate, RouteEntry, ServiceKey,
    SourceValidation, VXLAN_PORT, encap_kind, ip_proto, parse_cidr_v4, parse_cidr_v6, parse_mac,
};

/// A firewall verdict as written in TOML (`"pass"` / `"drop"`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ActionName {
    /// Allow the packet (`XDP_PASS`).
    #[default]
    Pass,
    /// Drop the packet (`XDP_DROP`).
    Drop,
    /// Actively refuse the packet — TCP RST / ICMP unreachable (`XDP_TX`).
    Reject,
}

impl From<ActionName> for Action {
    fn from(value: ActionName) -> Self {
        match value {
            ActionName::Pass => Action::Pass,
            ActionName::Drop => Action::Drop,
            ActionName::Reject => Action::Reject,
        }
    }
}

/// Source-address validation (uRPF, RFC 3704) as written in TOML.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceValidationName {
    /// Accept any source address — the default. uRPF drops traffic, and *which*
    /// traffic depends on the routing table, so it is never enabled implicitly.
    #[default]
    Disable,
    /// The source must be routable somewhere. Survives asymmetric routing.
    Loose,
    /// The route back to the source must leave by the interface it arrived on
    /// (BCP 38). Drops legitimate traffic wherever routing is asymmetric.
    Strict,
}

impl SourceValidationName {
    /// The [`ConfigFlags`] bits this mode sets.
    fn flags(self) -> u32 {
        match self {
            Self::Disable => 0,
            Self::Loose => ConfigFlags::RPF_LOOSE,
            Self::Strict => ConfigFlags::RPF_STRICT,
        }
    }
}

/// A protocol name as written in TOML.
///
/// Not only the two that carry ports. The data plane keys a rule on
/// `(policy, protocol, destination port)` and passes port `0` for anything that
/// is not TCP or UDP, so a rule naming one of the port-less protocols below
/// matches on the protocol alone — which is what "allow ICMP between these two
/// zones" has always needed and what the per-zone `drop_icmp` switch could only
/// answer for a whole zone at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtoName {
    Tcp,
    Udp,
    /// ICMP for IPv4. Carries no port: a rule naming it matches every ICMP
    /// packet under its policy, subject to the rule's address constraints.
    Icmp,
    /// ICMPv6 (IANA 58). A separate protocol from ICMP, not a variant of it —
    /// and the one that carries neighbour discovery, so a v6 network without it
    /// does not work at all.
    #[serde(rename = "icmpv6", alias = "ipv6-icmp", alias = "icmp6")]
    Icmpv6,
    /// VRRP (IANA 112) — the advertisements a redundant pair exchanges.
    Vrrp,
    /// ESP (IANA 50) — the payload half of IPsec.
    Esp,
    /// AH (IANA 51) — the authentication half of IPsec.
    Ah,
    /// GRE (IANA 47).
    Gre,
    /// OSPF (IANA 89) — the hellos and LSAs an OSPFv2/OSPFv3 adjacency is made
    /// of. Without a name for it a box running an IGP behind `default-action
    /// drop` has no way to admit its own neighbours: OSPF rides directly on IP,
    /// so no TCP or UDP rule can describe it.
    Ospf,
    /// PIM (IANA 103) — the join/prune messages multicast routing is made of,
    /// for the same reason: it is its own IP protocol, not a UDP service.
    Pim,
}

impl ProtoName {
    /// The IANA protocol number.
    fn number(self) -> u8 {
        match self {
            ProtoName::Tcp => ip_proto::TCP,
            ProtoName::Udp => ip_proto::UDP,
            ProtoName::Icmp => ip_proto::ICMP,
            ProtoName::Icmpv6 => 58,
            ProtoName::Vrrp => 112,
            ProtoName::Esp => 50,
            ProtoName::Ah => 51,
            ProtoName::Gre => 47,
            ProtoName::Ospf => 89,
            ProtoName::Pim => 103,
        }
    }

    /// Whether this protocol has ports at all. Everything else is matched on the
    /// protocol alone, with the port field left at `0`.
    pub fn has_ports(self) -> bool {
        matches!(self, ProtoName::Tcp | ProtoName::Udp)
    }
}

/// A single `(protocol, port) -> action` rule.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PortRule {
    #[serde(default)]
    pub name: String,
    /// Transport protocol.
    pub proto: ProtoName,
    /// Destination port to match.
    pub port: u16,
    /// The ICMP (or ICMPv6) type this rule matches. Absent means every type,
    /// which is what a rule naming only the protocol has always meant.
    ///
    /// Only for protocols that carry a type. A typed rule outranks an untyped
    /// one on the same protocol, the way a specific source outranks `from any`.
    #[serde(default, rename = "icmp-type", skip_serializing_if = "Option::is_none")]
    pub icmp_type: Option<u8>,
    /// Restrict this rule to one address family (`"ipv4"` / `"ipv6"`). Absent
    /// means both, which is what a rule with no address constraint has always
    /// meant — the same rule is found from either family's path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// Restrict this rule to one direction (`"in"` / `"out"`). Absent means both.
    ///
    /// `out` is the only way to describe traffic this box **originates**: the
    /// egress hook is where a locally-generated packet is seen, and an
    /// ingress-only firewall cannot say anything about it at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    /// What to do on a match. Defaults to `drop` — the common "block this
    /// service" case.
    #[serde(default = "default_rule_action")]
    pub action: ActionName,
    /// Log packets matching this rule, regardless of the policy-wide `log` flag.
    /// Off by default.
    #[serde(default)]
    pub log: bool,
    /// Match the sender's hardware address instead of an IP source.
    ///
    /// A MAC rule is a verdict on the device: it does not combine with a
    /// protocol or a port, because the data plane consults it once from the
    /// Ethernet header rather than as a dimension of the rule tries. Set it and
    /// leave `port`/`src`/`dst` alone.
    #[serde(default, rename = "src-mac", skip_serializing_if = "Option::is_none")]
    pub src_mac: Option<String>,
    /// Scope this rule to one interface, by name. Absent means every interface
    /// the policy covers.
    ///
    /// Resolved to an ifindex at load time and matched in the rule key's head, so
    /// a scoped rule and an unscoped one are different entries — and a scoped one
    /// outranks the other, because naming the link is the more specific statement.
    #[serde(
        default,
        rename = "in-interface",
        skip_serializing_if = "Option::is_none"
    )]
    pub in_interface: Option<String>,
    /// Optional source-address constraint (an IPv4 CIDR like `"10.0.0.0/24"` or a
    /// bare `"198.51.100.7"` host). Absent means "from any source". A rule with a
    /// more specific source wins over a `from any` rule on the same port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
    /// Optional **destination**-address constraint, same forms as `src`. Absent
    /// means "to any destination", and a more specific destination wins over a
    /// less specific rule on the same port — across both dimensions, so a `/24`
    /// destination outranks a `/8` source.
    ///
    /// Mutually exclusive with `src`: the data plane ranks each dimension in its
    /// own longest-prefix trie, and a prefix is contiguous from the front of the
    /// key, so no single entry can constrain both. Refused rather than honouring
    /// one silently — a rule that matches more than it says is worse than no rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst: Option<String>,
    /// The destination is **this host** — every address it holds when the
    /// maps are written, resolved by the agent from its live host inventory
    /// (DHCP leases, SLAAC/DHCPv6 addresses, a VRRP address while this member
    /// holds it) and rewritten when that changes. Names no address itself, so
    /// it is the same rule on every HA member. Mutually exclusive with `src`,
    /// `dst` and `src-mac`.
    #[serde(
        default,
        rename = "dst-local",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub dst_local: bool,
    /// Rate limit for **new** flows this rule admits, in packets per second. Absent
    /// (or `0`) leaves the rule unlimited. Only meaningful on a rule that passes —
    /// a limit on a drop rule would throttle nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// How much idle time the limit may bank, in packets. Defaults to one second's
    /// worth of `limit`, which is what makes a burst-less limit behave the way an
    /// operator expects rather than admitting exactly one packet at a time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<u32>,
}

fn default_rule_action() -> ActionName {
    ActionName::Drop
}

/// How a [`RouteCfg`] forwards matching packets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ForwardMode {
    /// L3 router: decrement the IPv4 TTL and repair the checksum.
    #[default]
    Route,
    /// L2 switch: re-address the frame and forward it unchanged.
    Switch,
}

impl ForwardMode {
    /// The [`RouteEntry`] flag bits this mode implies.
    fn flags(self) -> u16 {
        match self {
            ForwardMode::Route => RouteEntry::DECREMENT_TTL,
            ForwardMode::Switch => 0,
        }
    }
}

/// A forwarding rule: packets to `dest` leave via `out_iface`, re-addressed to
/// the `via_mac` next hop (Phase 2).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteCfg {
    /// Policy (tenant) this route belongs to; `0` (the default) is the top-level
    /// routing table. Scoping the FIB by policy lets two tenants with
    /// overlapping prefixes each keep their own next hop (C3).
    #[serde(default)]
    pub policy: PolicyId,
    /// Destination prefix to match, e.g. `"10.0.0.0/24"`.
    pub dest: String,
    /// Egress interface name.
    pub out_iface: String,
    /// Next-hop (destination) MAC address.
    pub via_mac: String,
    /// Source MAC to stamp on the frame. Defaults to the egress interface's own
    /// MAC (read from the system at load time).
    #[serde(default)]
    pub src_mac: Option<String>,
    /// Router (default) or pure L2 switch.
    #[serde(default)]
    pub mode: ForwardMode,
}

/// One real backend behind a [`ServiceCfg`]. `Clone` because the orchestrator
/// now *builds* these (one service per policy id in play on the segment), not
/// only parses them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendCfg {
    /// Backend IP address.
    pub ip: String,
    /// Backend port, or omitted to keep the packet's original destination port.
    #[serde(default)]
    pub port: Option<u16>,
    /// Take no *new* connections here, and let the ones it has finish.
    ///
    /// The state a backend is in while it is being taken out of service. It
    /// is left out of the window new flows are chosen from, and nothing else
    /// changes: an established flow is answered from conntrack, which holds
    /// the backend's address rather than its place in the pool, so it keeps
    /// arriving until the client is done.
    ///
    /// Without this, taking a machine out means removing it — and every
    /// connection it was serving is cut mid-request. With it, the operator
    /// waits instead of apologising.
    #[serde(default)]
    pub draining: bool,
}

/// A Phase 3 load-balancer service: a virtual endpoint fronting a backend pool.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceCfg {
    /// Policy (tenant) this service belongs to; `0` (the default) is the
    /// top-level service table. Scoping the LB by policy lets two tenants front
    /// the same VIP:port without their conntrack/service entries colliding (C3).
    #[serde(default)]
    pub policy: PolicyId,
    /// Virtual IP clients connect to.
    pub vip: String,
    /// Virtual service port.
    pub port: u16,
    /// Transport protocol (`tcp` or `udp`).
    pub proto: ProtoName,
    /// The pool of backends to spread connections across.
    pub backends: Vec<BackendCfg>,
    /// Send every connection from one client address to the same backend.
    ///
    /// Off by default, which is the even spread: one client's four connections
    /// reach four backends, and a backend that dies takes a quarter of that
    /// client's work rather than all of it. Turn it on for a service that
    /// keeps something per client between connections — a session in memory,
    /// an upload assembled in pieces, a cache only warm where it was filled.
    ///
    /// The cost is real and worth saying: one client is one backend, so a pool
    /// fronting few busy clients spreads worse, and a client behind a large
    /// NAT arrives as one address and is treated as one client.
    #[serde(default)]
    pub client_affinity: bool,
    /// Track this service's flows in the policy-independent (router-NAT)
    /// namespace instead of the ingress policy's.
    ///
    /// Set this on a **router/firewall** service, where the VIP is reached from one
    /// zone and the pool lives in another: the reply then arrives under a different
    /// policy than the request, and a policy-scoped conntrack entry would never
    /// match it, so the backend's address is never rewritten back to the VIP.
    /// Leave it off for a **multi-tenant** service whose pool is on the tenant's own
    /// network — there the per-policy scoping is what keeps two tenants' identical
    /// 5-tuples apart.
    #[serde(default)]
    pub router_nat: bool,
    /// Policy id the pool's replies arrive under — the zone owning the backends'
    /// segment. Only meaningful together with `router_nat`. Omitted (`0`) means the
    /// emitter could not derive it, and the reply then depends on that zone's own
    /// outbound firewall posture instead of on a state entry.
    #[serde(default)]
    pub reply_policy: PolicyId,
}

/// Tunnel encapsulation as written in TOML (`"vxlan"` / `"geneve"` / `"srv6"`).
///
/// `Srv6` is the odd one out and deliberately so: it selects a different *wire
/// family*, not another UDP shim. A host set to `srv6` carries no `[overlay]`
/// section at all — it gets an `[srv6]` one — so [`Self::kind`] and
/// [`Self::default_port`] have nothing to answer for it. Keeping all three in one
/// enum is what lets a control plane express "which overlay does this host run"
/// as one field rather than two mutually-exclusive optional sections whose
/// invalid combinations nobody checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EncapName {
    /// VXLAN (RFC 7348), UDP/4789. The default.
    #[default]
    Vxlan,
    /// Geneve (RFC 8926), UDP/6081.
    Geneve,
    /// SRv6 (RFC 8986 network programming), reduced encapsulation with a single
    /// service SID in the outer IPv6 destination. No UDP, no shim, no SRH.
    Srv6,
}

impl EncapName {
    /// Whether this is the SRv6 wire family rather than a UDP shim over IPv4.
    /// The `[overlay]`/`[srv6]` split follows from it.
    pub fn is_srv6(self) -> bool {
        matches!(self, EncapName::Srv6)
    }

    /// The [`encap_kind`] code. SRv6 has none — it is not a shim format — and
    /// falls back to the VXLAN code, which is never read because an SRv6 host's
    /// `OverlayConfig` is disabled.
    fn kind(self) -> u8 {
        match self {
            EncapName::Vxlan | EncapName::Srv6 => encap_kind::VXLAN,
            EncapName::Geneve => encap_kind::GENEVE,
        }
    }

    /// The default UDP destination port for this encapsulation. SRv6 uses no UDP
    /// port; the value is unread for the same reason as [`Self::kind`].
    fn default_port(self) -> u16 {
        match self {
            EncapName::Vxlan | EncapName::Srv6 => VXLAN_PORT,
            EncapName::Geneve => GENEVE_PORT,
        }
    }
}

/// This host's overlay tunnel endpoint (`[overlay]`). Present only on hosts that
/// participate in the VXLAN/Geneve fabric.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayCfg {
    /// This host's VTEP underlay IPv4 (the outer source address).
    pub local_vtep: String,
    /// The underlay interface encapsulated traffic egresses (its MAC becomes the
    /// outer source MAC unless `local_mac` overrides it).
    pub underlay_iface: String,
    /// Encapsulation format. Defaults to `vxlan`.
    #[serde(default)]
    pub encap: EncapName,
    /// UDP destination port. Defaults to the encapsulation's standard port
    /// (4789 for VXLAN, 6081 for Geneve).
    #[serde(default)]
    pub udp_port: Option<u16>,
    /// Override the outer source MAC. Defaults to the `underlay_iface`'s own MAC.
    #[serde(default)]
    pub local_mac: Option<String>,
    /// Underlay path MTU. Defaults to 1500 — inner frames must then be ≤ 1464
    /// bytes (the 50-byte outer headers, minus the inner's own 14-byte L2).
    #[serde(default)]
    pub underlay_mtu: Option<u16>,
}

/// A tenant neighbour (`[[neighbor]]`): the MAC that answers for a tenant IP, so
/// the host can suppress (locally answer) ARP for it instead of flooding the
/// overlay. The controller pushes one per known tenant address.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeighborCfg {
    /// Tenant VNI this address lives on.
    pub vni: u32,
    /// The tenant IPv4 address.
    pub ip: String,
    /// Its hardware (MAC) address.
    pub mac: String,
}

/// A tenant IPv6 neighbour (`[[nd_neighbor]]`): the MAC that answers for a
/// tenant IPv6, so the host can suppress (locally answer) IPv6 Neighbor
/// Discovery for it instead of flooding the overlay. The IPv6 mirror of
/// [`NeighborCfg`]; the controller pushes one per known tenant IPv6 address.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nd6Cfg {
    /// Tenant VNI this address lives on.
    pub vni: u32,
    /// The tenant IPv6 address.
    pub ip: String,
    /// Its hardware (MAC) address.
    pub mac: String,
}

/// One overlay forwarding entry (`[[tunnel]]`): which remote VTEP hosts a given
/// tenant IP. The controller pushes one per remote tenant address.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelCfg {
    /// Tenant VXLAN Network Identifier (24-bit; also the firewall `policy_id`).
    pub vni: u32,
    /// Inner destination IPv4 this entry matches (a tenant VM address).
    pub inner_dst: String,
    /// Remote VTEP underlay IPv4 (outer destination address).
    pub remote_vtep: String,
    /// Next-hop MAC on the underlay toward the remote VTEP.
    pub via_mac: String,
    /// Underlay egress interface name.
    pub out_iface: String,
}

/// One symmetric-IRB route (`[[irb_route]]`, B7): a remote tenant subnet reached by
/// **routing** rather than bridging.
///
/// Keyed on the **ingress** VNI, not the tenant's L3 VNI, because that is what the
/// datapath knows when the packet arrives — it sees the segment the frame came from.
/// The controller therefore emits one entry per L2 VNI in the tenant, and `l3_vni`
/// travels in the value as the VNI to encapsulate with.
///
/// Unlike a `[[tunnel]]`, which forwards the inner frame untouched, this entry says
/// the packet is routed: the inner Ethernet header is rewritten (destination
/// `router_mac`, source the tenant's anycast `gateway_mac`) and its TTL decremented.
/// That is why it is a separate table rather than two more optional fields on
/// `TunnelCfg` — a consumer that ignored those fields would silently bridge a packet
/// that must be routed.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IrbRouteCfg {
    /// The tenant segment a packet must arrive on for this route to apply.
    pub vni: u32,
    /// Remote tenant subnet this entry matches (longest-prefix, so a whole subnet
    /// is one entry).
    pub inner_dst: String,
    /// The tenant's routed VNI, stamped on the encapsulated packet.
    pub l3_vni: u32,
    /// Remote VTEP underlay IPv4 (outer destination address).
    pub remote_vtep: String,
    /// Next-hop MAC on the underlay toward the remote VTEP.
    pub via_mac: String,
    /// Underlay egress interface name.
    pub out_iface: String,
    /// The egress router's IRB MAC (RFC 9135) — the rewritten inner destination.
    pub router_mac: String,
    /// This tenant's anycast gateway MAC — the rewritten inner source, and the
    /// destination a local VM addresses to have its packet routed at all.
    pub gateway_mac: String,
}

/// One L2 forwarding entry (`[[mac_route]]`, B1): which remote VTEP hosts a
/// given tenant destination MAC. Consulted before the L3 `[[tunnel]]` table, so
/// a true L2 overlay bridges by MAC. The controller pushes one per remote MAC.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MacRouteCfg {
    /// Tenant VXLAN Network Identifier (24-bit; also the firewall `policy_id`).
    pub vni: u32,
    /// Inner destination MAC this entry bridges (a tenant VM's hardware address).
    pub mac: String,
    /// Remote VTEP underlay IPv4 (outer destination address).
    pub remote_vtep: String,
    /// Next-hop MAC on the underlay toward the remote VTEP.
    pub via_mac: String,
    /// Underlay egress interface name.
    pub out_iface: String,
}

/// One BUM head-end replication entry (`[[flood_vtep]]`, B2): a remote VTEP that
/// broadcast/unknown-unicast/multicast traffic on `vni` must be flooded to. One
/// row per (vni, remote_vtep); the agent groups all rows sharing a `vni` into a
/// single per-VNI flood set. Fields mirror [`MacRouteCfg`] exactly (they resolve
/// to the same `TunnelEndpoint` triple), minus the per-destination MAC — the
/// flood is by VNI, not by inner MAC.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FloodVtepCfg {
    /// Tenant VXLAN Network Identifier (24-bit) whose BUM traffic floods here.
    pub vni: u32,
    /// Remote VTEP underlay IPv4 (outer destination address).
    pub remote_vtep: String,
    /// Next-hop MAC on the underlay toward the remote VTEP.
    pub via_mac: String,
    /// Underlay egress interface name.
    pub out_iface: String,
}

/// This host's SRv6 tunnel-source identity (`[srv6]`, B9): the modern, SID-based
/// overlay wire format (RFC 8986). Mutually exclusive with `[overlay]` (one
/// overlay format per host). The SRv6 analogue of [`OverlayCfg`] — but the outer
/// source is a 128-bit IPv6 address out of this node's locator, and there is no
/// UDP port or encap choice (reduced encap, a single service SID).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Srv6Cfg {
    /// This host's SRv6 source address (the outer IPv6 source), an address from
    /// its own locator.
    pub local_src: String,
    /// The underlay interface encapsulated traffic egresses (its MAC becomes the
    /// outer source MAC unless `local_mac` overrides it).
    pub underlay_iface: String,
    /// Override the outer source MAC. Defaults to the `underlay_iface`'s own MAC.
    #[serde(default)]
    pub local_mac: Option<String>,
    /// Underlay path MTU. Defaults to 1500 — inner frames must then be ≤ 1460
    /// bytes (the 40-byte outer IPv6 header, over the inner's own 14-byte L2).
    #[serde(default)]
    pub underlay_mtu: Option<u16>,
    /// Trusted decap peers: the outer IPv6 **source** addresses this node accepts
    /// an SRv6 `End.DT2U` decap from (each peer's own `local_src`). A packet to one
    /// of our local SIDs is decapsulated only when its outer source is in this set
    /// — the SRv6 analogue of the VXLAN trusted-VTEP set, closing the same
    /// forge-a-frame-past-the-firewall hole on the underlay. Empty ⇒ no source is
    /// trusted and decap is refused (fail-closed). The remote SID we send *toward*
    /// (`[[srv6_route]].remote_sid`) is a function-bearing SID and is generally not
    /// a peer's source, so trust cannot be derived from routes — list it here.
    #[serde(default)]
    pub peers: Vec<String>,
}

/// One SRv6 L2 forwarding entry (`[[srv6_route]]`, B9): which remote `End.DT2U`
/// service SID hosts a given tenant destination MAC. The SRv6 analogue of
/// [`MacRouteCfg`] — the remote endpoint is a 128-bit service SID (the outer IPv6
/// destination) rather than a 4-byte VTEP IPv4.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Srv6RouteCfg {
    /// Tenant VXLAN Network Identifier (24-bit; also the firewall `policy_id`).
    pub vni: u32,
    /// Inner destination MAC this entry bridges (a tenant VM's hardware address).
    pub mac: String,
    /// Remote `End.DT2U` service SID (the outer IPv6 destination address).
    pub remote_sid: String,
    /// Next-hop MAC on the underlay toward the remote SID.
    pub via_mac: String,
    /// Underlay egress interface name.
    pub out_iface: String,
}

/// One SRv6 local-SID this node instantiates (`[[srv6_local_sid]]`, B9): a
/// 128-bit service SID it advertises and terminates. An arriving packet whose
/// outer IPv6 destination matches `sid` is decapsulated and bridged into `vni`
/// per `behavior`. The decap counterpart of a peer's `[[srv6_route]]`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Srv6LocalSidCfg {
    /// The instantiated service SID (an IPv6 address out of this node's locator).
    pub sid: String,
    /// Tenant VNI this SID terminates into.
    pub vni: u32,
    /// Endpoint behaviour: `end.dt2u` (L2 unicast, default) or `end.dt2m` (L2
    /// flood). Both are decapsulated by the datapath — they differ only at the
    /// head end, where `end.dt2m` is the SID a flood copy is addressed to.
    #[serde(default)]
    pub behavior: Option<String>,
}

/// One SRv6 BUM head-end replication entry (`[[srv6_flood]]`, B9): a remote
/// `End.DT2M` service SID that broadcast/unknown-unicast/multicast traffic on
/// `vni` must be flooded to. The SRv6 analogue of [`FloodVtepCfg`] — one row per
/// `(vni, remote_sid)`, grouped by the agent into one per-VNI `Srv6FloodSet`.
///
/// The SID here must be the peer's **`End.DT2M`** SID, not the `End.DT2U` one a
/// `[[srv6_route]]` names: RFC 9252 binds a SID to exactly one behaviour, so a
/// flood copy sent to a unicast SID is bridged to a single MAC on arrival instead
/// of flooded, which loses every BUM frame to all but one workload.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Srv6FloodCfg {
    /// Tenant VNI (24-bit) whose BUM traffic floods to this SID.
    pub vni: u32,
    /// Remote `End.DT2M` service SID (the outer IPv6 destination).
    pub remote_sid: String,
    /// Next-hop MAC on the underlay toward the remote SID.
    pub via_mac: String,
    /// Underlay egress interface name.
    pub out_iface: String,
}

/// One SRv6 symmetric-IRB route (`[[srv6_irb_route]]`, B9): a remote tenant
/// subnet reached by **routing** rather than bridging, over SRv6. The SRv6
/// analogue of [`IrbRouteCfg`], and keyed the same way — on the **ingress** VNI,
/// because that is what the datapath knows when the packet arrives.
///
/// `remote_sid` is the peer's `End.DT2U` SID **for the tenant's L3 VNI**, not for
/// the ingress segment: RFC 9136 symmetric IRB puts a rewritten Ethernet frame on
/// the wire under the L3 VNI, so its SRv6 form is an L2 SID derived from that L3
/// VNI. `l3_vni` is carried alongside for the same reason the VXLAN entry carries
/// it — so an operator reading the config can see which VRF the packet lands in
/// without decoding a SID.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Srv6IrbRouteCfg {
    /// The tenant segment a packet must arrive on for this route to apply.
    pub vni: u32,
    /// Remote tenant subnet this entry matches (longest-prefix).
    pub inner_dst: String,
    /// The tenant's routed VNI — the VNI whose `End.DT2U` SID `remote_sid` is.
    pub l3_vni: u32,
    /// Remote `End.DT2U` service SID for the tenant's L3 VNI.
    pub remote_sid: String,
    /// Next-hop MAC on the underlay toward the remote SID.
    pub via_mac: String,
    /// Underlay egress interface name.
    pub out_iface: String,
    /// The egress router's IRB MAC (RFC 9135) — the rewritten inner destination.
    pub router_mac: String,
    /// This tenant's anycast gateway MAC — the rewritten inner source, and the
    /// destination a local VM addresses to have its packet routed at all.
    pub gateway_mac: String,
}

/// A named tenant policy (`[[policy]]`): the same firewall fields as the
/// top-level config, but with an explicit non-zero `id` that interfaces map to.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    /// Policy id (must be non-zero; `0` is the default top-level policy).
    pub id: PolicyId,
    /// C20 captive portal: gate this policy's clients until each is admitted at
    /// run time. Absent ⇒ no portal, and no cost.
    #[serde(default)]
    pub portal: Option<PortalCfg>,
    /// Optional human-readable name (for logs only).
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub default_action: ActionName,
    #[serde(default)]
    pub egress_default_drop: bool,
    #[serde(default)]
    pub drop_icmp: bool,
    /// `drop_icmp` also for traffic leaving the interface, which on a tenant tap
    /// is traffic entering the guest. Implied by `egress_default_drop`.
    #[serde(default)]
    pub egress_drop_icmp: bool,
    /// Log every packet this policy drops or rejects, with the reason. Never
    /// the packets of flows it admitted: forwarding, NAT and encapsulation are
    /// counted, not logged. Per-rule `log` adds a line for each new flow an
    /// accepting rule admits.
    #[serde(default)]
    pub log: bool,
    #[serde(default)]
    pub stateful: bool,
    /// Source-address validation (uRPF) for this policy's interfaces.
    #[serde(default)]
    pub source_validation: SourceValidationName,
    #[serde(default)]
    pub blocklist: Vec<String>,
    /// The blocklist names sources only: never matched against a packet's
    /// destination at egress, and a listed address may still answer a
    /// connection opened towards it. See [`ConfigFlags::BLOCKLIST_INGRESS_ONLY`].
    #[serde(default)]
    pub blocklist_ingress_only: bool,
    #[serde(default, rename = "port_rule")]
    pub port_rules: Vec<PortRule>,
}

/// C20 captive portal settings for one policy (`portal = { address = … }`).
///
/// The addresses named here are **the appliance's own**, in the gated zone: they
/// are what a client that has not logged in is still allowed to reach, and
/// therefore where the portal page and the resolver live. They are not a filter
/// on what is admitted afterwards — that is the ordinary ruleset's job, and it
/// still runs.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PortalCfg {
    /// The appliance's IPv4 address in the gated zone.
    #[serde(default)]
    pub address: Option<String>,
    /// The appliance's IPv6 address in the gated zone. A dual-stacked zone wants
    /// both: the gate closes IPv6 as well, and a client with no v6 address to
    /// reach cannot load the portal over v6 at all.
    #[serde(default)]
    pub address6: Option<String>,
}

/// Maps an interface to a policy and (optionally) an overlay segment
/// (`[[interface]]`).
#[derive(Default, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceFile {
    /// Interface name (resolved to an ifindex at load time).
    pub name: String,
    /// Policy id this interface's traffic is evaluated against (its firewall
    /// ruleset).
    pub policy: PolicyId,
    /// This NIC runs a local DHCPv4 client, not a forwarded DHCP service.
    #[serde(default)]
    pub dhcp_client: bool,
    /// Overlay segment (VXLAN Network Identifier) this interface belongs to.
    /// **Decoupled from `policy`**: many ports can share one ruleset on
    /// different segments, or one segment can host ports with different rules
    /// (security groups). Omitted ⇒ defaults to `policy` (the convenient
    /// single-tenant case), or to `0` on an interface that `underlay_iface` or
    /// an `out_iface` names; `0` ⇒ the interface is local-only (never tunneled).
    #[serde(default)]
    pub vni: Option<u32>,
    /// Clamp the TCP MSS a departing SYN advertises to at most this, in bytes.
    ///
    /// For a link that takes bytes out of every packet — a tunnel, a PPPoE
    /// session. Path MTU discovery is supposed to make this unnecessary; on a
    /// path where the ICMP carrying that news is filtered, a connection carries
    /// small traffic perfectly and hangs on anything large. Omitted ⇒ no clamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mss: Option<u16>,
    /// Bind this port to one hardware address: frames arriving with any other
    /// source MAC are dropped (roadmap B12, port security).
    ///
    /// For a tenant port — a VM's tap, a container veth — where the thing on the
    /// far end is not trusted to say who it is. uRPF already asks whether a
    /// source *address* is routable back this way; it cannot tell two guests on
    /// one subnet apart, because both their addresses route there perfectly.
    /// This asks the other question: is the sender the one this port was given
    /// to. Omitted ⇒ not enforced, which is right for an uplink.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_mac: Option<String>,
    /// What this port may **send** into the box, in megabits per second
    /// (roadmap B13). Unset ⇒ no ceiling.
    ///
    /// The send direction, and only that one, because it is the direction a
    /// noisy neighbour congests: a tenant that floods costs every other tenant
    /// on the same fabric. Traffic *to* the port is shaped by the qdisc on its
    /// link, which is a different mechanism in a different place and should not
    /// be made to look like this one by sharing its name.
    #[serde(
        default,
        rename = "rate-limit-mbit",
        skip_serializing_if = "Option::is_none"
    )]
    pub rate_limit_mbit: Option<u32>,
    /// The addresses this port may send from. Empty ⇒ not enforced.
    ///
    /// A list because one port legitimately has several — its own IPv4, a
    /// link-local, a floating address just attached — and a binding that held
    /// only one would break the moment a second was assigned. IPv4 and IPv6 may
    /// be mixed; each family is enforced only if at least one address of that
    /// family is listed, so binding a v4 address does not silently black-hole a
    /// dual-stack guest's IPv6.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bind_addresses: Vec<String>,
    /// Masquerade (source NAT) traffic **leaving** this interface to its own
    /// public IPv4 — the classic WAN uplink. Off by default. The control plane
    /// reads the live address and programs the `MASQUERADE` map + the TC egress
    /// hook; the reply is un-NAT'd on ingress via connection tracking.
    #[serde(default)]
    pub masquerade: bool,
    #[serde(default)]
    pub snat_address: Option<String>,
    /// Deterministic CGNAT (roadmap C16): the first WAN port handed out and how
    /// many each internal address gets. Both set ⇒ every masqueraded flow from one
    /// address takes a port from that address's fixed block, so a WAN port can be
    /// attributed to a subscriber by arithmetic instead of by logging every
    /// translation. Unset (or `0`) keeps the plain hash-spread NAPT.
    #[serde(default)]
    pub cgnat_base_port: u16,
    /// Ports per internal address. See `cgnat_base_port`.
    #[serde(default)]
    pub cgnat_block_size: u16,
    /// The link's owner keeps it administratively down until this agent has
    /// attached its hooks and put the policy in force; the agent then brings it
    /// up. An appliance sets this on every link it holds (networkd
    /// `ActivationPolicy=manual`), so a link that is new or was recreated never
    /// forwards before the firewall sees it — the hold is what closes the gap a
    /// polled attach leaves. A file-mode setting: a controller's ports are
    /// created by whoever plugs a guest in, and nothing holds them.
    #[serde(default)]
    pub activate: bool,
    /// The EVPN Ethernet Segment this interface attaches to (multihoming,
    /// RFC 7432 §8), naming an `[[ethernet_segment]]`. Omitted ⇒ single-homed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub esi: Option<String>,
    /// A guest is behind this interface: a VM's tap, a container's veth.
    ///
    /// What the interface sends out is then what the guest receives, and it is
    /// held to more than a router's interface: tracked state admits only
    /// connections this guest has a part in, frames the policy cannot judge are
    /// dropped, and with [`Self::bind_addresses`] the guest may claim no other
    /// address in ARP and neighbour discovery.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub guest: bool,
    /// The guest routes or hands out addresses for its network. Without this a
    /// guest's router advertisements, redirects and DHCP answers are dropped:
    /// its neighbours would believe them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub router: bool,
    /// Hold a guest with [`Self::bind_mac`] to the IPv6 link-local address that
    /// MAC gives. Without this it may use any that is not known to be somebody
    /// else's, because many systems choose one at random.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strict_link_local: bool,
    /// A packet from this interface passes only if the route back to its source
    /// leaves by this very interface, whatever the policy's `source_validation` is.
    ///
    /// For the link of a VPN or PPP session that shares a policy with others: its
    /// address is known only after the login, so [`Self::bind_addresses`] cannot
    /// name it, but the route to it is there. Such an interface is no underlay: tunnel
    /// packets are not unwrapped there, and it is refused on one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strict_source: bool,
}

/// Stateful-firewall idle timeouts, in seconds. Zero and values over seven
/// days are rejected rather than silently disabling expiry.
#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConntrackConfig {
    pub tcp_syn: u32,
    pub tcp_established: u32,
    pub tcp_closing: u32,
    pub udp: u32,
    pub udp_stream: u32,
    pub icmp: u32,
}
impl Default for ConntrackConfig {
    fn default() -> Self {
        let t = velstra_common::ConntrackTimeouts::DEFAULT;
        Self {
            tcp_syn: t.tcp_syn,
            tcp_established: t.tcp_established,
            tcp_closing: t.tcp_closing,
            udp: t.udp,
            udp_stream: t.udp_stream,
            icmp: t.icmp,
        }
    }
}
impl ConntrackConfig {
    pub fn resolve(self) -> Result<velstra_common::ConntrackTimeouts> {
        for (name, seconds) in [
            ("tcp_syn", self.tcp_syn),
            ("tcp_established", self.tcp_established),
            ("tcp_closing", self.tcp_closing),
            ("udp", self.udp),
            ("udp_stream", self.udp_stream),
            ("icmp", self.icmp),
        ] {
            anyhow::ensure!(
                (1..=604800).contains(&seconds),
                "conntrack.{name} must be 1..=604800 seconds"
            );
        }
        Ok(velstra_common::ConntrackTimeouts {
            tcp_syn: self.tcp_syn,
            tcp_established: self.tcp_established,
            tcp_closing: self.tcp_closing,
            udp: self.udp,
            udp_stream: self.udp_stream,
            icmp: self.icmp,
        })
    }
}

/// Datapath connection-state tables (`[state]`): how large they are and whether
/// they outlive the agent process.
///
/// Both are load-time properties. Changing either takes an agent restart, which
/// [`RuntimeConfig::state`] makes the reload path report rather than ignore.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct StateCfg {
    /// Concurrent connections the state tables are sized for. Absent: derived
    /// from the host's memory by the agent (about a twelfth of it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connections: Option<u32>,
    /// Pin the attached programs and the connection-state maps in bpffs, so a
    /// crashed or restarted agent leaves the last policy enforcing and the next
    /// one adopts the established connections instead of dropping them.
    pub persist: bool,
}

impl StateCfg {
    /// The smallest and largest connection counts the tables can be sized for.
    pub const CONNECTIONS: std::ops::RangeInclusive<u32> = 1024..=4_194_304;

    pub fn resolve(self) -> Result<StateTables> {
        if let Some(connections) = self.connections {
            anyhow::ensure!(
                Self::CONNECTIONS.contains(&connections),
                "state.connections must be {}..={} (got {connections})",
                Self::CONNECTIONS.start(),
                Self::CONNECTIONS.end()
            );
        }
        Ok(StateTables {
            connections: self.connections,
            persist: self.persist,
        })
    }
}

/// The validated `[state]` section. See [`StateCfg`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StateTables {
    pub connections: Option<u32>,
    pub persist: bool,
}

/// The raw, deserialised TOML document. The top-level firewall fields define
/// policy `0` (the default); `[[policy]]`/`[[interface]]` add tenant policies.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FileConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ha: Option<HaConfig>,
    /// Virtual addresses (VRRP/HA VIPs) this host may hold at run time. See
    /// [`RuntimeConfig::virtual_addresses`]. Omitted (empty) by default.
    pub virtual_addresses: Vec<std::net::IpAddr>,
    pub conntrack: ConntrackConfig,
    /// Connection-state table size and persistence. Spelled `[state]`.
    pub state: StateCfg,
    /// Verdict for traffic that matches no rule. Defaults to `pass`.
    pub default_action: ActionName,
    /// Refuse new inbound ICMP/ICMPv6 — an unsolicited ping. The answer to a
    /// ping the box or a host behind it sent, an ICMP error about a tracked
    /// connection, and IPv6 neighbour discovery/MLD always pass; the egress hook
    /// applies it only on a tenant tap (`egress_default_drop`), whose egress
    /// side is the guest's inbound one.
    pub drop_icmp: bool,
    /// Log every dropped packet via `aya-log` (debugging aid; costly).
    pub log: bool,
    /// Track connections and allow established flows (stateful firewall).
    pub stateful: bool,
    /// C20 captive portal for the default policy. See [`PortalCfg`].
    pub portal: Option<PortalCfg>,
    /// Source-address validation (uRPF, RFC 3704): `disable` (default), `loose`
    /// or `strict`. Applies to the default policy; `[[policy]]` blocks set their
    /// own.
    pub source_validation: SourceValidationName,
    /// Drop a packet the data plane cannot parse instead of passing it. Off by
    /// default: a firewall should not black-hole traffic because of its own
    /// parsing limits. Turn it on under a deny-by-default posture, where a packet
    /// the filter cannot understand is exactly the one it must not admit. Host-wide
    /// (the parse fails before any policy is known), covering the XDP ingress and
    /// the TC egress hook alike.
    pub fail_closed: bool,
    /// Source-IP CIDR blocks to drop unconditionally.
    pub blocklist: Vec<String>,
    /// The default policy's blocklist names sources only. See
    /// [`PolicyFile::blocklist_ingress_only`].
    pub blocklist_ingress_only: bool,
    /// Per-`(proto, port)` rules. Spelled `[[port_rule]]` in TOML.
    #[serde(rename = "port_rule")]
    pub port_rules: Vec<PortRule>,
    /// Additional tenant policies. Spelled `[[policy]]` in TOML.
    #[serde(rename = "policy")]
    pub policies: Vec<PolicyFile>,
    /// Interface-to-policy assignments. Spelled `[[interface]]` in TOML.
    #[serde(rename = "interface")]
    pub interfaces: Vec<InterfaceFile>,
    /// Phase 2 forwarding rules. Spelled `[[route]]` in TOML.
    #[serde(rename = "route")]
    pub routes: Vec<RouteCfg>,
    /// Phase 3 load-balancer services. Spelled `[[service]]` in TOML.
    #[serde(rename = "service")]
    pub services: Vec<ServiceCfg>,
    /// Phase 4 1:1 DNAT port-forwards. Spelled `[[port_forward]]` in TOML.
    #[serde(default, rename = "port_forward")]
    pub port_forwards: Vec<PortForwardCfg>,
    /// C15 SYN-proxy: the TCP ports a proxy stands in front of.
    #[serde(default, rename = "synproxy")]
    pub synproxy: Vec<SynProxyPortCfg>,
    /// The interfaces on which tunnel packets are unwrapped (VXLAN, Geneve and
    /// SRv6). Each is an underlay whatever its policy, and no other one is.
    /// `underlay_iface` has to be among them. Without the key, `underlay_iface`
    /// and every `out_iface` are, and each interface that is not the port of a
    /// tenant. Empty is an error.
    #[serde(default)]
    pub underlay_ifaces: Option<Vec<String>>,
    /// Phase 4 overlay endpoint for this host. Spelled `[overlay]` in TOML.
    #[serde(default)]
    pub overlay: Option<OverlayCfg>,
    /// Phase 4 overlay forwarding entries. Spelled `[[tunnel]]` in TOML.
    #[serde(rename = "tunnel")]
    pub tunnels: Vec<TunnelCfg>,
    /// B1 per-MAC L2 forwarding entries. Spelled `[[mac_route]]` in TOML.
    #[serde(rename = "mac_route")]
    pub mac_routes: Vec<MacRouteCfg>,
    /// B7 symmetric-IRB routes: remote tenant subnets reached by routing.
    #[serde(default, rename = "irb_route")]
    pub irb_routes: Vec<IrbRouteCfg>,
    /// Phase 4 ARP-suppression neighbours. Spelled `[[neighbor]]` in TOML.
    #[serde(rename = "neighbor")]
    pub neighbors: Vec<NeighborCfg>,
    /// B3 IPv6 ND-suppression neighbours. Spelled `[[nd_neighbor]]` in TOML.
    #[serde(rename = "nd_neighbor")]
    pub nd_neighbors: Vec<Nd6Cfg>,
    /// B2 BUM head-end replication flood entries. Spelled `[[flood_vtep]]` in
    /// TOML.
    #[serde(rename = "flood_vtep")]
    pub flood_vteps: Vec<FloodVtepCfg>,
    /// EVPN Ethernet Segments this host attaches to. Spelled
    /// `[[ethernet_segment]]`. See [`crate::EthernetSegmentCfg`].
    #[serde(default, rename = "ethernet_segment")]
    pub ethernet_segments: Vec<crate::EthernetSegmentCfg>,
    /// EVPN aliasing: MACs whose unicast is shared across the PEs of an
    /// all-active segment. Spelled `[[mac_alias]]`. See [`crate::MacAliasCfg`].
    #[serde(default, rename = "mac_alias")]
    pub mac_aliases: Vec<crate::MacAliasCfg>,
    /// C16 NPTv6 (RFC 6296) stateless prefix translations. Spelled `[[npt66]]`.
    #[serde(default, rename = "npt66")]
    pub npt66: Vec<Npt66Cfg>,
    /// C9 stateful-HA conntrack sync. Spelled `[conntrack_sync]` in TOML.
    #[serde(default)]
    pub conntrack_sync: Option<ConntrackSyncCfg>,
    /// C12 IPFIX flow export. Spelled `[flow_export]` in TOML.
    #[serde(default, rename = "flow_export")]
    pub flow_export: Option<FlowExportCfg>,
    /// B9 SRv6 overlay endpoint for this host. Spelled `[srv6]` in TOML.
    #[serde(default)]
    pub srv6: Option<Srv6Cfg>,
    /// B9 SRv6 per-MAC L2 forwarding entries. Spelled `[[srv6_route]]` in TOML.
    #[serde(default, rename = "srv6_route")]
    pub srv6_routes: Vec<Srv6RouteCfg>,
    /// B9 SRv6 local-SID instantiations. Spelled `[[srv6_local_sid]]` in TOML.
    #[serde(default, rename = "srv6_local_sid")]
    pub srv6_local_sids: Vec<Srv6LocalSidCfg>,
    /// B9 SRv6 BUM head-end replication entries. Spelled `[[srv6_flood]]` in TOML.
    #[serde(default, rename = "srv6_flood")]
    pub srv6_floods: Vec<Srv6FloodCfg>,
    /// B9 SRv6 symmetric-IRB routes. Spelled `[[srv6_irb_route]]` in TOML.
    #[serde(default, rename = "srv6_irb_route")]
    pub srv6_irb_routes: Vec<Srv6IrbRouteCfg>,
    /// Shortest Path Bridging attachments. Spelled `[spb]`. See [`crate::SpbCfg`].
    #[serde(default)]
    pub spb: Option<crate::SpbCfg>,
}

/// A NPTv6 (RFC 6296) prefix-translation rule: on the boundary `interface`, an
/// internal source leaving is rewritten to the external prefix, and an external
/// destination arriving is rewritten back — stateless and checksum-neutral.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Npt66Cfg {
    /// The boundary (external/WAN) interface this rule is applied on.
    pub interface: String,
    /// Internal IPv6 prefix, e.g. `"fd00:1::/48"`.
    pub internal: String,
    /// External (provider-delegated) IPv6 prefix, e.g. `"2001:db8:1::/48"`.
    pub external: String,
}

/// A resolved NPTv6 rule, ready for the `NPTV6` map. The agent resolves
/// `interface` to an ifindex at program time (the live index the box has now).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedNpt66 {
    /// Boundary interface name (resolved to an ifindex by the agent).
    pub interface: String,
    /// The precomputed translation (prefixes + checksum-neutral adjustment).
    pub npt: Npt66,
}

/// C12 IPFIX flow export (`[flow_export]`). When present, the agent ships the
/// conntrack table's per-flow deltas to a collector as IPFIX (RFC 7011).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FlowExportCfg {
    /// Where the collector listens, `host:port`.
    pub collector: String,
    /// Seconds between exports. Defaults to 30 — often enough that a graph has
    /// shape, rarely enough that the export is not itself the traffic.
    #[serde(default = "default_export_interval_secs")]
    pub interval_secs: u64,
    /// IPFIX observation domain. Distinguishes this appliance's records from
    /// another's at a collector that receives both; defaults to 1.
    #[serde(default = "default_observation_domain")]
    pub observation_domain: u32,
}

/// Default flow-export interval (seconds).
fn default_export_interval_secs() -> u64 {
    30
}

/// Default IPFIX observation domain.
fn default_observation_domain() -> u32 {
    1
}

/// A resolved `[flow_export]` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFlowExport {
    /// Collector endpoint, as written (resolved when the exporter starts, so a
    /// name that is not yet resolvable at boot does not fail the config).
    pub collector: String,
    /// Seconds between exports.
    pub interval_secs: u64,
    /// IPFIX observation domain.
    pub observation_domain: u32,
}

/// C9 stateful-HA conntrack-state sync (a pfsync-analog for the eBPF `CONNTRACK`
/// map and `FW_FLOWS`). A required `secret` authenticates the TCP stream carrying
/// an initial snapshot, deltas and deletions. Legacy unauthenticated UDP is
/// rejected; migrate both peers before upgrading. Endpoint and credential changes restart
/// the agent; policy-only updates reconcile live and fence stale peer state.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConntrackSyncCfg {
    /// Bind endpoint for receiving peer state, e.g. `"0.0.0.0:5429"`.
    pub listen: String,
    /// Peer endpoints to push local conntrack state to, e.g. `"10.0.0.2:5429"`.
    #[serde(default)]
    pub peer: Vec<String>,
    /// Seconds between pushes. Defaults to 1.
    #[serde(default = "default_ct_interval_secs")]
    pub interval_secs: u64,
    /// Required 32..1024-byte shared credential for authenticated TCP replication.
    /// Kept optional in the wire schema only to diagnose legacy configurations.
    #[serde(default)]
    pub secret: Option<String>,
    /// Secure replication polling period (10..=3600000 ms; default 50 ms).
    #[serde(default)]
    pub interval_ms: Option<u64>,
}

/// Default conntrack-sync push interval (seconds).
fn default_ct_interval_secs() -> u64 {
    1
}

/// A resolved conntrack-sync config: the `listen`/`peer` endpoints parsed to
/// `SocketAddr` so binding and sending cannot fail on a malformed address at
/// runtime — the failure surfaces at config-load time instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConntrackSync {
    /// Local authenticated TCP bind endpoint.
    pub listen: SocketAddr,
    /// Peer endpoints pushed to each interval.
    pub peers: Vec<SocketAddr>,
    /// Seconds between pushes (at least 1).
    pub interval_secs: u64,
    pub secret: Option<String>,
    pub interval_ms: u64,
}

impl ResolvedConntrackSync {
    /// Also checked at agent startup: manually constructed runtime configs must
    /// never bypass file validation and enable an unauthenticated receiver.
    pub fn require_authenticated(&self) -> Result<()> {
        let secret = self.secret.as_deref().ok_or_else(|| anyhow::anyhow!(
            "legacy unauthenticated conntrack sync is disabled; configure the same 32..1024-byte random secret and explicit peers on both nodes, or remove [conntrack_sync] before upgrading"
        ))?;
        anyhow::ensure!(
            (32..=1024).contains(&secret.len()),
            "conntrack_sync.secret must contain 32..1024 bytes; migrate both peers to a strong shared random credential"
        );
        anyhow::ensure!(
            !self.peers.is_empty(),
            "authenticated conntrack_sync requires explicit peers; listen-only legacy replication is disabled"
        );
        Ok(())
    }
}

/// A resolved load-balancer service: a service key and its (validated) backends.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedService {
    /// The `(VIP, port, proto)` lookup key.
    pub key: ServiceKey,
    /// The backend pool, live members first (at least one entry).
    pub backends: Vec<Backend>,
    /// How many of `backends` are live — the prefix new flows are chosen from.
    /// The rest are draining: they keep what they have and take nothing new.
    pub live: usize,
    /// Track flows in the policy-independent namespace, for a pool reached from
    /// another zone than the VIP. See [`ServiceCfg::router_nat`].
    pub router_nat: bool,
    /// Policy a backend's reply arrives under; `0` ⇒ not derived.
    pub reply_policy: PolicyId,
    /// Bind a client address to one backend. See [`ServiceCfg::client_affinity`].
    pub client_affinity: bool,
}

/// A resolved forwarding rule. The egress interface is kept as a name here and
/// turned into an ifindex (plus, if needed, its MAC) at load time by the control
/// plane, since that requires touching the OS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRoute {
    /// Owning policy (tenant); `0` is the default routing table (C3).
    pub policy: PolicyId,
    /// Destination prefix to match.
    pub dest: Cidr4,
    /// Egress interface name.
    pub out_iface: String,
    /// Source MAC, or `None` to use the egress interface's own MAC.
    pub src_mac: Option<[u8; 6]>,
    /// Next-hop MAC.
    pub dst_mac: [u8; 6],
    /// [`RouteEntry`] flag bits (e.g. decrement TTL).
    pub flags: u16,
}

/// A TCP port a SYN proxy stands in front of (TOML `[[synproxy]]`).
///
/// Without `policy` the port is protected for clients arriving under every
/// policy: what is protected is a *service*, and a flood arriving on a policy
/// nobody listed would reach the server. With `policy` only SYNs arriving under
/// that policy are proxied, so a port can be shielded from the outside without
/// the proxy also answering every connection the inside opens to that port
/// elsewhere (audit DP-31). One entry per `(policy, port)`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SynProxyPortCfg {
    /// TCP port to protect. The proxy answers every SYN to it arriving under
    /// [`Self::policy`].
    pub port: u16,
    /// MSS the synthesised SYN-ACK advertises to clients. Defaults to the
    /// largest value an untunnelled Ethernet path carries.
    #[serde(default = "default_synproxy_mss")]
    pub mss: u16,
    /// The policy whose arriving SYNs are proxied; absent means every policy.
    #[serde(default)]
    pub policy: Option<PolicyId>,
}

/// The MSS a proxy advertises when the config does not say: a 1500-byte
/// Ethernet MTU less the IPv4 and TCP headers.
fn default_synproxy_mss() -> u16 {
    1460
}

/// A resolved SYN-proxy port, ready for the `SYNPROXY` map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedSynProxy {
    /// Protected TCP port.
    pub port: u16,
    /// MSS advertised to clients.
    pub mss: u16,
    /// The one policy whose clients are proxied, or `None` for every policy.
    pub policy: Option<PolicyId>,
}

/// A 1:1 inbound DNAT port-forward (TOML `[[port_forward]]`): rewrite a
/// `(policy, proto, port)` arriving on a zone to an internal `dst_ip:dst_port`.
/// The reply is SNAT'd back automatically (conntrack), and the rule implicitly
/// opens the firewall for that port.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PortForwardCfg {
    /// Policy (zone) the forward applies to — the public/ingress side.
    pub policy: PolicyId,
    /// Matched L4 protocol (tcp or udp).
    pub proto: ProtoName,
    /// Public destination port matched inbound.
    pub port: u16,
    /// Internal host the connection is rewritten to.
    pub dst_ip: String,
    /// Internal port (`0` keeps the public port).
    #[serde(default)]
    pub dst_port: u16,
    /// Hairpin (NAT reflection): only DNAT when the packet's destination equals
    /// this address (the box's public IP). Unset ⇒ match any destination — the
    /// plain WAN forward. Set on the internal-zone reflection entries so they never
    /// hijack internal-to-internal traffic to the same port.
    #[serde(default)]
    pub match_dst: Option<String>,
    /// Restrict the implicit firewall admission to an address actually owned
    /// by the receiving interface. Refreshed after DHCP/VIP address changes.
    /// Explicit Fabric transit/NodePort rules retain their opt-in any-dst mode.
    #[serde(default)]
    pub local_destination: bool,
    /// Hairpin (NAT reflection): also SNAT the source to this address (the box's IP
    /// on the client's segment) so the internal server's reply routes back through
    /// the box. Unset ⇒ plain DNAT, no source rewrite.
    #[serde(default)]
    pub snat_ip: Option<String>,
    /// Policy id the internal host's replies arrive under — the zone owning
    /// `dst_ip`'s segment. Omitted (`0`) means the emitter could not derive it, and
    /// the reply then depends on that zone's own outbound firewall posture instead
    /// of on a state entry.
    #[serde(default)]
    pub reply_policy: PolicyId,
}

/// A resolved port-forward, ready for the `PORT_FORWARDS` map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPortForward {
    /// Policy (zone) id on the public side.
    pub policy: PolicyId,
    /// L4 protocol number.
    pub proto: u8,
    /// Public destination port.
    pub port: u16,
    /// Internal host (network-order octets).
    pub dst_ip: [u8; 4],
    /// Internal port (`0` keeps the public port).
    pub dst_port: u16,
    /// Hairpin match guard (network-order octets); `[0; 4]` ⇒ match any.
    pub match_dst: [u8; 4],
    pub local_destination: bool,
    /// Hairpin source-NAT address (network-order octets); `[0; 4]` ⇒ no SNAT.
    pub snat_ip: [u8; 4],
    /// Policy the internal host's reply arrives under; `0` ⇒ not derived.
    pub reply_policy: PolicyId,
}

/// A resolved tenant policy: the firewall map contents for one `policy_id`.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyConfig {
    /// Policy id (`0` is the default).
    pub id: PolicyId,
    /// The `CONFIG` map entry for this policy.
    pub global: GlobalConfig,
    /// Normalised IPv4 CIDR blocks for this policy's `BLOCKLIST` entries.
    pub blocklist: Vec<Cidr4>,
    /// Normalised IPv6 CIDR blocks for this policy's `BLOCKLIST6` entries.
    /// Filled from the same TOML `blocklist` list — entries containing a `:` are
    /// parsed as IPv6.
    pub blocklist6: Vec<Cidr6>,
    /// Hardware addresses this policy has a verdict for (`MAC_RULES`).
    pub mac_rules: Vec<([u8; 6], Action)>,
    /// This policy's resolved firewall rules, for the `PORT_RULES` and `DST_RULES`
    /// tries.
    pub port_rules: Vec<ResolvedRule>,
    /// C20: the `PORTAL_GATES` entry for this policy, or `None` when it is not
    /// gated. Always `Some` exactly when `global` carries [`ConfigFlags::PORTAL`]
    /// — the two are written by the same apply and read together.
    pub portal: Option<PortalGate>,
}

impl PolicyConfig {
    /// Whether this policy can refuse something that leaves its interfaces: by
    /// default, by a rule for that direction, or by a blocklist, which is asked
    /// about the source of what arrived in a tunnel as well.
    pub fn refuses_leaving(&self) -> bool {
        self.global
            .has_flag(ConfigFlags::EGRESS_DEFAULT_DROP | ConfigFlags::EGRESS_DROP_ICMP)
            || !self.blocklist.is_empty()
            || !self.blocklist6.is_empty()
            || self.port_rules.iter().any(|rule| {
                rule.action != Action::Pass && rule.scope & velstra_common::PORT_RULE_IN_ONLY == 0
            })
    }

    /// Whether this policy can refuse anything at all, in either direction. One
    /// that cannot asks nothing of a packet, so it needs no packet it can judge.
    pub fn can_refuse(&self) -> bool {
        self.global.default_action() != Action::Pass
            || self.global.has_flag(
                ConfigFlags::DROP_ICMP
                    | ConfigFlags::EGRESS_DROP_ICMP
                    | ConfigFlags::EGRESS_DEFAULT_DROP,
            )
            || !self.blocklist.is_empty()
            || !self.blocklist6.is_empty()
            || self
                .mac_rules
                .iter()
                .any(|(_, action)| *action != Action::Pass)
            || self
                .port_rules
                .iter()
                .any(|rule| rule.action != Action::Pass || rule.limit.is_some())
    }
}

/// One resolved firewall rule. `src` and `dst` are the optional address
/// constraints (`None` == any) and are mutually exclusive — the parser refuses a
/// rule carrying both, since the two live in different longest-prefix tries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRule {
    pub name: String,
    /// `(proto, destination port)`.
    pub key: PortKey,
    /// The ICMP type, or `0` for "any type" — which is also every protocol that
    /// has no types. It rides in the trie key's formerly-padding byte, so a
    /// typed rule is a separate entry rather than a wider key.
    pub icmp_type: u8,
    /// The interface name this rule is scoped to, resolved to an ifindex when the
    /// maps are written. Empty for a rule that names none.
    pub in_interface: String,
    /// Scope bits — family and direction — packed into the rule's map value, so
    /// the datapath reads them off a value it has already loaded rather than
    /// paying for another lookup. `0` means "every family, both directions".
    pub scope: u32,
    /// Source-CIDR constraint, or `None` for "from any".
    pub src: Option<Cidr4>,
    /// Destination-CIDR constraint, or `None` for "to any".
    pub dst: Option<Cidr4>,
    /// The IPv6 source constraint, when the rule names one. A rule constrains
    /// one end in one family: the four fields are mutually exclusive, because
    /// each lives in a different longest-prefix trie and a prefix is contiguous
    /// from the front of its key.
    pub src6: Option<Cidr6>,
    /// The IPv6 destination constraint.
    pub dst6: Option<Cidr6>,
    /// The destination is **this host** (see [`PortRule::dst_local`]): every
    /// address the host holds when the maps are written. Mutually exclusive
    /// with the four address constraints above, which are then all `None`.
    pub dst_local: bool,
    /// What to do on a match.
    pub action: Action,
    /// Log packets this rule matches, regardless of the policy-wide flag.
    pub log: bool,
    /// `(rate, burst)` in packets per second and packets, or `None` when the rule
    /// is unlimited.
    pub limit: Option<(u32, u32)>,
}

/// This host's resolved overlay endpoint. The underlay MAC and egress ifindex
/// are resolved from the OS at load time by the control plane (like
/// [`ResolvedRoute`]), so only the names/overrides are kept here.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedOverlay {
    /// This host's VTEP underlay IPv4 (outer source address).
    pub local_vtep_ip: [u8; 4],
    /// Underlay interface whose MAC stamps the outer source (unless overridden).
    pub underlay_iface: String,
    /// Explicit outer source MAC, or `None` to use the underlay interface's MAC.
    pub local_mac: Option<[u8; 6]>,
    /// UDP destination port (host byte order).
    pub udp_port: u16,
    /// Encapsulation code ([`encap_kind`]).
    pub encap: u8,
    /// Underlay path MTU in bytes.
    pub underlay_mtu: u16,
}

/// A resolved ARP-suppression neighbour: a tenant address and the MAC that
/// answers for it (for the `ARP_TABLE` map).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedNeighbor {
    /// Tenant VNI the address lives on.
    pub vni: u32,
    /// The tenant IPv4 address (network-order octets).
    pub ip: [u8; 4],
    /// The MAC that answers for it.
    pub mac: [u8; 6],
}

/// A resolved IPv6 ND-suppression neighbour (B3): a tenant IPv6 and the MAC that
/// answers for it (for the `ND_TABLE` map). The IPv6 mirror of
/// [`ResolvedNeighbor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedNd6 {
    /// Tenant VNI the address lives on.
    pub vni: u32,
    /// The tenant IPv6 address (network-order octets).
    pub ip: [u8; 16],
    /// The MAC that answers for it.
    pub mac: [u8; 6],
}

/// What a tenant port is allowed to be, resolved and ready to program.
///
/// Each family is enforced only when at least one address of that family was
/// given: binding a guest's IPv4 must not silently black-hole its IPv6, which is
/// the mistake that turns a security feature into an outage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortIdentity {
    pub mac: Option<[u8; 6]>,
    pub v4: Vec<std::net::Ipv4Addr>,
    pub v6: Vec<std::net::Ipv6Addr>,
}

impl PortIdentity {
    /// The flag byte the data plane reads.
    pub fn flags(&self) -> u8 {
        let mut flags = 0;
        if self.mac.is_some() {
            flags |= velstra_common::PORT_ENFORCE_MAC;
        }
        if !self.v4.is_empty() {
            flags |= velstra_common::PORT_ENFORCE_V4;
        }
        if !self.v6.is_empty() {
            flags |= velstra_common::PORT_ENFORCE_V6;
        }
        flags
    }
}

/// A resolved interface assignment: which firewall policy *and* which overlay
/// segment (VNI) an interface's traffic belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedInterface {
    /// Interface name (resolved to an ifindex at load time).
    pub name: String,
    /// Firewall policy id (`IFACE_POLICY`).
    pub policy: PolicyId,
    pub dhcp_client: bool,
    /// Overlay segment / VNI (`IFACE_VNI`). `0` means local-only (no overlay).
    pub vni: u32,
    /// Masquerade (source NAT) traffic leaving this interface (`MASQUERADE`).
    pub masquerade: bool,
    pub snat_address: Option<[u8; 4]>,
    /// The MSS ceiling for SYNs leaving this interface (`MSS_CLAMP`), or `0` for
    /// no clamp.
    pub mss: u16,
    /// The identity this port is bound to (`PORT_BINDINGS`, `PORT_ADDRS_*`), if
    /// it is a tenant port. See [`InterfaceFile::bind_mac`].
    pub binding: Option<PortIdentity>,
    /// What the data plane has to know about a port with a guest behind it
    /// (`velstra_common::PORT_GUEST` and its companions), or `0` for an
    /// interface without one. See [`guest_flags`].
    pub guest: u8,
    /// See [`InterfaceFile::strict_source`] (`PORT_BINDINGS`).
    pub strict_source: bool,
    /// The port's send ceiling in megabits per second (`PORT_LIMITS`), or `None`
    /// for no ceiling. See [`InterfaceFile::rate_limit_mbit`].
    pub rate_limit_mbit: Option<u32>,
    /// Deterministic CGNAT port-block layout for this egress, or a disabled layout.
    pub cgnat: CgnatLayout,
    /// Bring the link up once its hooks are attached. See [`InterfaceFile::activate`].
    pub activate: bool,
}

/// A resolved overlay forwarding entry: the tenant segment, the inner-destination
/// **prefix** it matches, and the remote endpoint it points at. The egress
/// interface stays a name (resolved to an ifindex at load time).
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedTunnel {
    /// Tenant VNI this entry belongs to (matched exactly in the LPM trie).
    pub vni: u32,
    /// Inner-destination IPv4 prefix this entry matches (e.g. a whole remote
    /// subnet, or a single `/32` host).
    pub inner_dst: Cidr4,
    /// Remote VTEP underlay IPv4 (outer destination address).
    pub remote_vtep_ip: [u8; 4],
    /// Next-hop MAC on the underlay toward the remote VTEP.
    pub outer_dst_mac: [u8; 6],
    /// Underlay egress interface name.
    pub out_iface: String,
}

/// A resolved L2 forwarding entry (B1): the tenant segment, the inner
/// destination MAC it matches exactly, and the remote endpoint it points at.
/// The egress interface stays a name (resolved to an ifindex at load time).
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedMacRoute {
    /// Tenant VNI this entry belongs to (matched exactly in the MAC-FDB).
    pub vni: u32,
    /// Inner destination MAC this entry bridges toward.
    pub mac: [u8; 6],
    /// Remote VTEP underlay IPv4 (outer destination address).
    pub remote_vtep_ip: [u8; 4],
    /// Next-hop MAC on the underlay toward the remote VTEP.
    pub outer_dst_mac: [u8; 6],
    /// Underlay egress interface name.
    pub out_iface: String,
}

/// A resolved symmetric-IRB route (B7). See [`IrbRouteCfg`] for why it is keyed on
/// the ingress VNI and separate from a tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedIrbRoute {
    /// Tenant segment a packet must arrive on.
    pub vni: u32,
    /// Remote tenant subnet, as a longest-prefix match key.
    pub inner_dst: Cidr4,
    /// The routed VNI to encapsulate with.
    pub l3_vni: u32,
    /// Remote VTEP underlay IPv4 (outer destination address).
    pub remote_vtep_ip: [u8; 4],
    /// Next-hop MAC on the underlay toward the remote VTEP.
    pub outer_dst_mac: [u8; 6],
    /// Underlay egress interface name.
    pub out_iface: String,
    /// Rewritten inner destination MAC (the egress router).
    pub router_mac: [u8; 6],
    /// Rewritten inner source MAC (this tenant's anycast gateway).
    pub gateway_mac: [u8; 6],
}

/// A resolved BUM head-end replication entry (B2): the tenant segment and the
/// remote endpoint a broadcast/unknown-unicast/multicast frame on it must be
/// flooded to. The agent groups every entry sharing a `vni` into one `FloodSet`
/// for the `FLOOD_LIST` map. The egress interface stays a name (resolved to an
/// ifindex at load time, like [`ResolvedMacRoute`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFloodVtep {
    /// Tenant VNI whose BUM traffic floods to this endpoint.
    pub vni: u32,
    /// Remote VTEP underlay IPv4 (outer destination address).
    pub remote_vtep_ip: [u8; 4],
    /// Next-hop MAC on the underlay toward the remote VTEP.
    pub outer_dst_mac: [u8; 6],
    /// Underlay egress interface name.
    pub out_iface: String,
}

/// This host's resolved SRv6 endpoint (B9). The egress interface stays a name
/// (resolved to an ifindex at load time). The SRv6 analogue of
/// [`ResolvedOverlay`].
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedSrv6 {
    /// This host's SRv6 source address (outer IPv6 source, network-order octets).
    pub local_src: [u8; 16],
    /// Underlay interface whose MAC stamps the outer source (unless overridden).
    pub underlay_iface: String,
    /// Explicit outer source MAC, or `None` to use the underlay interface's MAC.
    pub local_mac: Option<[u8; 6]>,
    /// Underlay path MTU in bytes.
    pub underlay_mtu: u16,
    /// Trusted decap-peer outer IPv6 sources (network-order octets). A packet to
    /// one of our local SIDs is SRv6-decapsulated only when its outer source is in
    /// this set. Empty ⇒ fail-closed (no decap). Programmed into the `SRV6_PEERS`
    /// map, the SRv6 analogue of `VTEP_PEERS`.
    pub peers: Vec<[u8; 16]>,
}

/// A resolved SRv6 L2 forwarding entry (B9): the tenant segment, the inner
/// destination MAC it matches exactly, and the remote service SID it points at.
/// The egress interface stays a name (resolved to an ifindex at load time). The
/// SRv6 analogue of [`ResolvedMacRoute`].
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedSrv6Route {
    /// Tenant VNI this entry belongs to (matched exactly in the SRv6 FDB).
    pub vni: u32,
    /// Inner destination MAC this entry bridges toward.
    pub mac: [u8; 6],
    /// Remote `End.DT2U` service SID (outer IPv6 destination, network-order).
    pub remote_sid: [u8; 16],
    /// Next-hop MAC on the underlay toward the remote SID.
    pub outer_dst_mac: [u8; 6],
    /// Underlay egress interface name.
    pub out_iface: String,
}

/// A resolved SRv6 local-SID (B9): the parsed 128-bit SID, the tenant it
/// terminates into, and its endpoint-behaviour code ([`velstra_common::srv6::behavior`]).
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedSrv6LocalSid {
    /// The instantiated service SID (network-order octets, IPv6 wire form).
    pub sid: [u8; 16],
    /// Tenant VNI this SID terminates into.
    pub vni: u32,
    /// Endpoint-behaviour code point (`END_DT2U` / `END_DT2M`).
    pub behavior: u16,
}

/// A resolved SRv6 BUM head-end replication entry (B9). The agent groups every
/// entry sharing a `vni` into one `Srv6FloodSet` for the `SRV6_FLOOD_LIST` map.
/// The SRv6 analogue of [`ResolvedFloodVtep`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSrv6Flood {
    /// Tenant VNI whose BUM traffic floods to this endpoint.
    pub vni: u32,
    /// Remote `End.DT2M` service SID (outer IPv6 destination, network-order).
    pub remote_sid: [u8; 16],
    /// Next-hop MAC on the underlay toward the remote SID.
    pub outer_dst_mac: [u8; 6],
    /// Underlay egress interface name.
    pub out_iface: String,
}

/// A resolved SRv6 symmetric-IRB route (B9). The SRv6 analogue of
/// [`ResolvedIrbRoute`]; see [`Srv6IrbRouteCfg`] for why `remote_sid` is the L3
/// VNI's `End.DT2U` SID rather than an `End.DT4` one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSrv6IrbRoute {
    /// Tenant segment a packet must arrive on.
    pub vni: u32,
    /// Remote tenant subnet, as a longest-prefix match key.
    pub inner_dst: Cidr4,
    /// The routed VNI whose `End.DT2U` SID this entry points at.
    pub l3_vni: u32,
    /// Remote `End.DT2U` service SID for that L3 VNI (network-order octets).
    pub remote_sid: [u8; 16],
    /// Next-hop MAC on the underlay toward the remote SID.
    pub outer_dst_mac: [u8; 6],
    /// Underlay egress interface name.
    pub out_iface: String,
    /// Rewritten inner destination MAC (the egress router).
    pub router_mac: [u8; 6],
    /// Rewritten inner source MAC (this tenant's anycast gateway).
    pub gateway_mac: [u8; 6],
}

impl ResolvedRule {
    /// Stable identity across commits and fan-out of one named appliance rule.
    pub fn id(&self) -> u32 {
        let text = if self.name.is_empty() {
            format!("{self:?}")
        } else {
            self.name.clone()
        };
        text.bytes()
            .fold(0x811c9dc5u32, |hash, b| {
                (hash ^ b as u32).wrapping_mul(0x01000193)
            })
            .max(1)
    }
}

/// Node-local HA identity. Authority/lease and readiness are published by Wren
/// in root-owned runtime files; the credential never enters this configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HaConfig {
    pub enabled: bool,
    #[serde(default)]
    pub disabled: Vec<String>,
    #[serde(default)]
    pub wireguard_ports: Vec<u16>,
    #[serde(default)]
    pub wireguard: Vec<String>,
    #[serde(default)]
    pub wireguard_policy: String,
    pub cluster: String,
    pub node: u8,
    pub interfaces: Vec<String>,
    /// Explicit dedicated control bindings. Omitted by legacy configurations:
    /// no interface name is then normalized in the state-policy fingerprint.
    /// The compiler must already have checked their L2 ancestry carries no
    /// fenced data/VIPs. Only resolved bindings belong here, not unbound parents.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub control_interfaces: Vec<String>,
    /// How old the coordinator's role file may be and still count as a live
    /// coordinator. It is rewritten once per witness exchange, so it has to
    /// cover the configured witness I/O budget plus the coordinator's poll;
    /// the lease deadline inside it, not this, is what fences forwarding.
    #[serde(default = "default_role_fresh_ms")]
    pub role_fresh_ms: u64,
}
fn default_role_fresh_ms() -> u64 {
    100
}
impl HaConfig {
    /// Validate the exact partition of resolved interface bindings before any
    /// member-local name can be normalized. Never infer control as the mere
    /// complement of an operator-supplied (possibly incomplete) guard list.
    pub fn validated_control_interfaces<'a>(
        &'a self,
        interfaces: &[ResolvedInterface],
    ) -> Result<BTreeSet<&'a str>> {
        let control: BTreeSet<_> = self.control_interfaces.iter().map(String::as_str).collect();
        if control.is_empty() {
            return Ok(control);
        }
        let guarded: BTreeSet<_> = self.interfaces.iter().map(String::as_str).collect();
        let resolved: BTreeSet<_> = interfaces.iter().map(|i| i.name.as_str()).collect();
        anyhow::ensure!(
            self.enabled && control.len() <= 128 && control.len() == self.control_interfaces.len(),
            "explicit HA control bindings need enabled HA and 1..128 unique names"
        );
        anyhow::ensure!(
            control.iter().all(|name| !name.is_empty()
                && name.len() < 16
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))),
            "invalid HA control interface"
        );
        anyhow::ensure!(
            guarded.len() == self.interfaces.len() && guarded.is_disjoint(&control),
            "HA guard/control bindings must be unique and disjoint"
        );
        anyhow::ensure!(
            resolved.len() == interfaces.len()
                && control.is_subset(&resolved)
                && resolved
                    .iter()
                    .all(|name| guarded.contains(name) || control.contains(name)),
            "HA guard/control sets must cover every resolved binding and only name existing control bindings"
        );
        Ok(control)
    }
}

/// Fully-resolved, validated configuration ready to be written into BPF maps.
#[derive(Debug, Clone, PartialEq)]
pub struct RuntimeConfig {
    pub ha: Option<HaConfig>,
    /// Virtual addresses (VRRP/HA VIPs) that move between members. Every one
    /// is a local destination for `dst-local` rules on every member, held or
    /// not, so a takeover that adds one to a link changes no rule-trie entry
    /// and the refresh takes the additive path instead of closing the
    /// configuration gate. On a member that does not hold a VIP the HA guard
    /// (or, for plain VRRP, the kernel forwarding to the holder) decides what
    /// happens to a packet for it. Never put into LOCAL_EGRESS_ADDRS by
    /// configuration: that map keeps following the addresses the kernel holds.
    /// Member-local: not part of the HA policy fingerprint.
    pub virtual_addresses: BTreeSet<std::net::IpAddr>,
    pub conntrack: velstra_common::ConntrackTimeouts,
    /// Per-policy firewall config. Always contains policy `0` (the default).
    pub policies: Vec<PolicyConfig>,
    /// Interface → (policy, vni) assignments (for `IFACE_POLICY` / `IFACE_VNI`).
    pub interfaces: Vec<ResolvedInterface>,
    /// See [`FileConfig::underlay_ifaces`].
    pub underlay_ifaces: Option<BTreeSet<String>>,
    /// Forwarding rules for the `ROUTES` trie (Phase 2). Currently global.
    pub routes: Vec<ResolvedRoute>,
    /// Load-balancer services for the `SERVICES`/`BACKENDS` maps (Phase 3).
    /// Currently global.
    pub services: Vec<ResolvedService>,
    /// 1:1 DNAT port-forwards for the `PORT_FORWARDS` map (Phase 4).
    pub port_forwards: Vec<ResolvedPortForward>,
    /// C15 SYN-proxy ports.
    pub synproxy: Vec<ResolvedSynProxy>,
    /// This host's overlay endpoint (Phase 4), or `None` if not participating.
    pub overlay: Option<ResolvedOverlay>,
    /// Overlay forwarding entries for the `OVERLAY_FDB` map (Phase 4).
    pub tunnels: Vec<ResolvedTunnel>,
    /// Per-MAC L2 forwarding entries for the `MAC_FDB` map (B1).
    pub mac_routes: Vec<ResolvedMacRoute>,
    /// B7 resolved symmetric-IRB routes.
    pub irb_routes: Vec<ResolvedIrbRoute>,
    /// ARP-suppression neighbours for the `ARP_TABLE` map (Phase 4).
    pub neighbors: Vec<ResolvedNeighbor>,
    /// IPv6 ND-suppression neighbours for the `ND_TABLE` map (B3).
    pub nd_neighbors: Vec<ResolvedNd6>,
    /// BUM head-end replication flood entries for the `FLOOD_LIST` map (B2). The
    /// agent groups these by `vni` into one `FloodSet` per segment.
    pub flood_vteps: Vec<ResolvedFloodVtep>,
    /// EVPN multihoming attachments for the `ES_PORTS` map: one per interface
    /// that names an `[[ethernet_segment]]`.
    pub es_ports: Vec<crate::ResolvedEsPort>,
    /// MACs pinned to a segment attachment (`[[ethernet_segment.mac]]`), for
    /// the `LOCAL_PORTS` map.
    pub es_pins: Vec<crate::ResolvedEsPin>,
    /// Aliased MACs for the `MAC_ALIAS` map (`[[mac_alias]]`).
    pub mac_aliases: Vec<crate::ResolvedMacAlias>,
    /// NPTv6 (RFC 6296) prefix translations for the `NPTV6` map (C16).
    pub npt66: Vec<ResolvedNpt66>,
    /// C9 stateful-HA conntrack sync, or `None` if this node is not in an HA pair.
    pub conntrack_sync: Option<ResolvedConntrackSync>,
    /// C12 IPFIX flow export.
    pub flow_export: Option<ResolvedFlowExport>,
    /// This host's SRv6 endpoint (B9), or `None` if not running the SRv6 overlay.
    pub srv6: Option<ResolvedSrv6>,
    /// SRv6 per-MAC L2 forwarding entries for the `SRV6_FDB` map (B9).
    pub srv6_routes: Vec<ResolvedSrv6Route>,
    /// SRv6 local-SID instantiations for the `SRV6_LOCAL_SIDS` map (B9 decap).
    pub srv6_local_sids: Vec<ResolvedSrv6LocalSid>,
    /// B9 SRv6 BUM head-end replication entries for the `SRV6_FLOOD_LIST` map.
    /// The agent groups these by `vni` into one `Srv6FloodSet` per segment.
    pub srv6_floods: Vec<ResolvedSrv6Flood>,
    /// B9 SRv6 symmetric-IRB routes for the `SRV6_IRB_ROUTES` trie.
    pub srv6_irb_routes: Vec<ResolvedSrv6IrbRoute>,
    /// Shortest Path Bridging (`[spb]`), or `None` when this host bridges
    /// nothing. Agent-local: never carried by a controller-pushed config.
    pub spb: Option<crate::ResolvedSpb>,
    /// Host-wide fail-closed switch for the `FAIL_CLOSED` map: drop a packet the
    /// data plane cannot parse instead of passing it. `false` (the default) keeps
    /// the historical fail-open behaviour.
    pub fail_closed: bool,
    /// Connection-state table size and persistence (`[state]`). Load-time only.
    pub state: StateTables,
}

impl RuntimeConfig {
    /// The interfaces that tunnel packets are known to arrive on: those of the
    /// list, or else those they leave by.
    pub fn underlays(&self) -> BTreeSet<String> {
        match &self.underlay_ifaces {
            Some(listed) if self.overlay.is_some() || self.srv6.is_some() => listed.clone(),
            _ => self.tunnel_exits().cloned().collect(),
        }
    }

    /// The interfaces that tunnel packets leave by, some of them more than once.
    pub fn tunnel_exits(&self) -> impl Iterator<Item = &String> {
        let overlay = self.overlay.iter().flat_map(|overlay| {
            std::iter::once(&overlay.underlay_iface)
                .chain(self.tunnels.iter().map(|to| &to.out_iface))
                .chain(self.mac_routes.iter().map(|to| &to.out_iface))
                .chain(self.irb_routes.iter().map(|to| &to.out_iface))
                .chain(self.flood_vteps.iter().map(|to| &to.out_iface))
                .chain(self.mac_aliases.iter().map(|to| &to.out_iface))
        });
        let srv6 = self.srv6.iter().flat_map(|srv6| {
            std::iter::once(&srv6.underlay_iface)
                .chain(self.srv6_routes.iter().map(|to| &to.out_iface))
                .chain(self.srv6_floods.iter().map(|to| &to.out_iface))
                .chain(self.srv6_irb_routes.iter().map(|to| &to.out_iface))
        });
        overlay.chain(srv6)
    }

    /// Refuse configurations that cannot be represented by the shared firewall
    /// maps, before a live update removes or replaces any existing rules.
    pub fn validate_firewall_capacity(&self) -> Result<()> {
        if let Some(ha) = &self.ha {
            ha.validated_control_interfaces(&self.interfaces)?;
            anyhow::ensure!(
                (1..=2).contains(&ha.node)
                    && ((!ha.enabled && ha.cluster.is_empty())
                        || ((16..=128).contains(&ha.cluster.len())
                            && ha
                                .cluster
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || c == b'-'))),
                "invalid HA cluster/member"
            );
            anyhow::ensure!(
                !ha.interfaces.is_empty() && ha.interfaces.len() <= 128,
                "HA needs 1..128 guarded interfaces"
            );
            anyhow::ensure!(
                ha.wireguard_ports.iter().all(|p| *p > 0),
                "HA WireGuard ports must be nonzero"
            );
            anyhow::ensure!(
                (100..=10_000).contains(&ha.role_fresh_ms),
                "HA role freshness must be 100..=10000 ms"
            );
            anyhow::ensure!(
                ha.disabled.iter().all(|n| ha.interfaces.contains(n)),
                "HA disabled links must be guarded"
            );
            anyhow::ensure!(
                ha.wireguard.iter().all(|n| ha.interfaces.contains(n)),
                "HA WireGuard interfaces must be fenced data links"
            );
            anyhow::ensure!(
                !ha.enabled || ha.wireguard.len() == ha.wireguard_ports.len(),
                "enabled HA WireGuard needs explicit listen ports"
            );
            anyhow::ensure!(
                ha.wireguard.is_empty()
                    || ha.wireguard_policy.len() == 64
                        && ha.wireguard_policy.bytes().all(|b| b.is_ascii_hexdigit()),
                "HA WireGuard requires a SHA-256 desired-policy digest"
            );
            for name in &ha.interfaces {
                anyhow::ensure!(
                    !name.is_empty()
                        && name.len() < 16
                        && name
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')),
                    "invalid HA interface"
                );
            }
            anyhow::ensure!(
                !ha.enabled
                    || self
                        .conntrack_sync
                        .as_ref()
                        .is_some_and(|s| s.secret.is_some() && s.peers.len() == 1),
                "HA requires one authenticated state-sync peer"
            );
        }

        for (family, count) in [
            (
                "IPv4",
                self.policies
                    .iter()
                    .map(|p| p.blocklist.len())
                    .sum::<usize>(),
            ),
            (
                "IPv6",
                self.policies
                    .iter()
                    .map(|p| p.blocklist6.len())
                    .sum::<usize>(),
            ),
        ] {
            if count > MAX_BLOCKLIST as usize {
                bail!(
                    "blocklist: {count} {family} entries across all policies exceeds the \
                     data plane's {MAX_BLOCKLIST}"
                );
            }
        }

        let limited = self
            .policies
            .iter()
            .flat_map(|policy| &policy.port_rules)
            .filter(|rule| rule.limit.is_some())
            .count();
        if limited > MAX_RULE_LIMITS as usize {
            bail!(
                "rate limits: {limited} rate-limited rules across all policies exceeds the data plane's {MAX_RULE_LIMITS}"
            );
        }
        Ok(())
    }

    /// A do-nothing, fail-open config (pass everything). Used when `run` is
    /// invoked without a `--config` file.
    pub fn passthrough() -> Self {
        Self {
            virtual_addresses: BTreeSet::new(),
            // Pass-everything means pass-everything: an unparseable packet is
            // passed too, matching this config's whole premise.
            conntrack: velstra_common::ConntrackTimeouts::DEFAULT,
            fail_closed: false,
            state: StateTables::default(),
            policies: vec![PolicyConfig {
                mac_rules: Vec::new(),
                id: 0,
                global: GlobalConfig::new(Action::Pass, 0),
                portal: None,
                blocklist: Vec::new(),
                blocklist6: Vec::new(),
                port_rules: Vec::new(),
            }],
            interfaces: Vec::new(),
            underlay_ifaces: None,
            routes: Vec::new(),
            services: Vec::new(),
            port_forwards: Vec::new(),
            synproxy: Vec::new(),
            overlay: None,
            tunnels: Vec::new(),
            mac_routes: Vec::new(),
            irb_routes: Vec::new(),
            neighbors: Vec::new(),
            nd_neighbors: Vec::new(),
            flood_vteps: Vec::new(),
            es_ports: Vec::new(),
            es_pins: Vec::new(),
            mac_aliases: Vec::new(),
            npt66: Vec::new(),
            ha: None,
            conntrack_sync: None,
            flow_export: None,
            srv6: None,
            srv6_routes: Vec::new(),
            srv6_local_sids: Vec::new(),
            srv6_floods: Vec::new(),
            srv6_irb_routes: Vec::new(),
            spb: None,
        }
    }
}

/// Parse and validate a `[conntrack_sync]` block into its resolved form.
/// A virtual address is a unicast address a member can hold on a link.
fn resolve_virtual_addresses(addresses: &[std::net::IpAddr]) -> Result<BTreeSet<std::net::IpAddr>> {
    for address in addresses {
        anyhow::ensure!(
            !address.is_loopback() && !address.is_unspecified() && !address.is_multicast(),
            "virtual address {address} is not a unicast host address"
        );
    }
    Ok(addresses.iter().copied().collect())
}

fn resolve_conntrack_sync(cfg: &ConntrackSyncCfg) -> Result<ResolvedConntrackSync> {
    if let Some(interval) = cfg.interval_ms {
        anyhow::ensure!(
            (10..=3600000).contains(&interval),
            "conntrack_sync.interval_ms must be 10..=3600000"
        );
    }
    let listen: SocketAddr = cfg
        .listen
        .parse()
        .with_context(|| format!("conntrack_sync.listen `{}` is not an ip:port", cfg.listen))?;
    let mut peers = Vec::with_capacity(cfg.peer.len());
    for p in &cfg.peer {
        let addr: SocketAddr = p
            .parse()
            .with_context(|| format!("conntrack_sync.peer `{p}` is not an ip:port"))?;
        peers.push(addr);
    }
    let resolved = ResolvedConntrackSync {
        listen,
        peers,
        // Never sleep zero seconds — a `0` in TOML would spin the push loop.
        interval_secs: cfg.interval_secs.max(1),
        secret: cfg.secret.clone(),
        interval_ms: cfg.interval_ms.unwrap_or(50),
    };
    resolved.require_authenticated()?;
    Ok(resolved)
}

/// Resolve one policy's firewall fields into map contents.
#[allow(clippy::too_many_arguments)]
fn resolve_firewall(
    id: PolicyId,
    default_action: ActionName,
    egress_default_drop: bool,
    drop_icmp: bool,
    egress_drop_icmp: bool,
    log: bool,
    stateful: bool,
    source_validation: SourceValidationName,
    blocklist: &[String],
    blocklist_ingress_only: bool,
    port_rules: &[PortRule],
    portal: Option<&PortalCfg>,
) -> Result<PolicyConfig> {
    let mut flags = source_validation.flags();
    if blocklist_ingress_only {
        flags |= ConfigFlags::BLOCKLIST_INGRESS_ONLY;
    }
    if drop_icmp {
        flags |= ConfigFlags::DROP_ICMP;
    }
    if egress_drop_icmp {
        flags |= ConfigFlags::EGRESS_DROP_ICMP;
    }
    if log {
        flags |= ConfigFlags::LOG;
    }
    if stateful {
        flags |= ConfigFlags::STATEFUL;
    }
    if egress_default_drop {
        flags |= ConfigFlags::EGRESS_DEFAULT_DROP;
    }
    let portal = resolve_portal(id, portal)?;
    if portal.is_some() {
        flags |= ConfigFlags::PORTAL;
    }
    let global = GlobalConfig::new(default_action.into(), flags);

    // One TOML `blocklist` list holds both address families; an entry with a `:`
    // is IPv6, everything else IPv4. They land in separate maps but share the
    // policy.
    let mut cidrs = Vec::new();
    let mut cidrs6 = Vec::new();
    for entry in blocklist {
        if entry.contains(':') {
            let cidr = parse_cidr_v6(entry).map_err(|e| {
                anyhow::anyhow!("policy {id}: invalid IPv6 blocklist entry {entry:?}: {e}")
            })?;
            cidrs6.push(cidr);
        } else {
            let cidr = parse_cidr_v4(entry).map_err(|e| {
                anyhow::anyhow!("policy {id}: invalid blocklist entry {entry:?}: {e}")
            })?;
            cidrs.push(cidr);
        }
    }

    let mut mac_rules: Vec<([u8; 6], Action)> = Vec::new();
    let mut rules = Vec::with_capacity(port_rules.len());
    for rule in port_rules {
        if let Some(mac) = &rule.src_mac {
            // A device verdict, not a port rule: it never reaches the tries.
            if rule.port != 0 || rule.src.is_some() || rule.dst.is_some() || rule.dst_local {
                bail!(
                    "policy {id}: a src-mac rule is a verdict on the device — it cannot \
                     also carry a port or an address"
                );
            }
            mac_rules.push((
                parse_mac(mac).map_err(|e| anyhow::anyhow!("policy {id}: src-mac {mac:?}: {e}"))?,
                rule.action.into(),
            ));
            continue;
        }
        // A protocol with no ports is keyed at port 0 — that is what "matches
        // every packet of this protocol the rule scopes" compiles to, and the
        // data plane reads 0 off a packet that carries no ports. What is still
        // wrong is a *port* on such a protocol: it would silently match nothing.
        //
        // This used to refuse every ICMP rule outright, from before a rule could
        // name a port-less protocol at all. The schema was updated when that
        // landed and this check was not, so the control plane emitted rules the
        // data plane's own loader then rejected — the feature never worked end
        // to end.
        // A type belongs to ICMP the way a port belongs to TCP. Silently
        // ignoring it on anything else would produce a rule that reads as
        // narrow and matches everything of that protocol.
        if rule.icmp_type.is_some()
            && !matches!(rule.proto.number(), ip_proto::ICMP | ip_proto::ICMPV6)
        {
            bail!(
                "policy {id}: icmp-type is only for icmp and icmpv6, not protocol {}",
                rule.proto.number()
            );
        }
        if !rule.proto.has_ports() && rule.port != 0 {
            bail!(
                "policy {id}: {} carries no ports, so port {} cannot match; drop the port",
                rule.proto.number(),
                rule.port
            );
        }
        if rule.src.is_some() && rule.dst.is_some() {
            bail!(
                "policy {id}: rule on {}/{} sets both src and dst; the data plane \
                 ranks one address dimension per rule, so split it into two rules",
                rule.proto.number(),
                rule.port
            );
        }
        // One field, either family: a rule's `src`/`dst` is a string, and which
        // trie it belongs to follows from what it says. An operator writing
        // `fd12::/64` means the same thing they mean by `10.0.0.0/8`, and having
        // to remember a second field name for it is a distinction the
        // configuration should not have.
        let (src, src6) = match &rule.src {
            Some(cidr) if cidr.contains(':') => (
                None,
                Some(parse_cidr_v6(cidr).map_err(|e| {
                    anyhow::anyhow!("policy {id}: invalid rule source {cidr:?}: {e}")
                })?),
            ),
            Some(cidr) => (
                Some(parse_cidr_v4(cidr).map_err(|e| {
                    anyhow::anyhow!("policy {id}: invalid rule source {cidr:?}: {e}")
                })?),
                None,
            ),
            None => (None, None),
        };
        // `dst-local` is this host, whatever its addresses are when the rule
        // is written to the maps (see `PortRule::dst_local`). An emitter that
        // resolved it from static configuration instead could not see a DHCP
        // lease or a VRRP address, and widened to "any" when there was
        // nothing static to see. It names the destination by itself.
        if rule.dst_local && (rule.dst.is_some() || rule.src.is_some()) {
            bail!(
                "policy {id}: rule on {}/{} is dst-local and also names an address; \
                 dst-local is the destination by itself and the data plane ranks one \
                 address end per rule",
                rule.proto.number(),
                rule.port
            );
        }
        let dst_local = rule.dst_local;
        let (dst, dst6) = match &rule.dst {
            Some(cidr) if cidr.contains(':') => (
                None,
                Some(parse_cidr_v6(cidr).map_err(|e| {
                    anyhow::anyhow!("policy {id}: invalid rule destination {cidr:?}: {e}")
                })?),
            ),
            Some(cidr) => (
                Some(parse_cidr_v4(cidr).map_err(|e| {
                    anyhow::anyhow!("policy {id}: invalid rule destination {cidr:?}: {e}")
                })?),
                None,
            ),
            None => (None, None),
        };
        // A limit is only meaningful where the rule would let traffic through;
        // attaching one to a drop rule reads as "throttle these" and does nothing,
        // so refuse it rather than accept a rule that cannot behave as written.
        let limit = match rule.limit.filter(|r| *r > 0) {
            Some(rate) => {
                if rule.action != ActionName::Pass {
                    bail!(
                        "policy {id}: rule on {}/{} sets a rate limit on a non-pass action; \
                         a limit throttles traffic a rule admits",
                        rule.proto.number(),
                        rule.port
                    );
                }
                // Default the burst to one second of the rate: a bucket of one
                // would admit a single packet and then meter every following one,
                // which no operator means by "limit 100/s".
                Some((rate, rule.burst.filter(|b| *b > 0).unwrap_or(rate)))
            }
            None => None,
        };
        // Family and direction, resolved to the two bit pairs the data plane
        // reads off the value. An unset field contributes nothing, which is how
        // "both" stays the default without a third state to carry.
        let mut scope = 0u32;
        match rule.family.as_deref() {
            None => {}
            Some("ipv4") => scope |= PORT_RULE_V4_ONLY,
            Some("ipv6") => scope |= PORT_RULE_V6_ONLY,
            Some(other) => bail!("policy {id}: family {other:?} is not ipv4 or ipv6"),
        }
        match rule.direction.as_deref() {
            None => {}
            Some("in") => scope |= PORT_RULE_IN_ONLY,
            Some("out") => scope |= PORT_RULE_OUT_ONLY,
            Some(other) => bail!("policy {id}: direction {other:?} is not in or out"),
        }
        rules.push(ResolvedRule {
            name: rule.name.clone(),
            key: PortKey::new(rule.proto.number(), rule.port),
            icmp_type: velstra_common::icmp_type_key(rule.icmp_type),
            in_interface: rule.in_interface.clone().unwrap_or_default(),
            scope,
            src,
            dst,
            src6,
            dst6,
            dst_local,
            action: rule.action.into(),
            log: rule.log,
            limit,
        });
    }

    let mut identities = std::collections::BTreeMap::new();
    for rule in &rules {
        let label = if rule.name.is_empty() {
            format!("{rule:?}")
        } else {
            rule.name.clone()
        };
        if let Some(previous) = identities.insert(rule.id(), label.clone()) {
            anyhow::ensure!(
                previous == label,
                "policy {id}: rule identity collision between {previous:?} and {label:?}; rename one rule"
            );
        }
    }
    Ok(PolicyConfig {
        id,
        global,
        blocklist: cidrs,
        blocklist6: cidrs6,
        mac_rules,
        port_rules: rules,
        portal,
    })
}

/// Resolve a policy's `portal = { … }` block into its `PORTAL_GATES` entry.
///
/// A portal with no address at all is **refused**. It would parse, and it would
/// gate the zone — closing it to everything but DHCP and Neighbor Discovery,
/// with nowhere for a client to go and no way to be admitted. That is not a
/// portal, it is a zone that is off, and an operator who meant that would have
/// said `default_action = "drop"`.
fn resolve_portal(id: PolicyId, portal: Option<&PortalCfg>) -> Result<Option<PortalGate>> {
    let Some(cfg) = portal else {
        return Ok(None);
    };
    let portal4 = match &cfg.address {
        Some(addr) => addr
            .parse::<std::net::Ipv4Addr>()
            .map_err(|e| anyhow::anyhow!("policy {id}: invalid portal address {addr:?}: {e}"))?
            .octets(),
        None => [0; 4],
    };
    let portal6 = match &cfg.address6 {
        Some(addr) => addr
            .parse::<std::net::Ipv6Addr>()
            .map_err(|e| anyhow::anyhow!("policy {id}: invalid portal address {addr:?}: {e}"))?
            .octets(),
        None => [0; 16],
    };
    if portal4 == [0; 4] && portal6 == [0; 16] {
        bail!(
            "policy {id}: a captive portal needs an address for clients to reach; \
             without one the zone is simply closed"
        );
    }
    Ok(Some(PortalGate::new(portal4, portal6)))
}

impl FileConfig {
    /// Validate the document and resolve it into a [`RuntimeConfig`].
    ///
    /// Fails if a CIDR is malformed, a port-less protocol carries a port, or two
    /// policies share an id.
    pub fn resolve(&self) -> Result<RuntimeConfig> {
        // Policy 0 is the top-level config; `[[policy]]` blocks add tenants.
        let mut policies = vec![resolve_firewall(
            0,
            self.default_action,
            false,
            self.drop_icmp,
            false,
            self.log,
            self.stateful,
            self.source_validation,
            &self.blocklist,
            self.blocklist_ingress_only,
            &self.port_rules,
            self.portal.as_ref(),
        )?];
        for policy in &self.policies {
            if policy.id == 0 {
                bail!("`[[policy]]` id 0 is reserved for the top-level config");
            }
            if policies.iter().any(|p| p.id == policy.id) {
                bail!("duplicate policy id {}", policy.id);
            }
            policies.push(resolve_firewall(
                policy.id,
                policy.default_action,
                policy.egress_default_drop,
                policy.drop_icmp,
                policy.egress_drop_icmp,
                policy.log,
                policy.stateful,
                policy.source_validation,
                &policy.blocklist,
                policy.blocklist_ingress_only,
                &policy.port_rules,
                policy.portal.as_ref(),
            )?);
        }

        // "This box encapsulates" — true for either wire family. It gates the
        // 24-bit VNI check below, which is a property of the segment identifier
        // and not of the encapsulation carrying it: an SRv6 host's VNI goes into
        // a service SID's 3-byte function field, so it has exactly the same
        // ceiling.
        let overlay_present = self.overlay.is_some() || self.srv6.is_some();
        // What an encapsulated frame has left over, per encapsulation this box
        // is configured for. Read once, because it is a property of the box and
        // not of any one interface.
        let overlay_mtu = self
            .overlay
            .as_ref()
            .map(|o| o.underlay_mtu.unwrap_or(1500));
        let srv6_mtu = self.srv6.as_ref().map(|s| s.underlay_mtu.unwrap_or(1500));
        let mut interfaces = Vec::with_capacity(self.interfaces.len());
        for iface in &self.interfaces {
            let Some(policy) = policies.iter().find(|p| p.id == iface.policy) else {
                bail!(
                    "interface {:?} references unknown policy id {}",
                    iface.name,
                    iface.policy
                );
            };
            // The VNI is independent of the policy, but defaults to it for the
            // common single-tenant case where one number names both.
            let vni = iface.vni.unwrap_or(iface.policy);
            if overlay_present && vni > 0xFF_FFFF {
                bail!("interface {:?} vni {vni} exceeds 24 bits", iface.name);
            }
            interfaces.push(ResolvedInterface {
                name: iface.name.clone(),
                policy: iface.policy,
                dhcp_client: iface.dhcp_client,
                vni,
                masquerade: iface.masquerade,
                snat_address: iface
                    .snat_address
                    .as_ref()
                    .map(|text| -> Result<[u8; 4]> {
                        let ip: Ipv4Addr = text.parse().context("snat_address must be IPv4")?;
                        anyhow::ensure!(
                            iface.masquerade
                                && !ip.is_unspecified()
                                && !ip.is_multicast()
                                && !ip.is_broadcast(),
                            "snat_address requires masquerade and a unicast IPv4 address"
                        );
                        Ok(ip.octets())
                    })
                    .transpose()?,
                // 536 is the smallest MSS a sender may be asked for (RFC 1122's
                // floor for IPv4); below it the clamp would be refusing to carry
                // ordinary traffic rather than making it fit.
                mss: match iface.mss {
                    Some(m) if m < 536 => {
                        bail!(
                            "interface {:?}: mss {m} is below the RFC 1122 floor of 536",
                            iface.name
                        )
                    }
                    // An operator who types a number means it, including one that
                    // is smaller than the derivation below would pick.
                    Some(m) => m,
                    None => derived_overlay_mss(vni, overlay_mtu, srv6_mtu),
                },
                cgnat: CgnatLayout::new(iface.cgnat_base_port, iface.cgnat_block_size),
                binding: resolve_binding(iface)?,
                guest: guest_flags(iface, policy, overlay_present),
                strict_source: iface.strict_source,
                rate_limit_mbit: iface.rate_limit_mbit.filter(|m| *m > 0),
                activate: iface.activate,
            });
        }

        let mut routes = Vec::with_capacity(self.routes.len());
        for route in &self.routes {
            if !policies.iter().any(|p| p.id == route.policy) {
                bail!(
                    "route {:?} references unknown policy id {}",
                    route.dest,
                    route.policy
                );
            }
            let dest = parse_cidr_v4(&route.dest)
                .map_err(|e| anyhow::anyhow!("invalid route dest {:?}: {e}", route.dest))?;
            let dst_mac = parse_mac(&route.via_mac)
                .map_err(|e| anyhow::anyhow!("invalid via_mac {:?}: {e}", route.via_mac))?;
            let src_mac = match &route.src_mac {
                Some(mac) => Some(
                    parse_mac(mac).map_err(|e| anyhow::anyhow!("invalid src_mac {mac:?}: {e}"))?,
                ),
                None => None,
            };
            routes.push(ResolvedRoute {
                policy: route.policy,
                dest,
                out_iface: route.out_iface.clone(),
                src_mac,
                dst_mac,
                flags: route.mode.flags(),
            });
        }

        let mut services = Vec::with_capacity(self.services.len());
        for service in &self.services {
            if !policies.iter().any(|p| p.id == service.policy) {
                bail!(
                    "service {}:{} references unknown policy id {}",
                    service.vip,
                    service.port,
                    service.policy
                );
            }
            let proto = match service.proto {
                ProtoName::Tcp => ip_proto::TCP,
                ProtoName::Udp => ip_proto::UDP,
                // Everything else has no ports, so it cannot front a service.
                _ => bail!("load-balancer service protocol must be tcp or udp"),
            };
            let vip: Ipv4Addr = service
                .vip
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid service vip {:?}", service.vip))?;
            if service.backends.is_empty() {
                bail!("service {}:{} has no backends", service.vip, service.port);
            }
            // Live members first, draining ones after them. The data plane
            // chooses from a window that starts at the front, so ordering is
            // the whole of what draining does: a draining backend is simply
            // outside the window new flows are picked from. Its established
            // flows are unaffected — conntrack holds the backend's address,
            // not its place in the pool.
            let mut backends = Vec::with_capacity(service.backends.len());
            let mut draining = Vec::new();
            for backend in &service.backends {
                let ip: Ipv4Addr = backend
                    .ip
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid backend ip {:?}", backend.ip))?;
                let resolved = Backend::new(ip.octets(), backend.port.unwrap_or(0));
                if backend.draining {
                    draining.push(resolved);
                } else {
                    backends.push(resolved);
                }
            }
            // Every member draining is a legitimate state and not an error: it
            // is what a pool looks like halfway through being moved, and the
            // service answering nothing new while it finishes is exactly what
            // was asked for. `backend_count == 0` is already the data plane's
            // "no backend" path.
            let live = backends.len();
            backends.extend(draining);
            services.push(ResolvedService {
                key: ServiceKey::new(service.policy, vip.octets(), service.port, proto),
                backends,
                live,
                router_nat: service.router_nat,
                reply_policy: service.reply_policy,
                client_affinity: service.client_affinity,
            });
        }

        // Phase 4: 1:1 DNAT port-forwards.
        // C15 SYN proxy. Refused rather than clamped on a bad MSS: a proxy that
        // silently advertises something other than what was written would be
        // discovered as a throughput mystery months later. 536 is the IPv4
        // minimum every implementation must accept; 1460 the untunnelled
        // Ethernet maximum, and offering more than the path carries is the one
        // direction that breaks.
        let mut synproxy = Vec::with_capacity(self.synproxy.len());
        for sp in &self.synproxy {
            if sp.port == 0 {
                bail!("synproxy port must not be 0");
            }
            if sp.mss < 536 || sp.mss > 1460 {
                bail!(
                    "synproxy port {} mss {} is outside 536..=1460",
                    sp.port,
                    sp.mss
                );
            }
            if let Some(policy) = sp.policy
                && !policies.iter().any(|p| p.id == policy)
            {
                bail!("synproxy port {} names unknown policy id {policy}", sp.port);
            }
            // Two entries overlap when they share the port and either covers
            // every policy or both name the same one: the data plane would hold
            // one of them, silently.
            if synproxy.iter().any(|s: &ResolvedSynProxy| {
                s.port == sp.port
                    && (s.policy.is_none() || sp.policy.is_none() || s.policy == sp.policy)
            }) {
                bail!("synproxy port {} is configured twice", sp.port);
            }
            // A proxied connection's record (its sequence offset) lives exactly
            // as long as its connection state, which the agent's splice sweep
            // reads; a stateless policy keeps none, so every connection it
            // proxied would lose its splice — and die — once the one state
            // entry the proxy writes at admission expired.
            if let Some(stateless) = policies.iter().find(|p| {
                sp.policy.is_none_or(|id| id == p.id) && !p.global.has_flag(ConfigFlags::STATEFUL)
            }) {
                let which = if stateless.id == 0 {
                    "the top-level policy (0)".to_string()
                } else {
                    format!("policy {}", stateless.id)
                };
                bail!(
                    "synproxy port {} covers {which}, which is not stateful: a SYN-proxied \
                     connection lives only as long as its connection state (set `stateful = \
                     true` there, or scope the port to stateful policies with `policy`)",
                    sp.port
                );
            }
            synproxy.push(ResolvedSynProxy {
                port: sp.port,
                mss: sp.mss,
                policy: sp.policy,
            });
        }

        let mut port_forwards = Vec::with_capacity(self.port_forwards.len());
        for pf in &self.port_forwards {
            let proto = match pf.proto {
                ProtoName::Tcp => ip_proto::TCP,
                ProtoName::Udp => ip_proto::UDP,
                // Everything else has no ports, so there is nothing to forward.
                _ => bail!("port-forward protocol must be tcp or udp"),
            };
            if !policies.iter().any(|p| p.id == pf.policy) {
                bail!("port-forward references unknown policy id {}", pf.policy);
            }
            let dst_ip: Ipv4Addr = pf
                .dst_ip
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid port-forward dst_ip {:?}", pf.dst_ip))?;
            // Optional hairpin (NAT reflection) fields; each defaults to the zero
            // address (match-any / no-SNAT) when unset.
            let parse_opt_v4 = |field: &str, v: &Option<String>| -> Result<[u8; 4]> {
                match v {
                    Some(s) => {
                        let a: Ipv4Addr = s
                            .parse()
                            .map_err(|_| anyhow::anyhow!("invalid port-forward {field} {s:?}"))?;
                        Ok(a.octets())
                    }
                    None => Ok([0; 4]),
                }
            };
            let match_dst = parse_opt_v4("match_dst", &pf.match_dst)?;
            let snat_ip = parse_opt_v4("snat_ip", &pf.snat_ip)?;
            port_forwards.push(ResolvedPortForward {
                policy: pf.policy,
                proto,
                port: pf.port,
                dst_ip: dst_ip.octets(),
                dst_port: pf.dst_port,
                match_dst,
                local_destination: pf.local_destination,
                snat_ip,
                reply_policy: pf.reply_policy,
            });
        }

        // C16: NPTv6 (RFC 6296) prefix translations. Both prefixes must parse as
        // v6 CIDRs of equal length, and (v1) a non-zero multiple of 16 bits ≤ /64.
        let mut npt66 = Vec::with_capacity(self.npt66.len());
        for rule in &self.npt66 {
            let int = parse_cidr_v6(&rule.internal).map_err(|e| {
                anyhow::anyhow!(
                    "npt66 {}: invalid internal prefix {:?}: {e}",
                    rule.interface,
                    rule.internal
                )
            })?;
            let ext = parse_cidr_v6(&rule.external).map_err(|e| {
                anyhow::anyhow!(
                    "npt66 {}: invalid external prefix {:?}: {e}",
                    rule.interface,
                    rule.external
                )
            })?;
            if int.prefix != ext.prefix {
                bail!(
                    "npt66 {}: internal /{} and external /{} prefix lengths must match",
                    rule.interface,
                    int.prefix,
                    ext.prefix
                );
            }
            if int.prefix == 0 || int.prefix > 64 || int.prefix % 16 != 0 {
                bail!(
                    "npt66 {}: prefix /{} must be a non-zero multiple of 16 bits, ≤ /64 (v1)",
                    rule.interface,
                    int.prefix
                );
            }
            npt66.push(ResolvedNpt66 {
                interface: rule.interface.clone(),
                npt: Npt66::new(int.octets, ext.octets, (int.prefix / 16) as u8),
            });
        }

        // Phase 4: overlay endpoint + forwarding entries.
        let overlay = match &self.overlay {
            Some(o) => {
                let local_vtep_ip: Ipv4Addr = o.local_vtep.parse().map_err(|_| {
                    anyhow::anyhow!("invalid overlay local_vtep {:?}", o.local_vtep)
                })?;
                let local_mac =
                    match &o.local_mac {
                        Some(mac) => Some(parse_mac(mac).map_err(|e| {
                            anyhow::anyhow!("invalid overlay local_mac {mac:?}: {e}")
                        })?),
                        None => None,
                    };
                Some(ResolvedOverlay {
                    local_vtep_ip: local_vtep_ip.octets(),
                    underlay_iface: o.underlay_iface.clone(),
                    local_mac,
                    udp_port: o.udp_port.unwrap_or_else(|| o.encap.default_port()),
                    encap: o.encap.kind(),
                    underlay_mtu: o.underlay_mtu.unwrap_or(1500),
                })
            }
            None => None,
        };

        if !self.tunnels.is_empty() && overlay.is_none() {
            bail!("`[[tunnel]]` entries require an `[overlay]` section");
        }
        let mut tunnels = Vec::with_capacity(self.tunnels.len());
        for tunnel in &self.tunnels {
            if tunnel.vni > 0xFF_FFFF {
                bail!("tunnel vni {} exceeds 24 bits", tunnel.vni);
            }
            // `inner_dst` is a CIDR: a whole remote subnet (one LPM entry) or a
            // bare host (`/32`).
            let inner_dst = parse_cidr_v4(&tunnel.inner_dst).map_err(|e| {
                anyhow::anyhow!("invalid tunnel inner_dst {:?}: {e}", tunnel.inner_dst)
            })?;
            let remote_vtep: Ipv4Addr = tunnel.remote_vtep.parse().map_err(|_| {
                anyhow::anyhow!("invalid tunnel remote_vtep {:?}", tunnel.remote_vtep)
            })?;
            let outer_dst_mac = parse_mac(&tunnel.via_mac)
                .map_err(|e| anyhow::anyhow!("invalid tunnel via_mac {:?}: {e}", tunnel.via_mac))?;
            tunnels.push(ResolvedTunnel {
                vni: tunnel.vni,
                inner_dst,
                remote_vtep_ip: remote_vtep.octets(),
                outer_dst_mac,
                out_iface: tunnel.out_iface.clone(),
            });
        }

        if !self.mac_routes.is_empty() && overlay.is_none() {
            bail!("`[[mac_route]]` entries require an `[overlay]` section");
        }
        let mut mac_routes = Vec::with_capacity(self.mac_routes.len());
        for mr in &self.mac_routes {
            if mr.vni > 0xFF_FFFF {
                bail!("mac_route vni {} exceeds 24 bits", mr.vni);
            }
            let mac = parse_mac(&mr.mac)
                .map_err(|e| anyhow::anyhow!("invalid mac_route mac {:?}: {e}", mr.mac))?;
            let remote_vtep: Ipv4Addr = mr.remote_vtep.parse().map_err(|_| {
                anyhow::anyhow!("invalid mac_route remote_vtep {:?}", mr.remote_vtep)
            })?;
            let outer_dst_mac = parse_mac(&mr.via_mac)
                .map_err(|e| anyhow::anyhow!("invalid mac_route via_mac {:?}: {e}", mr.via_mac))?;
            mac_routes.push(ResolvedMacRoute {
                vni: mr.vni,
                mac,
                remote_vtep_ip: remote_vtep.octets(),
                outer_dst_mac,
                out_iface: mr.out_iface.clone(),
            });
        }

        if !self.irb_routes.is_empty() && overlay.is_none() {
            bail!("`[[irb_route]]` entries require an `[overlay]` section");
        }
        let mut irb_routes = Vec::with_capacity(self.irb_routes.len());
        for r in &self.irb_routes {
            for (label, vni) in [("vni", r.vni), ("l3_vni", r.l3_vni)] {
                if vni > 0xFF_FFFF {
                    bail!("irb_route {label} {vni} exceeds 24 bits");
                }
            }
            let inner_dst = parse_cidr_v4(&r.inner_dst).map_err(|e| {
                anyhow::anyhow!("invalid irb_route inner_dst {:?}: {e}", r.inner_dst)
            })?;
            let remote_vtep: Ipv4Addr = r.remote_vtep.parse().map_err(|_| {
                anyhow::anyhow!("invalid irb_route remote_vtep {:?}", r.remote_vtep)
            })?;
            let mut macs = [[0u8; 6]; 3];
            for (slot, (label, text)) in macs.iter_mut().zip([
                ("via_mac", &r.via_mac),
                ("router_mac", &r.router_mac),
                ("gateway_mac", &r.gateway_mac),
            ]) {
                *slot = parse_mac(text)
                    .map_err(|e| anyhow::anyhow!("invalid irb_route {label} {text:?}: {e}"))?;
            }
            irb_routes.push(ResolvedIrbRoute {
                vni: r.vni,
                inner_dst,
                l3_vni: r.l3_vni,
                remote_vtep_ip: remote_vtep.octets(),
                outer_dst_mac: macs[0],
                out_iface: r.out_iface.clone(),
                router_mac: macs[1],
                gateway_mac: macs[2],
            });
        }

        // ARP suppression is a property of the *segment*, not of the wire format:
        // `ARP_TABLE` is keyed by `(vni, ip)` and the datapath answers from it
        // before either encapsulation is reached. Requiring `[overlay]`
        // specifically made an SRv6 host's derived config fail to resolve, so
        // either overlay satisfies it — but neither being present still does not,
        // because a host with no overlay at all has no remote segment to suppress
        // for and the entries would be answering for addresses nobody can reach.
        if !self.neighbors.is_empty() && overlay.is_none() && self.srv6.is_none() {
            bail!("`[[neighbor]]` entries require an `[overlay]` or `[srv6]` section");
        }
        let mut neighbors = Vec::with_capacity(self.neighbors.len());
        for n in &self.neighbors {
            if n.vni > 0xFF_FFFF {
                bail!("neighbor vni {} exceeds 24 bits", n.vni);
            }
            let ip: Ipv4Addr =
                n.ip.parse()
                    .map_err(|_| anyhow::anyhow!("invalid neighbor ip {:?}", n.ip))?;
            let mac = parse_mac(&n.mac)
                .map_err(|e| anyhow::anyhow!("invalid neighbor mac {:?}: {e}", n.mac))?;
            neighbors.push(ResolvedNeighbor {
                vni: n.vni,
                ip: ip.octets(),
                mac,
            });
        }

        // Same reasoning as `[[neighbor]]` above: IPv6 ND suppression is keyed by
        // `(vni, ip)` and is answered before any encapsulation.
        if !self.nd_neighbors.is_empty() && overlay.is_none() && self.srv6.is_none() {
            bail!("`[[nd_neighbor]]` entries require an `[overlay]` or `[srv6]` section");
        }
        let mut nd_neighbors = Vec::with_capacity(self.nd_neighbors.len());
        for n in &self.nd_neighbors {
            if n.vni > 0xFF_FFFF {
                bail!("nd_neighbor vni {} exceeds 24 bits", n.vni);
            }
            let ip: Ipv6Addr =
                n.ip.parse()
                    .map_err(|_| anyhow::anyhow!("invalid nd_neighbor ip {:?}", n.ip))?;
            let mac = parse_mac(&n.mac)
                .map_err(|e| anyhow::anyhow!("invalid nd_neighbor mac {:?}: {e}", n.mac))?;
            nd_neighbors.push(ResolvedNd6 {
                vni: n.vni,
                ip: ip.octets(),
                mac,
            });
        }

        if !self.flood_vteps.is_empty() && overlay.is_none() {
            bail!("`[[flood_vtep]]` entries require an `[overlay]` section");
        }
        let mut flood_vteps = Vec::with_capacity(self.flood_vteps.len());
        for fv in &self.flood_vteps {
            if fv.vni > 0xFF_FFFF {
                bail!("flood_vtep vni {} exceeds 24 bits", fv.vni);
            }
            let remote_vtep: Ipv4Addr = fv.remote_vtep.parse().map_err(|_| {
                anyhow::anyhow!("invalid flood_vtep remote_vtep {:?}", fv.remote_vtep)
            })?;
            let outer_dst_mac = parse_mac(&fv.via_mac)
                .map_err(|e| anyhow::anyhow!("invalid flood_vtep via_mac {:?}: {e}", fv.via_mac))?;
            flood_vteps.push(ResolvedFloodVtep {
                vni: fv.vni,
                remote_vtep_ip: remote_vtep.octets(),
                outer_dst_mac,
                out_iface: fv.out_iface.clone(),
            });
        }

        let underlay_ifaces = resolve_underlays(self)?;
        let es_ports = crate::segment::resolve_segments(
            &self.ethernet_segments,
            &interfaces
                .iter()
                .zip(&self.interfaces)
                .map(|(resolved, file)| crate::segment::Attachment {
                    name: &resolved.name,
                    vni: resolved.vni,
                    esi: file.esi.as_deref(),
                })
                .collect::<Vec<_>>(),
            overlay.as_ref().map(|o| o.local_vtep_ip),
        )?;
        let es_pins = crate::segment::resolve_pins(&self.ethernet_segments, &es_ports)?;
        let mac_aliases = crate::alias::resolve_mac_aliases(
            &self.mac_aliases,
            &mac_routes,
            overlay.as_ref().map(|o| o.local_vtep_ip),
        )?;

        // Phase 4 (B9): SRv6 endpoint + forwarding entries. SRv6 and VXLAN/Geneve
        // are mutually exclusive per host (one overlay wire format at a time).
        if self.srv6.is_some() && overlay.is_some() {
            bail!("`[srv6]` and `[overlay]` are mutually exclusive (one overlay format per host)");
        }
        // `encap = "srv6"` inside an `[overlay]` section is a contradiction, not a
        // selection: SRv6 is a different wire family and is configured by an
        // `[srv6]` section. Silently treating it as VXLAN (which is what the
        // `kind`/`default_port` fallbacks would do) would build a working VXLAN
        // tunnel on a host the operator asked to run SRv6 — encapsulated traffic
        // going out in a format the peer does not terminate, with nothing to say so.
        if self.overlay.as_ref().is_some_and(|o| o.encap.is_srv6()) {
            bail!(
                "`[overlay] encap = \"srv6\"` is not a thing: configure an `[srv6]` section instead"
            );
        }
        let srv6 = match &self.srv6 {
            Some(s) => {
                let local_src: Ipv6Addr = s
                    .local_src
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid srv6 local_src {:?}", s.local_src))?;
                let local_mac = match &s.local_mac {
                    Some(mac) => Some(
                        parse_mac(mac)
                            .map_err(|e| anyhow::anyhow!("invalid srv6 local_mac {mac:?}: {e}"))?,
                    ),
                    None => None,
                };
                let mut peers = Vec::with_capacity(s.peers.len());
                for p in &s.peers {
                    let ip: Ipv6Addr = p
                        .parse()
                        .map_err(|_| anyhow::anyhow!("invalid srv6 peer {p:?}"))?;
                    peers.push(ip.octets());
                }
                Some(ResolvedSrv6 {
                    local_src: local_src.octets(),
                    underlay_iface: s.underlay_iface.clone(),
                    local_mac,
                    underlay_mtu: s.underlay_mtu.unwrap_or(1500),
                    peers,
                })
            }
            None => None,
        };

        if !self.srv6_routes.is_empty() && srv6.is_none() {
            bail!("`[[srv6_route]]` entries require an `[srv6]` section");
        }
        let mut srv6_routes = Vec::with_capacity(self.srv6_routes.len());
        for sr in &self.srv6_routes {
            if sr.vni > 0xFF_FFFF {
                bail!("srv6_route vni {} exceeds 24 bits", sr.vni);
            }
            let mac = parse_mac(&sr.mac)
                .map_err(|e| anyhow::anyhow!("invalid srv6_route mac {:?}: {e}", sr.mac))?;
            let remote_sid: Ipv6Addr = sr.remote_sid.parse().map_err(|_| {
                anyhow::anyhow!("invalid srv6_route remote_sid {:?}", sr.remote_sid)
            })?;
            let outer_dst_mac = parse_mac(&sr.via_mac)
                .map_err(|e| anyhow::anyhow!("invalid srv6_route via_mac {:?}: {e}", sr.via_mac))?;
            srv6_routes.push(ResolvedSrv6Route {
                vni: sr.vni,
                mac,
                remote_sid: remote_sid.octets(),
                outer_dst_mac,
                out_iface: sr.out_iface.clone(),
            });
        }

        if !self.srv6_local_sids.is_empty() && srv6.is_none() {
            bail!("`[[srv6_local_sid]]` entries require an `[srv6]` section");
        }
        let mut srv6_local_sids = Vec::with_capacity(self.srv6_local_sids.len());
        for ls in &self.srv6_local_sids {
            if ls.vni > 0xFF_FFFF {
                bail!("srv6_local_sid vni {} exceeds 24 bits", ls.vni);
            }
            let sid: Ipv6Addr = ls
                .sid
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid srv6_local_sid sid {:?}", ls.sid))?;
            let behavior = match ls.behavior.as_deref().unwrap_or("end.dt2u") {
                "end.dt2u" => velstra_common::srv6::behavior::END_DT2U,
                "end.dt2m" => velstra_common::srv6::behavior::END_DT2M,
                other => bail!(
                    "invalid srv6_local_sid behavior {other:?} (expected end.dt2u or end.dt2m)"
                ),
            };
            srv6_local_sids.push(ResolvedSrv6LocalSid {
                sid: sid.octets(),
                vni: ls.vni,
                behavior,
            });
        }

        if !self.srv6_floods.is_empty() && srv6.is_none() {
            bail!("`[[srv6_flood]]` entries require an `[srv6]` section");
        }
        let mut srv6_floods = Vec::with_capacity(self.srv6_floods.len());
        for f in &self.srv6_floods {
            if f.vni > 0xFF_FFFF {
                bail!("srv6_flood vni {} exceeds 24 bits", f.vni);
            }
            let remote_sid: Ipv6Addr = f
                .remote_sid
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid srv6_flood remote_sid {:?}", f.remote_sid))?;
            let outer_dst_mac = parse_mac(&f.via_mac)
                .map_err(|e| anyhow::anyhow!("invalid srv6_flood via_mac {:?}: {e}", f.via_mac))?;
            srv6_floods.push(ResolvedSrv6Flood {
                vni: f.vni,
                remote_sid: remote_sid.octets(),
                outer_dst_mac,
                out_iface: f.out_iface.clone(),
            });
        }

        if !self.srv6_irb_routes.is_empty() && srv6.is_none() {
            bail!("`[[srv6_irb_route]]` entries require an `[srv6]` section");
        }
        let mut srv6_irb_routes = Vec::with_capacity(self.srv6_irb_routes.len());
        for r in &self.srv6_irb_routes {
            for (label, vni) in [("vni", r.vni), ("l3_vni", r.l3_vni)] {
                if vni > 0xFF_FFFF {
                    bail!("srv6_irb_route {label} {vni} exceeds 24 bits");
                }
            }
            let inner_dst = parse_cidr_v4(&r.inner_dst).map_err(|e| {
                anyhow::anyhow!("invalid srv6_irb_route inner_dst {:?}: {e}", r.inner_dst)
            })?;
            let remote_sid: Ipv6Addr = r.remote_sid.parse().map_err(|_| {
                anyhow::anyhow!("invalid srv6_irb_route remote_sid {:?}", r.remote_sid)
            })?;
            let mut macs = [[0u8; 6]; 3];
            for (slot, (label, text)) in macs.iter_mut().zip([
                ("via_mac", &r.via_mac),
                ("router_mac", &r.router_mac),
                ("gateway_mac", &r.gateway_mac),
            ]) {
                *slot = parse_mac(text)
                    .map_err(|e| anyhow::anyhow!("invalid srv6_irb_route {label} {text:?}: {e}"))?;
            }
            srv6_irb_routes.push(ResolvedSrv6IrbRoute {
                vni: r.vni,
                inner_dst,
                l3_vni: r.l3_vni,
                remote_sid: remote_sid.octets(),
                outer_dst_mac: macs[0],
                out_iface: r.out_iface.clone(),
                router_mac: macs[1],
                gateway_mac: macs[2],
            });
        }

        let firewall_ports: Vec<String> = self.interfaces.iter().map(|i| i.name.clone()).collect();
        let spb = match &self.spb {
            Some(spb) => spb.resolve(&firewall_ports)?,
            None => None,
        };

        let mut config = RuntimeConfig {
            virtual_addresses: resolve_virtual_addresses(&self.virtual_addresses)?,
            conntrack: self.conntrack.resolve()?,
            fail_closed: self.fail_closed,
            state: self.state.resolve()?,
            policies,
            interfaces,
            underlay_ifaces,
            routes,
            services,
            port_forwards,
            synproxy,
            overlay,
            tunnels,
            mac_routes,
            irb_routes,
            neighbors,
            nd_neighbors,
            flood_vteps,
            es_ports,
            es_pins,
            mac_aliases,
            npt66,
            ha: self.ha.clone(),
            conntrack_sync: self
                .conntrack_sync
                .as_ref()
                .map(resolve_conntrack_sync)
                .transpose()?,
            flow_export: self
                .flow_export
                .as_ref()
                .map(|f| {
                    if f.collector.trim().is_empty() {
                        anyhow::bail!("flow_export.collector must not be empty");
                    }
                    // The address is NOT resolved here. A collector named by
                    // hostname may well not resolve at boot — the appliance is
                    // often what its DNS depends on — and refusing the whole
                    // config for that would take the firewall down to lose a
                    // graph. The exporter resolves when it starts instead.
                    Ok(ResolvedFlowExport {
                        collector: f.collector.trim().to_string(),
                        interval_secs: f.interval_secs.max(1),
                        observation_domain: f.observation_domain,
                    })
                })
                .transpose()?,
            srv6,
            srv6_routes,
            srv6_local_sids,
            srv6_floods,
            srv6_irb_routes,
            spb,
        };
        // The default is for the ports of tenants. An underlay that has a policy is
        // on no segment, unless the file says so.
        let listed = config.underlay_ifaces.iter().flatten();
        let underlays: BTreeSet<String> = config.tunnel_exits().chain(listed).cloned().collect();
        for (port, stated) in config.interfaces.iter_mut().zip(&self.interfaces) {
            if stated.vni.is_none() && underlays.contains(&port.name) {
                port.vni = 0;
                // That limit was for a segment.
                port.mss = stated.mss.unwrap_or(0);
            }
        }
        refuse_strict_underlays(&config)?;
        config.validate_firewall_capacity()?;
        Ok(config)
    }
}

/// Check the list of underlays against what the rest of the file says.
fn resolve_underlays(file: &FileConfig) -> Result<Option<BTreeSet<String>>> {
    let Some(names) = &file.underlay_ifaces else {
        return Ok(None);
    };
    let names: BTreeSet<String> = names.iter().map(|name| name.trim().to_owned()).collect();
    anyhow::ensure!(
        !names.is_empty(),
        "underlay_ifaces is empty, so no tunnel packet would be unwrapped: name the interfaces \
         they arrive on, or leave the key out"
    );
    anyhow::ensure!(!names.contains(""), "underlay_ifaces has an empty name");
    let used = (file.overlay.iter().map(|overlay| &overlay.underlay_iface))
        .chain(file.srv6.iter().map(|srv6| &srv6.underlay_iface));
    for name in used {
        anyhow::ensure!(
            names.contains(name),
            "underlay_iface {name:?} is not in underlay_ifaces"
        );
    }
    for port in (file.interfaces.iter()).filter(|port| names.contains(&port.name)) {
        let what = match port.vni {
            Some(vni) if vni != 0 => format!("vni = {vni}"),
            _ if port.guest => "guest = true".to_owned(),
            _ if port.esi.is_some() => "an esi".to_owned(),
            _ => continue,
        };
        bail!(
            "interface {:?} is in underlay_ifaces and has {what}: what a tenant sends is never \
             unwrapped. Remove one of the two",
            port.name
        );
    }
    Ok(Some(names))
}

/// Refuse `strict_source` on an underlay. Tunnel packets are unwrapped there before
/// their source would be checked. Everywhere else `strict_source` keeps them from
/// being unwrapped.
fn refuse_strict_underlays(config: &RuntimeConfig) -> Result<()> {
    let underlays: BTreeSet<&String> = match &config.underlay_ifaces {
        Some(listed) => listed.iter().collect(),
        None => config.tunnel_exits().collect(),
    };
    for port in &config.interfaces {
        anyhow::ensure!(
            !(port.strict_source && underlays.contains(&port.name)),
            "interface {:?} is an underlay and has strict_source: the source of a tunnel packet \
             is not checked before it is unwrapped. Remove one of the two",
            port.name
        );
    }
    Ok(())
}

/// Read, parse and resolve a config file in one step.
pub fn load_file(path: &Path) -> Result<RuntimeConfig> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading config {}", path.display()))?;
    let file: FileConfig =
        toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))?;
    file.resolve()
}

impl fmt::Display for RuntimeConfig {
    /// Human-readable summary, used by `velstra validate`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "policies       : {}", self.policies.len())?;
        for policy in &self.policies {
            let default = match policy.global.default_action() {
                Action::Pass => "pass",
                Action::Drop => "drop",
                Action::Reject => "reject",
            };
            writeln!(
                f,
                "  policy {} : default={default}, egress_default_drop={}, drop_icmp={}, \
                 egress_drop_icmp={}, stateful={}, log={}, source_validation={}",
                policy.id,
                policy.global.has_flag(ConfigFlags::EGRESS_DEFAULT_DROP),
                policy.global.has_flag(ConfigFlags::DROP_ICMP),
                policy.global.has_flag(ConfigFlags::EGRESS_DROP_ICMP),
                policy.global.has_flag(ConfigFlags::STATEFUL),
                policy.global.has_flag(ConfigFlags::LOG),
                match policy.global.source_validation() {
                    SourceValidation::Disabled => "disable",
                    SourceValidation::Loose => "loose",
                    SourceValidation::Strict => "strict",
                },
            )?;
            for cidr in &policy.blocklist {
                writeln!(f, "      block {cidr}")?;
            }
            for cidr in &policy.blocklist6 {
                writeln!(f, "      block6 {cidr}")?;
            }
            // A MAC verdict never reaches the rule tries, so it would be absent
            // from the lines below — and a summary that omits a rule cannot be
            // used to check what was loaded.
            for (mac, action) in &policy.mac_rules {
                let mac = mac.map(|b| format!("{b:02x}")).join(":");
                writeln!(f, "      mac {mac} -> {action:?}")?;
            }
            for rule in &policy.port_rules {
                let (key, action) = (rule.key, rule.action);
                let show = |c: &Cidr4| {
                    format!("{}/{}", c.octets.map(|o| o.to_string()).join("."), c.prefix)
                };
                let from = match (&rule.src, &rule.dst) {
                    (Some(c), _) => format!(" from {}", show(c)),
                    (_, Some(c)) => format!(" to {}", show(c)),
                    _ => String::new(),
                };
                // A rule that names an ICMP type has to say so here. A summary
                // that shows two identical lines for a typed rule and an untyped
                // one is a summary that cannot be used to check either.
                let typed = if rule.icmp_type == 0 {
                    String::new()
                } else {
                    format!(" type {}", rule.icmp_type - 1)
                };
                // Family and direction, for the same reason: a rule scoped to
                // one of them and one scoped to neither must not print alike.
                let mut scope = String::new();
                if rule.scope & PORT_RULE_V4_ONLY != 0 {
                    scope.push_str(" ipv4");
                }
                if rule.scope & PORT_RULE_V6_ONLY != 0 {
                    scope.push_str(" ipv6");
                }
                if rule.scope & PORT_RULE_IN_ONLY != 0 {
                    scope.push_str(" in");
                }
                if rule.scope & PORT_RULE_OUT_ONLY != 0 {
                    scope.push_str(" out");
                }
                let proto = match key.proto {
                    ip_proto::TCP => "tcp",
                    ip_proto::UDP => "udp",
                    other => {
                        writeln!(
                            f,
                            "      proto {other}{typed} port {} ->{from}{scope} {action:?}",
                            key.port
                        )?;
                        continue;
                    }
                };
                let verdict = match action {
                    Action::Pass => "pass",
                    Action::Drop => "drop",
                    Action::Reject => "reject",
                };
                writeln!(f, "      {proto}/{} ->{from}{scope} {verdict}", key.port)?;
            }
        }

        writeln!(f, "interfaces     : {}", self.interfaces.len())?;
        for iface in &self.interfaces {
            if iface.vni != 0 && iface.vni != iface.policy {
                writeln!(
                    f,
                    "  - {} -> policy {} (vni {})",
                    iface.name, iface.policy, iface.vni
                )?;
            } else {
                writeln!(f, "  - {} -> policy {}", iface.name, iface.policy)?;
            }
        }

        writeln!(f, "routes         : {} route(s)", self.routes.len())?;
        for route in &self.routes {
            let mode = if route.flags & RouteEntry::DECREMENT_TTL != 0 {
                "route"
            } else {
                "switch"
            };
            let [a, b, c, d, e, ff] = route.dst_mac;
            let src = match route.src_mac {
                Some(m) => {
                    let [a, b, c, d, e, ff] = m;
                    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{ff:02x}")
                }
                None => format!("<{}'s mac>", route.out_iface),
            };
            writeln!(
                f,
                "  - {} via {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{ff:02x} dev {} ({mode}, src {src})",
                route.dest, route.out_iface,
            )?;
        }

        writeln!(f, "services       : {} service(s)", self.services.len())?;
        for service in &self.services {
            let [a, b, c, d] = service.key.vip;
            let proto = match service.key.proto {
                ip_proto::TCP => "tcp",
                ip_proto::UDP => "udp",
                other => {
                    writeln!(f, "  - proto {other} (unknown)")?;
                    continue;
                }
            };
            writeln!(
                f,
                "  - {proto} {a}.{b}.{c}.{d}:{} -> {} backend(s)",
                service.key.port,
                service.backends.len()
            )?;
            for backend in &service.backends {
                let [w, x, y, z] = backend.ip;
                if backend.port == 0 {
                    writeln!(f, "      {w}.{x}.{y}.{z} (keep port)")?;
                } else {
                    writeln!(f, "      {w}.{x}.{y}.{z}:{}", backend.port)?;
                }
            }
        }

        match &self.overlay {
            Some(o) => {
                let [a, b, c, d] = o.local_vtep_ip;
                let encap = if o.encap == encap_kind::GENEVE {
                    "geneve"
                } else {
                    "vxlan"
                };
                writeln!(
                    f,
                    "overlay        : {encap} vtep {a}.{b}.{c}.{d} dev {} udp/{}",
                    o.underlay_iface, o.udp_port,
                )?;
            }
            None => writeln!(f, "overlay        : disabled")?,
        }
        writeln!(f, "tunnels        : {} entry(ies)", self.tunnels.len())?;
        for tunnel in &self.tunnels {
            let [r0, r1, r2, r3] = tunnel.remote_vtep_ip;
            let [a, b, c, d, e, ff] = tunnel.outer_dst_mac;
            writeln!(
                f,
                "  - vni {} {} -> vtep {r0}.{r1}.{r2}.{r3} via {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{ff:02x} dev {}",
                tunnel.vni, tunnel.inner_dst, tunnel.out_iface,
            )?;
        }
        if !self.mac_routes.is_empty() {
            writeln!(f, "mac_routes     : {} entry(ies)", self.mac_routes.len())?;
            for mr in &self.mac_routes {
                let [r0, r1, r2, r3] = mr.remote_vtep_ip;
                let [m0, m1, m2, m3, m4, m5] = mr.mac;
                let [a, b, c, d, e, ff] = mr.outer_dst_mac;
                writeln!(
                    f,
                    "  - vni {} {m0:02x}:{m1:02x}:{m2:02x}:{m3:02x}:{m4:02x}:{m5:02x} -> vtep {r0}.{r1}.{r2}.{r3} via {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{ff:02x} dev {}",
                    mr.vni, mr.out_iface,
                )?;
            }
        }
        match &self.srv6 {
            Some(s) => writeln!(
                f,
                "srv6           : src {} dev {} (End.DT2U, {} trusted decap peer(s))",
                Ipv6Addr::from(s.local_src),
                s.underlay_iface,
                s.peers.len(),
            )?,
            None => writeln!(f, "srv6           : disabled")?,
        }
        if let Some(spb) = &self.spb {
            writeln!(
                f,
                "spb            : backbone {} ({} SPBM attachment(s), {} SPBV edge(s); \
                 tables: {} unicast, {} multicast, {} learned MACs)",
                spb.nni.join(","),
                spb.services.len(),
                spb.spbv.len(),
                spb.tables.unicast,
                spb.tables.multicast,
                spb.tables.learned_macs
            )?;
            for s in &spb.services {
                writeln!(
                    f,
                    "  - isid {} bvid {} <- {} vid {}",
                    s.isid, s.bvid, s.interface, s.vid
                )?;
            }
            for e in &spb.spbv {
                writeln!(
                    f,
                    "  - base vid {} <- {} vid {}",
                    e.base_vid, e.interface, e.vid
                )?;
            }
        }
        if !self.srv6_routes.is_empty() {
            writeln!(f, "srv6_routes    : {} entry(ies)", self.srv6_routes.len())?;
            for sr in &self.srv6_routes {
                let [m0, m1, m2, m3, m4, m5] = sr.mac;
                let [a, b, c, d, e, ff] = sr.outer_dst_mac;
                writeln!(
                    f,
                    "  - vni {} {m0:02x}:{m1:02x}:{m2:02x}:{m3:02x}:{m4:02x}:{m5:02x} -> sid {} via {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{ff:02x} dev {}",
                    sr.vni,
                    Ipv6Addr::from(sr.remote_sid),
                    sr.out_iface,
                )?;
            }
        }
        if !self.srv6_local_sids.is_empty() {
            writeln!(
                f,
                "srv6_local_sids: {} entry(ies)",
                self.srv6_local_sids.len()
            )?;
            for ls in &self.srv6_local_sids {
                let beh = if ls.behavior == velstra_common::srv6::behavior::END_DT2M {
                    "End.DT2M"
                } else {
                    "End.DT2U"
                };
                writeln!(
                    f,
                    "  - sid {} -> vni {} ({beh})",
                    Ipv6Addr::from(ls.sid),
                    ls.vni,
                )?;
            }
        }
        if !self.neighbors.is_empty() {
            writeln!(
                f,
                "neighbors      : {} (arp suppression)",
                self.neighbors.len()
            )?;
            for n in &self.neighbors {
                let [i0, i1, i2, i3] = n.ip;
                let [a, b, c, d, e, ff] = n.mac;
                writeln!(
                    f,
                    "  - vni {} {i0}.{i1}.{i2}.{i3} is at {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{ff:02x}",
                    n.vni,
                )?;
            }
        }
        if !self.nd_neighbors.is_empty() {
            writeln!(
                f,
                "nd_neighbors   : {} (ipv6 nd suppression)",
                self.nd_neighbors.len()
            )?;
            for n in &self.nd_neighbors {
                let ip = Ipv6Addr::from(n.ip);
                let [a, b, c, d, e, ff] = n.mac;
                writeln!(
                    f,
                    "  - vni {} {ip} is at {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{ff:02x}",
                    n.vni,
                )?;
            }
        }
        if !self.flood_vteps.is_empty() {
            writeln!(
                f,
                "flood_vteps    : {} (bum head-end replication)",
                self.flood_vteps.len()
            )?;
            for fv in &self.flood_vteps {
                let [r0, r1, r2, r3] = fv.remote_vtep_ip;
                let [a, b, c, d, e, ff] = fv.outer_dst_mac;
                writeln!(
                    f,
                    "  - vni {} flood -> vtep {r0}.{r1}.{r2}.{r3} via {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{ff:02x} dev {}",
                    fv.vni, fv.out_iface,
                )?;
            }
        }
        if !self.es_ports.is_empty() {
            writeln!(
                f,
                "es_ports       : {} (evpn multihoming attachments)",
                self.es_ports.len()
            )?;
            for p in &self.es_ports {
                let peers: Vec<String> = p
                    .peers
                    .iter()
                    .map(|o| std::net::Ipv4Addr::from(*o).to_string())
                    .collect();
                writeln!(
                    f,
                    "  - {} vni {} esi {} {} peers [{}]",
                    p.iface,
                    p.vni,
                    crate::fmt_esi(&p.esi),
                    if p.non_df { "non-df" } else { "df" },
                    peers.join(", "),
                )?;
            }
        }
        if !self.es_pins.is_empty() {
            writeln!(
                f,
                "es_pins        : {} (macs delivered to their segment attachment)",
                self.es_pins.len()
            )?;
            for p in &self.es_pins {
                let [a, b, c, d, e, ff] = p.mac;
                writeln!(
                    f,
                    "  - vni {} {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{ff:02x} -> {}",
                    p.vni, p.iface,
                )?;
            }
        }
        if !self.mac_aliases.is_empty() {
            writeln!(
                f,
                "mac_aliases    : {} (evpn aliasing, unicast shared per flow)",
                self.mac_aliases.len()
            )?;
            for m in &self.mac_aliases {
                let [a, b, c, d, e, ff] = m.mac;
                let vteps: Vec<String> = m
                    .peers
                    .iter()
                    .map(|p| std::net::Ipv4Addr::from(p.remote_vtep_ip).to_string())
                    .collect();
                writeln!(
                    f,
                    "  - vni {} {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{ff:02x} -> vteps [{}] dev {}",
                    m.vni,
                    vteps.join(", "),
                    m.out_iface,
                )?;
            }
        }

        if let Some(cts) = &self.conntrack_sync {
            writeln!(
                f,
                "conntrack-sync : listen {}, {} peer(s), every {}s",
                cts.listen,
                cts.peers.len(),
                cts.interval_secs,
            )?;
            for p in &cts.peers {
                writeln!(f, "  - peer {p}")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    /// The configured virtual addresses (VRRP/HA VIPs) resolve to a set; an
    /// older configuration without the key resolves to none.
    /// Whoever copies it is about to replace the whole configuration of a node.
    #[test]
    fn the_example_in_the_agent_guide_is_complete() {
        let guide = include_str!("../../docs/agent.md");
        let (_, example) = guide.split_once("# node1.toml\n").unwrap();
        let (example, _) = example.split_once("```").unwrap();
        let config = toml::from_str::<super::FileConfig>(example)
            .unwrap()
            .resolve()
            .unwrap();
        assert!(config.overlay.is_some());
        assert_eq!(config.interfaces.len(), 2);
        let closed = &config.policies.iter().find(|p| p.id == 1).unwrap().global;
        assert_eq!(closed.default_action(), Action::Drop);
        assert!(closed.has_flag(ConfigFlags::EGRESS_DEFAULT_DROP));
        assert!(config.interfaces.iter().all(|i| i.vni == 5000));
        assert_eq!((config.neighbors.len(), config.tunnels.len()), (2, 1));
    }

    /// `session-links.sh` compares what a new link gets with what a full rewrite gives
    /// it, under this file. A section that is not in it is not compared.
    #[test]
    fn every_section_is_in_the_file_of_the_comparison() {
        const FILE: &str = include_str!("../../tests/e2e/every-feature.toml");
        /// Fails to compile if a field is missing in the list.
        macro_rules! are_on {
                ($($field:ident)*) => {{
                    let super::FileConfig { $($field),* } = toml::from_str(FILE).unwrap();
                    let off = super::FileConfig::default();
                    [$((stringify!($field), format!("{:?}", $field) != format!("{:?}", off.$field))),*]
                }};
            }
        let sections = are_on!(
            ha virtual_addresses conntrack state default_action drop_icmp log stateful portal
            source_validation fail_closed blocklist blocklist_ingress_only port_rules policies
            interfaces routes services port_forwards synproxy underlay_ifaces overlay tunnels
            mac_routes irb_routes neighbors nd_neighbors flood_vteps ethernet_segments mac_aliases npt66
            conntrack_sync flow_export srv6 srv6_routes srv6_local_sids srv6_floods
            srv6_irb_routes spb
        );
        let off: Vec<_> = (sections.iter())
            .filter(|(_, is_on)| !is_on)
            .map(|(name, _)| *name)
            .collect();
        // This one needs a coordinator that says who forwards. Its maps name the
        // interfaces of its own list, and a link in there is not alone.
        assert_eq!(off, ["ha"]);
        for other in ["overlay", "srv6"] {
            let (before, rest) = FILE.split_once(&format!("\n# {other}: ")).unwrap();
            let (_, after) = rest.split_once(&format!("\n# end of {other}")).unwrap();
            let one_format = format!("{before}\n#{after}");
            let cfg = toml::from_str::<super::FileConfig>(&one_format).unwrap();
            cfg.resolve().unwrap();
        }
    }

    #[test]
    fn virtual_addresses_are_optional_and_must_be_unicast() {
        let resolve = |text: &str| toml::from_str::<super::FileConfig>(text).unwrap().resolve();
        assert!(resolve("").unwrap().virtual_addresses.is_empty());
        let cfg = resolve("virtual_addresses = [\"10.2.0.100\", \"fd42:2::100\", \"10.2.0.100\"]")
            .unwrap();
        assert_eq!(
            cfg.virtual_addresses,
            std::collections::BTreeSet::from([
                "10.2.0.100".parse().unwrap(),
                "fd42:2::100".parse().unwrap()
            ])
        );
        for bad in [
            "224.0.0.18",
            "127.0.0.1",
            "0.0.0.0",
            "ff02::12",
            "::1",
            "::",
        ] {
            let error = resolve(&format!("virtual_addresses = [\"{bad}\"]")).unwrap_err();
            assert!(
                error.to_string().contains("virtual address"),
                "{bad} was accepted: {error:#}"
            );
        }
    }

    #[test]
    fn prepared_ha_fences_without_an_enrolled_cluster_or_state_peer() {
        let mut cfg = super::RuntimeConfig::passthrough();
        cfg.ha = Some(
            toml::from_str("enabled=false\ncluster=\"\"\nnode=1\ninterfaces=[\"wan0\"]\n").unwrap(),
        );
        cfg.validate_firewall_capacity().unwrap();
        let ha = cfg.ha.as_mut().unwrap();
        ha.enabled = true;
        ha.cluster = "test-cluster-0123456789".into();
        assert!(
            cfg.validate_firewall_capacity()
                .unwrap_err()
                .to_string()
                .contains("authenticated state-sync peer")
        );
    }

    /// A protocol with no ports is keyed at port 0 — that is what "match every
    /// packet of this protocol" compiles to. Refusing such a rule outright, as
    /// this used to for ICMP, meant the control plane emitted rules this loader
    /// then rejected: the feature that let a rule name a port-less protocol had
    /// a schema that accepted it and a validator that did not, so it never
    /// worked end to end.
    #[test]
    fn named_rule_fanout_preserves_identity_but_hash_collisions_are_refused() {
        let config = |name: &str| {
            toml::from_str::<FileConfig>(&format!(
                "[[port_rule]]\nname=\"costarring\"\nproto=\"tcp\"\nport=80\n[[port_rule]]\nname=\"{name}\"\nproto=\"tcp\"\nport=81\n"
            ))
        };
        let cfg = config("costarring").unwrap().resolve().unwrap();
        assert_eq!(
            cfg.policies[0].port_rules[0].id(),
            cfg.policies[0].port_rules[1].id()
        );
        // A real FNV-1a collision must never merge two operators' counters.
        let error = config("liquid").unwrap().resolve().unwrap_err();
        assert!(error.to_string().contains("identity collision"));
    }

    #[test]
    fn conntrack_timeouts_and_static_snat_are_validated_before_programming() {
        assert!(
            toml::from_str::<FileConfig>("[conntrack]\nudp = 0")
                .unwrap()
                .resolve()
                .is_err()
        );
        assert!(
            toml::from_str::<FileConfig>("[conntrack]\ntcp_syn = 604801")
                .unwrap()
                .resolve()
                .is_err()
        );
        assert!(
            toml::from_str::<FileConfig>(
                "[[interface]]\nname=\"wan\"\npolicy=0\nsnat_address=\"203.0.113.10\""
            )
            .unwrap()
            .resolve()
            .is_err()
        );
        let cfg = toml::from_str::<FileConfig>("[conntrack]\nudp = 3\n[[interface]]\nname=\"wan\"\npolicy=0\nmasquerade=true\nsnat_address=\"203.0.113.10\"").unwrap().resolve().unwrap();
        assert_eq!(cfg.conntrack.udp, 3);
        assert_eq!(cfg.interfaces[0].snat_address, Some([203, 0, 113, 10]));
    }

    #[test]
    fn a_port_less_protocol_is_accepted_at_port_zero_and_refused_with_one() {
        let cfg = |proto: &str, port: u16| {
            format!(
                "default_action = \"drop\"\n\
                 [[policy]]\nid = 1\nname = \"wan\"\ndefault_action = \"drop\"\n\
                 [[policy.port_rule]]\nproto = \"{proto}\"\nport = {port}\naction = \"pass\"\n"
            )
        };
        for proto in ["icmp", "icmpv6", "vrrp", "esp", "ah", "gre", "ospf", "pim"] {
            let good: FileConfig = toml::from_str(&cfg(proto, 0)).expect("parses");
            assert!(
                good.resolve().is_ok(),
                "{proto} at port 0 was refused, so a rule naming it cannot be loaded"
            );
            let bad: FileConfig = toml::from_str(&cfg(proto, 443)).expect("parses");
            assert!(
                bad.resolve().is_err(),
                "{proto} with a port was accepted, and would silently match nothing"
            );
        }
        // …and tcp/udp are unaffected in both directions.
        let tcp: FileConfig = toml::from_str(&cfg("tcp", 443)).expect("parses");
        assert!(tcp.resolve().is_ok());
    }
    use super::*;

    #[test]
    fn resolves_conntrack_sync() {
        let toml = r#"
            [conntrack_sync]
            listen = "0.0.0.0:5429"
            peer = ["10.0.0.2:5429", "10.0.0.3:5429"]
            secret = "unit-test-credential-at-least-32-bytes"
            interval_secs = 2
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        let cts = cfg.conntrack_sync.expect("conntrack_sync present");
        assert_eq!(cts.listen, "0.0.0.0:5429".parse().unwrap());
        assert_eq!(cts.peers.len(), 2);
        assert_eq!(cts.peers[1], "10.0.0.3:5429".parse().unwrap());
        assert_eq!(cts.interval_secs, 2);
    }

    #[test]
    fn conntrack_sync_defaults_interval_and_clamps_zero() {
        // No `interval_secs` → default 1; an explicit `0` is clamped up to 1 so
        // the push loop never busy-spins.
        let cfg = toml::from_str::<FileConfig>(
            "[conntrack_sync]\nlisten = \"0.0.0.0:5429\"\npeer = [\"10.0.0.2:5429\"]\nsecret = \"unit-test-credential-at-least-32-bytes\"\ninterval_secs = 0\n",
        )
        .unwrap()
        .resolve()
        .unwrap();
        assert_eq!(cfg.conntrack_sync.unwrap().interval_secs, 1);

        let cfg = toml::from_str::<FileConfig>("[conntrack_sync]\nlisten = \"0.0.0.0:5429\"\npeer = [\"10.0.0.2:5429\"]\nsecret = \"unit-test-credential-at-least-32-bytes\"\n")
            .unwrap()
            .resolve()
            .unwrap();
        assert_eq!(cfg.conntrack_sync.unwrap().interval_secs, 1);
    }

    #[test]
    fn conntrack_sync_refuses_legacy_short_empty_oversized_or_listen_only_configuration() {
        let base = "[conntrack_sync]\nlisten = \"0.0.0.0:5429\"\n";
        for tail in [
            String::new(),
            "peer = [\"10.0.0.2:5429\"]\n".into(),
            "peer = [\"10.0.0.2:5429\"]\nsecret = \"\"\n".into(),
            "peer = [\"10.0.0.2:5429\"]\nsecret = \"too-short\"\n".into(),
            format!(
                "peer = [\"10.0.0.2:5429\"]\nsecret = \"{}\"\n",
                "s".repeat(1025)
            ),
            "secret = \"unit-test-credential-at-least-32-bytes\"\n".into(),
        ] {
            assert!(
                toml::from_str::<FileConfig>(&format!("{base}{tail}"))
                    .unwrap()
                    .resolve()
                    .is_err()
            );
        }
        let err = toml::from_str::<FileConfig>(base)
            .unwrap()
            .resolve()
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("legacy unauthenticated conntrack sync is disabled")
        );
        let mut runtime = ResolvedConntrackSync {
            listen: "127.0.0.1:5429".parse().unwrap(),
            peers: vec!["127.0.0.2:5429".parse().unwrap()],
            interval_secs: 1,
            interval_ms: 50,
            secret: None,
        };
        assert!(runtime.require_authenticated().is_err());
        runtime.secret = Some("s".repeat(32));
        assert!(runtime.require_authenticated().is_ok());
        runtime.peers.clear();
        assert!(runtime.require_authenticated().is_err());
    }

    #[test]
    fn conntrack_sync_rejects_bad_listen() {
        let err = toml::from_str::<FileConfig>("[conntrack_sync]\nlisten = \"not-an-addr\"\n")
            .unwrap()
            .resolve()
            .unwrap_err();
        assert!(err.to_string().contains("conntrack_sync.listen"));
    }

    #[test]
    fn no_conntrack_sync_is_none() {
        let cfg = toml::from_str::<FileConfig>("default_action = \"drop\"\n")
            .unwrap()
            .resolve()
            .unwrap();
        assert!(cfg.conntrack_sync.is_none());
    }

    /// DP-15: the source-only blocklist is opt-in per policy and for the
    /// default policy; nothing else changes meaning.
    #[test]
    fn blocklist_ingress_only_sets_its_flag_where_it_is_written() {
        let cfg = toml::from_str::<FileConfig>(
            r#"
            blocklist = ["203.0.113.0/24"]
            blocklist_ingress_only = true
            [[policy]]
            id = 7
            blocklist = ["198.51.100.0/24"]
            blocklist_ingress_only = true
            [[policy]]
            id = 8
            blocklist = ["192.0.2.0/24"]
            "#,
        )
        .unwrap()
        .resolve()
        .unwrap();
        let flag = |id| {
            cfg.policies
                .iter()
                .find(|p| p.id == id)
                .unwrap()
                .global
                .has_flag(ConfigFlags::BLOCKLIST_INGRESS_ONLY)
        };
        assert!(flag(0));
        assert!(flag(7));
        assert!(!flag(8), "a policy that does not ask keeps both directions");
    }

    fn synproxy(text: &str) -> Result<Vec<ResolvedSynProxy>> {
        let base = "[[policy]]\nid = 7\nstateful = true\n[[policy]]\nid = 8\nstateful = true\n";
        synproxy_with(&format!("stateful = true\n{text}"), base)
    }

    fn synproxy_with(text: &str, base: &str) -> Result<Vec<ResolvedSynProxy>> {
        Ok(toml::from_str::<FileConfig>(&format!("{text}{base}"))?
            .resolve()?
            .synproxy)
    }

    /// DP-31: a protected port can name the policy whose clients it shields.
    #[test]
    fn a_synproxy_port_may_be_scoped_to_one_policy() {
        let ports = synproxy("[[synproxy]]\nport = 443\npolicy = 7\n").unwrap();
        assert_eq!(ports[0].policy, Some(7));
        let ports = synproxy("[[synproxy]]\nport = 443\n").unwrap();
        assert_eq!(ports[0].policy, None, "absent keeps every policy");
    }

    #[test]
    fn one_port_may_be_proxied_for_several_policies() {
        let ports = synproxy(
            "[[synproxy]]\nport = 443\npolicy = 7\n[[synproxy]]\nport = 443\npolicy = 8\nmss = 1400\n",
        )
        .unwrap();
        assert_eq!(ports.len(), 2);
    }

    #[test]
    fn overlapping_synproxy_entries_are_refused() {
        for text in [
            "[[synproxy]]\nport = 443\npolicy = 7\n[[synproxy]]\nport = 443\npolicy = 7\n",
            "[[synproxy]]\nport = 443\n[[synproxy]]\nport = 443\npolicy = 7\n",
            "[[synproxy]]\nport = 443\npolicy = 7\n[[synproxy]]\nport = 443\n",
        ] {
            let err = synproxy(text).expect_err(text);
            assert!(format!("{err:#}").contains("twice"), "{err:#}");
        }
    }

    /// H1(a): a stateless policy keeps no connection state, so the splice
    /// sweep would end its proxied connections; refuse instead.
    #[test]
    fn a_synproxy_port_on_a_stateless_policy_is_refused() {
        let stateless_8 = "[[policy]]\nid = 7\nstateful = true\n[[policy]]\nid = 8\n";
        let err = synproxy_with(
            "stateful = true\n[[synproxy]]\nport = 443\npolicy = 8\n",
            stateless_8,
        )
        .expect_err("policy 8 is stateless");
        assert!(format!("{err:#}").contains("not stateful"), "{err:#}");
        // An unscoped port covers every policy, a stateless one included.
        let err = synproxy_with("stateful = true\n[[synproxy]]\nport = 443\n", stateless_8)
            .expect_err("unscoped covers policy 8");
        assert!(format!("{err:#}").contains("policy 8"), "{err:#}");
        // Scoped to a stateful policy, a stateless neighbour does not matter.
        assert!(
            synproxy_with(
                "stateful = true\n[[synproxy]]\nport = 443\npolicy = 7\n",
                stateless_8
            )
            .is_ok()
        );
        // The default policy is stateless unless the file says otherwise.
        let base = "[[policy]]\nid = 7\nstateful = true\n[[policy]]\nid = 8\nstateful = true\n";
        let err = synproxy_with("[[synproxy]]\nport = 443\n", base).expect_err("policy 0");
        assert!(
            format!("{err:#}").contains("top-level policy (0)"),
            "{err:#}"
        );
    }

    #[test]
    fn a_synproxy_policy_must_exist() {
        let err = synproxy("[[synproxy]]\nport = 443\npolicy = 9\n").expect_err("no policy 9");
        assert!(format!("{err:#}").contains("unknown policy"), "{err:#}");
    }

    #[test]
    fn parses_full_config() {
        let toml = r#"
            default_action = "drop"
            drop_icmp = true
            log = true
            blocklist = ["10.0.0.0/8", "203.0.113.7"]

            [[port_rule]]
            proto = "tcp"
            port = 443
            action = "pass"

            [[port_rule]]
            proto = "udp"
            port = 53
        "#;
        let file: FileConfig = toml::from_str(toml).unwrap();
        let cfg = file.resolve().unwrap();

        // The top-level config is policy 0.
        let p0 = &cfg.policies[0];
        assert_eq!(p0.id, 0);
        assert_eq!(p0.global.default_action(), Action::Drop);
        assert!(p0.global.has_flag(ConfigFlags::DROP_ICMP));
        assert!(p0.global.has_flag(ConfigFlags::LOG));
        assert_eq!(p0.blocklist.len(), 2);
        assert_eq!(p0.blocklist[0].octets, [10, 0, 0, 0]);

        // Explicit pass rule on tcp/443.
        assert_eq!(
            p0.port_rules[0],
            ResolvedRule {
                name: String::new(),
                icmp_type: 0,
                in_interface: String::new(),
                scope: 0,
                key: PortKey::new(ip_proto::TCP, 443),
                src6: None,
                dst6: None,
                src: None,
                dst: None,
                dst_local: false,
                action: Action::Pass,
                log: false,
                limit: None,
            }
        );
        // udp/53 defaults to drop.
        assert_eq!(
            p0.port_rules[1],
            ResolvedRule {
                name: String::new(),
                icmp_type: 0,
                in_interface: String::new(),
                scope: 0,
                key: PortKey::new(ip_proto::UDP, 53),
                src6: None,
                dst6: None,
                src: None,
                dst: None,
                dst_local: false,
                action: Action::Drop,
                log: false,
                limit: None,
            }
        );
    }

    /// A rule constraining both ends is refused, not half-enforced. The data plane
    /// ranks one address dimension per rule (an LPM prefix is contiguous from the
    /// front of the key), so honouring whichever one happened to be programmed
    /// would give a rule that matches more traffic than it says it does.
    #[test]
    fn a_rule_cannot_constrain_both_ends() {
        let toml = r#"
            [[policy]]
            id = 7
            [[policy.port_rule]]
            proto = "tcp"
            port = 22
            action = "drop"
            src = "10.0.0.0/8"
            dst = "192.168.0.0/16"
        "#;
        let err = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .expect_err("a rule with both ends must be refused");
        let msg = err.to_string();
        assert!(msg.contains("both src and dst"), "{msg}");
        // The message has to say what to do instead, or the operator is stuck.
        assert!(msg.contains("two rules"), "{msg}");
    }

    /// Each constraint lands in the trie for its own dimension, and the resolver
    /// keeps them apart so the agent can route them there.
    #[test]
    fn a_destination_constraint_resolves_alongside_a_source_one() {
        let toml = r#"
            [[policy]]
            id = 7
            [[policy.port_rule]]
            proto = "tcp"
            port = 443
            action = "pass"
            src = "10.0.0.0/8"
            [[policy.port_rule]]
            proto = "tcp"
            port = 443
            action = "drop"
            dst = "192.168.4.0/24"
        "#;
        let rt = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        let rules = &rt.policies.iter().find(|p| p.id == 7).unwrap().port_rules;
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].src.unwrap().prefix, 8);
        assert!(rules[0].dst.is_none());
        assert!(rules[1].src.is_none());
        assert_eq!(rules[1].dst.unwrap().prefix, 24);
    }

    #[test]
    fn splits_dual_stack_blocklist_by_family() {
        let toml = r#"
            blocklist = ["10.0.0.0/8", "2001:db8::/32", "203.0.113.7", "fe80::1"]
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        let p0 = &cfg.policies[0];
        // IPv4 entries go to `blocklist`, IPv6 entries to `blocklist6`.
        assert_eq!(p0.blocklist.len(), 2);
        assert_eq!(p0.blocklist[0].octets, [10, 0, 0, 0]);
        assert_eq!(p0.blocklist6.len(), 2);
        assert_eq!(p0.blocklist6[0].prefix, 32);
        assert_eq!(&p0.blocklist6[0].octets[..4], &[0x20, 0x01, 0x0d, 0xb8]);
        // A bare IPv6 address is a /128 host route.
        assert_eq!(p0.blocklist6[1].prefix, 128);
    }

    #[test]
    fn rejects_bad_ipv6_blocklist() {
        let toml = r#"blocklist = ["2001:db8::/200"]"#;
        let file: FileConfig = toml::from_str(toml).unwrap();
        assert!(file.resolve().is_err());
    }

    /// The portal flag and the gate entry are two halves of one thing: the data
    /// plane reads the flag to decide whether to look the gate up, so a config
    /// that set one without the other would gate a zone against an address that
    /// is not there, or carry an address nothing consults.
    #[test]
    fn a_portal_sets_both_the_flag_and_the_gate() {
        let toml = r#"
            default_action = "drop"
            [[policy]]
            id = 4
            default_action = "drop"
            portal = { address = "192.168.50.1", address6 = "2001:db8:50::1" }
            [[policy]]
            id = 5
            default_action = "drop"
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();

        let gated = cfg.policies.iter().find(|p| p.id == 4).unwrap();
        assert!(gated.global.has_flag(ConfigFlags::PORTAL));
        let gate = gated.portal.expect("policy 4 carries no gate");
        assert!(gate.is_portal4([192, 168, 50, 1]));
        assert!(
            gate.is_portal6(
                "2001:db8:50::1"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets()
            )
        );

        // …and a zone without a portal pays for none of it.
        let plain = cfg.policies.iter().find(|p| p.id == 5).unwrap();
        assert!(!plain.global.has_flag(ConfigFlags::PORTAL));
        assert!(plain.portal.is_none());
    }

    /// A portal with no address would gate the zone with nowhere for a client to
    /// go — a zone that is off, written the long way round.
    #[test]
    fn a_portal_without_an_address_is_refused() {
        let toml = r#"
            [[policy]]
            id = 4
            portal = {}
        "#;
        let file: FileConfig = toml::from_str(toml).unwrap();
        assert!(file.resolve().is_err());
    }

    /// One family is enough — a v4-only guest zone is an ordinary thing — but
    /// what is written has to parse.
    #[test]
    fn one_family_is_enough_and_a_typo_is_not() {
        let ok = r#"
            [[policy]]
            id = 4
            portal = { address = "192.168.50.1" }
        "#;
        let cfg = toml::from_str::<FileConfig>(ok).unwrap().resolve().unwrap();
        let gate = cfg
            .policies
            .iter()
            .find(|p| p.id == 4)
            .unwrap()
            .portal
            .unwrap();
        assert!(gate.is_portal4([192, 168, 50, 1]));
        // No v6 address ⇒ the v6 gate matches nothing, rather than everything.
        assert!(!gate.is_portal6([0; 16]));

        let typo = r#"
            [[policy]]
            id = 4
            portal = { address = "192.168.50" }
        "#;
        assert!(
            toml::from_str::<FileConfig>(typo)
                .unwrap()
                .resolve()
                .is_err()
        );
    }

    #[test]
    fn stateful_flag_sets_per_policy() {
        let toml = r#"
            default_action = "drop"
            stateful = true
            [[policy]]
            id = 1
            default_action = "drop"
            stateful = false
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        assert!(cfg.policies[0].global.has_flag(ConfigFlags::STATEFUL));
        let p1 = cfg.policies.iter().find(|p| p.id == 1).unwrap();
        assert!(!p1.global.has_flag(ConfigFlags::STATEFUL));
    }

    #[test]
    fn empty_config_is_fail_open() {
        let cfg = FileConfig::default().resolve().unwrap();
        assert_eq!(cfg.policies.len(), 1);
        assert_eq!(cfg.policies[0].global.default_action(), Action::Pass);
        assert!(cfg.policies[0].blocklist.is_empty());
        assert!(cfg.policies[0].port_rules.is_empty());
        assert!(cfg.interfaces.is_empty());
    }

    #[test]
    fn parses_tenant_policies_and_interface_assignments() {
        let toml = r#"
            default_action = "pass"

            [[policy]]
            id = 7
            name = "tenant-a"
            default_action = "drop"
            blocklist = ["192.0.2.0/24"]
            [[policy.port_rule]]
            proto = "tcp"
            port = 22
            action = "drop"

            [[interface]]
            name = "tap0"
            policy = 7

            [[interface]]
            name = "tap1"
            policy = 0
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        assert_eq!(cfg.policies.len(), 2);
        assert_eq!(cfg.policies[0].id, 0);
        let t = cfg.policies.iter().find(|p| p.id == 7).unwrap();
        assert_eq!(t.global.default_action(), Action::Drop);
        assert_eq!(t.blocklist[0].octets, [192, 0, 2, 0]);
        assert_eq!(
            cfg.interfaces,
            vec![
                ResolvedInterface {
                    name: "tap0".into(),
                    policy: 7,
                    dhcp_client: false,
                    vni: 7, // defaults to the policy id
                    masquerade: false,
                    snat_address: None,
                    mss: 0,
                    cgnat: CgnatLayout::default(),
                    binding: None,
                    guest: 0,
                    strict_source: false,
                    rate_limit_mbit: None,
                    activate: false,
                },
                ResolvedInterface {
                    name: "tap1".into(),
                    policy: 0,
                    dhcp_client: false,
                    vni: 0,
                    masquerade: false,
                    snat_address: None,
                    mss: 0,
                    cgnat: CgnatLayout::default(),
                    binding: None,
                    guest: 0,
                    strict_source: false,
                    rate_limit_mbit: None,
                    activate: false,
                },
            ]
        );
    }

    #[test]
    fn rejects_duplicate_policy_and_unknown_interface_policy() {
        let dup = r#"
            [[policy]]
            id = 5
            [[policy]]
            id = 5
        "#;
        assert!(
            toml::from_str::<FileConfig>(dup)
                .unwrap()
                .resolve()
                .is_err()
        );

        let unknown = r#"
            [[interface]]
            name = "tap0"
            policy = 9
        "#;
        assert!(
            toml::from_str::<FileConfig>(unknown)
                .unwrap()
                .resolve()
                .is_err()
        );
    }

    /// A rule may name ICMP, and then it matches every ICMP packet — which is
    /// what `port = 0` says. What is still refused is a *port* on it.
    ///
    /// This test used to assert the opposite, from before a rule could name a
    /// port-less protocol at all.
    #[test]
    fn an_icmp_rule_matches_the_protocol_and_a_port_on_it_does_not() {
        let toml = r#"
            [[port_rule]]
            proto = "icmp"
            port = 0
        "#;
        let file: FileConfig = toml::from_str(toml).unwrap();
        file.resolve().expect("an ICMP rule with no port is valid");

        let with_port = r#"
            [[port_rule]]
            proto = "icmp"
            port = 443
        "#;
        let file: FileConfig = toml::from_str(with_port).unwrap();
        let err = file.resolve().unwrap_err().to_string();
        assert!(err.contains("carries no ports"), "unexpected error: {err}");
    }

    /// A type is only meaningful where the protocol has types. Accepting it on
    /// TCP would read as a narrow rule and match every TCP packet.
    #[test]
    fn an_icmp_type_belongs_to_icmp() {
        let ok = r#"
            [[port_rule]]
            proto = "icmp"
            port = 0
            icmp-type = 8
        "#;
        let file: FileConfig = toml::from_str(ok).unwrap();
        let cfg = file.resolve().expect("a typed ICMP rule is valid");
        // Stored one higher than the wire type, so that key `0` can keep meaning
        // "every type" without swallowing echo-reply, which *is* type 0.
        assert_eq!(cfg.policies[0].port_rules[0].icmp_type, 9);

        // The case the bias exists for: a rule naming echo-reply must not
        // compile to the same key as a rule naming no type at all.
        let reply = r#"
            [[port_rule]]
            proto = "icmp"
            port = 0
            icmp-type = 0
        "#;
        let any = r#"
            [[port_rule]]
            proto = "icmp"
            port = 0
        "#;
        let reply: FileConfig = toml::from_str(reply).unwrap();
        let any: FileConfig = toml::from_str(any).unwrap();
        let reply = reply.resolve().expect("echo-reply is a valid constraint");
        let any = any.resolve().expect("an untyped ICMP rule is valid");
        assert_eq!(reply.policies[0].port_rules[0].icmp_type, 1);
        assert_eq!(any.policies[0].port_rules[0].icmp_type, 0);

        let bad = r#"
            [[port_rule]]
            proto = "tcp"
            port = 443
            icmp-type = 8
        "#;
        let file: FileConfig = toml::from_str(bad).unwrap();
        let err = file.resolve().unwrap_err().to_string();
        assert!(err.contains("only for icmp"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_bad_cidr() {
        let toml = r#"blocklist = ["not-an-ip"]"#;
        let file: FileConfig = toml::from_str(toml).unwrap();
        assert!(file.resolve().is_err());
    }

    #[test]
    fn resolves_srv6_endpoint_and_routes() {
        let toml = r#"
            [srv6]
            local_src = "fc00:0:1::1"
            underlay_iface = "eth0"
            underlay_mtu = 9000
            peers = ["fc00:0:2::1", "fc00:0:3::1"]

            [[srv6_route]]
            vni = 10000
            mac = "02:00:00:00:00:0a"
            remote_sid = "fc00:0:2:2710::"
            via_mac = "02:00:00:00:00:02"
            out_iface = "eth0"
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        let s = cfg.srv6.expect("srv6 endpoint");
        assert_eq!(s.local_src[0..2], [0xfc, 0x00]);
        assert_eq!(s.local_src[15], 1);
        assert_eq!(s.underlay_iface, "eth0");
        assert_eq!(s.local_mac, None);
        assert_eq!(s.underlay_mtu, 9000);
        // The trusted decap peers resolve to their outer IPv6 source octets — and
        // are the peers' `local_src`, NOT the function-bearing `remote_sid` route.
        assert_eq!(s.peers.len(), 2);
        assert_eq!(
            s.peers[0],
            "fc00:0:2::1".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(
            s.peers[1],
            "fc00:0:3::1".parse::<Ipv6Addr>().unwrap().octets()
        );

        assert_eq!(cfg.srv6_routes.len(), 1);
        let r = &cfg.srv6_routes[0];
        assert_eq!(r.vni, 10000);
        assert_eq!(r.mac, [2, 0, 0, 0, 0, 0x0a]);
        assert_eq!(r.remote_sid[0..2], [0xfc, 0x00]);
        assert_eq!(r.outer_dst_mac, [2, 0, 0, 0, 0, 2]);
        assert_eq!(r.out_iface, "eth0");
    }

    #[test]
    fn srv6_peers_default_empty_and_reject_bad_address() {
        // Omitting `peers` leaves the trusted set empty (fail-closed at the datapath).
        let ok = r#"
            [srv6]
            local_src = "fc00:0:1::1"
            underlay_iface = "eth0"
        "#;
        let cfg = toml::from_str::<FileConfig>(ok).unwrap().resolve().unwrap();
        assert!(cfg.srv6.expect("srv6").peers.is_empty());

        // A malformed peer address is rejected at resolve, not silently dropped.
        let bad = r#"
            [srv6]
            local_src = "fc00:0:1::1"
            underlay_iface = "eth0"
            peers = ["not-an-ipv6"]
        "#;
        let err = toml::from_str::<FileConfig>(bad).unwrap().resolve();
        assert!(err.is_err());
    }

    #[test]
    fn source_validation_is_off_unless_asked_for() {
        let cfg = toml::from_str::<FileConfig>("").unwrap().resolve().unwrap();
        assert_eq!(
            cfg.policies[0].global.source_validation(),
            SourceValidation::Disabled,
            "uRPF drops traffic; a config that never mentions it must not get it"
        );
    }

    #[test]
    fn each_policy_carries_its_own_source_validation() {
        // The realistic shape: strict at the untrusted edge, off inside, where a
        // second path in or out would make strict drop legitimate traffic.
        let toml = r#"
            source_validation = "strict"

            [[policy]]
            id = 7
            source_validation = "loose"

            [[policy]]
            id = 8
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        let mode = |id| {
            cfg.policies
                .iter()
                .find(|p| p.id == id)
                .unwrap()
                .global
                .source_validation()
        };
        assert_eq!(mode(0), SourceValidation::Strict);
        assert_eq!(mode(7), SourceValidation::Loose);
        assert_eq!(mode(8), SourceValidation::Disabled);
    }

    #[test]
    fn source_validation_leaves_the_other_flags_alone() {
        let toml = r#"
            source_validation = "loose"
            stateful = true
            drop_icmp = true
        "#;
        let global = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap()
            .policies[0]
            .global;
        assert!(global.has_flag(ConfigFlags::STATEFUL));
        assert!(global.has_flag(ConfigFlags::DROP_ICMP));
        assert_eq!(global.source_validation(), SourceValidation::Loose);
    }

    #[test]
    fn an_unknown_source_validation_mode_is_refused() {
        // Silently falling back to `disable` would leave an operator believing a
        // typo'd config validates sources when it does not.
        let err = toml::from_str::<FileConfig>(r#"source_validation = "rpf""#).unwrap_err();
        assert!(err.to_string().contains("source_validation"), "{err}");
    }

    /// A VNI's 24-bit ceiling belongs to the segment identifier, not to the
    /// encapsulation carrying it: on SRv6 it goes into a service SID's 3-byte
    /// function field, which is exactly the same width. The check used to be
    /// gated on `[overlay]` alone, so an SRv6 host could declare a VNI that no
    /// SID can express — and `build_service_sid` would silently truncate it,
    /// putting two segments on one SID.
    #[test]
    fn an_srv6_interface_vni_still_has_to_fit_24_bits() {
        let too_big = r#"
            [srv6]
            local_src = "fc00:0:1::1"
            underlay_iface = "eth0"

            [[interface]]
            name = "tap0"
            policy = 0
            vni = 16777216
        "#;
        let err = toml::from_str::<FileConfig>(too_big)
            .unwrap()
            .resolve()
            .expect_err("a VNI past 24 bits has no SID that can carry it")
            .to_string();
        assert!(err.contains("exceeds 24 bits"), "unexpected: {err}");

        // The largest that does fit is accepted, so the boundary is the boundary
        // and not an off-by-one.
        let ok = too_big.replace("16777216", "16777215");
        toml::from_str::<FileConfig>(&ok)
            .unwrap()
            .resolve()
            .expect("the widest representable VNI must still be allowed");
    }

    #[test]
    fn resolves_srv6_local_sids_with_behavior() {
        let toml = r#"
            [srv6]
            local_src = "fc00:0:1::1"
            underlay_iface = "eth0"

            [[srv6_local_sid]]
            sid = "fc00:0:1:2710::"
            vni = 10000

            [[srv6_local_sid]]
            sid = "fc00:0:1:2711::"
            vni = 10000
            behavior = "end.dt2m"
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        assert_eq!(cfg.srv6_local_sids.len(), 2);
        // Default behaviour is End.DT2U.
        assert_eq!(
            cfg.srv6_local_sids[0].behavior,
            velstra_common::srv6::behavior::END_DT2U
        );
        assert_eq!(cfg.srv6_local_sids[0].vni, 10000);
        assert_eq!(cfg.srv6_local_sids[0].sid[0..2], [0xfc, 0x00]);
        // Explicit end.dt2m maps to the flood behaviour.
        assert_eq!(
            cfg.srv6_local_sids[1].behavior,
            velstra_common::srv6::behavior::END_DT2M
        );
    }

    #[test]
    fn srv6_local_sid_rejects_bad_behavior() {
        let toml = r#"
            [srv6]
            local_src = "fc00:0:1::1"
            underlay_iface = "eth0"
            [[srv6_local_sid]]
            sid = "fc00:0:1:2710::"
            vni = 1
            behavior = "end.dx2"
        "#;
        let err = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap_err()
            .to_string();
        assert!(err.contains("behavior"), "unexpected error: {err}");
    }

    #[test]
    fn srv6_route_requires_srv6_section() {
        let toml = r#"
            [[srv6_route]]
            vni = 1
            mac = "02:00:00:00:00:0a"
            remote_sid = "fc00:0:2::1"
            via_mac = "02:00:00:00:00:02"
            out_iface = "eth0"
        "#;
        let err = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap_err()
            .to_string();
        assert!(err.contains("[srv6]"), "unexpected error: {err}");
    }

    #[test]
    fn srv6_and_overlay_are_mutually_exclusive() {
        let toml = r#"
            [srv6]
            local_src = "fc00:0:1::1"
            underlay_iface = "eth0"

            [overlay]
            local_vtep = "10.0.0.1"
            underlay_iface = "eth0"
        "#;
        let err = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("mutually exclusive"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn parses_routes_with_modes_and_defaults() {
        let toml = r#"
            [[route]]
            dest = "10.0.0.0/24"
            out_iface = "eth1"
            via_mac = "02:00:00:00:00:01"

            [[route]]
            dest = "192.168.0.0/16"
            out_iface = "eth2"
            via_mac = "02:00:00:00:00:02"
            src_mac = "02:00:00:00:00:99"
            mode = "switch"
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        assert_eq!(cfg.routes.len(), 2);

        // First route: default mode = router (decrement TTL), src from iface.
        assert_eq!(cfg.routes[0].dest.prefix, 24);
        assert_eq!(cfg.routes[0].dst_mac, [2, 0, 0, 0, 0, 1]);
        assert_eq!(cfg.routes[0].src_mac, None);
        assert_eq!(cfg.routes[0].flags, RouteEntry::DECREMENT_TTL);

        // Second route: explicit switch mode + explicit src MAC.
        assert_eq!(cfg.routes[1].flags, 0);
        assert_eq!(cfg.routes[1].src_mac, Some([2, 0, 0, 0, 0, 0x99]));
    }

    #[test]
    fn parses_services_with_backends() {
        let toml = r#"
            [[service]]
            vip = "10.0.0.100"
            port = 80
            proto = "tcp"
            backends = [
                { ip = "10.0.0.7", port = 8080 },
                { ip = "10.0.0.8" },
            ]
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        assert_eq!(cfg.services.len(), 1);
        let svc = &cfg.services[0];
        assert_eq!(svc.key.vip, [10, 0, 0, 100]);
        assert_eq!(svc.key.port, 80);
        assert_eq!(svc.key.proto, ip_proto::TCP);
        assert_eq!(svc.backends.len(), 2);
        assert_eq!(svc.backends[0].port, 8080);
        assert_eq!(svc.backends[1].port, 0); // omitted -> keep original
    }

    /// A draining member keeps its place in the pool and loses its place in
    /// the *window*: the data plane picks new flows from the live prefix, so
    /// nothing new is sent there while conntrack keeps what it has arriving.
    #[test]
    fn a_draining_backend_leaves_the_window_new_flows_are_picked_from() {
        let toml = r#"
            [[service]]
            vip = "10.0.0.100"
            port = 80
            proto = "tcp"
            backends = [
                { ip = "10.0.0.7" },
                { ip = "10.0.0.8", draining = true },
                { ip = "10.0.0.9" },
            ]
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        let svc = &cfg.services[0];
        // All three are still there — the draining one is not thrown away.
        assert_eq!(svc.backends.len(), 3);
        // Two are live, and they are the two at the front.
        assert_eq!(svc.live, 2);
        assert_eq!(svc.backends[0].ip, [10, 0, 0, 7]);
        assert_eq!(svc.backends[1].ip, [10, 0, 0, 9]);
        // The draining one sits past the window.
        assert_eq!(svc.backends[2].ip, [10, 0, 0, 8]);
    }

    /// Every member draining is a state, not an error: it is what a pool looks
    /// like halfway through being moved. The service then answers nothing new,
    /// which is exactly what was asked for.
    #[test]
    fn a_pool_that_is_entirely_draining_is_accepted_and_serves_nothing_new() {
        let toml = r#"
            [[service]]
            vip = "10.0.0.100"
            port = 80
            proto = "tcp"
            backends = [{ ip = "10.0.0.7", draining = true }]
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        assert_eq!(cfg.services[0].live, 0);
        assert_eq!(cfg.services[0].backends.len(), 1);
    }

    /// A pool with nobody draining is every member live, in the order written.
    #[test]
    fn a_pool_with_nobody_draining_keeps_its_order() {
        let toml = r#"
            [[service]]
            vip = "10.0.0.100"
            port = 80
            proto = "tcp"
            backends = [{ ip = "10.0.0.7" }, { ip = "10.0.0.8" }]
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        let svc = &cfg.services[0];
        assert_eq!(svc.live, 2);
        assert_eq!(svc.backends[0].ip, [10, 0, 0, 7]);
        assert!(!svc.client_affinity);
    }

    #[test]
    fn a_service_can_ask_that_a_client_stays_on_one_backend() {
        let toml = r#"
            [[service]]
            vip = "10.0.0.100"
            port = 80
            proto = "tcp"
            client_affinity = true
            backends = [{ ip = "10.0.0.7" }]
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        assert!(cfg.services[0].client_affinity);
    }

    #[test]
    fn rejects_service_without_backends() {
        let toml = r#"
            [[service]]
            vip = "10.0.0.100"
            port = 80
            proto = "tcp"
            backends = []
        "#;
        let file: FileConfig = toml::from_str(toml).unwrap();
        assert!(file.resolve().is_err());
    }

    #[test]
    fn parses_overlay_and_tunnels() {
        let toml = r#"
            [overlay]
            local_vtep = "10.10.0.1"
            underlay_iface = "eth0"
            encap = "geneve"

            [[tunnel]]
            vni = 100
            inner_dst = "192.168.50.7"
            remote_vtep = "10.10.0.2"
            via_mac = "02:00:00:00:00:02"
            out_iface = "eth0"
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        let o = cfg.overlay.expect("overlay present");
        assert_eq!(o.local_vtep_ip, [10, 10, 0, 1]);
        assert_eq!(o.encap, encap_kind::GENEVE);
        assert_eq!(o.udp_port, GENEVE_PORT); // defaulted from encap
        assert_eq!(cfg.tunnels.len(), 1);
        let t = &cfg.tunnels[0];
        assert_eq!(t.vni, 100);
        assert_eq!(t.inner_dst.octets, [192, 168, 50, 7]);
        assert_eq!(t.inner_dst.prefix, 32); // bare host -> /32
        assert_eq!(t.remote_vtep_ip, [10, 10, 0, 2]);
        assert_eq!(t.outer_dst_mac, [2, 0, 0, 0, 0, 2]);
        assert_eq!(t.out_iface, "eth0");
    }

    #[test]
    fn interface_vni_decouples_from_policy() {
        // Two ports share firewall policy 7 but live on different overlay
        // segments — the security-group-vs-network distinction the coupling broke.
        let toml = r#"
            [overlay]
            local_vtep = "10.0.0.1"
            underlay_iface = "eth0"

            [[policy]]
            id = 7
            default_action = "drop"

            [[interface]]
            name = "tapA"
            policy = 7
            vni = 5000

            [[interface]]
            name = "tapB"
            policy = 7
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        // tapA: explicit VNI distinct from the policy.
        assert_eq!(cfg.interfaces[0].policy, 7);
        assert_eq!(cfg.interfaces[0].vni, 5000);
        // tapB: VNI defaults to the policy id.
        assert_eq!(cfg.interfaces[1].policy, 7);
        assert_eq!(cfg.interfaces[1].vni, 7);
    }

    /// A policy on the underlay does not put it on a segment: what a segment sends
    /// is a tenant's, and no tunnel packet.
    #[test]
    fn the_interfaces_of_the_tunnels_are_on_no_segment_unless_they_say_so() {
        let vnis = |text: &str| -> Vec<(String, u32)> {
            let file: FileConfig = toml::from_str(text).unwrap();
            let config = file.resolve().unwrap();
            (config.interfaces.iter())
                .map(|port| (port.name.clone(), port.vni))
                .collect()
        };
        let ports = r#"
            [[policy]]
            id = 7
            default_action = "drop"
            [[interface]]
            name = "eth0"
            policy = 7
            [[interface]]
            name = "eth1"
            policy = 7
            [[interface]]
            name = "tap0"
            policy = 7
        "#;
        let overlay = r#"
            [overlay]
            local_vtep = "10.0.0.1"
            underlay_iface = "eth0"
            [[tunnel]]
            vni = 7
            inner_dst = "192.168.100.2"
            remote_vtep = "10.0.0.2"
            via_mac = "02:00:00:00:00:02"
            out_iface = "eth1"
        "#;
        let srv6 = r#"
            [srv6]
            local_src = "fc00:0:1::1"
            underlay_iface = "eth0"
        "#;
        let expect = |eth0, eth1, tap0| {
            vec![
                ("eth0".to_string(), eth0),
                ("eth1".to_string(), eth1),
                ("tap0".to_string(), tap0),
            ]
        };
        assert_eq!(vnis(&format!("{overlay}{ports}")), expect(0, 0, 7));
        assert_eq!(vnis(&format!("{srv6}{ports}")), expect(0, 7, 7));
        assert_eq!(vnis(ports), expect(7, 7, 7), "no tunnels, no underlay");
        let stated = ports.replacen("policy = 7", "policy = 7\nvni = 5000", 1);
        assert_eq!(vnis(&format!("{overlay}{stated}")), expect(5000, 0, 7));
    }

    const UPLINKS: &str = r#"
        [overlay]
        local_vtep = "10.0.0.1"
        underlay_iface = "eth0"
        [[policy]]
        id = 7
        [[interface]]
        name = "eth0"
        policy = 7
        [[interface]]
        name = "eth1"
        policy = 7
        [[interface]]
        name = "tap0"
        policy = 7
    "#;

    fn with_underlays(list: &str, rest: &str) -> Result<RuntimeConfig> {
        toml::from_str::<FileConfig>(&format!("{list}\n{rest}"))?.resolve()
    }

    #[test]
    fn a_listed_underlay_is_on_no_segment_and_the_others_stay_as_they_are() {
        let of = |config: &RuntimeConfig| -> Vec<_> {
            (config.interfaces.iter().map(|port| (port.vni, port.mss))).collect()
        };
        let listed = with_underlays(r#"underlay_ifaces = ["eth0", "eth1"]"#, UPLINKS).unwrap();
        assert_eq!(of(&listed), [(0, 0), (0, 0), (7, 1424)]);
        assert_eq!(
            listed.underlays(),
            ["eth0", "eth1"].map(String::from).into()
        );
        let unlisted = with_underlays("", UPLINKS).unwrap();
        assert_eq!(of(&unlisted), [(0, 0), (7, 1424), (7, 1424)]);
        assert_eq!(unlisted.underlays(), ["eth0"].map(String::from).into());
        let own = UPLINKS.replacen("policy = 7", "policy = 7\nmss = 1200", 1);
        assert_eq!(of(&with_underlays("", &own).unwrap())[0], (0, 1200));
        // It says nothing about whether the interface is there.
        with_underlays(r#"underlay_ifaces = ["eth0", "later0"]"#, UPLINKS).unwrap();
        with_underlays(
            r#"underlay_ifaces = ["eth0"]"#,
            &UPLINKS.replacen("policy = 7", "policy = 7\nvni = 0", 1),
        )
        .unwrap();
    }

    #[test]
    fn a_strict_source_is_refused_on_an_underlay() {
        let strict = |name: &str, more: &str| {
            let name = format!("name = \"{name}\"");
            UPLINKS.replace(&name, &format!("{name}\nstrict_source = true\n{more}"))
        };
        let refused = |list: &str, rest: &str| {
            let error = format!("{:#}", with_underlays(list, rest).unwrap_err());
            assert!(error.contains("strict_source"), "{error}");
        };
        let one = r#"underlay_ifaces = ["eth0"]"#;
        let both = r#"underlay_ifaces = ["eth0", "eth1"]"#;
        refused("", &strict("eth0", ""));
        refused(both, &strict("eth1", ""));
        let exit = "[[mac_route]]\nvni = 7\nmac = \"02:00:00:00:00:07\"\nremote_vtep = \"10.0.0.2\"\nvia_mac = \"02:00:00:00:00:02\"\nout_iface = \"eth1\"\n";
        refused("", &(strict("eth1", "") + exit));
        // An exit that is not on the list is no underlay.
        with_underlays(one, &(strict("eth1", "") + exit)).unwrap();
        for (list, rest) in [
            ("", strict("eth1", "")),
            ("", strict("eth1", "vni = 0")),
            (one, strict("eth1", "vni = 0")),
        ] {
            let config = with_underlays(list, &rest).unwrap();
            let of = |name| config.interfaces.iter().find(|port| port.name == name);
            assert!(of("eth1").unwrap().strict_source);
            assert!(!of("tap0").unwrap().strict_source);
        }
        // Without tunnels there is nothing to unwrap.
        let ports = &UPLINKS[UPLINKS.find("[[policy]]").unwrap()..];
        let plain = ports.replace("\"eth0\"", "\"eth0\"\nstrict_source = true");
        with_underlays("", &plain).unwrap();
    }

    #[test]
    fn a_list_of_underlays_that_contradicts_the_rest_is_refused() {
        let refused = |list: &str, rest: &str, names: &str| {
            let error = format!("{:#}", with_underlays(list, rest).unwrap_err());
            assert!(error.contains(names), "{error}");
        };
        refused("underlay_ifaces = []", UPLINKS, "empty");
        refused(r#"underlay_ifaces = ["eth0", " "]"#, UPLINKS, "empty name");
        refused(r#"underlay_ifaces = ["eth1"]"#, UPLINKS, "\"eth0\"");
        let srv6 = "[srv6]\nlocal_src = \"fc00:0:1::1\"\nunderlay_iface = \"eth0\"";
        refused(r#"underlay_ifaces = ["eth1"]"#, srv6, "\"eth0\"");
        let both = r#"underlay_ifaces = ["eth0", "eth1"]"#;
        for (stated, named) in [
            ("vni = 7", "vni = 7"),
            ("guest = true", "guest = true"),
            ("esi = \"es1\"", "an esi"),
        ] {
            let eth1 = "name = \"eth1\"";
            let rest = UPLINKS.replace(eth1, &format!("{eth1}\n{stated}"));
            refused(both, &rest, "\"eth1\"");
            refused(both, &rest, named);
        }
    }

    #[test]
    fn parses_neighbors_and_mtu() {
        let toml = r#"
            [overlay]
            local_vtep = "10.0.0.1"
            underlay_iface = "eth0"
            underlay_mtu = 9000

            [[neighbor]]
            vni = 5000
            ip = "192.168.100.2"
            mac = "02:00:00:00:00:22"
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        assert_eq!(cfg.overlay.unwrap().underlay_mtu, 9000);
        assert_eq!(cfg.neighbors.len(), 1);
        assert_eq!(cfg.neighbors[0].vni, 5000);
        assert_eq!(cfg.neighbors[0].ip, [192, 168, 100, 2]);
        assert_eq!(cfg.neighbors[0].mac, [2, 0, 0, 0, 0, 0x22]);
    }

    #[test]
    fn overlay_mtu_defaults_to_1500() {
        let toml = r#"
            [overlay]
            local_vtep = "10.0.0.1"
            underlay_iface = "eth0"
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        assert_eq!(cfg.overlay.unwrap().underlay_mtu, 1500);
    }

    #[test]
    fn rejects_neighbor_without_overlay() {
        let toml = r#"
            [[neighbor]]
            vni = 1
            ip = "10.0.0.5"
            mac = "02:00:00:00:00:01"
        "#;
        assert!(
            toml::from_str::<FileConfig>(toml)
                .unwrap()
                .resolve()
                .is_err()
        );
    }

    #[test]
    fn tunnel_inner_dst_accepts_a_subnet() {
        // A whole remote subnet is one LPM entry, not one per host.
        let toml = r#"
            [overlay]
            local_vtep = "10.0.0.1"
            underlay_iface = "eth0"
            [[tunnel]]
            vni = 100
            inner_dst = "192.168.0.0/16"
            remote_vtep = "10.0.0.2"
            via_mac = "02:00:00:00:00:02"
            out_iface = "eth0"
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        assert_eq!(cfg.tunnels[0].inner_dst.octets, [192, 168, 0, 0]);
        assert_eq!(cfg.tunnels[0].inner_dst.prefix, 16);
    }

    #[test]
    fn rejects_interface_vni_over_24_bits_with_overlay() {
        let toml = r#"
            [overlay]
            local_vtep = "10.0.0.1"
            underlay_iface = "eth0"
            [[interface]]
            name = "tap0"
            policy = 0
            vni = 16777216
        "#;
        assert!(
            toml::from_str::<FileConfig>(toml)
                .unwrap()
                .resolve()
                .is_err()
        );
    }

    #[test]
    fn overlay_defaults_vxlan_port_and_keeps_explicit_override() {
        let toml = r#"
            [overlay]
            local_vtep = "10.0.0.1"
            underlay_iface = "eth0"
            udp_port = 9999
        "#;
        let cfg = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap();
        let o = cfg.overlay.unwrap();
        assert_eq!(o.encap, encap_kind::VXLAN); // default encap
        assert_eq!(o.udp_port, 9999); // explicit override wins
    }

    #[test]
    fn rejects_tunnel_without_overlay() {
        let toml = r#"
            [[tunnel]]
            vni = 1
            inner_dst = "10.0.0.5"
            remote_vtep = "10.10.0.2"
            via_mac = "02:00:00:00:00:02"
            out_iface = "eth0"
        "#;
        let err = toml::from_str::<FileConfig>(toml)
            .unwrap()
            .resolve()
            .unwrap_err()
            .to_string();
        assert!(err.contains("overlay"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_vni_over_24_bits() {
        let toml = r#"
            [overlay]
            local_vtep = "10.0.0.1"
            underlay_iface = "eth0"
            [[tunnel]]
            vni = 16777216
            inner_dst = "10.0.0.5"
            remote_vtep = "10.10.0.2"
            via_mac = "02:00:00:00:00:02"
            out_iface = "eth0"
        "#;
        assert!(
            toml::from_str::<FileConfig>(toml)
                .unwrap()
                .resolve()
                .is_err()
        );
    }

    #[test]
    fn rejects_icmp_service() {
        let toml = r#"
            [[service]]
            vip = "10.0.0.100"
            port = 0
            proto = "icmp"
            backends = [{ ip = "10.0.0.7" }]
        "#;
        let file: FileConfig = toml::from_str(toml).unwrap();
        assert!(file.resolve().is_err());
    }

    #[test]
    fn rejects_bad_route_mac() {
        let toml = r#"
            [[route]]
            dest = "10.0.0.0/24"
            out_iface = "eth1"
            via_mac = "not-a-mac"
        "#;
        let file: FileConfig = toml::from_str(toml).unwrap();
        assert!(file.resolve().is_err());
    }

    #[test]
    fn rejects_unknown_field() {
        let toml = r#"defaultaction = "drop""#; // typo: should be deny_unknown_fields
        assert!(toml::from_str::<FileConfig>(toml).is_err());
    }
}

/// The largest MSS a SYN leaving an **overlay** interface may advertise, or `0`
/// when this interface is not one.
///
/// Derived rather than asked for. The clamp already existed and was a number an
/// operator typed per interface, which quietly assumed they knew the
/// encapsulation overhead by heart. Almost nobody does, and the failure is the
/// worst-behaved one in an overlay: small traffic works perfectly, anything
/// large hangs, and nothing anywhere says why. The platform already knows the
/// underlay MTU and how many bytes each encapsulation takes, so it should not
/// ask a second time — the same rule the rest of this codebase follows for
/// anything derivable.
///
/// Subtracting 40 for the inner IPv4 and TCP headers on top of the outer stack:
/// the MSS is what is left for payload, not for the segment.
///
/// **When both encapsulations are configured, the larger overhead wins.** A
/// clamp that is a little too small costs a few bytes per segment; one that is
/// too large restores exactly the blackhole this exists to prevent, and nothing
/// here knows which encapsulation a given flow will take.
fn derived_overlay_mss(vni: u32, overlay_mtu: Option<u16>, srv6_mtu: Option<u16>) -> u16 {
    if vni == 0 {
        return 0;
    }
    // VXLAN/Geneve: outer L2 is already on the wire, so only IP+UDP+shim count.
    const VXLAN_OUTER: u16 = (velstra_common::OVERLAY_OUTER_LEN - 14) as u16;
    const SRV6_OUTER: u16 = 40;
    const INNER_IP_TCP: u16 = 40;

    let candidates = [
        overlay_mtu.map(|mtu| mtu.saturating_sub(VXLAN_OUTER + INNER_IP_TCP)),
        srv6_mtu.map(|mtu| mtu.saturating_sub(SRV6_OUTER + INNER_IP_TCP)),
    ];
    let derived = candidates.into_iter().flatten().min().unwrap_or(0);
    // Below the RFC 1122 floor the clamp would be refusing to carry ordinary
    // traffic rather than making it fit; an underlay that small is a
    // misconfiguration to look at, not one to paper over.
    if derived < 536 { 0 } else { derived }
}

#[cfg(test)]
mod overlay_mss_tests {
    use super::derived_overlay_mss;

    /// An overlay port gets a clamp without anybody typing one.
    ///
    /// This is the whole point: the number was configurable and defaulted to
    /// "no clamp", so an operator who did not know the encapsulation overhead by
    /// heart got an overlay where small traffic worked and large traffic hung.
    #[test]
    fn an_overlay_interface_is_clamped_from_what_the_box_already_knows() {
        // 1500 underlay − 36 outer − 40 inner IP/TCP.
        assert_eq!(derived_overlay_mss(100, Some(1500), None), 1424);
        // SRv6's outer IPv6 costs four bytes more.
        assert_eq!(derived_overlay_mss(100, None, Some(1500)), 1420);
        // Jumbo underlay, jumbo clamp — nothing is capped at an Ethernet MTU.
        assert_eq!(derived_overlay_mss(100, Some(9000), None), 8924);
    }

    #[test]
    fn a_port_that_is_not_on_the_overlay_is_left_alone() {
        assert_eq!(derived_overlay_mss(0, Some(1500), None), 0);
        assert_eq!(derived_overlay_mss(100, None, None), 0);
    }

    /// With both encapsulations configured the larger overhead wins.
    ///
    /// Nothing here knows which one a given flow will take, and the two costs
    /// differ. Guessing the smaller one restores the blackhole for every SRv6
    /// flow; guessing the larger one costs four bytes per segment on the VXLAN
    /// ones. That is not a close call.
    #[test]
    fn the_more_expensive_encapsulation_decides() {
        assert_eq!(derived_overlay_mss(100, Some(1500), Some(1500)), 1420);
    }

    /// An underlay too small to carry ordinary traffic is not clamped into
    /// silence — it is left for somebody to look at.
    #[test]
    fn an_impossible_underlay_is_not_papered_over() {
        assert_eq!(derived_overlay_mss(100, Some(600), None), 0);
    }
}

/// What the data plane has to know about the port `iface` describes.
///
/// A guest is behind it if the configuration says so ([`InterfaceFile::guest`]),
/// as the controller does for every port. One on an overlay segment by its own
/// statement whose policy closes it to unmatched inbound traffic counts as well:
/// that is a guest's port as controllers up to 0.6.0 describe it. A binding alone
/// does not make one. A router binds the device behind a zone's interface too,
/// and there a connection one interface admitted is meant to leave by the other.
fn guest_flags(iface: &InterfaceFile, policy: &PolicyConfig, overlay: bool) -> u8 {
    let closed_on_segment = overlay
        && iface.vni.is_some_and(|vni| vni != 0)
        && policy.global.has_flag(ConfigFlags::EGRESS_DEFAULT_DROP);
    if !iface.guest && !closed_on_segment {
        return 0;
    }
    let mut flags = velstra_common::PORT_GUEST;
    if policy.can_refuse() {
        flags |= velstra_common::PORT_POLICED;
    }
    if !policy.blocklist.is_empty() || !policy.blocklist6.is_empty() {
        flags |= velstra_common::PORT_BLOCKLIST;
    }
    if iface.router {
        flags |= velstra_common::PORT_ROUTER;
    }
    if iface.strict_link_local {
        flags |= velstra_common::PORT_STRICT_LINK_LOCAL;
    }
    flags
}

/// The link-local address a host derives from its hardware address (RFC 4291
/// appendix A, modified EUI-64).
pub fn link_local_of(mac: [u8; 6]) -> std::net::Ipv6Addr {
    let [a, b, c, d, e, f] = mac;
    std::net::Ipv6Addr::from([
        0xfe,
        0x80,
        0,
        0,
        0,
        0,
        0,
        0,
        a ^ 2,
        b,
        c,
        0xff,
        0xfe,
        d,
        e,
        f,
    ])
}

/// Turn an interface's `bind_mac` / `bind_addresses` into what the data plane
/// programs, or `None` when this port is not bound at all.
///
/// Refuses rather than skips: a MAC that does not parse is an operator who
/// believes a port is locked down and is wrong about it, and that is the one
/// mistake this feature must not make quietly.
fn resolve_binding(iface: &InterfaceFile) -> anyhow::Result<Option<PortIdentity>> {
    if iface.bind_mac.is_none() && iface.bind_addresses.is_empty() {
        return Ok(None);
    }
    let mac = match &iface.bind_mac {
        None => None,
        Some(text) => {
            let bytes: Vec<u8> = text
                .split(':')
                .map(|part| u8::from_str_radix(part, 16))
                .collect::<std::result::Result<_, _>>()
                .map_err(|_| {
                    anyhow::anyhow!("interface {:?}: {text:?} is not a MAC address", iface.name)
                })?;
            let mac: [u8; 6] = bytes.try_into().map_err(|_| {
                anyhow::anyhow!(
                    "interface {:?}: {text:?} is not a MAC address (six octets, colon-separated)",
                    iface.name
                )
            })?;
            Some(mac)
        }
    };
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for text in &iface.bind_addresses {
        match text.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(a)) => v4.push(a),
            Ok(std::net::IpAddr::V6(a)) => v6.push(a),
            Err(_) => anyhow::bail!("interface {:?}: {text:?} is not an IP address", iface.name),
        }
    }
    // A port held to its IPv6 addresses still needs a link-local one for
    // neighbour discovery: the one its MAC gives, unless it is listed already.
    if let (Some(mac), false) = (mac, v6.is_empty()) {
        let derived = link_local_of(mac);
        if !v6.contains(&derived) {
            v6.push(derived);
        }
    }
    Ok(Some(PortIdentity { mac, v4, v6 }))
}

#[cfg(test)]
mod port_binding_tests {
    use super::*;

    fn iface(mac: Option<&str>, addrs: &[&str]) -> InterfaceFile {
        InterfaceFile {
            name: "tap0".into(),
            bind_mac: mac.map(str::to_string),
            bind_addresses: addrs.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn a_port_with_nothing_bound_is_left_alone() {
        assert_eq!(resolve_binding(&iface(None, &[])).unwrap(), None);
    }

    /// Each family is enforced only when it was given an address.
    ///
    /// The mistake this prevents: binding a guest's IPv4 and thereby dropping
    /// every IPv6 packet it sends, turning a security feature into an outage
    /// that looks like a network fault.
    #[test]
    fn binding_one_family_does_not_silently_forbid_the_other() {
        let only_v4 = resolve_binding(&iface(None, &["10.0.0.5"]))
            .unwrap()
            .unwrap();
        assert_eq!(
            only_v4.flags() & velstra_common::PORT_ENFORCE_V4,
            velstra_common::PORT_ENFORCE_V4
        );
        assert_eq!(only_v4.flags() & velstra_common::PORT_ENFORCE_V6, 0);

        let both = resolve_binding(&iface(Some("52:54:00:12:34:56"), &["10.0.0.5", "fd00::5"]))
            .unwrap()
            .unwrap();
        assert_eq!(both.mac, Some([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]));
        assert_eq!(both.v4.len(), 1);
        // The listed one, and what neighbour discovery needs.
        assert_eq!(
            both.v6,
            ["fd00::5", "fe80::5054:ff:fe12:3456"]
                .map(|a| a.parse::<std::net::Ipv6Addr>().unwrap())
        );
    }

    #[test]
    fn the_derived_link_local_address_is_added_once_and_only_with_ipv6() {
        let mac = Some("52:54:00:12:34:56");
        let v6 = |addrs| resolve_binding(&iface(mac, addrs)).unwrap().unwrap().v6;
        assert_eq!(v6(&["fe80::5054:ff:fe12:3456"]).len(), 1);
        assert!(v6(&["10.0.0.5"]).is_empty());
    }

    /// Which interfaces count as a guest's, and what the data plane is told
    /// about their policy. A router's zone is not one, whatever its policy says.
    #[test]
    fn a_guests_port_is_declared_or_closed_on_a_segment() {
        use velstra_common::{
            PORT_BLOCKLIST, PORT_GUEST, PORT_POLICED, PORT_ROUTER, PORT_STRICT_LINK_LOCAL,
        };
        let flags = |overlay: &str, policy: &str, port: &str| {
            toml::from_str::<FileConfig>(&format!(
                "{overlay}\n[[policy]]\nid = 5\n{policy}\n[[interface]]\nname = \"t\"\npolicy = 5\n{port}"
            ))
            .unwrap()
            .resolve()
            .unwrap()
            .interfaces[0]
                .guest
        };
        let overlay = "[overlay]\nlocal_vtep = \"10.0.0.1\"\nunderlay_iface = \"u\"";
        let bound = "bind_mac = \"52:54:00:12:34:56\"";
        let guest = "guest = true";
        let closed = "egress_default_drop = true\nstateful = true";
        assert_eq!(flags("", closed, ""), 0);
        assert_eq!(
            flags(overlay, closed, ""),
            0,
            "the VNI is only the policy id"
        );
        assert_eq!(flags(overlay, "default_action = \"drop\"", "vni = 7"), 0);
        assert_eq!(flags(overlay, closed, "vni = 7"), PORT_GUEST | PORT_POLICED);
        // A zone of a router, whose device is bound: not a guest.
        assert_eq!(flags("", "default_action = \"drop\"", bound), 0);
        assert_eq!(
            flags(
                overlay,
                "default_action = \"drop\"",
                &format!("{bound}\nvni = 7")
            ),
            0
        );
        assert_eq!(flags("", "", guest), PORT_GUEST);
        assert_eq!(
            flags("", "", "guest = true\nrouter = true"),
            PORT_GUEST | PORT_ROUTER
        );
        assert_eq!(
            flags("", "", "guest = true\nstrict_link_local = true"),
            PORT_GUEST | PORT_STRICT_LINK_LOCAL
        );
        assert_eq!(flags("", "", "router = true\nstrict_link_local = true"), 0);
        assert_eq!(
            flags("", "drop_icmp = true", guest),
            PORT_GUEST | PORT_POLICED
        );
        assert_eq!(
            flags("", "blocklist = [\"10.0.0.0/8\"]", guest),
            PORT_GUEST | PORT_POLICED | PORT_BLOCKLIST
        );
        let rule = |action| {
            format!("[[policy.port_rule]]\nproto = \"tcp\"\nport = 22\naction = \"{action}\"")
        };
        assert_eq!(flags("", &rule("pass"), guest), PORT_GUEST);
        assert_eq!(flags("", &rule("drop"), guest), PORT_GUEST | PORT_POLICED);
    }

    #[test]
    fn a_policy_says_whether_it_can_refuse_what_leaves() {
        let refuses = |policy: &str| {
            toml::from_str::<FileConfig>(&format!("[[policy]]\nid = 5\n{policy}"))
                .unwrap()
                .resolve()
                .unwrap()
                .policies
                .iter()
                .find(|p| p.id == 5)
                .unwrap()
                .refuses_leaving()
        };
        let rule = |action: &str, direction: &str| {
            format!(
                "[[policy.port_rule]]\nproto = \"tcp\"\nport = 22\naction = \"{action}\"\n{direction}"
            )
        };
        assert!(!refuses(""));
        // The default action and an `in` rule are about what comes in from there.
        assert!(!refuses("default_action = \"drop\"\nstateful = true"));
        assert!(!refuses(&rule("drop", "direction = \"in\"")));
        assert!(!refuses(&rule("pass", "")));
        assert!(refuses(&rule("drop", "")));
        assert!(refuses(&rule("drop", "direction = \"out\"")));
        assert!(refuses("egress_default_drop = true"));
        assert!(refuses("egress_drop_icmp = true"));
        assert!(refuses("blocklist = [\"192.0.2.0/24\"]"));
        assert!(refuses(
            "blocklist = [\"2001:db8::/32\"]\nblocklist_ingress_only = true"
        ));
    }

    /// A port may carry several addresses, because in practice it does.
    #[test]
    fn a_port_may_be_bound_to_more_than_one_address() {
        let many = resolve_binding(&iface(None, &["10.0.0.5", "10.0.0.6", "192.0.2.9"]))
            .unwrap()
            .unwrap();
        assert_eq!(many.v4.len(), 3);
    }

    /// Refused, not ignored: an operator who mistypes a MAC believes the port is
    /// locked down. Silently leaving it open is the worst of the three options.
    #[test]
    fn a_binding_that_does_not_parse_is_refused() {
        assert!(resolve_binding(&iface(Some("not-a-mac"), &[])).is_err());
        assert!(resolve_binding(&iface(Some("52:54:00:12:34"), &[])).is_err());
        assert!(resolve_binding(&iface(None, &["10.0.0.256"])).is_err());
    }
}

/// The per-rule token bucket (C15 rate limits): the two claims the schema makes
/// about `limit`/`burst` that decide whether a bucket is sized as the operator
/// wrote it, and whether a limit that can never fire is refused.
#[cfg(test)]
mod rule_limit_tests {
    use super::*;

    fn policy_with(rule_body: &str) -> Result<RuntimeConfig> {
        let toml = format!(
            "default_action = \"drop\"\n\
             [[policy]]\nid = 1\nname = \"wan\"\ndefault_action = \"drop\"\n\
             [[policy.port_rule]]\nproto = \"tcp\"\nport = 443\n{rule_body}"
        );
        toml::from_str::<FileConfig>(&toml)
            .expect("parses")
            .resolve()
    }

    fn only_rule(cfg: &RuntimeConfig) -> &ResolvedRule {
        let policy = cfg
            .policies
            .iter()
            .find(|p| p.id == 1)
            .expect("policy 1 resolved");
        policy.port_rules.first().expect("one rule")
    }

    fn counted_rules(count: usize, split_policies: bool, limited: bool) -> FileConfig {
        let mut text = String::from("default_action = \"drop\"\n");
        for index in 0..count {
            if split_policies && index == count / 2 {
                text.push_str("[[policy]]\nid = 1\nname = \"second\"\ndefault_action = \"drop\"\n");
            }
            let prefix = if split_policies && index >= count / 2 {
                "policy."
            } else {
                ""
            };
            text.push_str(&format!(
                "[[{prefix}port_rule]]\nproto = \"tcp\"\nport = {}\naction = \"pass\"\n",
                10000 + index
            ));
            if limited {
                text.push_str("limit = 100\n");
            }
        }
        toml::from_str(&text).unwrap()
    }

    #[test]
    fn rule_limit_capacity_accepts_the_exact_boundary() {
        assert!(counted_rules(127, false, true).resolve().is_ok());
        assert!(counted_rules(127, true, true).resolve().is_ok());
        assert!(counted_rules(256, true, false).resolve().is_ok());
    }

    #[test]
    fn rule_limit_capacity_refuses_overflow_across_all_policies() {
        for split in [false, true] {
            let error = counted_rules(128, split, true).resolve().unwrap_err();
            assert!(
                error.to_string().contains("128 rate-limited rules"),
                "{error:#}"
            );
            assert!(error.to_string().contains("127"), "{error:#}");
        }
    }

    #[test]
    fn resolved_policy_capacity_is_checked_before_live_programming() {
        let mut config = counted_rules(127, false, true).resolve().unwrap();
        let extra = config.policies[0].port_rules[0].clone();
        config.policies[0].port_rules.push(extra);
        assert!(config.validate_firewall_capacity().is_err());
    }

    #[test]
    fn rule_limit_capacity_is_enforced_on_controller_wire_configs() {
        let file = counted_rules(128, true, true);
        let wire = crate::file_config_to_proto(&file, 1);
        let error = crate::runtime_from_proto(&wire).unwrap_err();
        assert!(
            error.to_string().contains("128 rate-limited rules"),
            "{error:#}"
        );
    }

    /// If this fails, a plain `limit = 100` compiles to a bucket of one packet:
    /// the rule admits a single packet and then meters every following one, so a
    /// service the operator meant to cap at 100 new flows a second is throttled
    /// to a crawl and looks like packet loss.
    #[test]
    fn a_limit_with_no_burst_banks_one_seconds_worth_rather_than_one_packet() {
        let cfg = policy_with("action = \"pass\"\nlimit = 100\n").expect("resolves");
        assert_eq!(only_rule(&cfg).limit, Some((100, 100)));

        // An explicit burst is honoured verbatim…
        let cfg = policy_with("action = \"pass\"\nlimit = 100\nburst = 500\n").expect("resolves");
        assert_eq!(only_rule(&cfg).limit, Some((100, 500)));

        // …and an explicit `0` burst is the unset case, not a bucket that holds
        // nothing (which would meter the very first packet).
        let cfg = policy_with("action = \"pass\"\nlimit = 100\nburst = 0\n").expect("resolves");
        assert_eq!(only_rule(&cfg).limit, Some((100, 100)));
    }

    /// If this fails, `limit` on a `drop` rule is accepted. The data plane only
    /// meters traffic a rule admits, so the limit does nothing at all — and an
    /// operator who wrote "drop, but at most 10/s" reads their config as
    /// rate-limiting something it is in fact dropping outright, or vice versa.
    #[test]
    fn a_rate_limit_on_a_rule_that_admits_nothing_is_refused_not_ignored() {
        for action in ["drop", "reject"] {
            let err = policy_with(&format!("action = \"{action}\"\nlimit = 100\n"))
                .expect_err("a limit on a non-pass action was accepted");
            assert!(
                err.to_string().contains("rate limit"),
                "the refusal does not say what is wrong: {err}"
            );
        }
        // `limit = 0` is "no limit", so it is not a limit on a drop rule at all.
        assert!(policy_with("action = \"drop\"\nlimit = 0\n").is_ok());
    }

    #[test]
    fn ipv6_egress_rules_reach_the_same_scope_flags_as_ingress() {
        let cfg =
            policy_with("action = \"pass\"\nfamily = \"ipv6\"\ndirection = \"out\"\n").unwrap();
        let rule = only_rule(&cfg);
        assert_eq!(rule.scope, PORT_RULE_V6_ONLY | PORT_RULE_OUT_ONLY);
    }
}

#[cfg(test)]
mod ha_config_tests {
    use super::HaConfig;

    /// A runtime file written before the witness budget was configurable keeps
    /// the role freshness it always had.
    #[test]
    fn role_freshness_defaults_for_existing_runtime_files() {
        let ha: HaConfig =
            toml::from_str("enabled = true\ncluster = \"c\"\nnode = 1\ninterfaces = [\"eth1\"]\n")
                .unwrap();
        assert_eq!(ha.role_fresh_ms, 100);
        let ha: HaConfig = toml::from_str(
            "enabled = true\ncluster = \"c\"\nnode = 1\ninterfaces = [\"eth1\"]\nrole_fresh_ms = 330\n",
        )
        .unwrap();
        assert_eq!(ha.role_fresh_ms, 330);
    }
}

#[cfg(test)]
mod activation_tests {
    use super::*;

    /// An appliance holds a zoned link down until the agent has attached its
    /// hooks, and says so per interface. The flag has to survive resolution, or
    /// the agent attaches and leaves the link down for good.
    #[test]
    fn a_held_link_is_resolved_as_one_to_bring_up() {
        let cfg = toml::from_str::<FileConfig>(
            r#"
            [[interface]]
            name = "lan0"
            policy = 0
            activate = true
            [[interface]]
            name = "tap0"
            policy = 0
            "#,
        )
        .unwrap()
        .resolve()
        .unwrap();
        assert!(cfg.interfaces[0].activate);
        assert!(!cfg.interfaces[1].activate, "only a held link is activated");
    }

    /// DP-06/DP-27: the state tables are sized and persisted from `[state]`;
    /// absent, the agent derives the size and nothing is pinned.
    #[test]
    fn state_section_is_optional_bounded_and_strict() {
        let resolve = |toml: &str| toml::from_str::<super::FileConfig>(toml)?.resolve();
        let absent = resolve("").unwrap();
        assert_eq!(absent.state, super::StateTables::default());

        let sized = resolve("[state]\nconnections = 262144\npersist = true\n").unwrap();
        assert_eq!(sized.state.connections, Some(262_144));
        assert!(sized.state.persist);

        for bad in [0, 1023, 4_194_305, u32::MAX] {
            let error = resolve(&format!("[state]\nconnections = {bad}\n")).unwrap_err();
            assert!(
                format!("{error:#}").contains("state.connections"),
                "{error:#}"
            );
        }
        assert!(toml::from_str::<super::FileConfig>("[state]\nflows = 1\n").is_err());
    }
}
