//! # velstra-orchestrator
//!
//! The control plane's **brain**: a high-level model of the virtual fabric —
//! *networks*, *hosts*, and *ports* — from which it **derives** each host's
//! concrete Velstra config.
//!
//! This is the leap from "a powerful data plane you configure by hand" to "a
//! platform you declare intent to". Instead of writing per-host TOML (which tap
//! is on which VNI, which remote IPs need a tunnel + ARP entry, …), an operator
//! says *"create a port for VM-B on network blue, on host-2"* and the
//! orchestrator:
//!
//! * allocates the port an IP (IPAM) and a MAC,
//! * records it against its network and host,
//! * and recomputes every host's config — the host running the port gets a tap
//!   binding; every *other* host with a port on that network gets a tunnel
//!   ([`OVERLAY_FDB`]) and an ARP entry ([`ARP_TABLE`]) pointing at it.
//!
//! Crucially this layer emits the **exact same** [`FileConfig`] the agent
//! already consumes (via `file_config_to_proto`), so neither the data plane nor
//! the agent changes — the Andromeda model, where a central brain holds the
//! topology and pushes each host only what it needs. The whole module is pure,
//! synchronous, and unit-tested; the controller wraps it with gRPC + storage.
//!
//! [`OVERLAY_FDB`]: velstra_common::TunnelKey
//! [`ARP_TABLE`]: velstra_common::ArpKey

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use anyhow::{Result, bail};
use velstra_common::{Cidr4, Cidr6, PolicyId, mask_v4, mask_v6};
use velstra_config::{
    ActionName, BackendCfg, EncapName, FileConfig, InterfaceFile, Nd6Cfg, NeighborCfg, OverlayCfg,
    PolicyFile, PortRule, ProtoName, ServiceCfg, SourceValidationName, Srv6Cfg, Srv6FloodCfg,
    Srv6LocalSidCfg, Srv6RouteCfg, TunnelCfg,
};

/// The service-SID discriminators this fabric uses, mirroring wren's
/// `wren-bgp/src/srv6.rs::sid_disc` so a SID derived on either side of the
/// control plane means the same thing.
pub mod srv6_disc {
    /// `End.DT2U` — the unicast bridge SID for a segment.
    pub const UNICAST: u8 = 0;
    /// `End.DT2M` — the BUM flood SID for a segment. A distinct value is what
    /// keeps one VNI's two behaviours on two different SIDs, as RFC 9252
    /// requires.
    pub const MULTICAST: u8 = 1;
}

/// A physical host that terminates tunnels (a VTEP).
#[derive(Debug, Clone)]
pub struct Host {
    /// Node id — matches the agent's `--node-id` and its served-config key.
    pub id: String,
    /// Underlay VTEP IPv4 (the outer source address for tunnels to this host).
    pub vtep_ip: Ipv4Addr,
    /// Underlay egress interface name on this host.
    pub underlay_iface: String,
    /// Underlay MAC — used as the next-hop `via_mac` when *other* hosts tunnel
    /// to this one (assumes a flat L2 underlay; a routed underlay would resolve
    /// the gateway MAC instead).
    pub underlay_mac: [u8; 6],
    /// Encapsulation this host uses.
    pub encap: EncapName,
    /// Override UDP port, or `None` for the encap default.
    pub udp_port: Option<u16>,
    /// Underlay MTU, or `None` for the default (1500).
    pub underlay_mtu: Option<u16>,
    /// B9: this host's SRv6 locator (prefix, prefix length in bits), required
    /// when [`Self::encap`] is [`EncapName::Srv6`] and refused otherwise.
    ///
    /// Everything SRv6 needs is **derived** from it — this host's outer IPv6
    /// source ([`Self::srv6_src`]), and the `End.DT2U`/`End.DT2M` service SID of
    /// every `(host, vni)` pair ([`srv6_service_sid`]). Nothing is allocated and
    /// nothing is stored per SID, so two controllers, or one controller after a
    /// failover, compute identical SIDs from identical topology. That is the same
    /// reasoning that made a router's `l3_vni` and gateway MAC functions of its
    /// name rather than entries in an allocator: state a failover loses is a
    /// running tenant whose numbers change under it.
    pub srv6_locator: Option<(Ipv6Addr, u8)>,
}

/// The number of bits of a locator that must be byte-aligned and leave room for
/// the 4-byte function (1 discriminator + 3 VNI bytes) a service SID appends.
/// [`velstra_common::build_service_sid`] enforces both; this is the ceiling.
pub const SRV6_MAX_LOCATOR_BITS: u8 = 96;

/// Derive the `End.DT2U`/`End.DT2M` service SID a host instantiates for one VNI.
///
/// Pure and total given `(locator, len, discriminator, vni)`, and identical to
/// what wren computes for its own EVPN origination — the two share the layout
/// (`locator ++ disc(1) ++ vni(3)`) precisely so a SID means the same thing on
/// the control plane that advertises it and the data plane that terminates it.
pub fn srv6_service_sid(
    locator: Ipv6Addr,
    locator_len: u8,
    discriminator: u8,
    vni: u32,
) -> Option<Ipv6Addr> {
    velstra_common::build_service_sid(&locator.octets(), locator_len, discriminator, vni)
        .map(Ipv6Addr::from)
}

impl Host {
    /// This host's SRv6 outer IPv6 **source** — the locator with everything below
    /// the prefix zeroed.
    ///
    /// It is deliberately *not* one of the instantiated service SIDs: those carry
    /// a non-zero discriminator/VNI function, so the source can never collide with
    /// a SID and be mistaken for one on decap. Peers authenticate each other by
    /// this value (`SRV6_PEERS`), and because it is derived, a host added to the
    /// fabric is trusted by every other host with no key exchange or extra field.
    pub fn srv6_src(&self) -> Option<Ipv6Addr> {
        let (loc, len) = self.srv6_locator?;
        // Discriminator 0 with VNI 0 is exactly "the locator, zero-filled": the
        // function bytes are all zero, and no real SID has VNI 0 (a VNI is
        // non-zero by validation).
        srv6_service_sid(loc, len, 0, 0)
    }
}

/// Map-ownership convention between the two writers of `OVERLAY_FDB` /
/// `ARP_TABLE` (M5), fixed **before** an EVPN/FPM path exists so the ranges can
/// never be retrofitted after callers depend on them:
///
/// * **Orchestrator ("controller-FDB")** — statically derived tunnel/neighbour
///   entries — owns VNIs `1 .. EVPN_RESERVED_VNI_BASE`.
/// * **Reserved** — VNIs `>= EVPN_RESERVED_VNI_BASE` (the top 64K of the 24-bit
///   space) are reserved for a future EVPN/FPM control-plane that learns FDB/ARP
///   entries dynamically. Reserving them now guarantees a learned entry can
///   never collide with a controller-derived one on the same map key.
///
/// The orchestrator therefore refuses to define a network in the reserved range
/// (see [`Topology::add_network`]).
pub const EVPN_RESERVED_VNI_BASE: u32 = 0xFF_0000;

/// A virtual network (a tenant L2 segment), identified by its VNI.
#[derive(Debug, Clone)]
pub struct Network {
    /// VXLAN Network Identifier (also the firewall policy id the orchestrator
    /// assigns to the network's ports). Must be non-zero and ≤ 24 bits.
    pub vni: u32,
    /// Human-readable name (becomes the policy name).
    pub name: String,
    /// Tenant subnet that IPAM allocates port addresses from.
    pub subnet: Cidr4,
    /// Default firewall action for the network's policy, in both directions
    /// unless `inbound_default` states the second one.
    pub default_action: ActionName,
    /// What a guest of the network gets that no rule matches; `None` follows
    /// `default_action`.
    pub inbound_default: Option<InboundDefault>,
    /// Whether the network's policy drops ICMP, in both directions.
    pub drop_icmp: bool,
    /// Hold the network's guests to the IPv6 link-local address their MAC gives.
    pub strict_link_local: bool,
}

/// Whether a default action refuses what no rule matches.
///
/// The agent applies `default_action` to what an interface receives. On a
/// tenant tap that is what the guest *sends*; what the guest receives leaves the
/// tap and has its own default, `egress_default_drop`. A policy that belongs to
/// guests must therefore state both, or "drop by default" leaves every port
/// open to its neighbours and to other hosts.
fn refuses(default_action: ActionName) -> bool {
    matches!(default_action, ActionName::Drop | ActionName::Reject)
}

/// What happens to traffic into a guest that no rule matches, where a security
/// group or a network states it apart from its `default_action`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InboundDefault {
    /// Let it in, also under a `default_action` that refuses.
    Allow,
    /// Refuse it, also under a `default_action` that passes.
    Drop,
}

impl InboundDefault {
    /// Whether unmatched traffic into the guest is refused.
    fn closes(stated: Option<Self>, default_action: ActionName) -> bool {
        match stated {
            Some(stated) => stated == Self::Drop,
            None => refuses(default_action),
        }
    }
}

impl Network {
    /// Whether the network's own policy refuses unmatched traffic into a guest.
    pub fn closes_inbound(&self) -> bool {
        InboundDefault::closes(self.inbound_default, self.default_action)
    }
}

/// A dual-stack CIDR: a subnet is either IPv4 or IPv6. Wraps the shared
/// [`Cidr4`]/[`Cidr6`] so one [`Subnet`] type carries either family — a network
/// can therefore hold both a v4 and a v6 subnet (dual stack).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubnetCidr {
    /// An IPv4 subnet.
    V4(Cidr4),
    /// An IPv6 subnet.
    V6(Cidr6),
}

impl SubnetCidr {
    /// Whether this is an IPv6 subnet.
    #[inline]
    pub fn is_v6(&self) -> bool {
        matches!(self, SubnetCidr::V6(_))
    }

    /// The prefix length in bits.
    #[inline]
    pub fn prefix(&self) -> u8 {
        match self {
            SubnetCidr::V4(c) => c.prefix,
            SubnetCidr::V6(c) => c.prefix,
        }
    }

    /// Whether `addr` falls within this CIDR. A family mismatch (a v6 address
    /// against a v4 subnet, or vice versa) is never contained.
    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self, addr) {
            (SubnetCidr::V4(c), IpAddr::V4(a)) => mask_v4(a.octets(), c.prefix) == c.octets,
            (SubnetCidr::V6(c), IpAddr::V6(a)) => mask_v6(a.octets(), c.prefix) == c.octets,
            _ => false,
        }
    }

    /// The network address as a numeric value (a v4 address in the low 32 bits).
    fn base(&self) -> u128 {
        match self {
            SubnetCidr::V4(c) => u32::from_be_bytes(c.octets) as u128,
            SubnetCidr::V6(c) => u128::from_be_bytes(c.octets),
        }
    }

    /// The number of addresses the block spans (saturating at the whole space
    /// for a `/0`).
    fn span(&self) -> u128 {
        let total = if self.is_v6() { 128 } else { 32 };
        let host = total - self.prefix() as u32;
        if host >= 128 {
            u128::MAX
        } else {
            1u128 << host
        }
    }

    /// The default `[lo, hi]` numeric allocation range when a subnet declares no
    /// explicit pool. IPv4 skips the network and broadcast addresses; IPv6 skips
    /// only the subnet-router anycast (the base). A range that yields no usable
    /// host addresses returns `lo > hi` (an empty pool), so allocation reports
    /// exhaustion rather than handing out a reserved address.
    fn default_pool(&self) -> (u128, u128) {
        let base = self.base();
        let span = self.span();
        if self.is_v6() {
            (
                base.saturating_add(1),
                base.saturating_add(span.saturating_sub(1)),
            )
        } else if span < 3 {
            (1, 0) // /31 and /32 have no usable host range: empty pool
        } else {
            (base + 1, base + span - 2)
        }
    }
}

/// An inclusive `[start, end]` address range within a [`Subnet`]'s CIDR — the
/// pool IPAM hands addresses out of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocRange {
    /// First allocatable address (inclusive).
    pub start: IpAddr,
    /// Last allocatable address (inclusive).
    pub end: IpAddr,
}

/// A first-class subnet under a [`Network`] (roadmap D2). A network is addressed
/// by its VNI; a subnet is a concrete address space *within* it, so a network can
/// hold several — e.g. a v4 and a v6 subnet for a dual-stack tenant, or multiple
/// ranges. Subnets are held on the [`Topology`] (keyed by [`id`](Self::id) and
/// tagged with their [`vni`](Self::vni)), mirroring how B5 security groups live
/// on the topology rather than being embedded in another object — see
/// [`Topology::add_subnet`] / [`Topology::network_subnets`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subnet {
    /// Stable, fabric-unique subnet id.
    pub id: String,
    /// The network (VNI) this subnet belongs to.
    pub vni: u32,
    /// The subnet's CIDR (v4 or v6).
    pub cidr: SubnetCidr,
    /// Optional gateway address — must lie within [`cidr`](Self::cidr); reserved
    /// from allocation (IPAM never hands it to a port).
    pub gateway: Option<IpAddr>,
    /// Optional explicit allocation pool; `None` derives one from the CIDR (first
    /// usable .. last usable, skipping network/broadcast for v4).
    pub pool: Option<AllocRange>,
    /// Whether DHCP is enabled on this subnet. A pure model flag today — the
    /// datapath that would serve leases is deferred to the maintainer's eBPF work.
    pub enable_dhcp: bool,
}

/// An IPAM-allocated address bound to a [`Port`] from a [`Subnet`]. A port may
/// hold several (typically one v4 and one v6 — a dual-stack NIC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortAddr {
    /// The subnet the address came from.
    pub subnet_id: String,
    /// The allocated address.
    pub addr: IpAddr,
}

/// Who holds an IPAM allocation. The single source of truth for a subnet's used
/// addresses (see [`Topology::allocate`]); persisted in the snapshot so a live
/// address is never re-handed-out after a Raft failover or restart.
#[derive(Debug, Clone, PartialEq, Eq)]
enum IpAllocOwner {
    /// Bound to a port's NIC (the port id).
    Port(String),
    /// A standalone reservation made via [`Topology::allocate`].
    Reserved,
    /// The subnet's gateway, auto-reserved when the subnet is added.
    Gateway,
    /// Held by a floating IP (B6) — the floating IP's id. Keeps a floating
    /// address out of the port-allocation pool while it exists.
    Floating(String),
}

/// A workload's virtual NIC, attached to a [`Network`] and bound to a [`Host`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    /// Stable port id.
    pub id: String,
    /// The network (VNI) this port lives on.
    pub vni: u32,
    /// Firewall policy (security group) applied to this port, **decoupled** from
    /// its VNI (M4): `None` means "use the VNI as the policy id" — the
    /// single-tenant default where one number names both the segment and the
    /// ruleset. A distinct `Some(id)` lets several ports share one overlay
    /// segment while enforcing different rules (per-port security groups), or one
    /// ruleset span several segments. The eBPF map layer already keeps
    /// `IFACE_POLICY` and `IFACE_VNI` separate; this is the model catching up.
    pub policy: Option<u32>,
    /// The host id this port currently runs on.
    pub host: String,
    /// Allocated inner IPv4 address.
    pub ip: Ipv4Addr,
    /// Allocated MAC address.
    pub mac: [u8; 6],
    /// The tap/veth interface name on the host that carries this port.
    pub tap: String,
    /// What this port may send, in megabits per second (roadmap B13). `None` for
    /// no ceiling — which is what a port nobody has given one has, and what the
    /// data plane reads an absent map entry as.
    pub rate_limit_mbit: Option<u32>,
    /// The EVPN Ethernet Segment this port attaches to (multihoming, RFC 7432
    /// §8): a host or appliance bonded to several fabric hosts, each of which
    /// carries one port with the same ESI. `None` for a single-homed port.
    pub esi: Option<[u8; 10]>,
    /// The guest routes or hands out addresses for its network, so its router
    /// advertisements, redirects and DHCP answers reach its neighbours.
    pub router: bool,
}

impl Port {
    /// The effective firewall policy id: the explicit security-group policy if
    /// set, else the VNI (the single-tenant default).
    #[inline]
    pub fn effective_policy(&self) -> u32 {
        self.policy.unwrap_or(self.vni)
    }
}

/// Base of the policy-id band reserved for named [`SecurityGroup`]s (roadmap
/// B5): `2^24`. It sits entirely **above** the 24-bit VNI space, and therefore
/// above every network-derived policy id (which equals a ≤ 24-bit VNI) *and*
/// above the [`EVPN_RESERVED_VNI_BASE`] VNI reservation. A security group's
/// `policy_id` is derived by hashing its name into `[BASE, u32::MAX]`, so it can
/// never collide with a VNI-derived policy id, is independent of creation order,
/// and stays fixed across rule edits — the property that keeps a group's
/// conntrack and firewall-map keys stable when only its rules change.
pub const SECURITY_GROUP_POLICY_BASE: PolicyId = 1 << 24;

/// Deterministically derive a security group's fabric `policy_id` from its name.
///
/// A 32-bit FNV-1a hash (small, stable, dependency-free) folded into the
/// [`SECURITY_GROUP_POLICY_BASE`] band. Purely a function of the name: the same
/// name always maps to the same id, on any host and across restarts, so two
/// controllers derive identical map keys and editing a group's rules never moves
/// its id.
pub fn security_group_policy_id(name: &str) -> PolicyId {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in name.bytes() {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    let span = u32::MAX - SECURITY_GROUP_POLICY_BASE + 1;
    SECURITY_GROUP_POLICY_BASE + (hash % span)
}

/// A named, reusable firewall rule set (roadmap B5) — a *security group*.
///
/// It carries exactly the same firewall shape as a `[[policy]]` block (a default
/// action, the ICMP/stateful toggles, a source blocklist, and per-`(proto,
/// port)` rules), but is addressed by **name** and assigned a deterministic
/// fabric [`policy_id`](Self::policy_id). A [`Port`] binds to one via
/// [`Topology::set_port_security_group`]; [`Topology::derive`] then emits the
/// group as a `[[policy]]` block on every host that has a bound local port, so
/// the data plane enforces its rules under the group's stable `policy_id`.
///
/// The rules reuse the existing [`velstra_config::PortRule`] schema — there is
/// no second rule model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityGroup {
    /// Unique group name; also the sole input to its `policy_id`.
    pub name: String,
    /// Verdict for traffic matching no rule. `drop` and `reject` refuse it in
    /// both directions unless `inbound_default` states the second one.
    pub default_action: ActionName,
    /// What the guest gets that no rule matches; `None` follows
    /// `default_action`.
    pub inbound_default: Option<InboundDefault>,
    /// The older way to state `inbound_default` `drop`. `false` states nothing:
    /// clients that could not set it sent it all the same.
    pub egress_default_drop: bool,
    /// Drop all ICMP under this group, in both directions.
    pub drop_icmp: bool,
    /// Track connections and allow established flows (stateful firewall).
    pub stateful: bool,
    /// Source-IP CIDR blocks to drop unconditionally.
    pub blocklist: Vec<String>,
    /// Per-`(proto, port)` rules (reuses [`velstra_config::PortRule`]).
    pub rules: Vec<PortRule>,
}

impl SecurityGroup {
    /// This group's deterministic fabric `policy_id` (a pure function of its
    /// name — see [`security_group_policy_id`]).
    #[inline]
    pub fn policy_id(&self) -> PolicyId {
        security_group_policy_id(&self.name)
    }

    /// Whether the group refuses unmatched traffic into a guest.
    pub fn closes_inbound(&self) -> bool {
        self.egress_default_drop
            || InboundDefault::closes(self.inbound_default, self.default_action)
    }

    /// Whether connections are tracked. Always where the inbound side is closed:
    /// without state the answers to the guest's own connections would be refused
    /// with everything else.
    pub fn tracks_connections(&self) -> bool {
        self.stateful || self.closes_inbound()
    }
}

/// A tenant **IP-VRF** (roadmap B7): the routed context a set of L2 segments share,
/// so traffic between them is routed rather than bridged (symmetric IRB, RFC 9136).
///
/// Modelled as its own entity, matching the `[[bgp.evpn.ip-vrf]]` block an operator
/// configures on the wren side, because the relationship is genuinely many-to-one:
/// several bridged VNIs share one routed VNI. Putting `l3_vni` on each [`Network`]
/// instead would spread one tenant's identity across its segments, leaving nowhere
/// to state the gateway MAC once and no way to tell an unconfigured segment from a
/// mistyped one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpVrf {
    /// The routed VNI. Its own number space — an L3 VNI numerically equal to some
    /// L2 VNI is a different context, not the same one.
    pub l3_vni: u32,
    /// Human-readable tenant name, for diagnostics.
    pub name: String,
    /// The **anycast** gateway MAC: identical on every host, so a VM keeps its
    /// default-gateway ARP entry when it migrates. Frames addressed to it are
    /// routed rather than bridged, and it is the inner source MAC of an
    /// encapsulated routed packet.
    pub gateway_mac: [u8; 6],
    /// The L2 VNIs routed in this context. A VNI belongs to at most one IP-VRF —
    /// two would make the tenant of a packet ambiguous.
    pub networks: Vec<u32>,
}

/// A 1:1 association of a [`FloatingIp`] to a port's fixed address (roadmap B6).
/// The datapath will DNAT inbound traffic destined to the floating address onto
/// `fixed_addr` and SNAT the return path; that enforcement is **deferred** to the
/// maintainer's eBPF work — this layer only models the mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloatingAssociation {
    /// The port whose fixed address the floating IP maps to.
    pub port_id: String,
    /// The port's fixed address the floating IP is bound to — validated to be one
    /// the port actually holds (its [`Port::ip`] or an IPAM-bound [`PortAddr`]).
    pub fixed_addr: IpAddr,
}

/// A first-class floating / secondary address (roadmap B6): an address allocated
/// from a designated floating/external [`Subnet`] via the shared IPAM, with an
/// optional 1:1 association to a port's fixed address. Held on the [`Topology`]
/// keyed by [`id`](Self::id) and tagged with the floating subnet's
/// [`vni`](Self::vni), mirroring how B5 security groups and D2 subnets live on
/// the topology rather than being embedded in another object.
///
/// While allocated, the address is reserved in its subnet's IPAM under an
/// [`IpAllocOwner::Floating`] owner, so it can never be handed to a port. When
/// associated, the datapath DNAT/SNATs between the floating address and the
/// port's fixed address — see [`FloatingAssociation`] (deferred to eBPF).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloatingIp {
    /// Stable, fabric-unique floating-IP id (`fip-{vni}-{addr}`).
    pub id: String,
    /// The floating subnet's network (VNI) — the tag this floating IP carries.
    pub vni: u32,
    /// The floating/external subnet the address was allocated from.
    pub subnet_id: String,
    /// The allocated floating address.
    pub addr: IpAddr,
    /// The current 1:1 association to a port's fixed address, or `None` when the
    /// floating IP is allocated but unassociated.
    pub association: Option<FloatingAssociation>,
}

/// One member of a [`LoadBalancer`]'s pool: a **fabric port**, plus the L4 port
/// traffic is translated to.
///
/// A member names a port rather than a raw address on purpose. The port owns the
/// address, so a live-migrated workload stays in the pool at whatever address it
/// carries, and a member can never point at an address nothing serves — the two
/// ways a hand-written backend list rots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LbMember {
    /// The fabric port serving this backend.
    pub port_id: String,
    /// Backend L4 port, or `0` to keep the client's original destination port.
    pub port: u16,
    /// Take no new connections here and let the ones it has finish.
    ///
    /// The state a machine is in while it is being taken out of service.
    /// Without it, taking one out means removing it, and every connection it
    /// was serving is cut mid-request; with it, the operator waits instead of
    /// apologising.
    pub draining: bool,
}

/// A load-balanced virtual service (roadmap D2, "LBaaS"): a VIP fronting a pool
/// of fabric ports, DNAT-rewritten in XDP at the ingress host.
///
/// The datapath has always had this (`SERVICES` + `BACKENDS`); what it lacked was
/// a place in the *model*, so a VIP could only be hand-written into an agent's
/// config file — invisible to the API, unreplicated, and stale the moment a
/// backend moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadBalancer {
    /// Stable id.
    pub id: String,
    /// The network (VNI) the VIP lives on. Also scopes the service in the
    /// datapath, so two tenants may front the same VIP:port.
    pub vni: u32,
    /// The virtual address clients connect to.
    pub vip: Ipv4Addr,
    /// The virtual service port.
    pub port: u16,
    /// Transport protocol — TCP or UDP; the datapath load-balances no others.
    pub proto: ProtoName,
    /// The backend pool. May be empty: a drained pool is a legitimate state (the
    /// datapath counts the miss as `lb_no_backend` and passes the packet on),
    /// not an error.
    pub members: Vec<LbMember>,
    /// Send every connection from one client address to the same backend.
    ///
    /// Off by default, which is the even spread. On for a service that keeps
    /// something per client between connections — a session in memory, an
    /// upload assembled in pieces, a cache only warm where it was filled.
    pub client_affinity: bool,
}

/// The whole virtual fabric: networks, hosts, and the ports binding them.
/// Holds no I/O — the controller owns persistence and distribution.
#[derive(Debug, Default, Clone)]
pub struct Topology {
    networks: HashMap<u32, Network>,
    hosts: HashMap<String, Host>,
    ports: Vec<Port>,
    /// Named security groups (B5), keyed by name. A port references one by
    /// `policy_id` (stored in [`Port::policy`]).
    security_groups: HashMap<String, SecurityGroup>,
    /// Tenant IP-VRFs (B7), keyed by L3 VNI.
    ip_vrfs: HashMap<u32, IpVrf>,
    /// First-class subnets (D2), keyed by subnet id; each is tagged with its VNI.
    subnets: HashMap<String, Subnet>,
    /// IPAM allocations: subnet id -> (numeric address -> owner). The durable
    /// record of which addresses are in use; the ordered [`BTreeMap`] makes
    /// "next free address" deterministic across replicas.
    ipam: HashMap<String, BTreeMap<u128, IpAllocOwner>>,
    /// First-class floating / secondary IPs (B6), keyed by id. Each is tagged
    /// with its floating subnet's VNI and holds an IPAM address under an
    /// [`IpAllocOwner::Floating`] owner.
    floating_ips: HashMap<String, FloatingIp>,
    /// Load-balanced services (D2 LBaaS), keyed by id.
    load_balancers: HashMap<String, LoadBalancer>,
}

/// Derive a locally-administered, deterministic MAC for an inner IPv4: `02:00`
/// then the four address octets. Unique per address, stable across recomputes.
///
/// Public because it is now part of the contract rather than an internal
/// detail: a caller may supply a MAC instead, and the only way to tell a
/// supplied one from a derived one — which is what decides whether it has to be
/// written down — is to ask what would have been derived.
pub fn mac_for(ip: Ipv4Addr) -> [u8; 6] {
    let o = ip.octets();
    [0x02, 0x00, o[0], o[1], o[2], o[3]]
}

pub fn fmt_mac(mac: [u8; 6]) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

/// An IP address as a numeric value (a v4 address in the low 32 bits), the key
/// space IPAM allocates over.
fn ip_to_u128(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(v) => u32::from(v) as u128,
        IpAddr::V6(v) => u128::from(v),
    }
}

/// Reconstruct an address from its numeric value, in the family the subnet fixes.
fn u128_to_ip(n: u128, is_v6: bool) -> IpAddr {
    if is_v6 {
        IpAddr::V6(Ipv6Addr::from(n))
    } else {
        IpAddr::V4(Ipv4Addr::from(n as u32))
    }
}

/// A family-agnostic 16-byte encoding of an address for the snapshot (a v4
/// address occupies the first four bytes). Paired with an `is_v6` flag on the
/// record so it round-trips losslessly and infallibly (no string parsing).
fn ip_to_bytes16(a: IpAddr) -> [u8; 16] {
    match a {
        IpAddr::V4(v) => {
            let mut b = [0u8; 16];
            b[..4].copy_from_slice(&v.octets());
            b
        }
        IpAddr::V6(v) => v.octets(),
    }
}

/// Inverse of [`ip_to_bytes16`], given the family recorded alongside it.
fn bytes16_to_ip(b: [u8; 16], is_v6: bool) -> IpAddr {
    if is_v6 {
        IpAddr::V6(Ipv6Addr::from(b))
    } else {
        let mut o = [0u8; 4];
        o.copy_from_slice(&b[..4]);
        IpAddr::V4(Ipv4Addr::from(o))
    }
}

/// The effective `[lo, hi]` numeric allocation pool for a subnet: its explicit
/// pool if set, else the CIDR-derived default.
fn effective_pool(cidr: &SubnetCidr, pool: Option<AllocRange>) -> (u128, u128) {
    match pool {
        Some(r) => (ip_to_u128(r.start), ip_to_u128(r.end)),
        None => cidr.default_pool(),
    }
}

impl Topology {
    /// An empty fabric.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a host (VTEP). Replaces any existing host with the same id.
    ///
    /// Refuses a host whose overlay format and SRv6 locator disagree, in **both**
    /// directions. An `srv6` host with no locator has nothing to derive its own
    /// service SIDs or outer source from, and would come up with an SRv6 endpoint
    /// that encapsulates nowhere; a VXLAN host carrying a locator is an operator
    /// who thinks they enabled SRv6 and did not. Neither is a state the derive can
    /// repair by guessing, so both are named here rather than papered over.
    ///
    /// The locator must also be byte-aligned and leave room for the 4-byte
    /// function a service SID appends — the same constraint
    /// [`velstra_common::build_service_sid`] enforces, checked once at admission
    /// so a derive can never produce a `None` SID for a host that was accepted.
    pub fn add_host(&mut self, host: Host) -> Result<()> {
        match (host.encap.is_srv6(), host.srv6_locator) {
            (true, None) => bail!(
                "host {:?} uses srv6 encapsulation but has no srv6 locator; its service \
                 SIDs and tunnel source are derived from one",
                host.id
            ),
            (false, Some(_)) => bail!(
                "host {:?} has an srv6 locator but uses {:?} encapsulation; set encap to \
                 srv6 or drop the locator",
                host.id,
                host.encap
            ),
            (true, Some((loc, len))) => {
                if len % 8 != 0 || len > SRV6_MAX_LOCATOR_BITS {
                    bail!(
                        "host {:?} srv6 locator {loc}/{len} must be byte-aligned and at most \
                         {SRV6_MAX_LOCATOR_BITS} bits, to leave room for the 4-byte \
                         service-SID function",
                        host.id
                    );
                }
            }
            (false, None) => {}
        }
        self.hosts.insert(host.id.clone(), host);
        Ok(())
    }

    /// Define a network. Fails for a zero VNI, a VNI in the reserved EVPN range
    /// (see [`EVPN_RESERVED_VNI_BASE`]), or a duplicate.
    pub fn add_network(&mut self, network: Network) -> Result<()> {
        if network.vni == 0 {
            bail!("network vni must be non-zero");
        }
        if network.vni >= EVPN_RESERVED_VNI_BASE {
            bail!(
                "network vni {:#x} is reserved for the EVPN/FPM control-plane path \
                 (>= {:#x}); orchestrator-managed networks must use 1..{:#x}",
                network.vni,
                EVPN_RESERVED_VNI_BASE,
                EVPN_RESERVED_VNI_BASE
            );
        }
        // A **restatement**, not a create. The caller above this is a
        // level-triggered reconciler that says what should be true on every
        // pass; refusing the second pass with "already exists" would make the
        // first pass the only one that ever worked, and every pass after it an
        // error somebody has to learn to ignore. Same reasoning as
        // `add_security_group` and `create_port`.
        //
        // The one change that is refused is the one that strands what already
        // exists: moving a network's subnet out from under ports allocated from
        // it. Those ports would fail `subnet_contains` on their next
        // restatement — the network would look configured and its guests would
        // be unreachable, which is worse than being told no.
        if let Some(existing) = self.networks.get(&network.vni)
            && existing.subnet != network.subnet
        {
            let stranded = self.ports.iter().filter(|p| p.vni == network.vni).count();
            if stranded > 0 {
                bail!(
                    "network {} already holds {stranded} port(s) allocated from {}/{}; \
                     changing its subnet to {}/{} would put them outside it",
                    network.vni,
                    Ipv4Addr::from(existing.subnet.octets),
                    existing.subnet.prefix,
                    Ipv4Addr::from(network.subnet.octets),
                    network.subnet.prefix
                );
            }
        }
        self.networks.insert(network.vni, network);
        Ok(())
    }

    /// Retire a host. Fails while any port is still bound to it, so a caller
    /// must migrate or remove those ports first — otherwise `derive()` would keep
    /// generating dead tunnels/ARP entries toward a gone VTEP. Returns whether
    /// the host existed.
    pub fn remove_host(&mut self, id: &str) -> Result<bool> {
        if let Some(p) = self.ports.iter().find(|p| p.host == id) {
            bail!(
                "host {id:?} still has port {:?}; migrate or remove it first",
                p.id
            );
        }
        Ok(self.hosts.remove(id).is_some())
    }

    /// Decommission a network. Fails while any port is still on it. Returns
    /// whether the network existed.
    pub fn remove_network(&mut self, vni: u32) -> Result<bool> {
        if let Some(p) = self.ports.iter().find(|p| p.vni == vni) {
            bail!("network {vni} still has port {:?}; remove it first", p.id);
        }
        if let Some(s) = self.subnets.values().find(|s| s.vni == vni) {
            bail!("network {vni} still has subnet {:?}; remove it first", s.id);
        }
        // Leaving a removed network in an IP-VRF's member list would make that
        // VRF route a segment that no longer exists — the same dangling
        // reference `add_ip_vrf` refuses to create.
        if let Some(vrf) = self.ip_vrf_of_network(vni) {
            bail!(
                "network {vni} is still routed by ip-vrf {:?}; remove it from the VRF first",
                vrf.name
            );
        }
        Ok(self.networks.remove(&vni).is_some())
    }

    /// All hosts, in no particular order.
    pub fn hosts(&self) -> impl Iterator<Item = &Host> {
        self.hosts.values()
    }

    /// All networks, in no particular order.
    pub fn networks(&self) -> impl Iterator<Item = &Network> {
        self.networks.values()
    }

    /// All ports.
    pub fn ports(&self) -> &[Port] {
        &self.ports
    }

    /// Register a named security group (B5). Fails on an empty name, a duplicate
    /// name, or the (vanishingly rare) case of its derived `policy_id` colliding
    /// with an already-registered group's — mirroring the "reject rather than
    /// silently overwrite" stance of [`add_network`](Self::add_network).
    /// Declare a security group. A name that already exists is **replaced**,
    /// not refused.
    ///
    /// It used to refuse, and that made this API create-only: the rules of a
    /// group could be stated once and never restated. Anything declarative above
    /// it then has no way to say "these are the rules now" — and a control plane
    /// that resolves group membership into addresses has to say exactly that
    /// every time a member gains or loses one. The alternative it was left with
    /// is unbind, remove, add, rebind: four round trips, and a window in the
    /// middle where the port falls back to its network's default policy.
    ///
    /// Replacing is safe here for one specific reason: a group's `policy_id` is
    /// derived from its **name**, so restating the rules under the same name
    /// keeps the same id. Ports stay bound, the data plane sees new rules under
    /// the id it is already using, and there is no window at all.
    ///
    /// Two *different* names that hash to one id is still a refusal — that is a
    /// collision, not a restatement.
    pub fn add_security_group(&mut self, sg: SecurityGroup) -> Result<()> {
        if sg.name.is_empty() {
            bail!("security group name must not be empty");
        }
        if sg.egress_default_drop && sg.inbound_default == Some(InboundDefault::Allow) {
            bail!(
                "security group {:?} states both inbound_default allow and egress_default_drop",
                sg.name
            );
        }
        let pid = sg.policy_id();
        if let Some(existing) = self
            .security_groups
            .values()
            .find(|g| g.policy_id() == pid && g.name != sg.name)
        {
            bail!(
                "security group {:?} hashes to the same policy_id {pid} as {:?}; rename one",
                sg.name,
                existing.name
            );
        }
        self.security_groups.insert(sg.name.clone(), sg);
        Ok(())
    }

    /// The groups and networks that refuse unmatched traffic into a guest only
    /// because their `default_action` does, each as `security group "name"` or
    /// `network "name"`, sorted. Versions up to 0.6.0 left that direction open.
    pub fn closed_by_default_action(&self) -> Vec<String> {
        let groups = self
            .security_groups
            .values()
            .filter(|g| {
                g.inbound_default.is_none() && !g.egress_default_drop && refuses(g.default_action)
            })
            .map(|g| format!("security group {:?}", g.name));
        let networks = self
            .networks
            .values()
            .filter(|n| n.inbound_default.is_none() && refuses(n.default_action))
            .map(|n| format!("network {:?}", n.name));
        let mut names: Vec<String> = groups.chain(networks).collect();
        names.sort_unstable();
        names
    }

    /// All security groups, in no particular order.
    pub fn security_groups(&self) -> impl Iterator<Item = &SecurityGroup> {
        self.security_groups.values()
    }

    /// Look up a security group by name.
    pub fn security_group(&self, name: &str) -> Option<&SecurityGroup> {
        self.security_groups.get(name)
    }

    /// Register a tenant IP-VRF (B7).
    ///
    /// Rejects a duplicate L3 VNI, an empty name, an all-zero or multicast gateway
    /// MAC, and — the one that matters for correctness — a network already routed
    /// by another IP-VRF. A VNI in two routed contexts makes the tenant of a packet
    /// ambiguous, and the datapath would resolve it by map-insertion order, i.e.
    /// arbitrarily, sending one tenant's traffic to another's VTEP.
    pub fn add_ip_vrf(&mut self, vrf: IpVrf) -> Result<()> {
        if vrf.name.is_empty() {
            bail!("ip-vrf name must not be empty");
        }
        if vrf.l3_vni == 0 || vrf.l3_vni > 0xFF_FFFF {
            bail!(
                "ip-vrf {:?} l3_vni {} must be a non-zero 24-bit VNI",
                vrf.name,
                vrf.l3_vni
            );
        }
        // A **restatement**, like `add_network` and `add_security_group`: the
        // caller above is a level-triggered reconciler saying what should be
        // true on every pass, and refusing the second one would make the first
        // the only one that worked. What is still refused is a genuine
        // collision — a *different* VRF reaching for a number this one holds.
        if let Some(existing) = self.ip_vrfs.get(&vrf.l3_vni)
            && existing.name != vrf.name
        {
            bail!(
                "ip-vrf {:?} reuses l3_vni {} already held by {:?}",
                vrf.name,
                vrf.l3_vni,
                existing.name
            );
        }
        // A multicast (group-bit) or all-zero gateway MAC can never be a unicast
        // inner source address, so a frame built from it is unroutable.
        if vrf.gateway_mac == [0; 6] || vrf.gateway_mac[0] & 1 != 0 {
            bail!(
                "ip-vrf {:?} gateway_mac must be a non-zero unicast address",
                vrf.name
            );
        }
        for vni in &vrf.networks {
            // An IP-VRF that routes a network nobody declared silently routes
            // nothing: the derive finds no segment to expand a learned prefix
            // over, so the tenant looks configured and has no gateway.
            if !self.networks.contains_key(vni) {
                bail!(
                    "ip-vrf {:?} routes network {vni}, which does not exist",
                    vrf.name
                );
            }
            // Already routed by somebody *else* is the conflict; already routed
            // by this same VRF is what a restatement looks like.
            if let Some(other) = self
                .ip_vrfs
                .values()
                .find(|v| v.name != vrf.name && v.networks.contains(vni))
            {
                bail!(
                    "network {vni} is already routed by ip-vrf {:?}; a network belongs to one",
                    other.name
                );
            }
        }
        self.ip_vrfs.insert(vrf.l3_vni, vrf);
        Ok(())
    }

    /// Remove an IP-VRF by its L3 VNI, returning whether it existed. Its member
    /// networks keep existing — they simply stop being routed, and the agents
    /// stop being given IRB routes for them on the next derive.
    pub fn remove_ip_vrf(&mut self, l3_vni: u32) -> Result<bool> {
        Ok(self.ip_vrfs.remove(&l3_vni).is_some())
    }

    /// All tenant IP-VRFs, in no particular order.
    pub fn ip_vrfs(&self) -> impl Iterator<Item = &IpVrf> {
        self.ip_vrfs.values()
    }

    /// Register a load-balanced service (D2 LBaaS).
    ///
    /// The validation here is what separates a modelled VIP from a hand-written
    /// one: every rejection below is a configuration that the datapath would
    /// accept and then silently misbehave on.
    pub fn add_load_balancer(&mut self, lb: LoadBalancer) -> Result<()> {
        if lb.id.is_empty() {
            bail!("load balancer id must not be empty");
        }
        if self.load_balancers.contains_key(&lb.id) {
            bail!("load balancer {:?} already exists", lb.id);
        }
        if !self.networks.contains_key(&lb.vni) {
            bail!("load balancer {:?}: no network with vni {}", lb.id, lb.vni);
        }
        // The XDP load balancer only handles protocols that carry ports.
        if !matches!(lb.proto, ProtoName::Tcp | ProtoName::Udp) {
            bail!(
                "load balancer {:?}: proto must be tcp or udp, not {:?}",
                lb.id,
                lb.proto
            );
        }
        if lb.port == 0 {
            bail!("load balancer {:?}: service port must not be 0", lb.id);
        }
        // The service key is (vni, vip, port, proto); a duplicate would not
        // conflict, it would overwrite the earlier one in the map.
        if let Some(other) = self.load_balancers.values().find(|o| {
            o.vni == lb.vni && o.vip == lb.vip && o.port == lb.port && o.proto == lb.proto
        }) {
            bail!(
                "load balancer {:?}: {}:{} is already fronted by {:?} on this network",
                lb.id,
                lb.vip,
                lb.port,
                other.id
            );
        }
        // A VIP equal to a port's own address would DNAT that port's traffic away
        // from it — the workload disappears from its own network.
        if let Some(p) = self
            .ports
            .iter()
            .find(|p| p.vni == lb.vni && p.ip == lb.vip)
        {
            bail!(
                "load balancer {:?}: vip {} is port {:?}'s address",
                lb.id,
                lb.vip,
                p.id
            );
        }
        for m in &lb.members {
            let Some(port) = self.ports.iter().find(|p| p.id == m.port_id) else {
                bail!("load balancer {:?}: no port {:?}", lb.id, m.port_id);
            };
            // Load balancing across a tenant boundary is a tenant-isolation
            // break, not a topology quirk: the client's packet would be handed
            // to a workload on another network.
            if port.vni != lb.vni {
                bail!(
                    "load balancer {:?}: member port {:?} is on vni {}, not {}",
                    lb.id,
                    m.port_id,
                    port.vni,
                    lb.vni
                );
            }
        }
        self.load_balancers.insert(lb.id.clone(), lb);
        Ok(())
    }

    /// Remove a load-balanced service by id, returning whether it existed.
    pub fn remove_load_balancer(&mut self, id: &str) -> Result<bool> {
        Ok(self.load_balancers.remove(id).is_some())
    }

    /// All load-balanced services, in no particular order.
    pub fn load_balancers(&self) -> impl Iterator<Item = &LoadBalancer> {
        self.load_balancers.values()
    }

    /// The IP-VRF routing a given L2 VNI, if any.
    pub fn ip_vrf_of_network(&self, vni: u32) -> Option<&IpVrf> {
        self.ip_vrfs.values().find(|v| v.networks.contains(&vni))
    }

    /// Remove a security group by name. Fails while any port is still bound to it
    /// (the caller must rebind or remove those ports first — otherwise `derive()`
    /// would emit interfaces pointing at a policy with no rule set). Returns
    /// whether the group existed.
    pub fn remove_security_group(&mut self, name: &str) -> Result<bool> {
        let Some(sg) = self.security_groups.get(name) else {
            return Ok(false);
        };
        let pid = sg.policy_id();
        if let Some(p) = self.ports.iter().find(|p| p.policy == Some(pid)) {
            bail!(
                "security group {name:?} still bound by port {:?}; rebind or remove it first",
                p.id
            );
        }
        self.security_groups.remove(name);
        Ok(true)
    }

    /// Bind a port to a security group by name (`Some`), or clear its binding
    /// back to the VNI-as-policy default (`None`). Setting a binding resolves the
    /// group's deterministic `policy_id` into [`Port::policy`], so the port's
    /// traffic is evaluated against that group's rules. Fails on an unknown port
    /// or an unknown group.
    pub fn set_port_security_group(&mut self, port_id: &str, group: Option<&str>) -> Result<Port> {
        let policy = match group {
            Some(name) => Some(
                self.security_groups
                    .get(name)
                    .ok_or_else(|| anyhow::anyhow!("unknown security group {name:?}"))?
                    .policy_id(),
            ),
            None => None,
        };
        let port = self
            .ports
            .iter_mut()
            .find(|p| p.id == port_id)
            .ok_or_else(|| anyhow::anyhow!("unknown port {port_id:?}"))?;
        port.policy = policy;
        Ok(port.clone())
    }

    /// Create a port on `vni`/`host`, allocating an IP (the next free address in
    /// the network's subnet unless `requested_ip` is given) and a MAC.
    /// `requested_mac` is for a caller that has already chosen the workload's
    /// hardware address. `None` derives one from the address, which is what
    /// every caller got before the parameter existed.
    ///
    /// Two allocators for one identity is not a disagreement that announces
    /// itself: port security matches the source MAC, so a workload using one
    /// address while the data plane expects another has every frame dropped and
    /// looks like a network that simply does not work.
    pub fn create_port(
        &mut self,
        vni: u32,
        host: &str,
        tap: &str,
        requested_ip: Option<Ipv4Addr>,
        policy: Option<u32>,
        requested_mac: Option<[u8; 6]>,
    ) -> Result<Port> {
        if !self.networks.contains_key(&vni) {
            bail!("unknown network vni {vni}");
        }
        if !self.hosts.contains_key(host) {
            bail!("unknown host {host:?}");
        }
        // A (host, tap) pair maps to exactly one host interface. Two *different*
        // ports bound to the same tap would resolve to the same ifindex on the
        // agent, where the second silently overwrites the first's
        // IFACE_POLICY/IFACE_VNI — one port left unfirewalled or mis-VNI'd, with
        // no error anywhere.
        //
        // Restating the *same* port is a different thing entirely, and it used
        // to be refused along with the conflict. A declarative control plane
        // above this says what should be true on every pass — that is what makes
        // it recover from a crash without remembering anything — so the second
        // pass failed on a port the first had just created correctly. Returning
        // what is already there is the answer; a genuine conflict still is one.
        if let Some(existing) = self.ports.iter().find(|p| p.host == host && p.tap == tap) {
            let same_segment = existing.vni == vni;
            let same_address = requested_ip.is_none_or(|ip| existing.ip == ip);
            let same_mac = requested_mac.is_none_or(|mac| existing.mac == mac);
            if same_segment && same_address && same_mac {
                return Ok(existing.clone());
            }
            bail!(
                "tap {tap:?} on host {host:?} carries {} on vni {} at {}; this asks for a \
                 different port on the same device",
                existing.id,
                existing.vni,
                existing.ip
            );
        }
        let ip = match requested_ip {
            Some(ip) => {
                if !self.subnet_contains(vni, ip) {
                    bail!("ip {ip} is outside network {vni}'s subnet");
                }
                if self.ports.iter().any(|p| p.vni == vni && p.ip == ip) {
                    bail!("ip {ip} is already allocated on network {vni}");
                }
                ip
            }
            None => self.alloc_ip(vni)?,
        };
        let mac = match requested_mac {
            Some(mac) => {
                // A multicast bit in a source address is not a workload's
                // address at all, and the data plane would refuse every frame
                // from it. Refused here, where there is somebody to tell.
                if mac[0] & 0x01 != 0 {
                    bail!(
                        "{} is a group address; a port needs a unicast one",
                        fmt_mac(mac)
                    );
                }
                // Two ports on one segment answering to one address is an
                // outage for both, and neither of them says why. Cheap to
                // check, and the only place that can.
                if self.ports.iter().any(|p| p.vni == vni && p.mac == mac) {
                    bail!("{} is already in use on network {vni}", fmt_mac(mac));
                }
                mac
            }
            None => mac_for(ip),
        };
        let port = Port {
            id: format!("port-{vni}-{ip}"),
            vni,
            policy,
            host: host.to_string(),
            ip,
            mac,
            tap: tap.to_string(),
            // Set afterwards by `limit_port`: creating a port and deciding what
            // it may send are separate asks, and threading a ceiling through
            // every caller of `add_port` would make every one of them state a
            // policy it has no opinion about.
            rate_limit_mbit: None,
            // Set afterwards by `attach_port_to_segment`, for the same reason.
            esi: None,
            // Set afterwards by `mark_router`.
            router: false,
        };
        self.ports.push(port.clone());
        Ok(port)
    }

    /// Give a port a send ceiling in megabits per second, or take it away with
    /// `None` (roadmap B13). Returns the port as it now stands.
    ///
    /// A ceiling of `0` is taken as no ceiling rather than as "may send
    /// nothing": zero is what an unset number looks like coming from a wire
    /// format, and a port that silently stopped passing traffic because a field
    /// defaulted is the worst reading of it.
    ///
    /// It answers with the port, and refuses an id it does not have, for the
    /// same reason [`Self::set_port_security_group`] does: a caller asking for a
    /// ceiling on a port that is not there has made a mistake, and a `false` it
    /// can ignore is how an unenforced ceiling becomes invisible.
    pub fn limit_port(&mut self, id: &str, mbit: Option<u32>) -> Result<Port> {
        let port = self
            .ports
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or_else(|| anyhow::anyhow!("unknown port {id:?}"))?;
        port.rate_limit_mbit = mbit.filter(|m| *m > 0);
        Ok(port.clone())
    }

    /// Let the guest of a port act as its network's router or DHCP server.
    /// Returns the port as it now stands.
    pub fn mark_router(&mut self, id: &str) -> Result<Port> {
        let port = self
            .ports
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or_else(|| anyhow::anyhow!("unknown port {id:?}"))?;
        port.router = true;
        Ok(port.clone())
    }

    /// Attach a port to an EVPN Ethernet Segment, or detach it with `None`.
    ///
    /// The datapath filters overlay BUM traffic on a segment by its source VTEP,
    /// which only the VXLAN/Geneve overlay carries, so a port on an SRv6 host is
    /// refused here rather than accepted and silently unfiltered.
    pub fn attach_port_to_segment(&mut self, id: &str, esi: Option<[u8; 10]>) -> Result<Port> {
        let port = self
            .ports
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(|| anyhow::anyhow!("unknown port {id:?}"))?;
        if esi.is_some()
            && self
                .hosts
                .get(&port.host)
                .is_some_and(|h| h.encap.is_srv6())
        {
            bail!(
                "port {id:?}: an Ethernet Segment needs a VXLAN or Geneve host, and {:?} runs SRv6",
                port.host
            );
        }
        let port = self
            .ports
            .iter_mut()
            .find(|p| p.id == id)
            .expect("found above");
        port.esi = esi;
        Ok(port.clone())
    }

    /// Remove a port by id, releasing any IPAM addresses bound to it back to
    /// their subnets' pools. Returns whether it existed.
    pub fn remove_port(&mut self, id: &str) -> bool {
        let before = self.ports.len();
        self.ports.retain(|p| p.id != id);
        let removed = self.ports.len() != before;
        if removed {
            for allocs in self.ipam.values_mut() {
                allocs.retain(|_, o| !matches!(o, IpAllocOwner::Port(p) if p == id));
            }
            // Any floating IP associated to this port loses its association (the
            // floating IP itself stays allocated, free to re-associate elsewhere).
            for fip in self.floating_ips.values_mut() {
                if fip.association.as_ref().is_some_and(|a| a.port_id == id) {
                    fip.association = None;
                }
            }
            // Drop the port from every load-balancer pool it served, mirroring
            // the floating-IP cleanup above. A member left pointing at a removed
            // port is a backend the derive silently skips — the pool would shrink
            // with nothing in the model saying so.
            for lb in self.load_balancers.values_mut() {
                lb.members.retain(|m| m.port_id != id);
            }
        }
        removed
    }

    /// Move an existing port to `new_host`, binding it to `new_tap` there. The
    /// port keeps its identity — id, VNI, IP, and MAC — so a live-migrated
    /// workload stays reachable at the same address. `derive()` then re-points
    /// every peer's tunnel/ARP entry at the new host's VTEP, the old host loses
    /// the local interface binding (and gains a tunnel back to the port), and the
    /// new host gains it. A no-op host move still updates the tap.
    pub fn migrate_port(&mut self, id: &str, new_host: &str, new_tap: &str) -> Result<Port> {
        if !self.hosts.contains_key(new_host) {
            bail!("unknown host {new_host:?}");
        }
        // The destination tap must be free (ignoring this port itself), for the
        // same ifindex-collision reason as create_port.
        if self
            .ports
            .iter()
            .any(|p| p.id != id && p.host == new_host && p.tap == new_tap)
        {
            bail!("tap {new_tap:?} on host {new_host:?} is already bound to another port");
        }
        let port = self
            .ports
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or_else(|| anyhow::anyhow!("unknown port {id:?}"))?;
        port.host = new_host.to_string();
        port.tap = new_tap.to_string();
        Ok(port.clone())
    }

    // === D2: first-class subnets + IPAM =====================================

    /// Define a [`Subnet`] under an existing network. Fails on an empty or
    /// duplicate id, an unknown VNI, a gateway or pool endpoint outside the CIDR
    /// (or of the wrong family), or an inverted pool (`start > end`). On success
    /// the gateway (if any) is auto-reserved in IPAM so it is never handed out.
    pub fn add_subnet(&mut self, subnet: Subnet) -> Result<()> {
        if subnet.id.is_empty() {
            bail!("subnet id must not be empty");
        }
        // A **restatement**, like `add_network` and `add_ip_vrf`: the caller
        // above is a level-triggered reconciler. What is still refused is the
        // one restatement that cannot be honoured — moving the range out from
        // under addresses already handed out of it, which would leave every one
        // of them outside the subnet they were allocated from.
        if let Some(existing) = self.subnets.get(&subnet.id)
            && existing.cidr != subnet.cidr
        {
            let held = self
                .ipam
                .get(&subnet.id)
                .map(|a| {
                    a.values()
                        .filter(|o| !matches!(o, IpAllocOwner::Gateway))
                        .count()
                })
                .unwrap_or(0);
            if held > 0 {
                bail!(
                    "subnet {:?} already holds {held} address(es) out of {:?}; changing its \
                     CIDR to {:?} would put every one of them outside it",
                    subnet.id,
                    existing.cidr,
                    subnet.cidr
                );
            }
        }
        if !self.networks.contains_key(&subnet.vni) {
            bail!("unknown network vni {}", subnet.vni);
        }
        if let Some(gw) = subnet.gateway
            && !subnet.cidr.contains(gw)
        {
            bail!(
                "gateway {gw} is not in subnet {:?}'s CIDR (or wrong family)",
                subnet.id
            );
        }
        if let Some(pool) = subnet.pool {
            if !subnet.cidr.contains(pool.start) || !subnet.cidr.contains(pool.end) {
                bail!(
                    "pool {}..{} is not within subnet {:?}'s CIDR (or wrong family)",
                    pool.start,
                    pool.end,
                    subnet.id
                );
            }
            if ip_to_u128(pool.start) > ip_to_u128(pool.end) {
                bail!(
                    "pool start {} is above end {} in subnet {:?}",
                    pool.start,
                    pool.end,
                    subnet.id
                );
            }
        }
        let id = subnet.id.clone();
        let gateway = subnet.gateway;
        self.subnets.insert(id.clone(), subnet);
        let allocs = self.ipam.entry(id).or_default();
        // A restatement may move the gateway. Drop the reservation the previous
        // one held, or the old address stays out of the pool forever with
        // nothing holding it — a leak that only shows up as a subnet filling
        // faster than it should.
        allocs.retain(|_, owner| !matches!(owner, IpAllocOwner::Gateway));
        if let Some(gw) = gateway {
            allocs.insert(ip_to_u128(gw), IpAllocOwner::Gateway);
        }
        Ok(())
    }

    /// Remove a subnet by id. Fails while any address (a port binding or a
    /// standalone reservation) is still allocated from it — the auto-reserved
    /// gateway does not block removal and is cleaned up. Returns whether it
    /// existed.
    pub fn remove_subnet(&mut self, id: &str) -> Result<bool> {
        if !self.subnets.contains_key(id) {
            return Ok(false);
        }
        if let Some(allocs) = self.ipam.get(id)
            && allocs.values().any(|o| !matches!(o, IpAllocOwner::Gateway))
        {
            bail!("subnet {id:?} still has allocated addresses; release them first");
        }
        self.subnets.remove(id);
        self.ipam.remove(id);
        Ok(true)
    }

    /// All subnets, in no particular order.
    pub fn subnets(&self) -> impl Iterator<Item = &Subnet> {
        self.subnets.values()
    }

    /// Look up a subnet by id.
    pub fn subnet(&self, id: &str) -> Option<&Subnet> {
        self.subnets.get(id)
    }

    /// The subnets belonging to a network (VNI) — the "a network has subnets"
    /// view. In no particular order.
    pub fn network_subnets(&self, vni: u32) -> impl Iterator<Item = &Subnet> {
        self.subnets.values().filter(move |s| s.vni == vni)
    }

    /// Allocate an address from a subnet's pool (a standalone reservation), or a
    /// specific `requested` one. Deterministic: with no request it returns the
    /// lowest free address in the pool. Fails on an unknown subnet, a request
    /// outside the CIDR/pool, an already-allocated request, or exhaustion.
    pub fn allocate(&mut self, subnet_id: &str, requested: Option<IpAddr>) -> Result<IpAddr> {
        self.alloc_in(subnet_id, requested, IpAllocOwner::Reserved)
    }

    /// Release an address back to a subnet's pool. Returns whether an allocation
    /// was actually freed (an unknown subnet or unallocated address is `false`).
    pub fn release(&mut self, subnet_id: &str, addr: IpAddr) -> bool {
        self.ipam
            .get_mut(subnet_id)
            .map(|a| a.remove(&ip_to_u128(addr)).is_some())
            .unwrap_or(false)
    }

    /// Bind a port to a subnet, giving it an IPAM-allocated address (or a
    /// specific `requested` one, validated in-range and free). The subnet must
    /// belong to the port's network. Returns the resulting [`PortAddr`]. Bind a
    /// port to both a v4 and a v6 subnet to make it dual-stack.
    pub fn bind_port_subnet(
        &mut self,
        port_id: &str,
        subnet_id: &str,
        requested: Option<IpAddr>,
    ) -> Result<PortAddr> {
        let port_vni = self
            .ports
            .iter()
            .find(|p| p.id == port_id)
            .ok_or_else(|| anyhow::anyhow!("unknown port {port_id:?}"))?
            .vni;
        let subnet_vni = self
            .subnets
            .get(subnet_id)
            .ok_or_else(|| anyhow::anyhow!("unknown subnet {subnet_id:?}"))?
            .vni;
        if subnet_vni != port_vni {
            bail!(
                "subnet {subnet_id:?} is on network {subnet_vni}, but port {port_id:?} is on {port_vni}"
            );
        }
        let addr = self.alloc_in(
            subnet_id,
            requested,
            IpAllocOwner::Port(port_id.to_string()),
        )?;
        Ok(PortAddr {
            subnet_id: subnet_id.to_string(),
            addr,
        })
    }

    /// Release one of a port's bound addresses. Returns whether that address was
    /// actually bound to this port (a mismatched owner is left untouched).
    pub fn unbind_port_address(&mut self, port_id: &str, subnet_id: &str, addr: IpAddr) -> bool {
        let Some(allocs) = self.ipam.get_mut(subnet_id) else {
            return false;
        };
        let key = ip_to_u128(addr);
        if matches!(allocs.get(&key), Some(IpAllocOwner::Port(p)) if p == port_id) {
            allocs.remove(&key);
            true
        } else {
            false
        }
    }

    /// Every IPAM address currently bound to a port, sorted by `(subnet id,
    /// address)` for a deterministic order. A dual-stack port returns both its v4
    /// and v6 address.
    pub fn port_addrs(&self, port_id: &str) -> Vec<PortAddr> {
        let mut out = Vec::new();
        for (sid, allocs) in &self.ipam {
            let is_v6 = self.subnets.get(sid).is_some_and(|s| s.cidr.is_v6());
            for (key, owner) in allocs {
                if matches!(owner, IpAllocOwner::Port(p) if p == port_id) {
                    out.push(PortAddr {
                        subnet_id: sid.clone(),
                        addr: u128_to_ip(*key, is_v6),
                    });
                }
            }
        }
        out.sort_by(|a, b| {
            (&a.subnet_id, ip_to_u128(a.addr)).cmp(&(&b.subnet_id, ip_to_u128(b.addr)))
        });
        out
    }

    // === B6: floating IPs ===================================================

    /// Allocate a [`FloatingIp`] from a designated floating/external subnet via
    /// IPAM — the lowest free address, or a specific `requested` one. The floating
    /// IP starts unassociated. Deterministic and dup-free: the address is reserved
    /// in the subnet's IPAM under an [`IpAllocOwner::Floating`] owner, so it can
    /// never be handed to a port. Fails on an unknown subnet, an out-of-pool /
    /// already-allocated request, or exhaustion.
    pub fn allocate_floating_ip(
        &mut self,
        subnet_id: &str,
        requested: Option<IpAddr>,
    ) -> Result<FloatingIp> {
        let vni = self
            .subnets
            .get(subnet_id)
            .ok_or_else(|| anyhow::anyhow!("unknown subnet {subnet_id:?}"))?
            .vni;
        // Reserve the address through the shared IPAM path (which enforces the
        // pool / dup / exhaustion rules), then re-tag it as Floating-owned once the
        // address — and hence the derived id — is known.
        let addr = self.alloc_in(subnet_id, requested, IpAllocOwner::Reserved)?;
        let id = format!("fip-{vni}-{addr}");
        if self.floating_ips.contains_key(&id) {
            // Undo the reservation so a failed allocate leaves no orphaned entry.
            self.release(subnet_id, addr);
            bail!("floating ip {id:?} already exists");
        }
        if let Some(allocs) = self.ipam.get_mut(subnet_id) {
            allocs.insert(ip_to_u128(addr), IpAllocOwner::Floating(id.clone()));
        }
        let fip = FloatingIp {
            id: id.clone(),
            vni,
            subnet_id: subnet_id.to_string(),
            addr,
            association: None,
        };
        self.floating_ips.insert(id, fip.clone());
        Ok(fip)
    }

    /// Associate a floating IP to a port's fixed address (a 1:1 mapping). Fails on
    /// an unknown floating IP or port, if the floating IP is already associated
    /// (disassociate it first), if the port does not actually hold `fixed_addr`,
    /// or if another floating IP already maps that fixed address.
    pub fn associate_floating_ip(
        &mut self,
        fip_id: &str,
        port_id: &str,
        fixed_addr: IpAddr,
    ) -> Result<FloatingIp> {
        match self.floating_ips.get(fip_id) {
            None => bail!("unknown floating ip {fip_id:?}"),
            Some(f) if f.association.is_some() => {
                bail!("floating ip {fip_id:?} is already associated; disassociate it first")
            }
            Some(_) => {}
        }
        if !self.port_holds_addr(port_id, fixed_addr) {
            // Covers both an unknown port and a port that doesn't hold the address.
            bail!("port {port_id:?} does not hold fixed address {fixed_addr}");
        }
        if let Some(other) = self.floating_ips.values().find(|f| {
            f.id != fip_id
                && f.association
                    .as_ref()
                    .is_some_and(|a| a.fixed_addr == fixed_addr)
        }) {
            bail!(
                "fixed address {fixed_addr} is already mapped by floating ip {:?}",
                other.id
            );
        }
        let fip = self.floating_ips.get_mut(fip_id).unwrap();
        fip.association = Some(FloatingAssociation {
            port_id: port_id.to_string(),
            fixed_addr,
        });
        Ok(fip.clone())
    }

    /// Clear a floating IP's association, leaving it allocated but unbound. Fails
    /// only on an unknown floating IP; clearing an already-unassociated one is a
    /// no-op. Returns the resulting [`FloatingIp`].
    pub fn disassociate_floating_ip(&mut self, fip_id: &str) -> Result<FloatingIp> {
        let fip = self
            .floating_ips
            .get_mut(fip_id)
            .ok_or_else(|| anyhow::anyhow!("unknown floating ip {fip_id:?}"))?;
        fip.association = None;
        Ok(fip.clone())
    }

    /// Release a floating IP, freeing its IPAM address back to the floating
    /// subnet's pool. Blocked while it is still associated (disassociate first) —
    /// mirroring how a bound security group blocks its own removal. Returns
    /// whether the floating IP existed.
    pub fn release_floating_ip(&mut self, fip_id: &str) -> Result<bool> {
        let Some(fip) = self.floating_ips.get(fip_id) else {
            return Ok(false);
        };
        if fip.association.is_some() {
            bail!("floating ip {fip_id:?} is still associated; disassociate it first");
        }
        let subnet_id = fip.subnet_id.clone();
        let addr = fip.addr;
        self.floating_ips.remove(fip_id);
        self.release(&subnet_id, addr);
        Ok(true)
    }

    /// All floating IPs, in no particular order.
    pub fn floating_ips(&self) -> impl Iterator<Item = &FloatingIp> {
        self.floating_ips.values()
    }

    /// Look up a floating IP by id.
    pub fn floating_ip(&self, id: &str) -> Option<&FloatingIp> {
        self.floating_ips.get(id)
    }

    /// Every floating IP currently associated to a port, sorted by id for a
    /// deterministic order.
    pub fn port_floating_ips(&self, port_id: &str) -> Vec<&FloatingIp> {
        let mut out: Vec<&FloatingIp> = self
            .floating_ips
            .values()
            .filter(|f| f.association.as_ref().is_some_and(|a| a.port_id == port_id))
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Whether a port holds `addr` as a fixed address — either its legacy inner
    /// IPv4 ([`Port::ip`]) or an IPAM-bound [`PortAddr`]. Returns `false` for an
    /// unknown port.
    fn port_holds_addr(&self, port_id: &str, addr: IpAddr) -> bool {
        let Some(port) = self.ports.iter().find(|p| p.id == port_id) else {
            return false;
        };
        if IpAddr::V4(port.ip) == addr {
            return true;
        }
        self.port_addrs(port_id).iter().any(|pa| pa.addr == addr)
    }

    /// Core IPAM allocation, shared by [`allocate`](Self::allocate) and
    /// [`bind_port_subnet`](Self::bind_port_subnet): reserve `requested` (or the
    /// lowest free address in the pool) under `owner`.
    fn alloc_in(
        &mut self,
        subnet_id: &str,
        requested: Option<IpAddr>,
        owner: IpAllocOwner,
    ) -> Result<IpAddr> {
        let subnet = self
            .subnets
            .get(subnet_id)
            .ok_or_else(|| anyhow::anyhow!("unknown subnet {subnet_id:?}"))?;
        let cidr = subnet.cidr;
        let is_v6 = cidr.is_v6();
        let (lo, hi) = effective_pool(&cidr, subnet.pool);
        let allocs = self.ipam.entry(subnet_id.to_string()).or_default();
        let key = match requested {
            Some(req) => {
                if !cidr.contains(req) {
                    bail!("address {req} is not in subnet {subnet_id:?} (or wrong family)");
                }
                let k = ip_to_u128(req);
                if !(lo..=hi).contains(&k) {
                    bail!("address {req} is outside subnet {subnet_id:?}'s allocation pool");
                }
                if allocs.contains_key(&k) {
                    bail!("address {req} is already allocated in subnet {subnet_id:?}");
                }
                k
            }
            None => (lo..=hi)
                .find(|k| !allocs.contains_key(k))
                .ok_or_else(|| anyhow::anyhow!("subnet {subnet_id:?} has no free addresses"))?,
        };
        allocs.insert(key, owner);
        Ok(u128_to_ip(key, is_v6))
    }

    fn subnet_contains(&self, vni: u32, ip: Ipv4Addr) -> bool {
        let Some(net) = self.networks.get(&vni) else {
            return false;
        };
        let base = u32::from_be_bytes(net.subnet.octets);
        let host_bits = 32 - net.subnet.prefix as u32;
        let mask = if host_bits >= 32 {
            0
        } else {
            u32::MAX << host_bits
        };
        (u32::from(ip) & mask) == base
    }

    /// Allocate the lowest free host address in a network's subnet (skipping the
    /// network and broadcast addresses).
    fn alloc_ip(&self, vni: u32) -> Result<Ipv4Addr> {
        let net = &self.networks[&vni];
        let base = u32::from_be_bytes(net.subnet.octets);
        let host_bits = 32 - net.subnet.prefix as u32;
        // /31 and /32 have no usable host range under this scheme.
        let span = if host_bits >= 32 {
            u32::MAX
        } else {
            1u32 << host_bits
        };
        if span < 3 {
            bail!("network {vni} subnet is too small for a host address");
        }
        let mut taken: HashSet<u32> = self
            .ports
            .iter()
            .filter(|p| p.vni == vni)
            .map(|p| u32::from(p.ip))
            .collect();
        // Also honour the D2 subnet IPAM: a subnet on this same network shares the
        // address range, so an address it has already handed out (gateway,
        // reserved, floating, or a subnet-bound port) must not be re-allocated
        // here. Without this the two allocators — create_port's alloc_ip and
        // bind_port_subnet's alloc_in — could hand the same address to two ports.
        for subnet in self.subnets.values().filter(|s| s.vni == vni) {
            if let Some(allocs) = self.ipam.get(&subnet.id) {
                for key in allocs.keys() {
                    if let Ok(v4) = u32::try_from(*key) {
                        taken.insert(v4);
                    }
                }
            }
        }
        for off in 1..(span - 1) {
            let cand = base + off;
            if !taken.contains(&cand) {
                return Ok(Ipv4Addr::from(cand));
            }
        }
        bail!("network {vni} has no free addresses");
    }

    /// Derive host `host_id`'s complete [`FileConfig`] from the model, or `None`
    /// if the host is unknown.
    ///
    /// The host gets:
    /// * its `[overlay]` endpoint,
    /// * a `[[policy]]` for every network it has at least one local port on,
    /// * an `[[interface]]` binding (tap → policy/vni) for each **local** port,
    /// * a `[[tunnel]]` + `[[neighbor]]` for every **remote** port on a network
    ///   this host participates in — so its VMs can reach, and ARP-resolve,
    ///   their peers on other hosts.
    pub fn derive(&self, host_id: &str) -> Option<FileConfig> {
        let host = self.hosts.get(host_id)?;

        // VNIs this host participates in (has ≥1 local port on).
        let local_vnis: HashSet<u32> = self
            .ports
            .iter()
            .filter(|p| p.host == host_id)
            .map(|p| p.vni)
            .collect();

        // One overlay section, never both: the two are mutually exclusive in the
        // config's own validation, and which one this host gets is decided here,
        // by its declared wire family, rather than by whichever field a caller
        // happened to fill in.
        let is_srv6 = host.encap.is_srv6();
        let mut cfg = FileConfig {
            default_action: ActionName::Pass,
            overlay: (!is_srv6).then(|| OverlayCfg {
                local_vtep: host.vtep_ip.to_string(),
                underlay_iface: host.underlay_iface.clone(),
                encap: host.encap,
                udp_port: host.udp_port,
                local_mac: None,
                underlay_mtu: host.underlay_mtu,
            }),
            srv6: is_srv6.then(|| Srv6Cfg {
                // `add_host` refused an srv6 host without a well-formed locator, so
                // this cannot be `None` for a host that is in the topology at all.
                local_src: host
                    .srv6_src()
                    .expect("an srv6 host has a validated locator")
                    .to_string(),
                underlay_iface: host.underlay_iface.clone(),
                local_mac: None,
                underlay_mtu: host.underlay_mtu,
                // Trusted decap peers: every *other* SRv6 host that shares at least
                // one segment with this one. Scoped rather than fabric-wide for the
                // same reason `VTEP_PEERS` is derived from the tunnel tables — a
                // host that cannot legitimately send us an inner frame has no
                // business being an authorized decap source. Filled in below, once
                // the shared segments are known.
                peers: Vec::new(),
            }),
            ..FileConfig::default()
        };

        // One policy per participating network (id == vni).
        let mut vnis: Vec<u32> = local_vnis.iter().copied().collect();
        vnis.sort_unstable(); // deterministic output
        for vni in &vnis {
            // Live mutation keeps every port's VNI backed by a network, but a
            // corrupted or partially-restored snapshot could leave a dangling
            // reference. Skip it rather than index-panic and take down the whole
            // re-derive loop (which would then serve stale configs fabric-wide).
            let Some(net) = self.networks.get(vni) else {
                continue;
            };
            cfg.policies.push(PolicyFile {
                id: *vni,
                name: Some(net.name.clone()),
                default_action: net.default_action,
                egress_default_drop: net.closes_inbound(),
                drop_icmp: net.drop_icmp,
                egress_drop_icmp: net.drop_icmp,
                log: false,
                // Answers to what the guest may open, as for a security group.
                stateful: net.closes_inbound(),
                // A tenant network's own uRPF is B12's per-port MAC/IP binding,
                // not a routing-table question — the orchestrator has no FIB to
                // validate against, so it leaves this off.
                source_validation: SourceValidationName::Disable,
                blocklist: Vec::new(),
                blocklist_ingress_only: false,
                port_rules: Vec::new(),
                // A captive portal is an appliance feature (C20). A fabric
                // tenant network has no guests to hold at a gate.
                portal: None,
            });
        }

        // A routed segment's first hop is an anycast address. Without this
        // neighbor entry the guest repeatedly ARPs for its DHCP gateway while
        // every host silently floods the request; no IRB frame can ever reach
        // the routing path because it never obtains the gateway MAC.
        for vni in &vnis {
            let Some(vrf) = self.ip_vrf_of_network(*vni) else {
                continue;
            };
            let mut gateways: Vec<IpAddr> = self
                .network_subnets(*vni)
                .filter_map(|subnet| subnet.gateway)
                .collect();
            gateways.sort_unstable();
            for gateway in gateways {
                match gateway {
                    IpAddr::V4(_) => cfg.neighbors.push(NeighborCfg {
                        vni: *vni,
                        ip: gateway.to_string(),
                        mac: fmt_mac(vrf.gateway_mac),
                    }),
                    IpAddr::V6(_) => cfg.nd_neighbors.push(Nd6Cfg {
                        vni: *vni,
                        ip: gateway.to_string(),
                        mac: fmt_mac(vrf.gateway_mac),
                    }),
                }
            }
        }

        // Security groups (B5): every group a *local* port binds (its
        // `effective_policy` is a security-group policy id, not the VNI) becomes
        // a `[[policy]]` block carrying that group's rules, so the interface the
        // port loop emits below resolves to a real rule set under the group's
        // stable policy id. Collected and sorted by policy id for deterministic
        // output; a group is emitted once no matter how many ports bind it.
        let mut sg_pids: Vec<PolicyId> = self
            .ports
            .iter()
            .filter(|p| p.host == host_id)
            .filter_map(|p| p.policy)
            .filter(|pid| !local_vnis.contains(pid))
            .collect();
        sg_pids.sort_unstable();
        sg_pids.dedup();
        for pid in sg_pids {
            if let Some(sg) = self.security_groups.values().find(|g| g.policy_id() == pid) {
                cfg.policies.push(PolicyFile {
                    id: pid,
                    name: Some(sg.name.clone()),
                    default_action: sg.default_action,
                    egress_default_drop: sg.closes_inbound(),
                    drop_icmp: sg.drop_icmp,
                    egress_drop_icmp: sg.drop_icmp,
                    log: false,
                    stateful: sg.tracks_connections(),
                    source_validation: SourceValidationName::Disable,
                    blocklist: sg.blocklist.clone(),
                    // A security group's blocklist keeps both directions.
                    blocklist_ingress_only: false,
                    port_rules: sg.rules.clone(),
                    portal: None,
                });
            }
        }

        // Ports: local → interface; remote on a hosted VNI → tunnel + neighbour.
        for port in &self.ports {
            if port.host == host_id {
                // Bridge-free hosts also need neighbor suppression for peers
                // on the same host. No remote tunnel exists for those ports.
                if self.ports.iter().any(|other| {
                    other.host == host_id && other.vni == port.vni && other.tap != port.tap
                }) {
                    cfg.neighbors.push(NeighborCfg {
                        vni: port.vni,
                        ip: port.ip.to_string(),
                        mac: fmt_mac(port.mac),
                    });
                }
                cfg.interfaces.push(InterfaceFile {
                    // A tenant's DHCP traffic is forwarded; the tap is not
                    // an appliance-local DHCP client admission boundary.
                    dhcp_client: false,
                    snat_address: None,
                    mss: None,
                    // B13: the port's own send ceiling, carried straight
                    // through. Unset on a port nobody gave one.
                    rate_limit_mbit: port.rate_limit_mbit,
                    // Port security (B12), on by default for every tenant tap.
                    //
                    // Not a knob, because the orchestrator already knows the
                    // answer: it allocated this port's MAC and address itself.
                    // Asking an operator to repeat them would be asking for the
                    // one thing that must not be got wrong, and leaving it off
                    // by default would mean a guest can send as its neighbour
                    // until somebody remembers to turn it on. uRPF does not
                    // cover this: two guests on one subnet both pass it while
                    // impersonating each other.
                    bind_mac: Some(
                        port.mac
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<Vec<_>>()
                            .join(":"),
                    ),
                    bind_addresses: {
                        // The port's own address, plus any floating address
                        // associated with it — a guest reached through a
                        // floating IP answers *from* it, so a binding that
                        // listed only the fixed address would drop every reply
                        // and look like the floating IP simply not working.
                        let mut addrs = vec![port.ip.to_string()];
                        addrs.extend(
                            self.floating_ips
                                .values()
                                .filter(|fip| {
                                    fip.association
                                        .as_ref()
                                        .is_some_and(|a| a.port_id == port.id)
                                })
                                .map(|fip| fip.addr.to_string()),
                        );
                        // What its subnets gave it, in either family.
                        addrs.extend(self.port_addrs(&port.id).iter().map(|a| a.addr.to_string()));
                        // And the link-local address its MAC makes. Naming one
                        // IPv6 address holds the port to its IPv6 addresses;
                        // with none named, the guest could send from any.
                        addrs.push(velstra_config::link_local_of(port.mac).to_string());
                        let mut seen = std::collections::HashSet::new();
                        addrs.retain(|a| seen.insert(a.clone()));
                        addrs
                    },
                    name: port.tap.clone(),
                    // Decoupled from the VNI (M4): a port's security-group policy
                    // if set, else the VNI as the default single-tenant policy id.
                    policy: port.effective_policy(),
                    vni: Some(port.vni),
                    // Orchestrator-managed tap ports are tenant overlay endpoints,
                    // never a WAN uplink, so they are not masqueraded.
                    masquerade: false,
                    // Fabric interfaces are tenant taps, not WAN uplinks: no
                    // masquerade, so no CGNAT port blocks under it either.
                    cgnat_base_port: 0,
                    cgnat_block_size: 0,
                    // Created by the hypervisor when a guest is plugged in;
                    // nothing holds a tenant tap down for the agent.
                    activate: false,
                    // The segment itself, with its DF and split-horizon state,
                    // is added by whoever knows the EVPN state (the controller).
                    esi: port.esi.map(|e| velstra_config::fmt_esi(&e)),
                    guest: true,
                    router: port.router,
                    strict_link_local: self
                        .networks
                        .get(&port.vni)
                        .is_some_and(|n| n.strict_link_local),
                    strict_source: false,
                });
            } else if local_vnis.contains(&port.vni) {
                // Skip a remote port whose host is absent (corrupted/partial
                // snapshot) rather than index-panic the re-derive loop.
                let Some(remote) = self.hosts.get(&port.host) else {
                    continue;
                };
                if is_srv6 {
                    // SRv6 bridges by inner MAC only: there is no L3 (inner-IP)
                    // FDB on that path, so a remote port becomes one MAC-keyed
                    // entry toward the peer's `End.DT2U` SID for this segment.
                    // The SID is *derived* from the peer's locator, not read from
                    // anything the peer advertised — a peer that has not come up
                    // yet, or whose BGP session is down, is still addressable the
                    // moment it does.
                    //
                    // A peer with no usable locator is skipped rather than
                    // guessed at; `add_host` makes that unreachable for a host in
                    // the topology, and skipping keeps a corrupted snapshot from
                    // taking down the whole re-derive.
                    if let Some((loc, len)) = remote.srv6_locator
                        && let Some(sid) = srv6_service_sid(loc, len, srv6_disc::UNICAST, port.vni)
                    {
                        cfg.srv6_routes.push(Srv6RouteCfg {
                            vni: port.vni,
                            mac: fmt_mac(port.mac),
                            remote_sid: sid.to_string(),
                            via_mac: fmt_mac(remote.underlay_mac),
                            out_iface: host.underlay_iface.clone(),
                        });
                    }
                } else {
                    cfg.tunnels.push(TunnelCfg {
                        vni: port.vni,
                        inner_dst: format!("{}/32", port.ip),
                        remote_vtep: remote.vtep_ip.to_string(),
                        via_mac: fmt_mac(remote.underlay_mac),
                        out_iface: host.underlay_iface.clone(),
                    });
                }
                // ARP suppression is a property of the segment, not of the wire
                // format: both overlays want a remote address answered locally
                // rather than flooded.
                cfg.neighbors.push(NeighborCfg {
                    vni: port.vni,
                    ip: port.ip.to_string(),
                    mac: fmt_mac(port.mac),
                });
            }
        }

        // B9: the SRv6 tables that are a property of the *fabric*, not of any one
        // remote port — this host's own instantiated SIDs, the flood set of each
        // segment, and the trusted decap peers.
        if is_srv6 {
            // Every segment this host serves gets both behaviours instantiated.
            // Both, always: a segment with only the unicast SID has no way to
            // receive a broadcast, so ARP and DHCP never arrive and the tenant
            // looks up but cannot talk to anyone it has not already learned.
            let (loc, len) = host
                .srv6_locator
                .expect("an srv6 host has a validated locator");
            for vni in &vnis {
                for (disc, behavior) in [
                    (srv6_disc::UNICAST, "end.dt2u"),
                    (srv6_disc::MULTICAST, "end.dt2m"),
                ] {
                    let Some(sid) = srv6_service_sid(loc, len, disc, *vni) else {
                        continue;
                    };
                    cfg.srv6_local_sids.push(Srv6LocalSidCfg {
                        sid: sid.to_string(),
                        vni: *vni,
                        behavior: Some(behavior.to_string()),
                    });
                }
            }

            // Which other hosts serve each of our segments. Derived from where the
            // ports actually are, so a host that stops hosting a tenant drops out
            // of that tenant's flood set on the next pass instead of keeping a
            // copy of every broadcast it no longer has any use for.
            let mut peers: BTreeSet<&str> = BTreeSet::new();
            for vni in &vnis {
                let mut sharers: Vec<&str> = self
                    .ports
                    .iter()
                    .filter(|p| p.vni == *vni && p.host != host_id)
                    .map(|p| p.host.as_str())
                    .collect();
                sharers.sort_unstable();
                sharers.dedup();
                for remote_id in sharers {
                    let Some(remote) = self.hosts.get(remote_id) else {
                        continue;
                    };
                    let Some((rloc, rlen)) = remote.srv6_locator else {
                        // A VXLAN host on a shared segment cannot be flooded to
                        // over SRv6 at all. Skipping is the honest outcome: the
                        // two halves of a mixed-encap segment genuinely cannot
                        // reach each other, and inventing a SID for it would turn
                        // that into silently discarded traffic.
                        continue;
                    };
                    let Some(sid) = srv6_service_sid(rloc, rlen, srv6_disc::MULTICAST, *vni) else {
                        continue;
                    };
                    cfg.srv6_floods.push(Srv6FloodCfg {
                        vni: *vni,
                        remote_sid: sid.to_string(),
                        via_mac: fmt_mac(remote.underlay_mac),
                        out_iface: host.underlay_iface.clone(),
                    });
                    peers.insert(remote_id);
                }
            }

            // Trusted decap sources. A peer's outer source is derived from its
            // locator exactly as ours is, so both ends agree with nothing
            // exchanged. An empty set is fail-closed by design — a single-host
            // fabric decapsulates nothing, which is correct, because nobody is
            // sending it anything.
            if let Some(srv6) = cfg.srv6.as_mut() {
                srv6.peers = peers
                    .iter()
                    .filter_map(|id| self.hosts.get(*id)?.srv6_src())
                    .map(|src| src.to_string())
                    .collect();
            }
        }

        // Load-balanced services (D2 LBaaS) for every network this host serves.
        //
        // The datapath looks a service up under the **ingress port's** policy id,
        // which is the VNI only for ports with no security group — so one entry
        // per VNI would leave every SG-bound port unable to reach its own VIP.
        // Emit the service once per distinct policy id in play on that segment
        // instead; the pool is identical, only the scoping differs.
        let mut lbs: Vec<&LoadBalancer> = self
            .load_balancers
            .values()
            .filter(|lb| local_vnis.contains(&lb.vni))
            .collect();
        lbs.sort_by(|a, b| a.id.cmp(&b.id)); // deterministic output
        for lb in lbs {
            // The service is looked up only after a guest has resolved its VIP
            // to a MAC. No port owns that address, so without a neighbor entry
            // the guest never sends the TCP/UDP packet to the datapath at all.
            // Use the router's anycast MAC on routed segments; a plain segment
            // gets a stable, locally administered MAC scoped by its VNI.
            let service_mac = self.ip_vrf_of_network(lb.vni).map_or(
                [
                    0x02,
                    0x56,
                    0x00,
                    (lb.vni >> 16) as u8,
                    (lb.vni >> 8) as u8,
                    lb.vni as u8,
                ],
                |vrf| vrf.gateway_mac,
            );
            if !cfg
                .neighbors
                .iter()
                .any(|n| n.vni == lb.vni && n.ip == lb.vip.to_string())
            {
                cfg.neighbors.push(NeighborCfg {
                    vni: lb.vni,
                    ip: lb.vip.to_string(),
                    mac: fmt_mac(service_mac),
                });
            }
            let backends: Vec<BackendCfg> = lb
                .members
                .iter()
                .filter_map(|m| {
                    // A member whose port vanished is skipped rather than
                    // panicking the re-derive loop, which would serve stale
                    // configs fabric-wide (`add_load_balancer` and `remove_port`
                    // between them keep this from happening in practice).
                    let port = self.ports.iter().find(|p| p.id == m.port_id)?;
                    Some(BackendCfg {
                        ip: port.ip.to_string(),
                        port: (m.port != 0).then_some(m.port),
                        draining: m.draining,
                    })
                })
                .collect();
            let mut policies: Vec<PolicyId> = self
                .ports
                .iter()
                .filter(|p| p.host == host_id && p.vni == lb.vni)
                .map(|p| p.effective_policy())
                .collect();
            policies.push(lb.vni);
            policies.sort_unstable();
            policies.dedup();
            for policy in policies {
                cfg.services.push(ServiceCfg {
                    policy,
                    vip: lb.vip.to_string(),
                    port: lb.port,
                    proto: lb.proto,
                    backends: backends.clone(),
                    client_affinity: lb.client_affinity,
                    // A fabric service's members are validated to live on the
                    // VIP's own network, so the backend's reply comes back under
                    // the same policy and the flow stays tenant-scoped — which is
                    // what keeps two tenants' identical 5-tuples from sharing
                    // conntrack state. Only an appliance service, whose pool sits
                    // in another zone, needs the shared namespace.
                    router_nat: false,
                    // Nothing to name: with the flow tenant-scoped, the reply
                    // already arrives under the policy that admitted the request.
                    reply_policy: 0,
                });
            }
        }

        Some(cfg)
    }
}

// === Serializable snapshot ==================================================
//
// The model's durable form, used by the Raft state machine (and any other
// snapshotter). Built from / restored into a [`Topology`] losslessly, with
// primitive fields so it serialises with plain `serde` (no foreign impls).

/// A serializable point-in-time copy of the whole fabric.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct FabricSnapshot {
    /// All hosts.
    pub hosts: Vec<HostRec>,
    /// All networks.
    pub networks: Vec<NetworkRec>,
    /// All ports.
    pub ports: Vec<PortRec>,
    /// All security groups (B5). `#[serde(default)]` so snapshots written before
    /// B5 deserialize as an empty set (no groups).
    #[serde(default)]
    pub security_groups: Vec<SecurityGroupRec>,
    /// All tenant IP-VRFs (B7). `#[serde(default)]` so snapshots written before
    /// B7 restore with no routed contexts — every network stays purely bridged,
    /// which is exactly what those fabrics were doing.
    #[serde(default)]
    pub ip_vrfs: Vec<IpVrfRec>,
    /// All subnets (D2). `#[serde(default)]` so pre-D2 snapshots restore with no
    /// subnets.
    #[serde(default)]
    pub subnets: Vec<SubnetRec>,
    /// All IPAM allocations (D2) — the durable used-address set, so a live
    /// address is never re-handed-out after a failover. `#[serde(default)]` for
    /// pre-D2 snapshots.
    #[serde(default)]
    pub ip_allocations: Vec<IpAllocRec>,
    /// All floating IPs (B6). `#[serde(default)]` so pre-B6 snapshots restore
    /// with no floating IPs.
    #[serde(default)]
    pub floating_ips: Vec<FloatingIpRec>,
    /// All load-balanced services (D2 LBaaS). `#[serde(default)]` so pre-LBaaS
    /// snapshots restore with no services — the fabric those clusters were
    /// running.
    #[serde(default)]
    pub load_balancers: Vec<LoadBalancerRec>,
}

/// Serializable mirror of a [`LoadBalancer`] (D2 LBaaS).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LoadBalancerRec {
    pub id: String,
    pub vni: u32,
    pub vip: [u8; 4],
    pub port: u16,
    pub proto: ProtoName,
    pub members: Vec<LbMemberRec>,
    /// `#[serde(default)]` for the same reason the field above it carries one:
    /// a snapshot written before affinity existed restores as the spread it
    /// was running, not as something nobody chose.
    #[serde(default)]
    pub client_affinity: bool,
}

/// Serializable mirror of an [`LbMember`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LbMemberRec {
    pub port_id: String,
    pub port: u16,
    /// `#[serde(default)]`: a snapshot written before draining existed restores
    /// with every member live, which is what it was.
    #[serde(default)]
    pub draining: bool,
}

/// Serializable mirror of a [`Host`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HostRec {
    pub id: String,
    pub vtep_ip: [u8; 4],
    pub underlay_iface: String,
    pub underlay_mac: [u8; 6],
    pub encap: EncapName,
    pub udp_port: Option<u16>,
    pub underlay_mtu: Option<u16>,
    /// B9 SRv6 locator as `(octets, prefix bits)`. `#[serde(default)]` so a
    /// snapshot written before SRv6 existed still loads — it simply describes a
    /// VXLAN host, which is what it was.
    #[serde(default)]
    pub srv6_locator: Option<([u8; 16], u8)>,
}

/// Serializable mirror of a [`Network`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NetworkRec {
    pub vni: u32,
    pub name: String,
    pub subnet_octets: [u8; 4],
    pub subnet_prefix: u8,
    pub default_action: ActionName,
    #[serde(default)]
    pub inbound_default: Option<InboundDefault>,
    pub drop_icmp: bool,
    #[serde(default)]
    pub strict_link_local: bool,
}

/// Serializable mirror of a [`SecurityGroup`] (B5). The `policy_id` is *not*
/// stored — it is recomputed from `name` on restore, keeping the name the single
/// source of truth for the id.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SecurityGroupRec {
    pub name: String,
    pub default_action: ActionName,
    #[serde(default)]
    pub inbound_default: Option<InboundDefault>,
    #[serde(default)]
    pub egress_default_drop: bool,
    pub drop_icmp: bool,
    pub stateful: bool,
    pub blocklist: Vec<String>,
    pub rules: Vec<PortRule>,
}

/// Serializable mirror of an [`IpVrf`] (B7).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IpVrfRec {
    pub l3_vni: u32,
    pub name: String,
    pub gateway_mac: [u8; 6],
    pub networks: Vec<u32>,
}

/// Serializable mirror of a [`Subnet`] (D2). The CIDR, gateway, and pool are
/// stored as an `is_v6` flag plus 16-byte address encodings (a v4 address in the
/// first four bytes), so the record round-trips losslessly and infallibly — no
/// string parsing on restore, matching the byte-oriented style of the other recs.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SubnetRec {
    pub id: String,
    pub vni: u32,
    pub is_v6: bool,
    pub cidr_octets: [u8; 16],
    pub cidr_prefix: u8,
    pub gateway: Option<[u8; 16]>,
    pub pool_start: Option<[u8; 16]>,
    pub pool_end: Option<[u8; 16]>,
    pub enable_dhcp: bool,
}

/// The owner of a serialized IPAM allocation ([`IpAllocRec`]).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum IpAllocOwnerRec {
    Port(String),
    Reserved,
    Gateway,
    Floating(String),
}

/// Serializable mirror of one IPAM allocation (D2): the subnet, the allocated
/// address (16-byte encoded, family from `is_v6`), and its owner.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IpAllocRec {
    pub subnet_id: String,
    pub is_v6: bool,
    pub addr: [u8; 16],
    pub owner: IpAllocOwnerRec,
}

/// Serializable mirror of a [`FloatingIp`] (B6). The floating address and any
/// associated fixed address are stored as an `is_v6` flag plus 16-byte encodings
/// (a v4 address in the first four bytes), matching the byte-oriented style of
/// [`SubnetRec`] / [`IpAllocRec`] so the record — and the association that must
/// survive a Raft failover — round-trips losslessly and infallibly. The fixed
/// address carries its own family flag, since it may differ from the floating
/// address's family.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FloatingIpRec {
    pub id: String,
    pub vni: u32,
    pub subnet_id: String,
    pub is_v6: bool,
    pub addr: [u8; 16],
    /// The associated port id, or `None` when unassociated.
    pub assoc_port: Option<String>,
    /// The associated fixed address (present iff `assoc_port` is).
    pub assoc_fixed: Option<[u8; 16]>,
    /// The family of `assoc_fixed`.
    pub assoc_fixed_is_v6: bool,
}

/// Serializable mirror of a [`Port`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PortRec {
    pub id: String,
    pub vni: u32,
    /// Explicit security-group policy, or `None` to default to the VNI (M4).
    /// `#[serde(default)]` so snapshots written before this field deserialize as
    /// `None` (the pre-M4 policy-equals-VNI behaviour).
    #[serde(default)]
    pub policy: Option<u32>,
    pub host: String,
    pub ip: [u8; 4],
    pub mac: [u8; 6],
    pub tap: String,
    /// The port's send ceiling (roadmap B13). `#[serde(default)]` so a snapshot
    /// written before this field existed restores as "no ceiling" rather than
    /// refusing to load — which is the same reading a fresh port has, and the
    /// only safe one: a snapshot that failed to parse would take the whole
    /// fabric's IPAM with it.
    #[serde(default)]
    pub rate_limit_mbit: Option<u32>,
    /// The port's Ethernet Segment. `#[serde(default)]` so an older snapshot
    /// restores every port single-homed, which is what it was.
    #[serde(default)]
    pub esi: Option<[u8; 10]>,
    #[serde(default)]
    pub router: bool,
}

impl Topology {
    /// Capture the whole fabric as a serializable [`FabricSnapshot`].
    pub fn to_snapshot(&self) -> FabricSnapshot {
        FabricSnapshot {
            hosts: self
                .hosts
                .values()
                .map(|h| HostRec {
                    id: h.id.clone(),
                    vtep_ip: h.vtep_ip.octets(),
                    underlay_iface: h.underlay_iface.clone(),
                    underlay_mac: h.underlay_mac,
                    encap: h.encap,
                    udp_port: h.udp_port,
                    underlay_mtu: h.underlay_mtu,
                    srv6_locator: h.srv6_locator.map(|(a, l)| (a.octets(), l)),
                })
                .collect(),
            networks: self
                .networks
                .values()
                .map(|n| NetworkRec {
                    vni: n.vni,
                    name: n.name.clone(),
                    subnet_octets: n.subnet.octets,
                    subnet_prefix: n.subnet.prefix,
                    default_action: n.default_action,
                    inbound_default: n.inbound_default,
                    drop_icmp: n.drop_icmp,
                    strict_link_local: n.strict_link_local,
                })
                .collect(),
            ports: self
                .ports
                .iter()
                .map(|p| PortRec {
                    id: p.id.clone(),
                    vni: p.vni,
                    policy: p.policy,
                    host: p.host.clone(),
                    ip: p.ip.octets(),
                    mac: p.mac,
                    tap: p.tap.clone(),
                    rate_limit_mbit: p.rate_limit_mbit,
                    esi: p.esi,
                    router: p.router,
                })
                .collect(),
            security_groups: self
                .security_groups
                .values()
                .map(|g| SecurityGroupRec {
                    name: g.name.clone(),
                    default_action: g.default_action,
                    inbound_default: g.inbound_default,
                    egress_default_drop: g.egress_default_drop,
                    drop_icmp: g.drop_icmp,
                    stateful: g.stateful,
                    blocklist: g.blocklist.clone(),
                    rules: g.rules.clone(),
                })
                .collect(),
            ip_vrfs: self
                .ip_vrfs
                .values()
                .map(|v| IpVrfRec {
                    l3_vni: v.l3_vni,
                    name: v.name.clone(),
                    gateway_mac: v.gateway_mac,
                    networks: v.networks.clone(),
                })
                .collect(),
            subnets: self
                .subnets
                .values()
                .map(|s| {
                    let (cidr_octets, cidr_prefix) = match s.cidr {
                        SubnetCidr::V4(c) => {
                            let mut b = [0u8; 16];
                            b[..4].copy_from_slice(&c.octets);
                            (b, c.prefix)
                        }
                        SubnetCidr::V6(c) => (c.octets, c.prefix),
                    };
                    SubnetRec {
                        id: s.id.clone(),
                        vni: s.vni,
                        is_v6: s.cidr.is_v6(),
                        cidr_octets,
                        cidr_prefix,
                        gateway: s.gateway.map(ip_to_bytes16),
                        pool_start: s.pool.map(|p| ip_to_bytes16(p.start)),
                        pool_end: s.pool.map(|p| ip_to_bytes16(p.end)),
                        enable_dhcp: s.enable_dhcp,
                    }
                })
                .collect(),
            ip_allocations: self
                .ipam
                .iter()
                .flat_map(|(sid, allocs)| {
                    let is_v6 = self.subnets.get(sid).is_some_and(|s| s.cidr.is_v6());
                    allocs.iter().map(move |(key, owner)| IpAllocRec {
                        subnet_id: sid.clone(),
                        is_v6,
                        addr: ip_to_bytes16(u128_to_ip(*key, is_v6)),
                        owner: match owner {
                            IpAllocOwner::Port(p) => IpAllocOwnerRec::Port(p.clone()),
                            IpAllocOwner::Reserved => IpAllocOwnerRec::Reserved,
                            IpAllocOwner::Gateway => IpAllocOwnerRec::Gateway,
                            IpAllocOwner::Floating(f) => IpAllocOwnerRec::Floating(f.clone()),
                        },
                    })
                })
                .collect(),
            floating_ips: self
                .floating_ips
                .values()
                .map(|f| {
                    let (assoc_port, assoc_fixed, assoc_fixed_is_v6) = match &f.association {
                        Some(a) => (
                            Some(a.port_id.clone()),
                            Some(ip_to_bytes16(a.fixed_addr)),
                            a.fixed_addr.is_ipv6(),
                        ),
                        None => (None, None, false),
                    };
                    FloatingIpRec {
                        id: f.id.clone(),
                        vni: f.vni,
                        subnet_id: f.subnet_id.clone(),
                        is_v6: f.addr.is_ipv6(),
                        addr: ip_to_bytes16(f.addr),
                        assoc_port,
                        assoc_fixed,
                        assoc_fixed_is_v6,
                    }
                })
                .collect(),
            load_balancers: self
                .load_balancers
                .values()
                .map(|lb| LoadBalancerRec {
                    id: lb.id.clone(),
                    vni: lb.vni,
                    vip: lb.vip.octets(),
                    port: lb.port,
                    proto: lb.proto,
                    members: lb
                        .members
                        .iter()
                        .map(|m| LbMemberRec {
                            port_id: m.port_id.clone(),
                            port: m.port,
                            draining: m.draining,
                        })
                        .collect(),
                    client_affinity: lb.client_affinity,
                })
                .collect(),
        }
    }

    /// Rebuild a [`Topology`] from a snapshot (verbatim — ports keep their stored
    /// id/ip/mac, no re-allocation).
    pub fn from_snapshot(snap: &FabricSnapshot) -> Self {
        let mut t = Topology::new();
        for h in &snap.hosts {
            t.hosts.insert(
                h.id.clone(),
                Host {
                    id: h.id.clone(),
                    vtep_ip: Ipv4Addr::from(h.vtep_ip),
                    underlay_iface: h.underlay_iface.clone(),
                    underlay_mac: h.underlay_mac,
                    encap: h.encap,
                    udp_port: h.udp_port,
                    underlay_mtu: h.underlay_mtu,
                    srv6_locator: h.srv6_locator.map(|(a, l)| (Ipv6Addr::from(a), l)),
                },
            );
        }
        for n in &snap.networks {
            t.networks.insert(
                n.vni,
                Network {
                    vni: n.vni,
                    name: n.name.clone(),
                    subnet: Cidr4 {
                        octets: n.subnet_octets,
                        prefix: n.subnet_prefix,
                    },
                    default_action: n.default_action,
                    inbound_default: n.inbound_default,
                    drop_icmp: n.drop_icmp,
                    strict_link_local: n.strict_link_local,
                },
            );
        }
        for p in &snap.ports {
            t.ports.push(Port {
                id: p.id.clone(),
                vni: p.vni,
                policy: p.policy,
                host: p.host.clone(),
                ip: Ipv4Addr::from(p.ip),
                mac: p.mac,
                tap: p.tap.clone(),
                rate_limit_mbit: p.rate_limit_mbit,
                esi: p.esi,
                router: p.router,
            });
        }
        for g in &snap.security_groups {
            t.security_groups.insert(
                g.name.clone(),
                SecurityGroup {
                    name: g.name.clone(),
                    default_action: g.default_action,
                    inbound_default: g.inbound_default,
                    egress_default_drop: g.egress_default_drop,
                    drop_icmp: g.drop_icmp,
                    stateful: g.stateful,
                    blocklist: g.blocklist.clone(),
                    rules: g.rules.clone(),
                },
            );
        }
        for v in &snap.ip_vrfs {
            t.ip_vrfs.insert(
                v.l3_vni,
                IpVrf {
                    l3_vni: v.l3_vni,
                    name: v.name.clone(),
                    gateway_mac: v.gateway_mac,
                    networks: v.networks.clone(),
                },
            );
        }
        for s in &snap.subnets {
            let cidr = if s.is_v6 {
                SubnetCidr::V6(Cidr6 {
                    octets: s.cidr_octets,
                    prefix: s.cidr_prefix,
                })
            } else {
                let mut o = [0u8; 4];
                o.copy_from_slice(&s.cidr_octets[..4]);
                SubnetCidr::V4(Cidr4 {
                    octets: o,
                    prefix: s.cidr_prefix,
                })
            };
            t.subnets.insert(
                s.id.clone(),
                Subnet {
                    id: s.id.clone(),
                    vni: s.vni,
                    cidr,
                    gateway: s.gateway.map(|b| bytes16_to_ip(b, s.is_v6)),
                    pool: match (s.pool_start, s.pool_end) {
                        (Some(start), Some(end)) => Some(AllocRange {
                            start: bytes16_to_ip(start, s.is_v6),
                            end: bytes16_to_ip(end, s.is_v6),
                        }),
                        _ => None,
                    },
                    enable_dhcp: s.enable_dhcp,
                },
            );
        }
        // IPAM is restored verbatim (not re-derived) so allocations survive a
        // failover exactly as they were — including the auto-reserved gateway,
        // which is therefore not re-inserted here.
        for a in &snap.ip_allocations {
            let key = ip_to_u128(bytes16_to_ip(a.addr, a.is_v6));
            let owner = match &a.owner {
                IpAllocOwnerRec::Port(p) => IpAllocOwner::Port(p.clone()),
                IpAllocOwnerRec::Reserved => IpAllocOwner::Reserved,
                IpAllocOwnerRec::Gateway => IpAllocOwner::Gateway,
                IpAllocOwnerRec::Floating(f) => IpAllocOwner::Floating(f.clone()),
            };
            t.ipam
                .entry(a.subnet_id.clone())
                .or_default()
                .insert(key, owner);
        }
        // Floating IPs (B6) are restored verbatim — their address is already in
        // the IPAM set above under a Floating owner, and the association is
        // reconstructed from the record so it survives a failover.
        for f in &snap.floating_ips {
            let association = match (&f.assoc_port, f.assoc_fixed) {
                (Some(port_id), Some(fixed)) => Some(FloatingAssociation {
                    port_id: port_id.clone(),
                    fixed_addr: bytes16_to_ip(fixed, f.assoc_fixed_is_v6),
                }),
                _ => None,
            };
            t.floating_ips.insert(
                f.id.clone(),
                FloatingIp {
                    id: f.id.clone(),
                    vni: f.vni,
                    subnet_id: f.subnet_id.clone(),
                    addr: bytes16_to_ip(f.addr, f.is_v6),
                    association,
                },
            );
        }
        for lb in &snap.load_balancers {
            t.load_balancers.insert(
                lb.id.clone(),
                LoadBalancer {
                    id: lb.id.clone(),
                    vni: lb.vni,
                    vip: Ipv4Addr::from(lb.vip),
                    port: lb.port,
                    proto: lb.proto,
                    members: lb
                        .members
                        .iter()
                        .map(|m| LbMember {
                            port_id: m.port_id.clone(),
                            port: m.port,
                            draining: m.draining,
                        })
                        .collect(),
                    client_affinity: lb.client_affinity,
                },
            );
        }
        t
    }
}

#[cfg(test)]
mod tests {
    use velstra_common::parse_cidr_v4;

    use super::*;

    fn host(id: &str, vtep: &str, last_mac: u8) -> Host {
        Host {
            id: id.to_string(),
            vtep_ip: vtep.parse::<Ipv4Addr>().unwrap(),
            underlay_iface: "eth0".to_string(),
            underlay_mac: [0x02, 0, 0, 0, 0, last_mac],
            encap: EncapName::Vxlan,
            udp_port: None,
            underlay_mtu: None,
            srv6_locator: None,
        }
    }

    /// The same host, but on the SRv6 wire family. Its locator is derived from
    /// `last_mac` so two fixtures never share one — a shared locator would give
    /// two hosts identical service SIDs, which is exactly the bug the derive
    /// tests below exist to rule out.
    fn srv6_host(id: &str, vtep: &str, last_mac: u8) -> Host {
        Host {
            encap: EncapName::Srv6,
            srv6_locator: Some((
                format!("fc00:0:{last_mac}::").parse::<Ipv6Addr>().unwrap(),
                64,
            )),
            ..host(id, vtep, last_mac)
        }
    }

    /// Declaring a network again is how a reconciler works, not an error.
    ///
    /// The caller above this states what should be true on every pass. When
    /// `add_network` refused the second one with "already exists", the first
    /// pass was the only one that ever worked — which is why nothing above the
    /// fabric ever mirrored a network at all, and every cloud port was refused
    /// with "unknown network vni".
    #[test]
    fn declaring_a_network_again_restates_it_rather_than_failing() {
        let mut t = Topology::new();
        t.add_network(network(100, "blue", "10.0.0.0/24")).unwrap();

        // The same statement twice: no-op, no error.
        t.add_network(network(100, "blue", "10.0.0.0/24"))
            .expect("restating a network must not fail");

        // Policy may be restated differently — that is a change an operator
        // makes and the whole point of saying it again.
        let mut renamed = network(100, "green", "10.0.0.0/24");
        renamed.default_action = ActionName::Drop;
        t.add_network(renamed)
            .expect("changing policy must be allowed");
        assert_eq!(t.networks.get(&100).unwrap().name, "green");
        assert_eq!(
            t.networks.get(&100).unwrap().default_action,
            ActionName::Drop
        );
    }

    /// Moving the subnet out from under existing ports is the one restatement
    /// that is refused.
    ///
    /// Those ports would fail `subnet_contains` on their next pass: the network
    /// would read as configured and its guests would be unreachable. Being told
    /// no is better than that.
    #[test]
    fn a_network_subnet_cannot_move_out_from_under_its_ports() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_network(network(100, "blue", "10.0.0.0/24")).unwrap();

        // With no ports, the subnet may still be corrected.
        t.add_network(network(100, "blue", "10.1.0.0/24"))
            .expect("an empty network's subnet may be corrected");

        t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        let error = t
            .add_network(network(100, "blue", "10.2.0.0/24"))
            .expect_err("the subnet moved out from under an allocated port");
        let said = error.to_string();
        assert!(
            said.contains("port") && said.contains("10.2.0.0"),
            "the refusal must say what it would strand and where to: {said}"
        );
        // And the network is unchanged: a refused restatement changes nothing.
        assert_eq!(t.networks.get(&100).unwrap().subnet.octets, [10, 1, 0, 0]);
    }

    /// What only an operator can know about a guest reaches the interface and
    /// survives a snapshot.
    #[test]
    fn a_router_and_strict_link_local_addresses_are_derived_and_survive_a_snapshot() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        t.add_network(Network {
            strict_link_local: true,
            ..network(200, "red", "192.168.60.0/24")
        })
        .unwrap();
        let gateway = t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        t.create_port(200, "h1", "tap1", None, None, None).unwrap();
        assert!(t.mark_router(&gateway.id).unwrap().router);
        assert!(t.mark_router("port-nope").is_err());

        for t in [Topology::from_snapshot(&t.to_snapshot()), t] {
            let derived: Vec<_> = t.derive("h1").unwrap().interfaces;
            let of = |name: &str| {
                let i = derived.iter().find(|i| i.name == name).unwrap();
                (i.router, i.strict_link_local)
            };
            assert_eq!(of("tap0"), (true, false));
            assert_eq!(of("tap1"), (false, true));
        }
    }

    /// A port on an Ethernet Segment carries its ESI into the derived
    /// interface and through a snapshot; an SRv6 host's port is refused one.
    #[test]
    fn a_segment_port_derives_its_esi_and_survives_a_snapshot() {
        let esi = [3, 2, 0, 0x5e, 0, 0, 1, 0, 0, 1];
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_host(srv6_host("h6", "10.0.0.6", 6)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        let bond = t.create_port(100, "h1", "bond0", None, None, None).unwrap();
        let tap = t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        let v6 = t.create_port(100, "h6", "bond0", None, None, None).unwrap();
        assert_eq!(
            t.attach_port_to_segment(&bond.id, Some(esi)).unwrap().esi,
            Some(esi)
        );
        let refused = t.attach_port_to_segment(&v6.id, Some(esi)).unwrap_err();
        assert!(format!("{refused:#}").contains("SRv6"), "{refused:#}");
        assert!(t.attach_port_to_segment("port-nope", Some(esi)).is_err());

        let cfg = t.derive("h1").unwrap();
        let esi_of = |name: &str| {
            cfg.interfaces
                .iter()
                .find(|i| i.name == name)
                .unwrap()
                .esi
                .clone()
        };
        assert_eq!(
            esi_of("bond0").as_deref(),
            Some("03:02:00:5e:00:00:01:00:00:01")
        );
        assert_eq!(esi_of("tap0"), None, "{} is single-homed", tap.id);

        let back = Topology::from_snapshot(&t.to_snapshot());
        let port = back.ports().iter().find(|p| p.id == bond.id).unwrap();
        assert_eq!(port.esi, Some(esi));
        assert!(
            t.attach_port_to_segment(&bond.id, None)
                .unwrap()
                .esi
                .is_none()
        );
    }

    fn network(vni: u32, name: &str, subnet: &str) -> Network {
        Network {
            strict_link_local: false,
            vni,
            name: name.to_string(),
            subnet: parse_cidr_v4(subnet).unwrap(),
            default_action: ActionName::Pass,
            inbound_default: None,
            drop_icmp: false,
        }
    }

    #[test]
    fn a_tap_carries_one_port_and_restating_it_is_not_a_conflict() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        let first = t.create_port(100, "h1", "tap0", None, None, None).unwrap();

        // Restating the same port returns what is already there. A control
        // plane that says what should be true on every pass — which is what lets
        // it recover from a crash without remembering anything — would otherwise
        // fail on the second pass over a port the first created correctly.
        let again = t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        assert_eq!(again.id, first.id);
        assert_eq!(
            again.ip, first.ip,
            "a restatement allocated a second address"
        );
        assert_eq!(t.ports().len(), 1, "a restatement made a second port");

        // A *different* port on the same device is still refused: both would
        // resolve to one ifindex on the agent, and the second would silently
        // overwrite the first's policy and VNI.
        let conflict = t.create_port(
            100,
            "h1",
            "tap0",
            Some("192.168.50.99".parse().unwrap()),
            None,
            None,
        );
        assert!(conflict.is_err(), "one tap took two ports");
        assert!(
            conflict.unwrap_err().to_string().contains("different port"),
            "the refusal does not say what is wrong"
        );

        // Another segment on the same device is a different port too.
        t.add_network(network(200, "green", "192.168.60.0/24"))
            .unwrap();
        assert!(t.create_port(200, "h1", "tap0", None, None, None).is_err());

        // A different tap on the same host is fine.
        assert!(t.create_port(100, "h1", "tap1", None, None, None).is_ok());
    }

    #[test]
    fn remove_host_and_network_require_no_ports() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        let p = t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        // Both are blocked while the port exists.
        assert!(t.remove_host("h1").is_err());
        assert!(t.remove_network(100).is_err());
        // After removing the port, both succeed and report existence.
        assert!(t.remove_port(&p.id));
        assert!(t.remove_network(100).unwrap());
        assert!(t.remove_host("h1").unwrap());
        // Removing again reports "did not exist".
        assert!(!t.remove_host("h1").unwrap());
    }

    #[test]
    fn ipam_allocates_sequentially_and_skips_taken() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();

        let p1 = t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        let p2 = t.create_port(100, "h1", "tap1", None, None, None).unwrap();
        assert_eq!(p1.ip, "192.168.50.1".parse::<Ipv4Addr>().unwrap());
        assert_eq!(p2.ip, "192.168.50.2".parse::<Ipv4Addr>().unwrap());
        // MAC is locally-administered + the address octets.
        assert_eq!(p1.mac, [0x02, 0x00, 192, 168, 50, 1]);

        // An explicit IP is honoured and then excluded from future allocations.
        let p3 = t
            .create_port(
                100,
                "h1",
                "tap2",
                Some("192.168.50.9".parse::<Ipv4Addr>().unwrap()),
                None,
                None,
            )
            .unwrap();
        assert_eq!(p3.ip, "192.168.50.9".parse::<Ipv4Addr>().unwrap());
        let p4 = t.create_port(100, "h1", "tap3", None, None, None).unwrap();
        assert_eq!(p4.ip, "192.168.50.3".parse::<Ipv4Addr>().unwrap()); // skips .9
    }

    #[test]
    fn rejects_duplicate_and_out_of_subnet_ips() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        t.create_port(
            100,
            "h1",
            "tap0",
            Some("192.168.50.5".parse::<Ipv4Addr>().unwrap()),
            None,
            None,
        )
        .unwrap();
        assert!(
            t.create_port(
                100,
                "h1",
                "tap1",
                Some("192.168.50.5".parse::<Ipv4Addr>().unwrap()),
                None,
                None,
            )
            .is_err()
        );
        assert!(
            t.create_port(
                100,
                "h1",
                "tap2",
                Some("10.0.0.5".parse::<Ipv4Addr>().unwrap()),
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_unknown_network_or_host_and_bad_vni() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        assert!(t.create_port(100, "h1", "tap0", None, None, None).is_err()); // no network
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        assert!(
            t.create_port(100, "ghost", "tap0", None, None, None)
                .is_err()
        ); // no host
        assert!(t.add_network(network(0, "bad", "10.0.0.0/24")).is_err()); // vni 0
    }

    #[test]
    fn rejects_networks_in_the_reserved_evpn_vni_range() {
        let mut t = Topology::new();
        // The reserved base itself and anything above it are refused so a future
        // EVPN/FPM learning path owns them exclusively (M5 map-ownership).
        assert!(
            t.add_network(network(EVPN_RESERVED_VNI_BASE, "evpn", "10.1.0.0/24"))
                .is_err()
        );
        assert!(
            t.add_network(network(EVPN_RESERVED_VNI_BASE + 42, "evpn2", "10.2.0.0/24"))
                .is_err()
        );
        // The last orchestrator-owned VNI just below the reserved base is fine.
        assert!(
            t.add_network(network(EVPN_RESERVED_VNI_BASE - 1, "ok", "10.3.0.0/24"))
                .is_ok()
        );
    }

    /// The policy the port `tapA` of host `h1` is derived with.
    fn port_policy(t: &Topology) -> PolicyFile {
        let cfg = t.derive("h1").unwrap();
        cfg.resolve().expect("derived config must be valid");
        let port = cfg.interfaces.iter().find(|i| i.name == "tapA").unwrap();
        let id = port.policy;
        cfg.policies.into_iter().find(|p| p.id == id).unwrap()
    }

    fn one_port() -> (Topology, String) {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_network(network(5000, "blue", "192.168.100.0/24"))
            .unwrap();
        let port = t.create_port(5000, "h1", "tapA", None, None, None).unwrap();
        (t, port.id)
    }

    #[test]
    fn a_groups_default_drop_also_covers_traffic_into_the_guest() {
        for (action, inbound_drop) in [
            (ActionName::Pass, false),
            (ActionName::Drop, true),
            (ActionName::Reject, true),
        ] {
            let (mut t, port) = one_port();
            t.add_security_group(SecurityGroup {
                default_action: action,
                ..sg("sg", vec![])
            })
            .unwrap();
            t.set_port_security_group(&port, Some("sg")).unwrap();
            let policy = port_policy(&t);
            assert_eq!(policy.default_action, action);
            assert_eq!(policy.egress_default_drop, inbound_drop, "{action:?}");
            assert!(!policy.egress_drop_icmp);
        }
    }

    #[test]
    fn the_inbound_default_can_be_stated_apart_from_the_default_action() {
        use InboundDefault::{Allow, Drop};
        for (action, stated, older, closed) in [
            (ActionName::Drop, Some(Allow), false, false),
            (ActionName::Drop, Some(Drop), false, true),
            (ActionName::Pass, Some(Drop), false, true),
            (ActionName::Pass, Some(Allow), false, false),
            (ActionName::Pass, None, true, true),
        ] {
            let (mut t, port) = one_port();
            t.add_security_group(SecurityGroup {
                default_action: action,
                inbound_default: stated,
                egress_default_drop: older,
                stateful: false,
                ..sg("sg", vec![])
            })
            .unwrap();
            t.set_port_security_group(&port, Some("sg")).unwrap();
            let policy = port_policy(&t);
            assert_eq!(policy.default_action, action);
            assert_eq!(policy.egress_default_drop, closed, "{action:?} {stated:?}");
            // Closed without state would refuse the answers to the guest, too.
            assert_eq!(policy.stateful, closed, "{action:?} {stated:?}");
            // And what was stated survives a snapshot.
            let restored = Topology::from_snapshot(&t.to_snapshot());
            assert_eq!(restored.security_group("sg"), t.security_group("sg"));
        }
        let mut t = Topology::new();
        assert!(
            t.add_security_group(SecurityGroup {
                inbound_default: Some(Allow),
                egress_default_drop: true,
                ..sg("sg", vec![])
            })
            .is_err()
        );
    }

    #[test]
    fn names_what_is_closed_by_its_default_action_alone() {
        let mut t = Topology::new();
        for (name, default_action, inbound_default, egress_default_drop) in [
            ("implied", ActionName::Drop, None, false),
            (
                "stated",
                ActionName::Drop,
                Some(InboundDefault::Drop),
                false,
            ),
            ("older", ActionName::Drop, None, true),
            ("open", ActionName::Pass, None, false),
        ] {
            t.add_security_group(SecurityGroup {
                default_action,
                inbound_default,
                egress_default_drop,
                ..sg(name, vec![])
            })
            .unwrap();
        }
        t.add_network(Network {
            default_action: ActionName::Drop,
            ..network(5000, "blue", "192.168.100.0/24")
        })
        .unwrap();
        assert_eq!(
            t.closed_by_default_action(),
            [r#"network "blue""#, r#"security group "implied""#]
        );
    }

    /// Every address the guest may answer from, and a link-local one, so that
    /// its IPv6 side is never left unbound.
    #[test]
    fn a_port_is_bound_to_all_its_addresses_in_both_families() {
        let (mut t, port) = one_port();
        t.add_subnet(Subnet {
            id: "v6".into(),
            vni: 5000,
            cidr: SubnetCidr::V6(velstra_common::parse_cidr_v6("fd00:1::/64").unwrap()),
            gateway: None,
            pool: None,
            enable_dhcp: false,
        })
        .unwrap();
        let bound = |t: &Topology| t.derive("h1").unwrap().interfaces[0].bind_addresses.clone();
        let own = t.ports()[0].clone();
        let link_local = velstra_config::link_local_of(own.mac).to_string();
        assert_eq!(bound(&t), [own.ip.to_string(), link_local.clone()]);
        let v6 = t.bind_port_subnet(&port, "v6", None).unwrap().addr;
        assert_eq!(bound(&t), [own.ip.to_string(), v6.to_string(), link_local]);
    }

    #[test]
    fn a_group_can_deny_inbound_and_leave_outbound_open() {
        let (mut t, port) = one_port();
        t.add_security_group(SecurityGroup {
            default_action: ActionName::Pass,
            egress_default_drop: true,
            ..sg("sg", vec![])
        })
        .unwrap();
        t.set_port_security_group(&port, Some("sg")).unwrap();
        let policy = port_policy(&t);
        assert_eq!(policy.default_action, ActionName::Pass);
        assert!(policy.egress_default_drop);
    }

    #[test]
    fn drop_icmp_covers_both_directions_of_a_guest() {
        let (mut t, port) = one_port();
        t.add_security_group(SecurityGroup {
            default_action: ActionName::Pass,
            drop_icmp: true,
            ..sg("sg", vec![])
        })
        .unwrap();
        t.set_port_security_group(&port, Some("sg")).unwrap();
        let policy = port_policy(&t);
        assert!(policy.drop_icmp && policy.egress_drop_icmp);
        assert!(!policy.egress_default_drop);
    }

    #[test]
    fn a_networks_own_policy_covers_both_directions() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_network(Network {
            default_action: ActionName::Drop,
            drop_icmp: true,
            ..network(5000, "blue", "192.168.100.0/24")
        })
        .unwrap();
        t.create_port(5000, "h1", "tapA", None, None, None).unwrap();
        let policy = port_policy(&t);
        assert!(policy.egress_default_drop && policy.egress_drop_icmp);
    }

    #[test]
    fn colocated_ports_get_neighbors_without_remote_tunnels() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_network(network(5000, "blue", "192.168.100.0/24"))
            .unwrap();
        let a = t.create_port(5000, "h1", "tapA", None, None, None).unwrap();
        let b = t.create_port(5000, "h1", "tapB", None, None, None).unwrap();
        let cfg = t.derive("h1").unwrap();
        assert!(cfg.neighbors.iter().any(|n| n.ip == a.ip.to_string()));
        assert!(cfg.neighbors.iter().any(|n| n.ip == b.ip.to_string()));
        assert!(cfg.tunnels.is_empty());
        assert!(cfg.srv6_routes.is_empty());
    }

    #[test]
    fn derives_local_interface_and_remote_tunnel_neighbor() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_host(host("h2", "10.10.0.2", 0x22)).unwrap();
        t.add_network(network(5000, "blue", "192.168.100.0/24"))
            .unwrap();

        let pa = t.create_port(5000, "h1", "tapA", None, None, None).unwrap(); // .1 on h1
        let pb = t.create_port(5000, "h2", "tapB", None, None, None).unwrap(); // .2 on h2

        // --- h1's derived config ---
        let cfg = t.derive("h1").unwrap();
        let rt = cfg.resolve().expect("derived config must be valid");

        // Overlay endpoint is h1's.
        let ov = rt.overlay.as_ref().unwrap();
        assert_eq!(ov.local_vtep_ip, [10, 10, 0, 1]);

        // One policy for the participating network (id == vni).
        assert!(rt.policies.iter().any(|p| p.id == 5000));

        // Local port pa → an interface binding on tapA, vni 5000.
        let iface = rt.interfaces.iter().find(|i| i.name == "tapA").unwrap();
        assert_eq!(iface.policy, 5000);
        assert_eq!(iface.vni, 5000);
        assert!(!iface.dhcp_client, "tenant taps are not local DHCP clients");
        // The remote port (pb on h2) is NOT a local interface here.
        assert!(!rt.interfaces.iter().any(|i| i.name == "tapB"));

        // Remote port pb → a tunnel to h2's VTEP + an ARP neighbour.
        assert_eq!(rt.tunnels.len(), 1);
        let tun = &rt.tunnels[0];
        assert_eq!(tun.vni, 5000);
        assert_eq!(tun.inner_dst.octets, pb.ip.octets());
        assert_eq!(tun.inner_dst.prefix, 32);
        assert_eq!(tun.remote_vtep_ip, [10, 10, 0, 2]);
        assert_eq!(tun.outer_dst_mac, [0x02, 0, 0, 0, 0, 0x22]); // h2's underlay MAC

        assert_eq!(rt.neighbors.len(), 1);
        assert_eq!(rt.neighbors[0].ip, pb.ip.octets());
        assert_eq!(rt.neighbors[0].mac, [0x02, 0x00, 192, 168, 100, 2]);

        // Symmetry: h2 sees pa as the remote tunnel/neighbour, pb as local.
        let cfg2 = t.derive("h2").unwrap().resolve().unwrap();
        assert!(cfg2.interfaces.iter().any(|i| i.name == "tapB"));
        assert_eq!(cfg2.tunnels[0].inner_dst.octets, pa.ip.octets());
        assert_eq!(cfg2.tunnels[0].remote_vtep_ip, [10, 10, 0, 1]);
    }

    #[test]
    fn host_without_ports_on_a_network_gets_no_tunnel_to_it() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_host(host("h2", "10.10.0.2", 0x22)).unwrap();
        t.add_host(host("h3", "10.10.0.3", 0x33)).unwrap();
        t.add_network(network(5000, "blue", "192.168.100.0/24"))
            .unwrap();
        t.create_port(5000, "h1", "tapA", None, None, None).unwrap();
        t.create_port(5000, "h2", "tapB", None, None, None).unwrap();

        // h3 has no port on network 5000 → it gets no policy, no tunnels.
        let cfg3 = t.derive("h3").unwrap().resolve().unwrap();
        assert!(cfg3.tunnels.is_empty());
        assert!(cfg3.neighbors.is_empty());
        assert!(cfg3.interfaces.is_empty());
        // Only the implicit default policy 0 remains.
        assert_eq!(cfg3.policies.len(), 1);
        assert_eq!(cfg3.policies[0].id, 0);
    }

    #[test]
    fn snapshot_roundtrip_is_lossless() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_network(network(5000, "blue", "192.168.100.0/24"))
            .unwrap();
        let p = t.create_port(5000, "h1", "tapA", None, None, None).unwrap();

        let snap = t.to_snapshot();
        let restored = Topology::from_snapshot(&snap);
        // Same derived config and same port identity after a round-trip.
        assert_eq!(derive_configs_str(&t), derive_configs_str(&restored));
        assert_eq!(restored.ports(), &[p]);
    }

    // Small helper: a stable string view of a host's derived config for equality.
    fn derive_configs_str(t: &Topology) -> Vec<String> {
        let mut hosts: Vec<_> = t.hosts().map(|h| h.id.clone()).collect();
        hosts.sort();
        hosts
            .iter()
            .map(|id| format!("{:?}", t.derive(id)))
            .collect()
    }

    #[test]
    fn removing_a_port_withdraws_it_from_peer_configs() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_host(host("h2", "10.10.0.2", 0x22)).unwrap();
        t.add_network(network(5000, "blue", "192.168.100.0/24"))
            .unwrap();
        t.create_port(5000, "h1", "tapA", None, None, None).unwrap();
        let pb = t.create_port(5000, "h2", "tapB", None, None, None).unwrap();

        assert_eq!(t.derive("h1").unwrap().resolve().unwrap().tunnels.len(), 1);
        assert!(t.remove_port(&pb.id));
        // h1 no longer tunnels to the removed peer.
        let cfg = t.derive("h1").unwrap().resolve().unwrap();
        assert!(cfg.tunnels.is_empty());
        assert!(cfg.neighbors.is_empty());
    }

    #[test]
    fn migrating_a_port_preserves_identity_and_repoints_peers() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_host(host("h2", "10.10.0.2", 0x22)).unwrap();
        t.add_host(host("h3", "10.10.0.3", 0x33)).unwrap();
        t.add_network(network(5000, "blue", "192.168.100.0/24"))
            .unwrap();
        // pa lives on h1; pc gives h3 a port on the network so it tunnels to pa.
        let pa = t.create_port(5000, "h1", "tapA", None, None, None).unwrap();
        t.create_port(5000, "h3", "tapC", None, None, None).unwrap();

        // Before: h3 tunnels to pa via h1's VTEP.
        let h3 = t.derive("h3").unwrap().resolve().unwrap();
        assert_eq!(h3.tunnels[0].inner_dst.octets, pa.ip.octets());
        assert_eq!(h3.tunnels[0].remote_vtep_ip, [10, 10, 0, 1]); // h1

        // Migrate pa from h1 to h2 with a new tap.
        let moved = t.migrate_port(&pa.id, "h2", "tapA2").unwrap();
        // Identity preserved: same id, ip, mac, vni.
        assert_eq!(moved.id, pa.id);
        assert_eq!(moved.ip, pa.ip);
        assert_eq!(moved.mac, pa.mac);
        assert_eq!(moved.host, "h2");
        assert_eq!(moved.tap, "tapA2");

        // After: the port is local on h2 (interface tapA2), and h3's tunnel to it
        // now points at h2's VTEP — same inner IP/MAC.
        let h2 = t.derive("h2").unwrap().resolve().unwrap();
        assert!(h2.interfaces.iter().any(|i| i.name == "tapA2"));
        let h3 = t.derive("h3").unwrap().resolve().unwrap();
        assert_eq!(h3.tunnels[0].inner_dst.octets, pa.ip.octets());
        assert_eq!(h3.tunnels[0].remote_vtep_ip, [10, 10, 0, 2]); // now h2
        // h1 no longer hosts it locally.
        let h1 = t.derive("h1").unwrap().resolve().unwrap();
        assert!(!h1.interfaces.iter().any(|i| i.name == "tapA"));

        // Unknown host / port are errors.
        assert!(t.migrate_port(&pa.id, "ghost", "tap").is_err());
        assert!(t.migrate_port("port-nope", "h2", "tap").is_err());
    }

    #[test]
    fn port_policy_decouples_from_vni() {
        // M4: a port may carry a security-group policy distinct from its VNI. The
        // derived interface then binds that policy while staying on the VNI's
        // overlay segment — the eBPF IFACE_POLICY vs IFACE_VNI split the model now
        // exposes.
        let mut t = Topology::new();
        t.add_host(host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_network(network(5000, "blue", "192.168.100.0/24"))
            .unwrap();

        // Explicit security-group policy 42, on VNI 5000.
        let p = t
            .create_port(5000, "h1", "tapSG", None, Some(42), None)
            .unwrap();
        assert_eq!(p.effective_policy(), 42);

        let cfg = t.derive("h1").unwrap();
        let iface = cfg.interfaces.iter().find(|i| i.name == "tapSG").unwrap();
        assert_eq!(
            iface.policy, 42,
            "interface firewall policy == security group"
        );
        assert_eq!(
            iface.vni,
            Some(5000),
            "…while staying on VNI 5000's segment"
        );

        // The default (policy = None) still collapses to the VNI.
        let d = t
            .create_port(5000, "h1", "tapDef", None, None, None)
            .unwrap();
        assert_eq!(d.effective_policy(), 5000);

        // Survives a snapshot round-trip.
        let restored = Topology::from_snapshot(&t.to_snapshot());
        let rp = restored.ports().iter().find(|q| q.id == p.id).unwrap();
        assert_eq!(rp.policy, Some(42));
    }

    // === B5: security groups ================================================

    /// A `[[port_rule]]`-shaped rule for tests.
    fn rule(proto: velstra_config::ProtoName, port: u16, action: ActionName) -> PortRule {
        PortRule {
            name: String::new(),
            icmp_type: None,
            src_mac: None,
            in_interface: None,
            family: None,
            direction: None,
            proto,
            port,
            action,
            log: false,
            dst: None,
            dst_local: false,
            limit: None,
            burst: None,
            src: None,
        }
    }

    fn sg(name: &str, rules: Vec<PortRule>) -> SecurityGroup {
        SecurityGroup {
            name: name.to_string(),
            default_action: ActionName::Drop,
            inbound_default: None,
            egress_default_drop: false,
            drop_icmp: false,
            stateful: true,
            blocklist: Vec::new(),
            rules,
        }
    }

    #[test]
    fn security_group_policy_id_is_deterministic_ordered_and_in_band() {
        use velstra_config::ProtoName;

        // Same name → same id, every time and regardless of the rules it carries.
        let a1 = security_group_policy_id("web");
        let a2 = security_group_policy_id("web");
        assert_eq!(a1, a2);
        assert_eq!(
            sg("web", vec![rule(ProtoName::Tcp, 80, ActionName::Pass)]).policy_id(),
            sg("web", vec![]).policy_id(),
            "id depends only on the name, not the rules — stable across edits"
        );

        // Different names → (almost surely) different ids.
        assert_ne!(a1, security_group_policy_id("db"));

        // Every id lands in the reserved band, so it can never collide with a
        // VNI-derived policy id (all ≤ 24 bits, i.e. < the band base).
        for name in ["web", "db", "", "a-very-long-security-group-name-42"] {
            let pid = security_group_policy_id(name);
            assert!(pid >= SECURITY_GROUP_POLICY_BASE);
            assert!(pid > EVPN_RESERVED_VNI_BASE);
            assert!(pid > 0xFF_FFFF, "must sit above the whole 24-bit VNI space");
        }
    }

    #[test]
    fn add_security_group_refuses_an_empty_name_and_restates_an_existing_one() {
        let mut t = Topology::new();
        assert!(t.add_security_group(sg("", vec![])).is_err()); // empty name
        t.add_security_group(sg("web", vec![])).unwrap();
        // Restating is how a declarative control plane keeps a group current;
        // refusing it left "these are the rules now" inexpressible.
        t.add_security_group(sg("web", vec![])).unwrap();
        assert_eq!(
            t.security_groups().count(),
            1,
            "a restatement made a second group"
        );
        // A distinct name is accepted and both are retrievable.
        t.add_security_group(sg("db", vec![])).unwrap();
        assert!(t.security_group("web").is_some());
        assert_eq!(t.security_groups().count(), 2);
        assert!(t.security_group("missing").is_none());
    }

    #[test]
    fn bind_and_unbind_port_resolves_security_group_policy_id() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        t.add_security_group(sg("web", vec![])).unwrap();
        let p = t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        assert_eq!(p.effective_policy(), 100); // defaults to the VNI

        // Bind → the port's policy is the group's deterministic id.
        let bound = t.set_port_security_group(&p.id, Some("web")).unwrap();
        assert_eq!(bound.policy, Some(security_group_policy_id("web")));
        assert_eq!(bound.effective_policy(), security_group_policy_id("web"));

        // Unbind → back to the VNI default.
        let cleared = t.set_port_security_group(&p.id, None).unwrap();
        assert_eq!(cleared.policy, None);
        assert_eq!(cleared.effective_policy(), 100);

        // Unknown port / group are errors.
        assert!(t.set_port_security_group("nope", Some("web")).is_err());
        assert!(t.set_port_security_group(&p.id, Some("ghost")).is_err());
    }

    #[test]
    fn derive_emits_bound_security_group_as_a_resolvable_policy() {
        use velstra_common::ip_proto;
        use velstra_config::ProtoName;

        let mut t = Topology::new();
        t.add_host(host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_network(network(5000, "blue", "192.168.100.0/24"))
            .unwrap();
        // A "web" group: default-drop, allow tcp/80, block tcp/22.
        t.add_security_group(sg(
            "web",
            vec![
                rule(ProtoName::Tcp, 80, ActionName::Pass),
                rule(ProtoName::Tcp, 22, ActionName::Drop),
            ],
        ))
        .unwrap();

        let p = t.create_port(5000, "h1", "tapW", None, None, None).unwrap();
        t.set_port_security_group(&p.id, Some("web")).unwrap();
        let pid = security_group_policy_id("web");

        let cfg = t.derive("h1").unwrap();
        // The derived config now RESOLVES — before B5 a decoupled port policy had
        // no `[[policy]]` block and `resolve()` would reject the dangling id.
        let rt = cfg
            .resolve()
            .expect("bound security group makes derive resolvable");

        // The interface binds the group's policy id while staying on the VNI.
        let iface = rt.interfaces.iter().find(|i| i.name == "tapW").unwrap();
        assert_eq!(iface.policy, pid);
        assert_eq!(iface.vni, 5000);

        // A `[[policy]]` for the group carries its rules (stateful, tcp/80 pass,
        // tcp/22 drop) — plus the network's own policy (id == vni).
        let gp = rt.policies.iter().find(|pl| pl.id == pid).unwrap();
        assert!(gp.global.has_flag(velstra_common::ConfigFlags::STATEFUL));
        assert!(gp.port_rules.iter().any(|r| {
            r.key == velstra_common::PortKey::new(ip_proto::TCP, 80)
                && r.action == velstra_common::Action::Pass
        }));
        assert!(gp.port_rules.iter().any(|r| {
            r.key == velstra_common::PortKey::new(ip_proto::TCP, 22)
                && r.action == velstra_common::Action::Drop
        }));
        assert!(rt.policies.iter().any(|pl| pl.id == 5000));
    }

    #[test]
    fn one_group_bound_by_many_ports_emits_a_single_policy_block() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_network(network(5000, "blue", "192.168.100.0/24"))
            .unwrap();
        t.add_security_group(sg("web", vec![])).unwrap();
        for tap in ["tapA", "tapB", "tapC"] {
            let p = t.create_port(5000, "h1", tap, None, None, None).unwrap();
            t.set_port_security_group(&p.id, Some("web")).unwrap();
        }
        let pid = security_group_policy_id("web");
        let rt = t.derive("h1").unwrap().resolve().unwrap();
        assert_eq!(
            rt.policies.iter().filter(|pl| pl.id == pid).count(),
            1,
            "the group is emitted exactly once, no matter how many ports bind it"
        );
    }

    #[test]
    fn remove_security_group_is_blocked_while_a_port_binds_it() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        t.add_security_group(sg("web", vec![])).unwrap();
        let p = t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        t.set_port_security_group(&p.id, Some("web")).unwrap();

        // Bound → removal refused.
        assert!(t.remove_security_group("web").is_err());
        // Rebind away, then removal succeeds and reports existence.
        t.set_port_security_group(&p.id, None).unwrap();
        assert!(t.remove_security_group("web").unwrap());
        // Removing a non-existent group reports "did not exist".
        assert!(!t.remove_security_group("web").unwrap());
    }

    #[test]
    fn security_groups_survive_a_snapshot_roundtrip() {
        use velstra_config::ProtoName;

        let mut t = Topology::new();
        t.add_host(host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_network(network(5000, "blue", "192.168.100.0/24"))
            .unwrap();
        let mut g = sg("web", vec![rule(ProtoName::Tcp, 443, ActionName::Pass)]);
        g.blocklist = vec!["203.0.113.0/24".to_string()];
        t.add_security_group(g.clone()).unwrap();
        let p = t.create_port(5000, "h1", "tapW", None, None, None).unwrap();
        t.set_port_security_group(&p.id, Some("web")).unwrap();

        let restored = Topology::from_snapshot(&t.to_snapshot());
        // The group came back verbatim…
        assert_eq!(restored.security_group("web"), Some(&g));
        // …the port's binding survived…
        let rp = restored.ports().iter().find(|q| q.id == p.id).unwrap();
        assert_eq!(rp.policy, Some(security_group_policy_id("web")));
        // …and the derived config is byte-identical across the round-trip.
        assert_eq!(
            format!("{:?}", t.derive("h1")),
            format!("{:?}", restored.derive("h1"))
        );
    }

    // === D2: first-class subnets + IPAM =====================================

    use velstra_common::parse_cidr_v6;

    /// Declaring a subnet again is how a reconciler works, and moving its
    /// gateway must not leak the old one out of the pool.
    #[test]
    fn declaring_a_subnet_again_restates_it_rather_than_failing() {
        let mut t = topo_with_segments();
        let mut s1 = v4_subnet("s1", 10100, "192.168.50.0/24");
        s1.gateway = Some(ip("192.168.50.1"));
        t.add_subnet(s1.clone()).unwrap();
        t.add_subnet(s1).expect("restating a subnet must not fail");

        // Move the gateway. The address the old one held has to come back, or a
        // subnet fills faster than it should with nothing holding the gap.
        let mut moved = v4_subnet("s1", 10100, "192.168.50.0/24");
        moved.gateway = Some(ip("192.168.50.254"));
        t.add_subnet(moved).unwrap();
        assert_eq!(
            t.allocate("s1", Some(ip("192.168.50.1"))).unwrap(),
            ip("192.168.50.1"),
            "the previous gateway's reservation outlived the gateway"
        );
        assert!(
            t.allocate("s1", Some(ip("192.168.50.254"))).is_err(),
            "the new gateway was handed out"
        );
    }

    /// The one restatement that cannot be honoured: moving the range out from
    /// under addresses already allocated from it.
    #[test]
    fn a_subnet_cidr_cannot_move_out_from_under_its_addresses() {
        let mut t = topo_with_segments();
        t.add_subnet(v4_subnet("s1", 10100, "192.168.50.0/24"))
            .unwrap();
        // With nothing allocated, a re-range is fine — this is a subnet an
        // operator is still setting up.
        t.add_subnet(v4_subnet("s1", 10100, "192.168.60.0/24"))
            .expect("an empty subnet may be re-ranged");

        t.allocate("s1", Some(ip("192.168.60.5"))).unwrap();
        let err = t
            .add_subnet(v4_subnet("s1", 10100, "192.168.70.0/24"))
            .expect_err("the range moved out from under an allocated address");
        assert!(err.to_string().contains("outside it"), "{err}");
    }

    fn v4_subnet(id: &str, vni: u32, cidr: &str) -> Subnet {
        Subnet {
            id: id.to_string(),
            vni,
            cidr: SubnetCidr::V4(parse_cidr_v4(cidr).unwrap()),
            gateway: None,
            pool: None,
            enable_dhcp: false,
        }
    }

    fn v6_subnet(id: &str, vni: u32, cidr: &str) -> Subnet {
        Subnet {
            id: id.to_string(),
            vni,
            cidr: SubnetCidr::V6(parse_cidr_v6(cidr).unwrap()),
            gateway: None,
            pool: None,
            enable_dhcp: false,
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn add_subnet_validates_id_network_gateway_and_pool() {
        let mut t = Topology::new();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();

        // Empty id and unknown network. A duplicate id is *not* here: adding a
        // subnet again is a restatement, covered by its own test below.
        assert!(t.add_subnet(v4_subnet("", 100, "10.0.0.0/24")).is_err());
        assert!(
            t.add_subnet(v4_subnet("s-ghost", 999, "10.0.0.0/24"))
                .is_err()
        );
        t.add_subnet(v4_subnet("s1", 100, "192.168.50.0/24"))
            .unwrap();
        t.add_subnet(v4_subnet("s1", 100, "192.168.50.0/24"))
            .expect("restating a subnet must not fail");

        // Gateway outside the CIDR (and wrong-family gateway) are rejected.
        let mut bad_gw = v4_subnet("s2", 100, "192.168.60.0/24");
        bad_gw.gateway = Some(ip("10.9.9.1"));
        assert!(t.add_subnet(bad_gw).is_err());
        let mut wrong_family = v4_subnet("s3", 100, "192.168.60.0/24");
        wrong_family.gateway = Some(ip("2001:db8::1"));
        assert!(t.add_subnet(wrong_family).is_err());

        // Inverted / out-of-CIDR pools are rejected.
        let mut inverted = v4_subnet("s4", 100, "192.168.60.0/24");
        inverted.pool = Some(AllocRange {
            start: ip("192.168.60.100"),
            end: ip("192.168.60.10"),
        });
        assert!(t.add_subnet(inverted).is_err());
        let mut out_of_cidr = v4_subnet("s5", 100, "192.168.60.0/24");
        out_of_cidr.pool = Some(AllocRange {
            start: ip("192.168.60.10"),
            end: ip("192.168.99.10"),
        });
        assert!(t.add_subnet(out_of_cidr).is_err());

        // Listing and per-network views.
        assert!(t.subnet("s1").is_some());
        assert_eq!(t.subnets().count(), 1);
        assert_eq!(t.network_subnets(100).count(), 1);
        assert_eq!(t.network_subnets(999).count(), 0);
    }

    #[test]
    fn ipam_allocates_deterministically_skips_gateway_and_reports_exhaustion() {
        let mut t = Topology::new();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        // A /29 with a gateway at .1: usable pool is .1..=.6 minus the gateway.
        let mut s = v4_subnet("s1", 100, "192.168.50.0/29");
        s.gateway = Some(ip("192.168.50.1"));
        t.add_subnet(s).unwrap();

        // The gateway (.1) is reserved, so the first hand-out is .2, then .3…
        assert_eq!(t.allocate("s1", None).unwrap(), ip("192.168.50.2"));
        assert_eq!(t.allocate("s1", None).unwrap(), ip("192.168.50.3"));

        // A specific request is honoured, then excluded.
        assert_eq!(
            t.allocate("s1", Some(ip("192.168.50.5"))).unwrap(),
            ip("192.168.50.5")
        );
        // Re-requesting an allocated address fails; so does the gateway and an
        // address outside the pool / subnet.
        assert!(t.allocate("s1", Some(ip("192.168.50.5"))).is_err());
        assert!(t.allocate("s1", Some(ip("192.168.50.1"))).is_err()); // gateway
        assert!(t.allocate("s1", Some(ip("192.168.50.7"))).is_err()); // broadcast (out of pool)
        assert!(t.allocate("s1", Some(ip("10.0.0.9"))).is_err()); // out of subnet

        // Drain the rest of the pool (.4, .6) then exhaust.
        assert_eq!(t.allocate("s1", None).unwrap(), ip("192.168.50.4"));
        assert_eq!(t.allocate("s1", None).unwrap(), ip("192.168.50.6"));
        assert!(t.allocate("s1", None).is_err()); // exhausted

        // Releasing frees the address for re-allocation; a no-op release is false.
        assert!(t.release("s1", ip("192.168.50.4")));
        assert!(!t.release("s1", ip("192.168.50.4")));
        assert_eq!(t.allocate("s1", None).unwrap(), ip("192.168.50.4"));
    }

    #[test]
    fn port_binds_dual_stack_addresses_from_v4_and_v6_subnets() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        let mut s4 = v4_subnet("s4", 100, "192.168.50.0/24");
        s4.gateway = Some(ip("192.168.50.1"));
        let mut s6 = v6_subnet("s6", 100, "2001:db8::/64");
        s6.gateway = Some(ip("2001:db8::1"));
        t.add_subnet(s4).unwrap();
        t.add_subnet(s6).unwrap();

        let p = t.create_port(100, "h1", "tap0", None, None, None).unwrap();

        // Bind a v4 and a v6 address → a dual-stack port.
        let a4 = t.bind_port_subnet(&p.id, "s4", None).unwrap();
        let a6 = t.bind_port_subnet(&p.id, "s6", None).unwrap();
        assert_eq!(a4.addr, ip("192.168.50.2")); // .1 gateway reserved
        assert_eq!(a6.addr, ip("2001:db8::2")); // ::1 gateway reserved
        assert!(a4.addr.is_ipv4() && a6.addr.is_ipv6());

        // port_addrs returns both, deterministically sorted by (subnet, addr).
        let addrs = t.port_addrs(&p.id);
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0], a4); // "s4" < "s6"
        assert_eq!(addrs[1], a6);

        // Binding requires the subnet be on the port's network.
        t.add_network(network(200, "red", "10.1.0.0/24")).unwrap();
        t.add_subnet(v4_subnet("s-other", 200, "10.1.0.0/24"))
            .unwrap();
        assert!(t.bind_port_subnet(&p.id, "s-other", None).is_err());
        // Unknown port / subnet are errors.
        assert!(t.bind_port_subnet("nope", "s4", None).is_err());
        assert!(t.bind_port_subnet(&p.id, "ghost", None).is_err());
    }

    #[test]
    fn unbind_and_remove_port_release_ipam_addresses() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        t.add_subnet(v4_subnet("s4", 100, "192.168.50.0/24"))
            .unwrap();
        let p = t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        let a = t.bind_port_subnet(&p.id, "s4", None).unwrap();

        // Unbind only succeeds for the owning port; a wrong owner is a no-op.
        assert!(!t.unbind_port_address("someone-else", "s4", a.addr));
        assert!(t.unbind_port_address(&p.id, "s4", a.addr));
        assert!(t.port_addrs(&p.id).is_empty());
        // The address is free again after unbind.
        assert_eq!(t.allocate("s4", Some(a.addr)).unwrap(), a.addr);
        t.release("s4", a.addr);

        // Removing the port releases everything it held.
        let a2 = t.bind_port_subnet(&p.id, "s4", None).unwrap();
        assert!(!t.port_addrs(&p.id).is_empty());
        assert!(t.remove_port(&p.id));
        assert!(t.port_addrs(&p.id).is_empty());
        assert_eq!(t.allocate("s4", Some(a2.addr)).unwrap(), a2.addr); // freed
    }

    #[test]
    fn remove_subnet_blocked_while_allocated_gateway_does_not_block() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        let mut s = v4_subnet("s4", 100, "192.168.50.0/24");
        s.gateway = Some(ip("192.168.50.1"));
        t.add_subnet(s).unwrap();

        // A gateway-only subnet still removes (the reservation doesn't block).
        assert!(t.subnet("s4").is_some());
        // Allocate → removal blocked.
        let addr = t.allocate("s4", None).unwrap();
        assert!(t.remove_subnet("s4").is_err());
        // Release → removal succeeds and reports existence.
        t.release("s4", addr);
        assert!(t.remove_subnet("s4").unwrap());
        // Removing a non-existent subnet reports "did not exist".
        assert!(!t.remove_subnet("s4").unwrap());
    }

    #[test]
    fn remove_network_blocked_while_a_subnet_references_it() {
        let mut t = Topology::new();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        t.add_subnet(v4_subnet("s4", 100, "192.168.50.0/24"))
            .unwrap();
        // The subnet keeps the network alive.
        assert!(t.remove_network(100).is_err());
        assert!(t.remove_subnet("s4").unwrap());
        assert!(t.remove_network(100).unwrap());
    }

    #[test]
    fn subnets_and_ipam_survive_a_snapshot_roundtrip() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        let mut s4 = v4_subnet("s4", 100, "192.168.50.0/24");
        s4.gateway = Some(ip("192.168.50.1"));
        s4.enable_dhcp = true;
        s4.pool = Some(AllocRange {
            start: ip("192.168.50.10"),
            end: ip("192.168.50.20"),
        });
        let mut s6 = v6_subnet("s6", 100, "2001:db8::/64");
        s6.gateway = Some(ip("2001:db8::1"));
        t.add_subnet(s4.clone()).unwrap();
        t.add_subnet(s6).unwrap();

        let p = t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        let a4 = t.bind_port_subnet(&p.id, "s4", None).unwrap(); // .10 (pool start)
        let a6 = t.bind_port_subnet(&p.id, "s6", None).unwrap(); // ::2
        let reserved = t.allocate("s4", Some(ip("192.168.50.15"))).unwrap();
        assert_eq!(a4.addr, ip("192.168.50.10"));

        let restored = Topology::from_snapshot(&t.to_snapshot());

        // Subnet came back verbatim (CIDR, gateway, pool, dhcp flag).
        assert_eq!(restored.subnet("s4"), t.subnet("s4"));
        assert_eq!(restored.subnet("s4").unwrap(), &s4);
        assert!(restored.subnet("s6").unwrap().cidr.is_v6());

        // The port's dual-stack bindings survived.
        let addrs = restored.port_addrs(&p.id);
        assert!(
            addrs
                .iter()
                .any(|x| x.addr == a4.addr && x.subnet_id == "s4")
        );
        assert!(
            addrs
                .iter()
                .any(|x| x.addr == a6.addr && x.subnet_id == "s6")
        );

        // The used-address set is preserved: none of the live addresses (gateway,
        // port bindings, standalone reservation) can be re-handed-out, so the next
        // free v4 address is .11 (pool = .10..=.20, .10 and .15 taken).
        assert!(restored.clone().allocate("s4", Some(a4.addr)).is_err());
        assert!(restored.clone().allocate("s4", Some(reserved)).is_err());
        assert_eq!(
            restored.clone().allocate("s4", None).unwrap(),
            ip("192.168.50.11")
        );
    }

    // === B6: floating IPs ===================================================

    #[test]
    fn floating_ip_allocation_is_ipam_backed_deterministic_and_exhaustible() {
        let mut t = Topology::new();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        // A /29 external subnet with a gateway at .1 → usable pool .1..=.6 minus
        // the gateway = five free addresses (.2..=.6).
        let mut ext = v4_subnet("ext", 100, "203.0.113.0/29");
        ext.gateway = Some(ip("203.0.113.1"));
        t.add_subnet(ext).unwrap();

        // Lowest free address first (.2; the gateway .1 is reserved), tagged with
        // the floating subnet's vni and its derived id.
        let f1 = t.allocate_floating_ip("ext", None).unwrap();
        assert_eq!(f1.addr, ip("203.0.113.2"));
        assert_eq!(f1.vni, 100);
        assert_eq!(f1.subnet_id, "ext");
        assert_eq!(f1.id, "fip-100-203.0.113.2");
        assert!(f1.association.is_none());

        // A specific request is honoured, then excluded from future hand-outs.
        let f2 = t
            .allocate_floating_ip("ext", Some(ip("203.0.113.5")))
            .unwrap();
        assert_eq!(f2.addr, ip("203.0.113.5"));
        let f3 = t.allocate_floating_ip("ext", None).unwrap();
        assert_eq!(f3.addr, ip("203.0.113.3")); // skips the taken .2 and .5

        // The floating address is reserved in IPAM — a port can't be handed it,
        // and re-requesting it as a floating IP fails.
        assert!(t.allocate("ext", Some(ip("203.0.113.2"))).is_err());
        assert!(
            t.allocate_floating_ip("ext", Some(ip("203.0.113.5")))
                .is_err()
        );
        // An unknown subnet is an error.
        assert!(t.allocate_floating_ip("ghost", None).is_err());

        // Drain the rest of the pool (.4, .6) then exhaust.
        t.allocate_floating_ip("ext", None).unwrap(); // .4
        t.allocate_floating_ip("ext", None).unwrap(); // .6
        assert!(t.allocate_floating_ip("ext", None).is_err()); // exhausted

        // Lookups.
        assert!(t.floating_ip(&f1.id).is_some());
        assert!(t.floating_ip("fip-100-203.0.113.99").is_none());
        assert_eq!(t.floating_ips().count(), 5);
    }

    #[test]
    fn associate_and_disassociate_validate_and_map_one_to_one() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        let mut ext = v4_subnet("ext", 100, "203.0.113.0/29");
        ext.gateway = Some(ip("203.0.113.1"));
        t.add_subnet(ext).unwrap();

        // A port holding the legacy fixed IP .10.
        let p = t
            .create_port(
                100,
                "h1",
                "tap0",
                Some("192.168.50.10".parse().unwrap()),
                None,
                None,
            )
            .unwrap();
        let f = t.allocate_floating_ip("ext", None).unwrap(); // .2

        // Associating to an address the port does not hold fails; so do an unknown
        // floating IP and an unknown port.
        assert!(
            t.associate_floating_ip(&f.id, &p.id, ip("192.168.50.99"))
                .is_err()
        );
        assert!(
            t.associate_floating_ip("nope", &p.id, ip("192.168.50.10"))
                .is_err()
        );
        assert!(
            t.associate_floating_ip(&f.id, "ghost", ip("192.168.50.10"))
                .is_err()
        );

        // Associate to the port's fixed address (1:1).
        let assoc = t
            .associate_floating_ip(&f.id, &p.id, ip("192.168.50.10"))
            .unwrap();
        let a = assoc.association.unwrap();
        assert_eq!(a.port_id, p.id);
        assert_eq!(a.fixed_addr, ip("192.168.50.10"));

        // Re-associating an already-associated floating IP fails (must clear it).
        assert!(
            t.associate_floating_ip(&f.id, &p.id, ip("192.168.50.10"))
                .is_err()
        );
        // A second floating IP can't map the same fixed address (1:1).
        let f2 = t.allocate_floating_ip("ext", None).unwrap();
        assert!(
            t.associate_floating_ip(&f2.id, &p.id, ip("192.168.50.10"))
                .is_err()
        );

        // port_floating_ips reflects the mapping.
        let mapped = t.port_floating_ips(&p.id);
        assert_eq!(mapped.len(), 1);
        assert_eq!(mapped[0].id, f.id);

        // Disassociate → the mapping clears; the floating IP stays allocated.
        let cleared = t.disassociate_floating_ip(&f.id).unwrap();
        assert!(cleared.association.is_none());
        assert!(t.port_floating_ips(&p.id).is_empty());
        assert!(t.floating_ip(&f.id).is_some());
        // Disassociating an unknown floating IP errors; a repeat is a no-op.
        assert!(t.disassociate_floating_ip("nope").is_err());
        assert!(t.disassociate_floating_ip(&f.id).is_ok());
    }

    #[test]
    fn floating_ip_maps_an_ipam_bound_fixed_address() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        t.add_subnet(v4_subnet("tenant", 100, "192.168.50.0/24"))
            .unwrap();
        t.add_subnet(v4_subnet("ext", 100, "203.0.113.0/29"))
            .unwrap();

        let p = t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        let bound = t.bind_port_subnet(&p.id, "tenant", None).unwrap(); // .1
        let f = t.allocate_floating_ip("ext", None).unwrap();

        // A floating IP can map an IPAM-bound fixed address the port holds (not
        // just the legacy Port::ip).
        let assoc = t.associate_floating_ip(&f.id, &p.id, bound.addr).unwrap();
        assert_eq!(assoc.association.unwrap().fixed_addr, bound.addr);
    }

    #[test]
    fn release_floating_ip_blocked_while_associated_then_frees_ipam() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        t.add_subnet(v4_subnet("ext", 100, "203.0.113.0/29"))
            .unwrap();
        let p = t
            .create_port(
                100,
                "h1",
                "tap0",
                Some("192.168.50.10".parse().unwrap()),
                None,
                None,
            )
            .unwrap();
        let f = t.allocate_floating_ip("ext", None).unwrap(); // .1
        t.associate_floating_ip(&f.id, &p.id, ip("192.168.50.10"))
            .unwrap();

        // Associated → release refused.
        assert!(t.release_floating_ip(&f.id).is_err());
        // Disassociate, then release frees the IPAM address for re-allocation.
        t.disassociate_floating_ip(&f.id).unwrap();
        assert!(t.release_floating_ip(&f.id).unwrap());
        assert!(t.floating_ip(&f.id).is_none());
        assert_eq!(t.allocate("ext", Some(f.addr)).unwrap(), f.addr);
        // Releasing a non-existent floating IP reports "did not exist".
        assert!(!t.release_floating_ip("nope").unwrap());
    }

    #[test]
    fn remove_port_disassociates_its_floating_ips() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        t.add_subnet(v4_subnet("ext", 100, "203.0.113.0/29"))
            .unwrap();
        let p = t
            .create_port(
                100,
                "h1",
                "tap0",
                Some("192.168.50.10".parse().unwrap()),
                None,
                None,
            )
            .unwrap();
        let f = t.allocate_floating_ip("ext", None).unwrap();
        t.associate_floating_ip(&f.id, &p.id, ip("192.168.50.10"))
            .unwrap();
        assert_eq!(t.port_floating_ips(&p.id).len(), 1);

        // Removing the port clears the association but leaves the floating IP
        // allocated (so it can be re-associated to another port).
        assert!(t.remove_port(&p.id));
        assert!(t.floating_ip(&f.id).unwrap().association.is_none());
        assert!(t.port_floating_ips(&p.id).is_empty());
        // The now-free floating IP can be released.
        assert!(t.release_floating_ip(&f.id).unwrap());
    }

    #[test]
    fn floating_ips_survive_a_snapshot_roundtrip() {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        t.add_subnet(v4_subnet("ext", 100, "203.0.113.0/29"))
            .unwrap();
        let p = t
            .create_port(
                100,
                "h1",
                "tap0",
                Some("192.168.50.10".parse().unwrap()),
                None,
                None,
            )
            .unwrap();
        // One associated floating IP and one free-standing one.
        let f_assoc = t.allocate_floating_ip("ext", None).unwrap(); // .1
        t.associate_floating_ip(&f_assoc.id, &p.id, ip("192.168.50.10"))
            .unwrap();
        let f_free = t.allocate_floating_ip("ext", None).unwrap(); // .2

        let restored = Topology::from_snapshot(&t.to_snapshot());

        // Both floating IPs came back verbatim, association included.
        assert_eq!(
            restored.floating_ip(&f_assoc.id),
            t.floating_ip(&f_assoc.id)
        );
        let ra = restored.floating_ip(&f_assoc.id).unwrap();
        assert_eq!(ra.vni, 100);
        let a = ra.association.as_ref().unwrap();
        assert_eq!(a.port_id, p.id);
        assert_eq!(a.fixed_addr, ip("192.168.50.10"));
        assert!(
            restored
                .floating_ip(&f_free.id)
                .unwrap()
                .association
                .is_none()
        );

        // The used-address set is preserved: neither floating address can be
        // re-handed-out after the failover.
        assert!(
            restored
                .clone()
                .allocate("ext", Some(f_assoc.addr))
                .is_err()
        );
        assert!(restored.clone().allocate("ext", Some(f_free.addr)).is_err());
        // And port_floating_ips still resolves the association post-restore.
        assert_eq!(restored.port_floating_ips(&p.id).len(), 1);
    }

    /// A one-host, one-network fabric with two ports, for the LBaaS tests.
    fn lb_fixture() -> (Topology, String, String) {
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 0x11)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        let a = t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        let b = t.create_port(100, "h1", "tap1", None, None, None).unwrap();
        (t, a.id, b.id)
    }

    fn lb(id: &str, vip: &str, members: Vec<LbMember>) -> LoadBalancer {
        LoadBalancer {
            id: id.into(),
            vni: 100,
            vip: vip.parse().unwrap(),
            port: 80,
            proto: ProtoName::Tcp,
            members,
            client_affinity: false,
        }
    }

    /// Every rejection here is a config the datapath would accept and then
    /// silently misbehave on — which is the whole point of modelling the VIP.
    #[test]
    fn load_balancer_validation_guards_the_datapath() {
        let (mut t, a, _b) = lb_fixture();
        let member = |id: &str| LbMember {
            port_id: id.into(),
            port: 8080,
            draining: false,
        };

        t.add_load_balancer(lb("web", "192.168.50.200", vec![member(&a)]))
            .unwrap();
        assert!(
            t.add_load_balancer(lb("web", "192.168.50.201", vec![]))
                .is_err()
        );

        // The service key is (vni, vip, port, proto): a second LB on the same
        // tuple would not conflict, it would overwrite the first in the map.
        let err = t
            .add_load_balancer(lb("web2", "192.168.50.200", vec![]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("already fronted by"), "{err}");

        // A VIP equal to a port's own address DNATs that port's traffic away
        // from it — the workload vanishes from its own network.
        let port_ip = t.ports().iter().find(|p| p.id == a).unwrap().ip.to_string();
        let err = t
            .add_load_balancer(lb("clash", &port_ip, vec![]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("address"), "{err}");

        // A member on another network is a tenant-isolation break, not a quirk.
        t.add_network(network(200, "green", "192.168.60.0/24"))
            .unwrap();
        let other = t.create_port(200, "h1", "tap9", None, None, None).unwrap();
        let err = t
            .add_load_balancer(lb("cross", "192.168.50.202", vec![member(&other.id)]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not 100"), "{err}");

        // UDP is fine; ICMP carries no ports, so the datapath cannot balance it.
        let mut icmp = lb("icmp", "192.168.50.203", vec![]);
        icmp.proto = ProtoName::Icmp;
        assert!(t.add_load_balancer(icmp).is_err());
        let mut zero = lb("zero", "192.168.50.204", vec![]);
        zero.port = 0;
        assert!(t.add_load_balancer(zero).is_err());
    }

    /// The datapath keys a service by the **ingress port's** policy id, which is
    /// the VNI only for ports with no security group — so a single VNI-scoped
    /// entry would leave every SG-bound port unable to reach its own VIP.
    #[test]
    fn derive_scopes_a_service_to_every_policy_on_the_segment() {
        let (mut t, a, b) = lb_fixture();
        t.add_security_group(SecurityGroup {
            name: "web".into(),
            default_action: ActionName::Pass,
            inbound_default: None,
            egress_default_drop: false,
            drop_icmp: false,
            stateful: true,
            blocklist: Vec::new(),
            rules: Vec::new(),
        })
        .unwrap();
        let sg_pid = t.security_groups().next().unwrap().policy_id();
        t.set_port_security_group(&b, Some("web")).unwrap();

        t.add_load_balancer(lb(
            "web",
            "192.168.50.200",
            vec![LbMember {
                port_id: a.clone(),
                port: 8080,
                draining: false,
            }],
        ))
        .unwrap();

        let cfg = t.derive("h1").unwrap();
        let mut policies: Vec<u32> = cfg.services.iter().map(|s| s.policy).collect();
        policies.sort_unstable();
        assert_eq!(policies, vec![100, sg_pid]);
        assert!(
            cfg.neighbors.iter().any(|n| {
                n.vni == 100 && n.ip == "192.168.50.200" && n.mac == "02:56:00:00:00:64"
            })
        );
        // Same pool under both scopings, resolved to the member port's address.
        let port_a_ip = t.ports().iter().find(|p| p.id == a).unwrap().ip.to_string();
        for svc in &cfg.services {
            assert_eq!(svc.vip, "192.168.50.200");
            assert_eq!(svc.backends.len(), 1);
            assert_eq!(svc.backends[0].ip, port_a_ip);
            assert_eq!(svc.backends[0].port, Some(8080));
        }

        t.add_ip_vrf(vrf(50100, "tenant-a", vec![100])).unwrap();
        assert!(
            t.derive("h1").unwrap().neighbors.iter().any(|n| {
                n.vni == 100 && n.ip == "192.168.50.200" && n.mac == "02:00:5e:00:00:aa"
            })
        );

        // Removing a member's port drains it from the pool instead of leaving a
        // member the derive silently skips.
        t.remove_port(&a);
        assert!(t.load_balancers().next().unwrap().members.is_empty());

        // And the whole service survives a cluster failover.
        let restored = Topology::from_snapshot(&t.to_snapshot());
        assert_eq!(
            restored.load_balancers().next().unwrap(),
            t.load_balancers().next().unwrap()
        );
        assert!(t.remove_load_balancer("web").unwrap());
        assert!(!t.remove_load_balancer("web").unwrap());
        assert!(
            !t.derive("h1")
                .unwrap()
                .neighbors
                .iter()
                .any(|n| n.ip == "192.168.50.200")
        );
    }

    /// Declaring an IP-VRF again is how a reconciler works.
    ///
    /// It was create-only in two ways at once — it refused its own `l3_vni` and
    /// its own networks on the second pass — so a level-triggered mirror above
    /// it could not work at all. Same change, and same reason, as `add_network`.
    #[test]
    fn declaring_an_ip_vrf_again_restates_it_rather_than_failing() {
        let mut t = topo_with_segments();
        t.add_ip_vrf(vrf(900_001, "tenant-a", vec![10100, 10200]))
            .unwrap();

        // The same statement twice.
        t.add_ip_vrf(vrf(900_001, "tenant-a", vec![10100, 10200]))
            .expect("restating an ip-vrf must not fail");

        // And a membership change is a restatement too — that is how a network
        // joins or leaves a router.
        t.add_ip_vrf(vrf(900_001, "tenant-a", vec![10100]))
            .expect("narrowing an ip-vrf's networks must not fail");
        assert_eq!(t.ip_vrfs.get(&900_001).unwrap().networks, vec![10100]);
    }

    /// The collisions that are still refused: somebody else's number, and
    /// somebody else's network.
    #[test]
    fn an_ip_vrf_may_not_take_another_ones_number_or_network() {
        let mut t = topo_with_segments();
        t.add_ip_vrf(vrf(900_001, "tenant-a", vec![10100])).unwrap();

        let same_number = t
            .add_ip_vrf(vrf(900_001, "tenant-b", vec![10200]))
            .expect_err("two tenants took one routed VNI");
        assert!(
            same_number.to_string().contains("tenant-a"),
            "{same_number}"
        );

        let same_network = t
            .add_ip_vrf(vrf(900_002, "tenant-b", vec![10100]))
            .expect_err("one network was routed by two ip-vrfs");
        assert!(
            same_network.to_string().contains("belongs to one"),
            "{same_network}"
        );
    }

    fn vrf(l3_vni: u32, name: &str, networks: Vec<u32>) -> IpVrf {
        IpVrf {
            l3_vni,
            name: name.into(),
            gateway_mac: [0x02, 0x00, 0x5e, 0x00, 0x00, 0xaa],
            networks,
        }
    }

    #[test]
    fn routed_guests_can_resolve_their_anycast_first_hop() {
        let mut t = topo_with_segments();
        t.add_host(host("h1", "10.10.0.1", 0x11)).unwrap();
        let mut routed = v4_subnet("routed", 10100, "10.100.0.0/24");
        routed.gateway = Some(ip("10.100.0.1"));
        t.add_subnet(routed).unwrap();
        let mut plain = v4_subnet("plain", 10300, "10.30.0.0/24");
        plain.gateway = Some(ip("10.30.0.1"));
        t.add_subnet(plain).unwrap();
        t.create_port(10100, "h1", "tapR", None, None, None)
            .unwrap();
        t.create_port(10300, "h1", "tapP", None, None, None)
            .unwrap();
        let before = t.derive("h1").unwrap();
        assert!(!before.neighbors.iter().any(|n| n.ip == "10.100.0.1"));

        t.add_ip_vrf(vrf(50100, "tenant-a", vec![10100, 10200]))
            .unwrap();
        let cfg = t.derive("h1").unwrap();
        assert!(
            cfg.neighbors.iter().any(|n| {
                n.vni == 10100 && n.ip == "10.100.0.1" && n.mac == "02:00:5e:00:00:aa"
            })
        );
        assert!(!cfg.neighbors.iter().any(|n| n.ip == "10.30.0.1"));
    }

    /// A topology with the three tenant segments the IP-VRF tests route over —
    /// an IP-VRF may only name networks that exist.
    fn topo_with_segments() -> Topology {
        let mut t = Topology::new();
        for (vni, cidr) in [(10100, "10.100.0.0/24"), (10200, "10.200.0.0/24")] {
            t.add_network(network(vni, "seg", cidr)).unwrap();
        }
        t.add_network(network(10300, "seg", "10.30.0.0/24"))
            .unwrap();
        t
    }

    /// A network in two routed contexts makes the tenant of a packet ambiguous,
    /// and the datapath would resolve it by whichever map entry landed last — i.e.
    /// arbitrarily, across a tenant boundary. Reject it at configuration instead.
    #[test]
    fn a_network_belongs_to_exactly_one_ip_vrf() {
        let mut t = topo_with_segments();
        t.add_ip_vrf(vrf(50100, "tenant-a", vec![10100, 10200]))
            .unwrap();

        let err = t
            .add_ip_vrf(vrf(50200, "tenant-b", vec![10200]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("tenant-a"), "{err}");
        // A disjoint tenant is fine.
        t.add_ip_vrf(vrf(50200, "tenant-b", vec![10300])).unwrap();
        assert_eq!(t.ip_vrfs().count(), 2);
        assert_eq!(t.ip_vrf_of_network(10200).unwrap().name, "tenant-a");

        // Routing a segment nobody declared configures a tenant with no gateway:
        // the derive finds no L2 VNI to expand its learned prefixes over.
        let err = t
            .add_ip_vrf(vrf(50300, "ghost", vec![19999]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not exist"), "{err}");

        // Removing a network out from under a VRF would recreate that dangling
        // reference from the other side, so it is refused too.
        let err = t.remove_network(10200).unwrap_err().to_string();
        assert!(err.contains("tenant-a"), "{err}");

        // Dropping the VRF unblocks it, and the segments simply stop being routed.
        assert!(t.remove_ip_vrf(50100).unwrap());
        assert!(!t.remove_ip_vrf(50100).unwrap());
        assert!(t.ip_vrf_of_network(10200).is_none());
        t.remove_network(10200).unwrap();
    }

    #[test]
    fn ip_vrf_rejects_a_duplicate_l3_vni_and_a_bad_gateway_mac() {
        let mut t = Topology::new();
        t.add_ip_vrf(vrf(50100, "tenant-a", vec![])).unwrap();
        assert!(t.add_ip_vrf(vrf(50100, "other", vec![])).is_err());

        // An all-zero or multicast MAC can never be a unicast inner source, so a
        // frame built from it would be unroutable.
        let mut bad = vrf(50300, "zero", vec![]);
        bad.gateway_mac = [0; 6];
        assert!(t.clone().add_ip_vrf(bad).is_err());
        let mut mcast = vrf(50300, "mcast", vec![]);
        mcast.gateway_mac = [0x01, 0, 0, 0, 0, 1];
        assert!(t.clone().add_ip_vrf(mcast).is_err());

        // The L3 VNI shares VXLAN's 24-bit space.
        assert!(t.clone().add_ip_vrf(vrf(0, "zero-vni", vec![])).is_err());
        assert!(t.add_ip_vrf(vrf(0x100_0000, "too-big", vec![])).is_err());
    }

    /// Cluster mode restores from the snapshot, so a tenant that did not survive it
    /// would come back as an unrouted fabric after a failover.
    #[test]
    fn ip_vrfs_survive_a_snapshot_roundtrip() {
        let mut t = topo_with_segments();
        t.add_ip_vrf(vrf(50100, "tenant-a", vec![10100, 10200]))
            .unwrap();
        let restored = Topology::from_snapshot(&t.to_snapshot());
        assert_eq!(
            restored.ip_vrfs().next().unwrap(),
            t.ip_vrfs().next().unwrap()
        );
        assert_eq!(restored.ip_vrf_of_network(10100).unwrap().l3_vni, 50100);

        // A snapshot written before B7 has no ip_vrfs field at all; it must restore
        // as a purely bridged fabric rather than failing the whole restore.
        let mut json: serde_json::Value = serde_json::to_value(t.to_snapshot()).unwrap();
        json.as_object_mut().unwrap().remove("ip_vrfs");
        let old: FabricSnapshot = serde_json::from_value(json).unwrap();
        assert_eq!(Topology::from_snapshot(&old).ip_vrfs().count(), 0);
    }

    #[test]
    fn a_caller_may_choose_the_ports_hardware_address() {
        // The reason this exists: a platform above may already have decided.
        // Velstra Cloud derives a MAC from the port's uid so a lost-and-retried
        // write cannot change a running guest's NIC — and two allocators for one
        // identity is not a disagreement that announces itself. Port security
        // matches the source MAC, so a workload using one address while the data
        // plane expects another has every frame dropped and looks like a network
        // that does not work.
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        let chosen = [0x02, 0xab, 0xcd, 0xef, 0x00, 0x01];
        let p = t
            .create_port(100, "h1", "tap0", None, None, Some(chosen))
            .unwrap();
        assert_eq!(p.mac, chosen);

        // And without one, nothing changed: derived from the address, as always.
        let q = t.create_port(100, "h1", "tap1", None, None, None).unwrap();
        assert_eq!(q.mac, mac_for(q.ip));
    }

    #[test]
    fn one_address_cannot_answer_for_two_ports_on_a_segment() {
        // Two workloads answering to one address is an outage for both, and
        // neither of them says why. This is the only place that can notice.
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        let chosen = [0x02, 0xab, 0xcd, 0xef, 0x00, 0x02];
        t.create_port(100, "h1", "tap0", None, None, Some(chosen))
            .unwrap();
        let again = t.create_port(100, "h1", "tap1", None, None, Some(chosen));
        assert!(again.is_err(), "one address was given to two ports");
        assert!(
            again.unwrap_err().to_string().contains("already in use"),
            "the refusal does not say what is wrong"
        );
    }

    #[test]
    fn a_group_address_is_refused_rather_than_programmed() {
        // A multicast bit in a *source* address is not a workload's address at
        // all; the data plane would refuse every frame from it. Refused here,
        // where there is somebody to tell.
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        let group = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
        let refused = t.create_port(100, "h1", "tap0", None, None, Some(group));
        assert!(refused.is_err());
        assert!(
            refused.unwrap_err().to_string().contains("group address"),
            "the refusal does not say why"
        );
    }

    #[test]
    fn restating_a_group_keeps_the_ports_bound_to_it() {
        // The property that makes replacing safe rather than merely convenient:
        // a group's policy id comes from its name, so new rules land under the
        // id the data plane is already using. Nothing unbinds, and there is no
        // moment where the port falls back to its network's default policy.
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        t.add_security_group(sg("web", vec![])).unwrap();
        let pid = t.security_group("web").unwrap().policy_id();

        let p = t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        let bound = t.set_port_security_group(&p.id, Some("web")).unwrap();
        assert_eq!(bound.policy, Some(pid));

        // A member gained an address, so the rules are restated.
        t.add_security_group(sg(
            "web",
            vec![rule(velstra_config::ProtoName::Tcp, 443, ActionName::Pass)],
        ))
        .unwrap();

        assert_eq!(
            t.security_group("web").unwrap().policy_id(),
            pid,
            "restating a group moved its policy id, so every bound port points at nothing"
        );
        assert_eq!(t.security_group("web").unwrap().rules.len(), 1);
        let still = t.ports().iter().find(|q| q.id == p.id).unwrap();
        assert_eq!(still.policy, Some(pid), "the port came unbound");
    }
    // ---- Port security (B12) reaches the derived config --------------------

    #[test]
    fn a_tap_is_derived_locked_to_its_own_mac_and_its_own_addresses() {
        // If this fails, `derive()` stopped emitting the B12 port-security
        // binding for tenant taps. In the real world that means a guest can put
        // its neighbour's MAC or IP in the frames it sends and the data plane
        // will forward them: two VMs on one segment can impersonate each other,
        // which is the exact hole uRPF does *not* close. Nothing else in this
        // crate asserted that the binding is emitted at all.
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        t.add_subnet(v4_subnet("ext", 100, "203.0.113.0/29"))
            .unwrap();
        let p = t
            .create_port(
                100,
                "h1",
                "tap0",
                Some("192.168.50.10".parse().unwrap()),
                None,
                None,
            )
            .unwrap();

        let cfg = t.derive("h1").expect("h1 derives");
        let iface = cfg
            .interfaces
            .iter()
            .find(|i| i.name == "tap0")
            .expect("the local tap is in its host's config");
        assert_eq!(
            iface.bind_mac.as_deref(),
            Some(fmt_mac(p.mac).as_str()),
            "the tap is not bound to the MAC the orchestrator allocated it"
        );
        assert!(
            iface.bind_addresses.iter().any(|a| a == "192.168.50.10"),
            "the tap is not bound to its own fixed address: {:?}",
            iface.bind_addresses
        );

        // A floating address the guest answers *from* must be in the binding
        // too, or every reply through the floating IP is dropped as a spoof and
        // the floating IP looks like it simply does not work.
        let f = t.allocate_floating_ip("ext", None).unwrap();
        t.associate_floating_ip(&f.id, &p.id, ip("192.168.50.10"))
            .unwrap();
        let cfg = t.derive("h1").expect("h1 derives");
        let iface = cfg.interfaces.iter().find(|i| i.name == "tap0").unwrap();
        assert!(
            iface
                .bind_addresses
                .iter()
                .any(|a| a == &f.addr.to_string()),
            "the associated floating address is missing from the binding: {:?}",
            iface.bind_addresses
        );

        // Disassociating takes it away again — a binding that kept a stale
        // floating address would let the next tenant to hold it spoof from here.
        t.disassociate_floating_ip(&f.id).unwrap();
        let cfg = t.derive("h1").expect("h1 derives");
        let iface = cfg.interfaces.iter().find(|i| i.name == "tap0").unwrap();
        assert!(
            !iface
                .bind_addresses
                .iter()
                .any(|a| a == &f.addr.to_string()),
            "a disassociated floating address is still bound: {:?}",
            iface.bind_addresses
        );
    }

    // ---- B13 port send ceilings --------------------------------------------

    #[test]
    fn a_send_ceiling_set_on_a_port_reaches_the_config_of_the_host_that_holds_it() {
        // If this fails, `limit_port` has become a decision nobody carries out:
        // an operator caps a noisy tenant at 100 Mbit/s, the API says yes, and
        // the agent never programs a token bucket — one guest can still starve
        // the whole host's NIC.
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        let p = t.create_port(100, "h1", "tap0", None, None, None).unwrap();

        t.limit_port(&p.id, Some(100))
            .expect("the port was not found");
        assert!(
            t.limit_port("port-does-not-exist", Some(100)).is_err(),
            "limiting an unknown port reported success"
        );

        let iface = t
            .derive("h1")
            .unwrap()
            .interfaces
            .into_iter()
            .find(|i| i.name == "tap0")
            .expect("the local tap is in its host's config");
        assert_eq!(iface.rate_limit_mbit, Some(100));

        // Taking the ceiling away must reach the config too, or a port stays
        // throttled after the operator lifted the limit.
        t.limit_port(&p.id, None).unwrap();
        let iface = t
            .derive("h1")
            .unwrap()
            .interfaces
            .into_iter()
            .find(|i| i.name == "tap0")
            .unwrap();
        assert_eq!(iface.rate_limit_mbit, None);
    }

    #[test]
    fn a_zero_send_ceiling_is_no_ceiling_rather_than_a_silent_blackhole() {
        // If this fails, a `0` arriving from a wire format where the field was
        // simply unset would be read as "may send nothing" and the port would
        // stop passing traffic for no reason anybody can see.
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        let p = t.create_port(100, "h1", "tap0", None, None, None).unwrap();

        t.limit_port(&p.id, Some(0)).unwrap();
        assert_eq!(
            t.ports()
                .iter()
                .find(|q| q.id == p.id)
                .unwrap()
                .rate_limit_mbit,
            None,
            "a zero ceiling was stored as a real ceiling"
        );
        let iface = t
            .derive("h1")
            .unwrap()
            .interfaces
            .into_iter()
            .find(|i| i.name == "tap0")
            .unwrap();
        assert_eq!(iface.rate_limit_mbit, None);
    }

    #[test]
    fn a_send_ceiling_survives_a_snapshot_round_trip() {
        // If this fails, every port ceiling in the fabric is quietly lifted the
        // next time the controller restarts from its snapshot.
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        let p = t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        t.limit_port(&p.id, Some(250)).unwrap();

        let restored = Topology::from_snapshot(&t.to_snapshot());
        assert_eq!(
            restored
                .ports()
                .iter()
                .find(|q| q.id == p.id)
                .unwrap()
                .rate_limit_mbit,
            Some(250)
        );
    }

    // ---- migrate_port ------------------------------------------------------

    #[test]
    fn migrating_onto_a_tap_another_port_already_holds_is_refused() {
        // If this fails, two ports end up naming one device on the destination
        // host. Both resolve to the same ifindex on the agent, so the second
        // binding silently overwrites the first's policy and VNI — one workload
        // left unfirewalled or on the wrong tenant segment, with no error
        // anywhere. `create_port` guards this; migration must too.
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_host(host("h2", "10.0.0.2", 2)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        let a = t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        t.create_port(100, "h2", "tap9", None, None, None).unwrap();

        let err = t
            .migrate_port(&a.id, "h2", "tap9")
            .expect_err("migrated onto an occupied tap");
        assert!(
            err.to_string().contains("already bound"),
            "the refusal does not say what is wrong: {err}"
        );
        // The port did not move.
        let still = t.ports().iter().find(|q| q.id == a.id).unwrap();
        assert_eq!((still.host.as_str(), still.tap.as_str()), ("h1", "tap0"));

        // A free tap on the same host is fine, and a port may always keep its
        // own tap (the guard ignores the port being migrated).
        t.migrate_port(&a.id, "h2", "tap1").unwrap();
        t.migrate_port(&a.id, "h2", "tap1").unwrap();
        let moved = t.ports().iter().find(|q| q.id == a.id).unwrap();
        assert_eq!((moved.host.as_str(), moved.tap.as_str()), ("h2", "tap1"));
    }

    // ---- derive over a partial snapshot ------------------------------------

    #[test]
    fn a_port_whose_host_vanished_is_skipped_instead_of_taking_the_whole_derive_down() {
        // If this fails, one dangling reference in a restored snapshot panics
        // the re-derive loop. The controller then serves every host in the
        // fabric its last good config forever, so no policy change lands
        // anywhere — a fabric-wide outage caused by one broken record.
        let mut t = Topology::new();
        t.add_host(host("h1", "10.0.0.1", 1)).unwrap();
        t.add_network(network(100, "blue", "192.168.50.0/24"))
            .unwrap();
        t.create_port(100, "h1", "tap0", None, None, None).unwrap();

        let mut snap = t.to_snapshot();
        // A remote port on a host that is no longer in the fabric.
        snap.ports.push(PortRec {
            router: false,
            id: "port-100-192.168.50.99".to_string(),
            vni: 100,
            policy: None,
            host: "host-that-is-gone".to_string(),
            ip: [192, 168, 50, 99],
            mac: [0x02, 0, 0xc0, 0xa8, 0x32, 0x63],
            tap: "tap7".to_string(),
            rate_limit_mbit: None,
            esi: None,
        });
        let broken = Topology::from_snapshot(&snap);

        let cfg = broken.derive("h1").expect("h1 still derives");
        // The healthy local port is still there…
        assert!(cfg.interfaces.iter().any(|i| i.name == "tap0"));
        // …and the dangling one produced neither a tunnel nor a neighbour, which
        // would have pointed at a VTEP that does not exist.
        assert!(
            !cfg.neighbors.iter().any(|n| n.ip == "192.168.50.99"),
            "a port with no host produced a neighbour entry"
        );
    }

    /// What one host floods *to* is what the other host is listening *on*.
    ///
    /// Both halves are derived, independently, from the two locators — so this
    /// is not a restatement of the literals in the test below it. It is the one
    /// assertion that fails if the head end and the tail end ever compute the
    /// SID differently: the sender replicates happily, the receiver has no such
    /// SID instantiated, and the copy is dropped with nothing on either side
    /// saying why. That failure looks exactly like a working fabric until
    /// something needs ARP.
    #[test]
    fn what_one_host_floods_to_is_a_sid_the_other_host_instantiates() {
        let mut t = Topology::new();
        t.add_host(srv6_host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_host(srv6_host("h2", "10.10.0.2", 0x22)).unwrap();
        t.add_network(network(100, "blue", "10.0.0.0/24")).unwrap();
        t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        t.create_port(100, "h2", "tap0", None, None, None).unwrap();

        let one = t.derive("h1").expect("h1 derives");
        let two = t.derive("h2").expect("h2 derives");

        for (from, to, who) in [(&one, &two, "h1 -> h2"), (&two, &one, "h2 -> h1")] {
            let flood = from
                .srv6_floods
                .iter()
                .find(|f| f.vni == 100)
                .unwrap_or_else(|| panic!("{who}: nothing to flood to"));
            let instantiated: Vec<&str> = to
                .srv6_local_sids
                .iter()
                .filter(|ls| ls.vni == 100 && ls.behavior.as_deref() == Some("end.dt2m"))
                .map(|ls| ls.sid.as_str())
                .collect();
            assert_eq!(
                instantiated,
                [flood.remote_sid.as_str()],
                "{who}: the flood target is not a SID the far end terminates"
            );

            // And the far end trusts the sender's outer source, which is the
            // other half of the same handshake: a SID it terminates plus a
            // source it refuses is a copy that arrives and is dropped.
            let src = from
                .srv6
                .as_ref()
                .expect("an srv6 host has a source")
                .local_src
                .clone();
            assert!(
                to.srv6.as_ref().expect("srv6").peers.contains(&src),
                "{who}: the receiver does not trust {src}, so every flood copy is refused"
            );
        }
    }

    /// An SRv6 host's derived config is a *complete* one: an endpoint, both
    /// service SIDs for every segment it serves, a unicast entry toward each
    /// remote workload, a flood target for each remote host on the segment, and
    /// the peers that may decapsulate into it.
    ///
    /// Each of those is load-bearing on its own, and the fabric fails differently
    /// without each one — which is why they are asserted separately rather than as
    /// one "config is non-empty" check:
    ///
    /// * no `End.DT2M` local SID → this host never receives a broadcast;
    /// * no flood entry → it never *sends* one, so ARP and DHCP die one-way;
    /// * no peer → decap is fail-closed and nothing arrives at all;
    /// * no unicast route → known destinations fall through to local delivery.
    #[test]
    fn an_srv6_host_derives_a_complete_overlay() {
        let mut t = Topology::new();
        t.add_host(srv6_host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_host(srv6_host("h2", "10.10.0.2", 0x22)).unwrap();
        t.add_network(network(100, "blue", "10.0.0.0/24")).unwrap();
        let local = t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        let remote = t.create_port(100, "h2", "tap0", None, None, None).unwrap();

        let cfg = t.derive("h1").expect("h1 derives");

        // One overlay section, and it is the SRv6 one.
        assert!(
            cfg.overlay.is_none(),
            "an srv6 host must not also get a VXLAN endpoint"
        );
        let srv6 = cfg.srv6.as_ref().expect("srv6 endpoint");
        assert_eq!(srv6.local_src, "fc00:0:17::");
        assert_eq!(srv6.underlay_iface, "eth0");

        // h2's source, derived from h2's locator — not from anything h2 said.
        assert_eq!(srv6.peers, ["fc00:0:34::"]);

        // Both behaviours instantiated for the one segment served.
        //
        // The literals pin the *wire* layout, which is the point: bytes 8..12 of
        // the SID are `disc ++ vni(3)` appended to the /64 locator, so VNI 100
        // (0x64) with discriminator 0 lands as `…::64:0:0` and with discriminator
        // 1 as `…:0:100:64::`. A peer computes the same bytes from the same
        // locator; if this layout drifts, the two stop agreeing and nothing on the
        // wire says why.
        let mut sids: Vec<(&str, u32, &str)> = cfg
            .srv6_local_sids
            .iter()
            .map(|ls| {
                (
                    ls.sid.as_str(),
                    ls.vni,
                    ls.behavior.as_deref().unwrap_or(""),
                )
            })
            .collect();
        sids.sort_unstable();
        assert_eq!(
            sids,
            [
                ("fc00:0:17:0:100:64::", 100, "end.dt2m"),
                ("fc00:0:17::64:0:0", 100, "end.dt2u"),
            ]
        );

        // One unicast entry, keyed by the remote workload's MAC and pointing at
        // h2's *unicast* SID for this segment.
        assert_eq!(cfg.srv6_routes.len(), 1);
        let r = &cfg.srv6_routes[0];
        assert_eq!(r.vni, 100);
        assert_eq!(r.mac, fmt_mac(remote.mac));
        assert_eq!(r.remote_sid, "fc00:0:34::64:0:0");
        assert_eq!(r.via_mac, "02:00:00:00:00:22");

        // One flood target, pointing at h2's *multicast* SID — a different SID
        // from the unicast one above. Swapping the two is the failure this
        // assertion exists to catch: BUM traffic would be bridged to one MAC.
        assert_eq!(cfg.srv6_floods.len(), 1);
        assert_eq!(cfg.srv6_floods[0].remote_sid, "fc00:0:34:0:100:64::");
        assert_ne!(cfg.srv6_floods[0].remote_sid, r.remote_sid);

        // No VXLAN tables leak into an SRv6 config...
        assert!(cfg.tunnels.is_empty());
        assert!(cfg.flood_vteps.is_empty());
        // ...but ARP suppression does, because it belongs to the segment rather
        // than to the wire format.
        assert_eq!(cfg.neighbors.len(), 1);
        assert_eq!(cfg.neighbors[0].ip, remote.ip.to_string());

        // And the whole thing validates.
        cfg.resolve().expect("a derived srv6 config must resolve");

        // The local port is still an ordinary tenant tap.
        assert!(cfg.interfaces.iter().any(|i| i.name == local.tap));
    }

    /// A host's overlay format and its locator have to agree, and disagreeing in
    /// either direction is refused at admission rather than silently repaired.
    ///
    /// The asymmetric case matters most: a VXLAN host that carries a locator is an
    /// operator who believes they turned SRv6 on. Accepting it would give them a
    /// working VXLAN fabric and no signal at all that the thing they configured is
    /// not the thing that is running.
    #[test]
    fn a_hosts_encapsulation_and_locator_must_agree() {
        let mut t = Topology::new();

        let mut no_locator = srv6_host("h1", "10.10.0.1", 0x11);
        no_locator.srv6_locator = None;
        let err = t.add_host(no_locator).unwrap_err().to_string();
        assert!(err.contains("no srv6 locator"), "unexpected: {err}");

        let mut stray_locator = host("h2", "10.10.0.2", 0x22);
        stray_locator.srv6_locator = Some(("fc00:0:9::".parse().unwrap(), 64));
        let err = t.add_host(stray_locator).unwrap_err().to_string();
        assert!(err.contains("but uses"), "unexpected: {err}");

        // A locator that is not byte-aligned, or leaves no room for the 4-byte
        // service-SID function, cannot produce a SID at all — so it is refused
        // here rather than yielding a host whose every derive silently skips it.
        for bad_len in [63u8, 104, 128] {
            let mut bad = srv6_host("h3", "10.10.0.3", 0x33);
            bad.srv6_locator = Some(("fc00:0:9::".parse().unwrap(), bad_len));
            let err = t.add_host(bad).unwrap_err().to_string();
            assert!(err.contains("byte-aligned"), "len {bad_len}: {err}");
        }
    }

    /// A segment split across a VXLAN host and an SRv6 host cannot bridge, and the
    /// derive says so by omission rather than by inventing a SID for a host that
    /// has none.
    ///
    /// This is the honest failure. The tempting alternative — fall back to the
    /// VXLAN entry — produces a config that loads clean on both hosts and drops
    /// every frame between them, which is the worst of the two outcomes.
    #[test]
    fn a_mixed_encapsulation_segment_bridges_neither_way() {
        let mut t = Topology::new();
        t.add_host(srv6_host("h1", "10.10.0.1", 0x11)).unwrap();
        t.add_host(host("h2", "10.10.0.2", 0x22)).unwrap();
        t.add_network(network(100, "blue", "10.0.0.0/24")).unwrap();
        t.create_port(100, "h1", "tap0", None, None, None).unwrap();
        t.create_port(100, "h2", "tap0", None, None, None).unwrap();

        let from_srv6 = t.derive("h1").expect("h1 derives");
        assert!(
            from_srv6.srv6_routes.is_empty(),
            "h2 has no SID to point at"
        );
        assert!(from_srv6.srv6_floods.is_empty());
        assert!(
            from_srv6.srv6.as_ref().expect("endpoint").peers.is_empty(),
            "a VXLAN peer must not be trusted to decapsulate SRv6"
        );

        // The VXLAN side still derives its own (equally one-sided) view, and both
        // configs are individually valid — the incompatibility is a fabric
        // property, not a config error.
        let from_vxlan = t.derive("h2").expect("h2 derives");
        assert!(from_vxlan.srv6.is_none());
        from_srv6.resolve().expect("srv6 side resolves");
        from_vxlan.resolve().expect("vxlan side resolves");
    }
}
