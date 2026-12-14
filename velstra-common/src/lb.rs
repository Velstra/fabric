//! Phase 3 — L4 load balancing & NAT.
//!
//! A packet addressed to a **virtual IP** (`VIP:port`) is steered to one of
//! several real **backends** and NAT-rewritten so the kernel then delivers it
//! there. As with Phases 1 and 2, all the decision logic and — crucially — the
//! **checksum arithmetic** lives here as pure, unit-tested functions; the eBPF
//! program only mutates bytes.
//!
//! ## Backend selection
//!
//! New flows pick a backend by hashing the *source* identity ([`session_hash`]),
//! so absent any state every packet of a flow would still pick the same backend.
//!
//! ## Connection tracking (stateful NAT)
//!
//! The data plane records each new flow in a `CONNTRACK` map with two entries: a
//! **forward** entry (client→VIP ⇒ DNAT to the chosen backend, [`FlowState`])
//! and a **reverse** entry (backend→client ⇒ SNAT the source back to the VIP).
//! This keeps a flow pinned to its backend even if the pool changes, and lets
//! replies be un-NAT-ed so a real client connection completes end-to-end. The
//! rewrite itself is [`plan_nat`], used for both directions.
//!
//! ## Checksums
//!
//! Rewriting the destination IP changes both the IPv4 header checksum and the
//! L4 (TCP/UDP) checksum (the latter covers the IP pseudo-header); rewriting the
//! port changes only the L4 checksum. All three updates are done incrementally
//! per RFC 1624 via [`crate::csum_replace_u16`]. A UDP datagram with a zero
//! checksum (checksum disabled) is left untouched.

use crate::{
    forward::csum_replace_u16,
    packet::{PolicyId, ip_proto},
};

/// Exact-match key for the `SERVICES` hash map: a virtual service endpoint,
/// scoped by `policy` so two tenants can host the same VIP:port without their
/// load-balancer entries colliding (C3 tenant-scoping — mirrors how the
/// blocklist and port rules already scope by [`PolicyId`]).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct ServiceKey {
    /// Owning policy (tenant); `0` is the default policy.
    pub policy: PolicyId,
    /// Virtual IP, network-order octets.
    pub vip: [u8; 4],
    /// Service port, host byte order.
    pub port: u16,
    /// IP protocol (TCP/UDP).
    pub proto: u8,
    /// Explicit padding, always zero.
    pub _pad: u8,
}

impl ServiceKey {
    /// Build a service key.
    #[inline]
    pub const fn new(policy: PolicyId, vip: [u8; 4], port: u16, proto: u8) -> Self {
        Self {
            policy,
            vip,
            port,
            proto,
            _pad: 0,
        }
    }
}

/// [`ServiceValue::flags`] bits.
pub mod service_flags {
    /// Track this service's flows in the **policy-independent** conntrack
    /// namespace instead of the ingress policy's, and clear the backend's reply
    /// through a deny-by-default internal zone.
    ///
    /// Set for a **router** (firewall appliance) service, where the VIP is reached
    /// from one zone and the pool lives in another, so the request and its reply
    /// arrive under two different policies. Left clear for a **multi-tenant**
    /// service, where the pool is on the tenant's own network and the reply comes
    /// back under the same policy — there the per-policy scoping is what keeps two
    /// tenants' identical 5-tuples apart, and must not be given up.
    pub const ROUTER_NAT: u32 = 1 << 0;

    /// Send every connection from one **client address** to the same backend,
    /// rather than spreading each connection on its own.
    ///
    /// Without it a service spreads by the whole source identity — address,
    /// port and protocol — so one client opening four connections reaches four
    /// backends. That is the right default: it is the even one, and a backend
    /// that dies takes a quarter of that client's work rather than all of it.
    ///
    /// It is the wrong answer for a service that keeps something per client
    /// between connections — a session in memory, an upload assembled in
    /// pieces, a cache that is only warm on the machine that filled it. There
    /// the second connection has to land where the first did, and this is what
    /// says so.
    ///
    /// The cost is stated rather than hidden: one client is one backend, so a
    /// pool fronting few, busy clients spreads worse, and a client behind a
    /// large NAT arrives as one address and is treated as one client.
    pub const CLIENT_AFFINITY: u32 = 1 << 1;
}

/// Value for `SERVICES`: a contiguous window `[start, start+count)` into the
/// flat `BACKENDS` array, plus how this service's flows are tracked.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ServiceValue {
    /// Index of the first backend in the `BACKENDS` array.
    pub backend_start: u32,
    /// Number of backends in this service's pool.
    pub backend_count: u32,
    /// [`service_flags`] bits.
    pub flags: u32,
    /// The policy a backend's **reply** will arrive under — the zone that owns the
    /// pool's segment. Only meaningful with [`service_flags::ROUTER_NAT`], since a
    /// tenant service's reply already returns under the ingress policy. `0` = not
    /// derived; the reply then depends on the internal zone's outbound posture.
    pub reply_policy: PolicyId,
}

impl ServiceValue {
    /// Build a service value tracked under the ingress policy (the tenant-scoped
    /// default).
    #[inline]
    pub const fn new(backend_start: u32, backend_count: u32) -> Self {
        Self {
            backend_start,
            backend_count,
            flags: 0,
            reply_policy: 0,
        }
    }

    /// Build a service whose flows are tracked in the router-NAT namespace, for a
    /// pool that answers through a different zone than the VIP is reached from.
    /// `reply_policy` is the policy that reply arrives under (`0` if unknown). See
    /// [`service_flags::ROUTER_NAT`].
    #[inline]
    pub const fn new_router_nat(
        backend_start: u32,
        backend_count: u32,
        reply_policy: PolicyId,
    ) -> Self {
        Self {
            backend_start,
            backend_count,
            flags: service_flags::ROUTER_NAT,
            reply_policy,
        }
    }

    /// The same service, with client affinity on or off.
    ///
    /// A builder rather than a third constructor: affinity is orthogonal to how
    /// a service's flows are tracked, and a constructor per combination is how
    /// two independent choices become four functions.
    #[inline]
    pub const fn with_client_affinity(mut self, on: bool) -> Self {
        if on {
            self.flags |= service_flags::CLIENT_AFFINITY;
        } else {
            self.flags &= !service_flags::CLIENT_AFFINITY;
        }
        self
    }

    /// Whether this service's flows live in the router-NAT namespace.
    #[inline]
    pub const fn is_router_nat(&self) -> bool {
        self.flags & service_flags::ROUTER_NAT != 0
    }

    /// Whether every connection from one client address goes to one backend.
    #[inline]
    pub const fn has_client_affinity(&self) -> bool {
        self.flags & service_flags::CLIENT_AFFINITY != 0
    }

    /// The source port to hash for this service: the real one, or zero when
    /// the service binds a client to a backend.
    ///
    /// Here rather than at the call site because it is the whole of what the
    /// flag *does*, and a data plane that had to remember to ask would one day
    /// forget on one of its paths.
    #[inline]
    pub const fn hash_port(&self, src_port: u16) -> u16 {
        if self.has_client_affinity() {
            0
        } else {
            src_port
        }
    }
}

/// One real server in the `BACKENDS` array.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Backend {
    /// Backend IP, network-order octets.
    pub ip: [u8; 4],
    /// Backend port (host order), or `0` to keep the packet's original port.
    pub port: u16,
    /// Explicit padding, always zero.
    pub _pad: u16,
}

impl Backend {
    /// Build a backend. `port == 0` means "leave the destination port as-is"
    /// (IP-only DNAT).
    #[inline]
    pub const fn new(ip: [u8; 4], port: u16) -> Self {
        Self { ip, port, _pad: 0 }
    }
}

// SAFETY: all three are `#[repr(C)]` POD with explicit padding — safe to copy
// to/from BPF maps.
#[cfg(feature = "user")]
unsafe impl aya::Pod for ServiceKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for ServiceValue {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for Backend {}

/// Hash a flow's *source* identity to a 32-bit value (FNV-1a). Deterministic, so
/// every packet of a flow selects the same backend.
///
/// Pass `src_port = 0` for a service with [`service_flags::CLIENT_AFFINITY`]:
/// the hash then depends on the address alone, so every connection from one
/// client lands on the same backend. Done by zeroing the port rather than by a
/// second hash function so that both modes are the same arithmetic, and a
/// service that changes mode moves its clients exactly once.
#[inline]
pub const fn session_hash(src_ip: [u8; 4], src_port: u16, proto: u8) -> u32 {
    let bytes = [
        src_ip[0],
        src_ip[1],
        src_ip[2],
        src_ip[3],
        (src_port >> 8) as u8,
        src_port as u8,
        proto,
    ];
    let mut hash: u32 = 0x811c_9dc5; // FNV offset basis
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u32;
        hash = hash.wrapping_mul(0x0100_0193); // FNV prime
        i += 1;
    }
    hash
}

/// Map a [`session_hash`] onto a backend index in `0..count`. Returns `0` for an
/// empty pool (the caller must check `count` first).
#[inline]
pub const fn select_backend(hash: u32, count: u32) -> u32 {
    if count == 0 { 0 } else { hash % count }
}

/// The packet edits a NAT rewrite requires, produced by [`plan_nat`].
///
/// The same shape describes a destination rewrite (DNAT, on the way to a
/// backend) and a source rewrite (SNAT, un-NAT-ing a reply): only *which*
/// address/port offset the data plane writes to differs. The checksum maths is
/// identical either way, since both the source and destination addresses live
/// in the IPv4 header and the L4 pseudo-header.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Nat {
    /// New IP address to write (destination for DNAT, source for SNAT).
    pub new_ip: [u8; 4],
    /// New port to write.
    pub new_port: u16,
    /// Repaired IPv4 header checksum.
    pub new_ip_checksum: u16,
    /// Repaired L4 checksum (meaningful only if `rewrite_l4_checksum`).
    pub new_l4_checksum: u16,
    /// Whether the port actually changed (and must be written).
    pub rewrite_port: bool,
    /// Whether the L4 checksum must be written. `false` for a UDP datagram whose
    /// checksum was already disabled (zero).
    pub rewrite_l4_checksum: bool,
}

/// Plan a NAT rewrite that changes one address/port pair from `(old_ip,
/// old_port)` to `(new_ip, new_port)` and repairs the checksums incrementally.
///
/// `new_port == 0` means "leave the port unchanged" (IP-only NAT). Works for
/// either direction — the caller decides whether to write the result to the
/// source or destination fields.
///
/// ```
/// use velstra_common::{plan_nat, ip_proto};
///
/// // SNAT a reply's source 10.0.0.7:8080 back to the VIP 10.0.0.100:80.
/// let nat = plan_nat([10, 0, 0, 7], 8080, [10, 0, 0, 100], 80, 0, 0, ip_proto::TCP);
/// assert_eq!(nat.new_ip, [10, 0, 0, 100]);
/// assert_eq!(nat.new_port, 80);
/// assert!(nat.rewrite_port);
/// ```
///
/// Always inlined: it takes seven arguments, and a BPF function gets five
/// registers. LLVM 22 inlined it anyway; LLVM 23 kept it as
/// a subprogram and passed the rest on the stack through `r11`, which the
/// kernel refuses ("R11 is invalid", Velstra/fabric#8).
#[inline(always)]
pub fn plan_nat(
    old_ip: [u8; 4],
    old_port: u16,
    new_ip: [u8; 4],
    new_port: u16,
    ip_checksum: u16,
    l4_checksum: u16,
    proto: u8,
) -> Nat {
    let (new_port, rewrite_port) = if new_port == 0 || new_port == old_port {
        (old_port, false)
    } else {
        (new_port, true)
    };

    // IPv4 header checksum: only the one address changed.
    let new_ip_checksum = replace_addr(ip_checksum, old_ip, new_ip);

    // L4 checksum covers the IP pseudo-header (the address) and the port. A UDP
    // datagram with a zero checksum has checksums disabled — leave it.
    let rewrite_l4_checksum = !(proto == ip_proto::UDP && l4_checksum == 0);
    let new_l4_checksum = if rewrite_l4_checksum {
        let mut c = replace_addr(l4_checksum, old_ip, new_ip);
        if rewrite_port {
            c = csum_replace_u16(c, old_port, new_port);
        }
        // RFC 768: a UDP checksum computing to zero is transmitted as all
        // ones; zero on the wire would mean "no checksum" (DP-42).
        if proto == ip_proto::UDP && c == 0 {
            0xffff
        } else {
            c
        }
    } else {
        l4_checksum
    };

    Nat {
        new_ip,
        new_port,
        new_ip_checksum,
        new_l4_checksum,
        rewrite_port,
        rewrite_l4_checksum,
    }
}

/// Echo NAT changes an IPv4 address and an ICMP identifier. ICMPv4 has no
/// pseudo-header: the address delta belongs only in the IPv4 checksum. Unlike
/// a TCP/UDP port sentinel, identifier zero is a real value to restore.
#[inline(always)]
pub fn plan_icmp_echo_nat(
    old_ip: [u8; 4],
    new_ip: [u8; 4],
    old_id: u16,
    new_id: u16,
    ip_checksum: u16,
    icmp_checksum: u16,
) -> Nat {
    Nat {
        new_ip,
        new_port: new_id,
        new_ip_checksum: replace_addr(ip_checksum, old_ip, new_ip),
        new_l4_checksum: csum_replace_u16(icmp_checksum, old_id, new_id),
        rewrite_port: old_id != new_id,
        rewrite_l4_checksum: true,
    }
}

/// Convenience wrapper over [`plan_nat`] for the DNAT-to-backend case.
#[inline]
pub fn plan_dnat(
    dst_ip: [u8; 4],
    dst_port: u16,
    backend: Backend,
    ip_checksum: u16,
    l4_checksum: u16,
    proto: u8,
) -> Nat {
    plan_nat(
        dst_ip,
        dst_port,
        backend.ip,
        backend.port,
        ip_checksum,
        l4_checksum,
        proto,
    )
}

/// Lookup key for the `CONNTRACK` and `FW_FLOWS` maps: a flow's 5-tuple, scoped
/// by `policy` so a tracked/allowed flow in one tenant never matches an
/// identical 5-tuple in another (C3 tenant-scoping). Two tenants routinely reuse
/// the same private ranges (e.g. `10.0.0.0/24`); without the scope, tenant A's
/// established flow would let tenant B's identical 5-tuple through the firewall
/// and its conntrack entry would DNAT/SNAT onto A's backend. Addresses are
/// network-order octets, ports host order.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct FlowKey {
    /// Owning policy (tenant); `0` is the default policy.
    pub policy: PolicyId,
    /// Source address.
    pub src_ip: [u8; 4],
    /// Destination address.
    pub dst_ip: [u8; 4],
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// IP protocol.
    pub proto: u8,
    /// Explicit padding, always zero.
    pub _pad: [u8; 3],
}

impl FlowKey {
    /// Build a flow key.
    #[inline]
    pub const fn new(
        policy: PolicyId,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        proto: u8,
    ) -> Self {
        Self {
            policy,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            proto,
            _pad: [0; 3],
        }
    }
}

/// Value for `CONNTRACK`: where to NAT a tracked flow, and in which direction.
///
/// The **primary** rewrite (`nat_ip`/`nat_port`) touches one address — the
/// destination for a forward (DNAT) entry, the source for a reverse (SNAT) one.
/// A **hairpin** flow (NAT reflection, C10) additionally needs the *other*
/// address rewritten in the same packet, so an optional **secondary** rewrite
/// (`nat2_ip`/`nat2_port`, applied to the opposite field) is carried alongside;
/// `nat2_ip == [0; 4]` means "no second rewrite" — the common (single-NAT) case.
///
/// # Accounting
///
/// The entry also **counts the traffic it accounted for** (`packets`/`bytes`),
/// which is what lets an operator rank talkers by volume rather than by their
/// number of open connections, and is the raw material any future flow export
/// needs. Two properties of the counters are worth stating, because both are
/// visible in the output:
///
/// * They are **not replicated** by conntrack sync (C9). A byte crossed *this*
///   node or it did not; copying the number to the peer would make any sum of
///   the pair count it twice, and a backup that has never forwarded the flow
///   should say so. Failover therefore restores the NAT state and restarts the
///   accounting from zero — deliberately.
/// * They are incremented **without an atomic**, on the grounds that a NIC
///   steers one flow to one receive queue, hence one CPU, so an entry has a
///   single writer. Where that does not hold (software receive steering, a
///   queue-less device) the loser of a race costs one packet — an undercount in
///   a statistic, never a wrong forwarding decision.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FlowState {
    /// NAT target IP (the backend for a forward flow, the VIP for a reply).
    pub nat_ip: [u8; 4],
    /// Secondary NAT target IP, applied to the *opposite* field (hairpin only);
    /// `[0; 4]` disables it. A forward entry SNATs the source to this; a reverse
    /// entry un-DNATs the destination to this.
    pub nat2_ip: [u8; 4],
    /// NAT target port (`0` keeps the packet's port).
    pub nat_port: u16,
    /// Secondary NAT target port (`0` keeps the packet's port). Meaningful only
    /// when `nat2_ip != [0; 4]`.
    pub nat2_port: u16,
    /// Bit flags; see [`FlowState::REVERSE`].
    pub flags: u16,
    /// Node-local TCP lifetime bits ([`crate::nat_lifetime`]); zero for
    /// non-TCP and for legacy/imported bindings. Never sent to a peer.
    pub _pad: u16,
    /// Packets this entry accounted for; see the type's *Accounting* section.
    pub packets: u64,
    /// Bytes this entry accounted for, counted as the frame arrived on the wire
    /// (L2 header included) — that is the number an operator compares against a
    /// link's capacity.
    pub bytes: u64,
    /// Local monotonic activity time. Never replicate as an absolute clock.
    pub last_seen_ns: u64,
    pub age_ns: u64,
}

impl FlowState {
    /// TCP bindings follow their lifetime bits (`_pad`, see
    /// [`crate::nat_lifetime`]): embryonic and closed connections no longer
    /// hold a public port for the established timeout.
    #[inline(always)]
    pub fn expired(&self, proto: u8, now: u64, timeouts: crate::ConntrackTimeouts) -> bool {
        self.idle_ns(now) >= crate::nat_lifetime::timeout_ns(self._pad, proto, timeouts)
    }

    #[inline(always)]
    pub fn idle_ns(&self, now: u64) -> u64 {
        // Match FirewallState: another CPU may refresh after `now` was read.
        now.saturating_sub(self.last_seen_ns)
            .saturating_add(self.age_ns)
    }

    /// This entry rewrites the packet's **source** (SNAT a reply) rather than
    /// its destination (DNAT a request).
    pub const REVERSE: u16 = 1 << 0;

    /// The NAT target is the host that **originated** this connection, rather
    /// than just an address to restore.
    ///
    /// A masquerade's single conntrack entry is keyed on the *reply* — its
    /// source is the remote server — while the internal client whose traffic
    /// this actually is appears only as the entry's NAT target. It is also a
    /// destination-rewriting (so [`Self::REVERSE`]-less) entry, exactly like a
    /// load balancer's forward entry, whose NAT target is a *backend* and
    /// emphatically not the originator. Nothing in the addresses tells the two
    /// apart, so the path that knows says so here; without it, accounting can
    /// only ever name the remote end of a masqueraded flow.
    pub const ORIGIN: u16 = 1 << 1;

    /// A forward (DNAT) entry: rewrite the destination to `nat_ip:nat_port`.
    #[inline]
    pub const fn forward(nat_ip: [u8; 4], nat_port: u16) -> Self {
        Self {
            nat_ip,
            nat2_ip: [0; 4],
            nat_port,
            nat2_port: 0,
            flags: 0,
            _pad: 0,
            packets: 0,
            bytes: 0,
            last_seen_ns: 0,
            age_ns: 0,
        }
    }

    /// A reverse (SNAT) entry: rewrite the source to `nat_ip:nat_port`.
    #[inline]
    pub const fn reverse(nat_ip: [u8; 4], nat_port: u16) -> Self {
        Self {
            nat_ip,
            nat2_ip: [0; 4],
            nat_port,
            nat2_port: 0,
            flags: Self::REVERSE,
            _pad: 0,
            packets: 0,
            bytes: 0,
            last_seen_ns: 0,
            age_ns: 0,
        }
    }

    /// A **hairpin forward** entry: DNAT the destination to `nat_ip:nat_port` and
    /// SNAT the source to `nat2_ip:nat2_port` in the same packet.
    #[inline]
    pub const fn forward2(
        nat_ip: [u8; 4],
        nat_port: u16,
        nat2_ip: [u8; 4],
        nat2_port: u16,
    ) -> Self {
        Self {
            nat_ip,
            nat2_ip,
            nat_port,
            nat2_port,
            flags: 0,
            _pad: 0,
            packets: 0,
            bytes: 0,
            last_seen_ns: 0,
            age_ns: 0,
        }
    }

    /// A **hairpin reverse** entry: SNAT the source to `nat_ip:nat_port` and
    /// un-DNAT the destination to `nat2_ip:nat2_port` in the same packet.
    #[inline]
    pub const fn reverse2(
        nat_ip: [u8; 4],
        nat_port: u16,
        nat2_ip: [u8; 4],
        nat2_port: u16,
    ) -> Self {
        Self {
            nat_ip,
            nat2_ip,
            nat_port,
            nat2_port,
            flags: Self::REVERSE,
            _pad: 0,
            packets: 0,
            bytes: 0,
            last_seen_ns: 0,
            age_ns: 0,
        }
    }

    /// A **masquerade** entry: rewrite the destination back to `nat_ip:nat_port`
    /// on the reply, and record that this address is the connection's
    /// originator (see [`Self::ORIGIN`]).
    #[inline]
    pub const fn masquerade(nat_ip: [u8; 4], nat_port: u16) -> Self {
        Self {
            nat_ip,
            nat2_ip: [0; 4],
            nat_port,
            nat2_port: 0,
            flags: Self::ORIGIN,
            _pad: 0,
            packets: 0,
            bytes: 0,
            last_seen_ns: 0,
            age_ns: 0,
        }
    }

    /// Whether this entry rewrites the source (SNAT) instead of the destination.
    #[inline]
    pub const fn is_reverse(&self) -> bool {
        self.flags & Self::REVERSE != 0
    }

    /// Whether the NAT target names the host that originated the connection.
    #[inline]
    pub const fn is_origin(&self) -> bool {
        self.flags & Self::ORIGIN != 0
    }

    /// Whether a secondary (hairpin) rewrite is present on the opposite field.
    #[inline]
    pub const fn has_second(&self) -> bool {
        let [a, b, c, d] = self.nat2_ip;
        (a | b | c | d) != 0
    }

    /// The original client/VIP tuple used by a router-NAT firewall handshake.
    ///
    /// Call only for an unexpired entry looked up in the reserved router NAT
    /// namespace (policy zero). A SYN and the backend's SYN/ACK have different
    /// wire tuples; tracking them separately never completes either handshake.
    /// This derives their common tuple from existing replicated NAT state,
    /// without changing the HA wire layout or skipping TCP state validation.
    #[inline]
    pub fn router_firewall_flow(&self, flow: &mut FlowKey) -> bool {
        if self.is_origin() {
            // Ordinary masquerade remains isolated in its own policy.
            return false;
        }
        flow.policy = 0;
        if self.is_reverse() {
            flow.src_ip = self.nat_ip;
            if self.nat_port != 0 {
                flow.src_port = self.nat_port;
            }
            if self.has_second() {
                flow.dst_ip = self.nat2_ip;
                if self.nat2_port != 0 {
                    flow.dst_port = self.nat2_port;
                }
            }
        }
        true
    }

    /// Account one packet of `bytes` to this entry.
    ///
    /// Saturating rather than wrapping: a counter that rolls over turns a busy
    /// flow into an idle-looking one, and an operator reading a statistic is
    /// better served by a number that sticks at the maximum than by one that
    /// silently restarts.
    #[inline]
    pub fn account(&mut self, bytes: u64) {
        self.packets = self.packets.saturating_add(1);
        self.bytes = self.bytes.saturating_add(bytes);
    }
}

/// Value for the `PORT_FORWARDS` map: the internal destination an inbound
/// `(policy, proto, dport)` is DNAT'd to. A 1:1 port-forward (no backend pool),
/// the appliance counterpart to a load-balancer [`crate::ServiceValue`].
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PortFwd {
    /// Internal host the connection is rewritten to.
    pub ip: [u8; 4],
    /// Match guard: only DNAT when the packet's destination equals this address.
    /// `[0; 4]` omits this exact-IP guard; `flags` may still require an address
    /// owned by the ingress interface. A **hairpin** (NAT
    /// reflection) entry programmed under an *internal* zone's policy sets this to
    /// the box's public address, so it only catches internal clients dialling the
    /// public IP — never internal-to-internal traffic to the same port.
    pub match_dst: [u8; 4],
    /// Hairpin source NAT: when non-zero, also SNAT the packet's source to this
    /// address (the box's IP on the client's segment) so the internal server's
    /// reply routes back through the box. `[0; 4]` = no SNAT (plain DNAT).
    pub snat_ip: [u8; 4],
    /// The policy the internal host's **reply** will arrive under — the zone that
    /// owns `ip`'s segment. The data plane cannot derive this (it knows the zone a
    /// packet came from, not the one an address lives on), so the control plane,
    /// which has the interface subnets, supplies it. `0` = not derived; the reply
    /// then depends on the internal zone's own outbound posture. See
    /// [`reply_policy`](Self::reply_policy) usage in the firewall path.
    pub reply_policy: PolicyId,
    /// Internal port (`0` keeps the original destination port).
    pub port: u16,
    /// Bit 0 restricts DNAT to a local address on the ingress interface.
    /// Other bits are reserved and zero. Layout remains 20 bytes.
    pub flags: u16,
}

impl PortFwd {
    /// Build a plain port-forward target (match any destination, no hairpin SNAT,
    /// no derived reply policy).
    #[inline]
    pub const fn new(ip: [u8; 4], port: u16) -> Self {
        Self {
            ip,
            match_dst: [0; 4],
            snat_ip: [0; 4],
            reply_policy: 0,
            port,
            flags: 0,
        }
    }

    /// Build a hairpin (NAT-reflection) port-forward: DNAT to `ip:port` only when
    /// the destination is `match_dst`, and SNAT the source to `snat_ip`.
    #[inline]
    pub const fn new_hairpin(ip: [u8; 4], port: u16, match_dst: [u8; 4], snat_ip: [u8; 4]) -> Self {
        Self {
            ip,
            match_dst,
            snat_ip,
            reply_policy: 0,
            port,
            flags: 0,
        }
    }

    /// The same target with the policy its reply will arrive under. See
    /// [`PortFwd::reply_policy`].
    #[inline]
    pub const fn with_reply_policy(self, reply_policy: PolicyId) -> Self {
        Self {
            reply_policy,
            ..self
        }
    }

    #[inline]
    pub const fn with_local_destination(self, local: bool) -> Self {
        Self {
            flags: local as u16,
            ..self
        }
    }

    #[inline]
    pub const fn requires_local_destination(&self) -> bool {
        self.flags & 1 != 0
    }

    /// The same guard must protect firewall admission and the eventual rewrite.
    #[inline]
    pub fn matches_destination(&self, destination: [u8; 4], local: bool) -> bool {
        (self.match_dst == [0; 4] || self.match_dst == destination)
            && (!self.requires_local_destination() || local)
    }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowState {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for PortFwd {}

/// Apply a checksum update for a changed 4-byte IPv4 address (two 16-bit words).
#[inline]
const fn replace_addr(check: u16, old: [u8; 4], new: [u8; 4]) -> u16 {
    let c = csum_replace_u16(
        check,
        u16::from_be_bytes([old[0], old[1]]),
        u16::from_be_bytes([new[0], new[1]]),
    );
    csum_replace_u16(
        c,
        u16::from_be_bytes([old[2], old[3]]),
        u16::from_be_bytes([new[2], new[3]]),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn udp_translation_never_emits_the_no_checksum_value() {
        let mut saw_all_ones = false;
        for check in 1..=u16::MAX {
            let nat = plan_nat(
                [192, 168, 50, 100],
                41000,
                [198, 18, 10, 100],
                52000,
                0,
                check,
                ip_proto::UDP,
            );
            assert_ne!(nat.new_l4_checksum, 0, "input checksum {check:#06x}");
            saw_all_ones |= nat.new_l4_checksum == 0xffff;
        }
        assert!(saw_all_ones);
        // TCP has no such rule: zero is an ordinary checksum value there.
        assert!((1..=u16::MAX).any(|check| {
            plan_nat(
                [192, 168, 50, 100],
                41000,
                [198, 18, 10, 100],
                52000,
                0,
                check,
                ip_proto::TCP,
            )
            .new_l4_checksum
                == 0
        }));
    }

    use super::*;

    #[test]
    fn router_nat_handshake_uses_the_original_client_vip_tuple_in_both_directions() {
        let client = [10, 1, 0, 3];
        let vip = [198, 51, 100, 1];
        let server = [10, 1, 0, 2];
        let lan = [10, 1, 0, 1];
        let original = FlowKey::new(7, client, vip, 40000, 8080, ip_proto::TCP);
        let mut canonical = original;
        assert!(FlowState::forward(server, 8443).router_firewall_flow(&mut canonical));
        assert_eq!(canonical.policy, 0);
        assert_eq!(canonical.src_ip, client);
        assert_eq!(canonical.dst_ip, vip);
        for (state, destination) in [
            (FlowState::reverse(vip, 8080), client),
            (FlowState::reverse2(vip, 8080, client, 0), lan),
        ] {
            let mut reply = FlowKey::new(9, server, destination, 8443, 40000, ip_proto::TCP);
            assert!(state.router_firewall_flow(&mut reply));
            assert_eq!(reply.src_ip, canonical.dst_ip);
            assert_eq!(reply.dst_ip, canonical.src_ip);
            assert_eq!(reply.src_port, canonical.dst_port);
            assert_eq!(reply.dst_port, canonical.src_port);
            assert_eq!(reply.policy, canonical.policy);
        }
        let mut masquerade = original;
        assert!(!FlowState::masquerade(client, 40000).router_firewall_flow(&mut masquerade));
        assert_eq!(masquerade, original);
    }

    #[test]
    fn router_nat_canonical_ports_preserve_zero_sentinels_and_honor_secondary_rewrites() {
        let flow = FlowKey::new(3, [10, 0, 0, 2], [10, 0, 0, 1], 8443, 50000, ip_proto::UDP);
        let mut preserved = flow;
        assert!(FlowState::reverse([192, 0, 2, 1], 0).router_firewall_flow(&mut preserved));
        assert_eq!((preserved.src_port, preserved.dst_port), (8443, 50000));
        let mut mapped = flow;
        assert!(
            FlowState::reverse2([192, 0, 2, 1], 8080, [10, 0, 0, 3], 40000)
                .router_firewall_flow(&mut mapped)
        );
        assert_eq!((mapped.src_port, mapped.dst_port), (8080, 40000));
        assert_eq!(mapped.dst_ip, [10, 0, 0, 3]);
    }
    use crate::forward::ipv4_checksum;

    #[test]
    fn session_hash_is_deterministic_and_varied() {
        let a = session_hash([10, 0, 0, 5], 12345, ip_proto::TCP);
        assert_eq!(a, session_hash([10, 0, 0, 5], 12345, ip_proto::TCP));
        assert_ne!(a, session_hash([10, 0, 0, 6], 12345, ip_proto::TCP));
        assert_ne!(a, session_hash([10, 0, 0, 5], 12346, ip_proto::TCP));
        assert_ne!(a, session_hash([10, 0, 0, 5], 12345, ip_proto::UDP));
    }

    #[test]
    fn select_backend_stays_in_range_and_spreads() {
        let count = 4;
        let mut seen = [false; 4];
        for src in 0u8..40 {
            let h = session_hash([10, 0, 0, src], 1000, ip_proto::TCP);
            let idx = select_backend(h, count);
            assert!(idx < count);
            seen[idx as usize] = true;
        }
        // With 40 distinct sources over 4 backends, every backend should be hit.
        assert!(seen.iter().all(|&s| s), "uneven spread: {seen:?}");
        assert_eq!(select_backend(123, 0), 0); // empty pool is safe
    }

    /// Full L4 checksum over the IP pseudo-header + segment (checksum field
    /// already zeroed in `segment`).
    fn l4_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, segment: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        for w in [
            u16::from_be_bytes([src_ip[0], src_ip[1]]),
            u16::from_be_bytes([src_ip[2], src_ip[3]]),
            u16::from_be_bytes([dst_ip[0], dst_ip[1]]),
            u16::from_be_bytes([dst_ip[2], dst_ip[3]]),
            proto as u16,
            segment.len() as u16,
        ] {
            sum += w as u32;
        }
        let mut i = 0;
        while i + 1 < segment.len() {
            sum += u16::from_be_bytes([segment[i], segment[i + 1]]) as u32;
            i += 2;
        }
        if i < segment.len() {
            sum += (segment[i] as u32) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// A 20-byte IPv4 header with `dst`, valid checksum filled in.
    fn ipv4_header(src: [u8; 4], dst: [u8; 4], proto: u8) -> [u8; 20] {
        let mut h = [0u8; 20];
        h[0] = 0x45;
        h[2..4].copy_from_slice(&40u16.to_be_bytes());
        h[8] = 64;
        h[9] = proto;
        h[12..16].copy_from_slice(&src);
        h[16..20].copy_from_slice(&dst);
        let c = ipv4_checksum(&h);
        h[10..12].copy_from_slice(&c.to_be_bytes());
        h
    }

    /// A 20-byte TCP header (no options) with src/dst port and a payload.
    fn tcp_segment(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut seg = vec![0u8; 20 + payload.len()];
        seg[0..2].copy_from_slice(&src_port.to_be_bytes());
        seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
        seg[12] = 5 << 4; // data offset = 5 words
        seg[20..].copy_from_slice(payload);
        seg // checksum field (16..18) stays zero for computation
    }

    #[test]
    fn dnat_repairs_ip_and_tcp_checksums() {
        let src_ip = [10, 0, 0, 5];
        let vip = [10, 0, 0, 100];
        let backend_ip = [192, 168, 7, 9];
        let (src_port, vip_port, backend_port) = (40000u16, 80u16, 8080u16);

        // Build a valid TCP/IP packet addressed to the VIP.
        let ip = ipv4_header(src_ip, vip, ip_proto::TCP);
        let ip_check = u16::from_be_bytes([ip[10], ip[11]]);
        let mut seg = tcp_segment(src_port, vip_port, b"velstra!");
        let l4_check = l4_checksum(src_ip, vip, ip_proto::TCP, &seg);
        seg[16..18].copy_from_slice(&l4_check.to_be_bytes());

        // DNAT to the backend.
        let dnat = plan_dnat(
            vip,
            vip_port,
            Backend::new(backend_ip, backend_port),
            ip_check,
            l4_check,
            ip_proto::TCP,
        );
        assert_eq!(dnat.new_ip, backend_ip);
        assert_eq!(dnat.new_port, backend_port);
        assert!(dnat.rewrite_port && dnat.rewrite_l4_checksum);

        // Verify the IPv4 checksum matches a from-scratch recompute.
        let new_ip = ipv4_header(src_ip, backend_ip, ip_proto::TCP);
        assert_eq!(
            dnat.new_ip_checksum,
            u16::from_be_bytes([new_ip[10], new_ip[11]])
        );

        // Verify the TCP checksum matches a from-scratch recompute.
        let mut new_seg = seg.clone();
        new_seg[2..4].copy_from_slice(&backend_port.to_be_bytes());
        new_seg[16..18].copy_from_slice(&[0, 0]);
        assert_eq!(
            dnat.new_l4_checksum,
            l4_checksum(src_ip, backend_ip, ip_proto::TCP, &new_seg)
        );
    }

    #[test]
    fn snat_reverses_a_dnat_exactly() {
        // A reply from the backend, SNAT'd back to the VIP, must reconstruct the
        // original checksums — i.e. SNAT is the exact inverse of the DNAT.
        let client = [203, 0, 113, 9];
        let vip = [10, 0, 0, 100];
        let backend = [192, 168, 7, 9];
        let (client_port, vip_port, backend_port) = (50000u16, 443u16, 9090u16);

        // Original reply: backend -> client.
        let ip = ipv4_header(backend, client, ip_proto::TCP);
        let ip_check = u16::from_be_bytes([ip[10], ip[11]]);
        let mut seg = tcp_segment(backend_port, client_port, b"reply-data");
        let l4_check = l4_checksum(backend, client, ip_proto::TCP, &seg);
        seg[16..18].copy_from_slice(&l4_check.to_be_bytes());

        // SNAT the source backend:backend_port -> vip:vip_port.
        let nat = plan_nat(
            backend,
            backend_port,
            vip,
            vip_port,
            ip_check,
            l4_check,
            ip_proto::TCP,
        );
        assert_eq!(nat.new_ip, vip);
        assert_eq!(nat.new_port, vip_port);

        // The rewritten reply (vip -> client) must re-validate from scratch.
        let new_ip = ipv4_header(vip, client, ip_proto::TCP);
        assert_eq!(
            nat.new_ip_checksum,
            u16::from_be_bytes([new_ip[10], new_ip[11]])
        );
        let mut new_seg = seg.clone();
        new_seg[0..2].copy_from_slice(&vip_port.to_be_bytes()); // source port
        new_seg[16..18].copy_from_slice(&[0, 0]);
        assert_eq!(
            nat.new_l4_checksum,
            l4_checksum(vip, client, ip_proto::TCP, &new_seg)
        );
    }

    #[test]
    fn nat_keeps_port_when_target_port_zero_or_equal() {
        let nat = plan_nat(
            [10, 0, 0, 1],
            443,
            [10, 0, 0, 7],
            0,
            0x1234,
            0x5678,
            ip_proto::TCP,
        );
        assert_eq!(nat.new_port, 443);
        assert!(!nat.rewrite_port);
        // Same port in and out is also a no-op rewrite.
        let same = plan_nat(
            [10, 0, 0, 1],
            80,
            [10, 0, 0, 7],
            80,
            0x1234,
            0x5678,
            ip_proto::TCP,
        );
        assert!(!same.rewrite_port);
    }

    #[test]
    fn nat_leaves_disabled_udp_checksum() {
        let nat = plan_nat(
            [10, 0, 0, 100],
            53,
            [10, 0, 0, 7],
            5353,
            0x1234,
            0, // UDP checksum disabled
            ip_proto::UDP,
        );
        assert!(!nat.rewrite_l4_checksum);
        assert_eq!(nat.new_l4_checksum, 0);
    }

    #[test]
    fn flow_state_direction() {
        let f = FlowState::forward([10, 0, 0, 7], 8080);
        assert!(!f.is_reverse());
        assert!(!f.has_second());
        let r = FlowState::reverse([10, 0, 0, 100], 80);
        assert!(r.is_reverse());
        assert!(!r.has_second());
    }

    #[test]
    fn flow_state_hairpin_carries_a_second_rewrite() {
        // A hairpin forward DNATs the destination and SNATs the source.
        let f = FlowState::forward2([10, 0, 0, 9], 8443, [10, 0, 0, 1], 0);
        assert!(!f.is_reverse());
        assert!(f.has_second());
        assert_eq!(f.nat_ip, [10, 0, 0, 9]);
        assert_eq!(f.nat2_ip, [10, 0, 0, 1]);
        // A hairpin reverse SNATs the source (→ public) and un-DNATs the dest (→ client).
        let r = FlowState::reverse2([198, 51, 100, 1], 443, [10, 0, 0, 50], 0);
        assert!(r.is_reverse());
        assert!(r.has_second());
        assert_eq!(r.nat_ip, [198, 51, 100, 1]);
        assert_eq!(r.nat2_ip, [10, 0, 0, 50]);
    }

    #[test]
    fn port_fwd_hairpin_fields() {
        let plain = PortFwd::new([10, 0, 0, 9], 8443);
        assert_eq!(plain.match_dst, [0; 4]);
        assert_eq!(plain.snat_ip, [0; 4]);
        let hp = PortFwd::new_hairpin([10, 0, 0, 9], 8443, [198, 51, 100, 1], [10, 0, 0, 1]);
        assert_eq!(hp.ip, [10, 0, 0, 9]);
        assert_eq!(hp.match_dst, [198, 51, 100, 1]);
        assert_eq!(hp.snat_ip, [10, 0, 0, 1]);
    }

    #[test]
    fn port_forward_admission_cannot_escape_its_destination_guard() {
        let transit = PortFwd::new([10, 0, 0, 9], 8443);
        assert!(transit.matches_destination([203, 0, 113, 9], false));
        let appliance = transit.with_local_destination(true);
        assert!(appliance.matches_destination([198, 51, 100, 1], true));
        assert!(!appliance.matches_destination([10, 0, 0, 9], false));
        let reflected = PortFwd::new_hairpin([10, 0, 0, 9], 8443, [198, 51, 100, 1], [10, 0, 0, 1]);
        assert!(reflected.matches_destination([198, 51, 100, 1], false));
        assert!(!reflected.matches_destination([10, 0, 0, 9], true));
    }

    #[test]
    fn keys_are_scoped_by_policy() {
        // C3: an identical 5-tuple under two policies must be two distinct keys,
        // so tenant A's tracked flow can never match tenant B's traffic.
        let a = FlowKey::new(1, [10, 0, 0, 5], [10, 0, 0, 1], 1234, 80, ip_proto::TCP);
        let b = FlowKey::new(2, [10, 0, 0, 5], [10, 0, 0, 1], 1234, 80, ip_proto::TCP);
        assert_ne!(a, b);
        // Same policy + same tuple still collapses to one key (a real flow match).
        assert_eq!(
            a,
            FlowKey::new(1, [10, 0, 0, 5], [10, 0, 0, 1], 1234, 80, ip_proto::TCP)
        );

        // The same VIP:port in two tenants are two distinct services.
        let sa = ServiceKey::new(1, [192, 0, 2, 1], 443, ip_proto::TCP);
        let sb = ServiceKey::new(2, [192, 0, 2, 1], 443, ip_proto::TCP);
        assert_ne!(sa, sb);
    }

    /// The router-NAT namespace is opt-in per service. A tenant service must not
    /// get it by default: sharing the conntrack namespace is exactly what lets two
    /// tenants' identical 5-tuples collide, so the safe value has to be the one you
    /// get by saying nothing.
    #[test]
    fn only_a_router_service_shares_the_conntrack_namespace() {
        assert!(!ServiceValue::new(0, 3).is_router_nat());
        assert!(ServiceValue::new_router_nat(0, 3, 2).is_router_nat());
        // Both spell the same pool — the flag is the only difference, so a service
        // cannot change namespace and pool in one silent step.
        let tenant = ServiceValue::new(7, 2);
        let router = ServiceValue::new_router_nat(7, 2, 5);
        assert_eq!(
            (tenant.backend_start, tenant.backend_count),
            (router.backend_start, router.backend_count)
        );
        assert_ne!(tenant, router);
        // A tenant service carries no reply policy: its reply returns under the
        // ingress policy, so there is no second zone to name.
        assert_eq!(tenant.reply_policy, 0);
        assert_eq!(router.reply_policy, 5);
        // `0` is "not derived", which the data plane must treat as "write no state
        // entry" rather than as policy 0 (the default policy, a real target).
        assert_eq!(ServiceValue::new_router_nat(0, 1, 0).reply_policy, 0);
    }

    #[test]
    fn map_types_are_pod_sized() {
        // Both keys carry a leading u32 `policy` scope (C3): +4 bytes each.
        assert_eq!(core::mem::size_of::<ServiceKey>(), 12);
        // ServiceValue: backend window (2×u32) + flags + reply policy = 16 bytes.
        assert_eq!(core::mem::size_of::<ServiceValue>(), 16);
        assert_eq!(core::mem::size_of::<Backend>(), 8);
        assert_eq!(core::mem::size_of::<FlowKey>(), 20);
        // FlowState carries a second (hairpin) rewrite — 2×(ip[4]+port) + flags +
        // pad = 16 bytes — plus the two accounting counters = 32. The size is
        // asserted because it is the conntrack map's value: it is multiplied by
        // 65536 entries, and the conntrack-sync codec is written against the
        // layout by hand.
        assert_eq!(core::mem::size_of::<FlowState>(), 48);
        // The counters must sit *after* the NAT fields and the alignment must not
        // have inserted padding among them, or the wire format's 16-byte record
        // would no longer be the NAT prefix it claims to be.
        assert_eq!(core::mem::offset_of!(FlowState, packets), 16);
        assert_eq!(core::mem::offset_of!(FlowState, bytes), 24);
        // PortFwd: target ip + match_dst + snat_ip (3×4) + reply policy + port +
        // pad = 20 bytes.
        assert_eq!(core::mem::size_of::<PortFwd>(), 20);
    }
    /// Two connections from one client reach two backends by default — that is
    /// the even spread, and it is what a service wants unless it keeps
    /// something per client between them.
    #[test]
    fn without_affinity_one_client_spreads_across_the_pool() {
        let client = [10, 0, 0, 7];
        let mut seen = std::collections::BTreeSet::new();
        for port in 40000u16..40040 {
            seen.insert(select_backend(session_hash(client, port, 6), 4));
        }
        assert!(
            seen.len() > 1,
            "one client never left one backend: {seen:?}"
        );
    }

    /// With affinity, every connection from one client lands on one backend —
    /// and two different clients still spread.
    #[test]
    fn with_affinity_one_client_is_one_backend() {
        let service = ServiceValue::new(0, 4).with_client_affinity(true);
        assert!(service.has_client_affinity());

        let client = [10, 0, 0, 7];
        let chosen: std::collections::BTreeSet<u32> = (40000u16..40040)
            .map(|port| select_backend(session_hash(client, service.hash_port(port), 6), 4))
            .collect();
        assert_eq!(chosen.len(), 1, "a client was spread across {chosen:?}");

        // Not one backend for everybody: a hash that ignored the address as
        // well would pass the assertion above and be useless.
        let others: std::collections::BTreeSet<u32> = (1u8..40)
            .map(|host| select_backend(session_hash([10, 0, 0, host], 0, 6), 4))
            .collect();
        assert!(
            others.len() > 1,
            "every client landed on one backend: {others:?}"
        );
    }

    /// The flag is off unless it is asked for, and can be taken off again —
    /// a service that stops needing affinity must be able to stop having it.
    #[test]
    fn affinity_is_off_by_default_and_can_be_turned_off_again() {
        let plain = ServiceValue::new(0, 2);
        assert!(!plain.has_client_affinity());
        assert_eq!(plain.hash_port(1234), 1234);

        let on = plain.with_client_affinity(true);
        assert_eq!(on.hash_port(1234), 0);
        assert!(!on.with_client_affinity(false).has_client_affinity());
    }

    /// Affinity is orthogonal to how flows are tracked: turning it on must not
    /// disturb the router-NAT bit, which decides which conntrack namespace a
    /// service lives in.
    #[test]
    fn affinity_leaves_the_tracking_namespace_alone() {
        let router = ServiceValue::new_router_nat(0, 2, 9).with_client_affinity(true);
        assert!(router.is_router_nat());
        assert!(router.has_client_affinity());
        assert_eq!(router.reply_policy, 9);
    }
}

#[cfg(test)]
mod icmp_nat_tests {
    use super::*;
    use crate::ipv4_checksum;

    fn echo_checksum(bytes: &[u8]) -> u16 {
        let mut sum: u32 = bytes
            .chunks_exact(2)
            .map(|p| u16::from_be_bytes([p[0], p[1]]) as u32)
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn echo_translation_and_reverse_restore_checksums_including_identifier_zero() {
        for original in [0u16, 1, 65535] {
            let mut ip = [0u8; 20];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&32u16.to_be_bytes());
            ip[8] = 64;
            ip[9] = 1;
            let private = [10, 1, 1, 2];
            let public = [203, 0, 113, 10];
            ip[12..16].copy_from_slice(&private);
            ip[16..20].copy_from_slice(&[192, 0, 2, 2]);
            let ip_sum = ipv4_checksum(&ip);
            let mut echo = [8, 0, 0, 0, 0, 0, 0, 1, 11, 22, 33, 44];
            echo[4..6].copy_from_slice(&original.to_be_bytes());
            let echo_sum = echo_checksum(&echo);
            let translated = plan_icmp_echo_nat(private, public, original, 40000, ip_sum, echo_sum);
            ip[12..16].copy_from_slice(&public);
            echo[4..6].copy_from_slice(&40000u16.to_be_bytes());
            assert_eq!(translated.new_ip_checksum, ipv4_checksum(&ip));
            assert_eq!(translated.new_l4_checksum, echo_checksum(&echo));
            let restored = plan_icmp_echo_nat(
                public,
                private,
                40000,
                original,
                translated.new_ip_checksum,
                translated.new_l4_checksum,
            );
            assert_eq!(restored.new_port, original);
            assert_eq!(restored.new_ip_checksum, ip_sum);
            assert_eq!(restored.new_l4_checksum, echo_sum);
        }
    }
}
