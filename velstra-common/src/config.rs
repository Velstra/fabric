//! The global firewall configuration, stored as the single entry of the
//! `CONFIG` BPF array map.

use crate::policy::Action;

/// Boolean toggles packed into [`GlobalConfig::flags`].
///
/// Implemented as associated constants rather than a `bitflags` dependency to
/// keep this crate dependency-free and `const`-friendly in eBPF.
pub struct ConfigFlags;

impl ConfigFlags {
    /// Drop all ICMP traffic (classic ping-flood / smurf mitigation).
    pub const DROP_ICMP: u32 = 1 << 0;
    /// Emit an `aya-log` line for every notable action — drops, forwards and
    /// NAT rewrites. Invaluable when watching what the data plane does, but
    /// costly on the hot path: leave it off in production.
    pub const LOG: u32 = 1 << 1;
    /// Track connections (TCP/UDP) and allow established flows in either
    /// direction, so replies are permitted even under a deny-by-default policy —
    /// a stateful gateway firewall. The blocklist still wins.
    pub const STATEFUL: u32 = 1 << 2;
    /// **Loose** source validation (uRPF, RFC 3704 §3.2): a packet is dropped
    /// unless *some* route back to its source address exists. Catches addresses
    /// that could never answer — bogons, unrouted space — while tolerating the
    /// asymmetric paths that a multi-homed edge produces.
    pub const RPF_LOOSE: u32 = 1 << 3;
    /// **Strict** source validation (uRPF, RFC 3704 §2): the route back to the
    /// source must leave by the interface the packet arrived on. This is the
    /// BCP 38 rule — it stops a neighbour on one link from claiming an address
    /// that belongs to another — but it drops legitimate traffic wherever
    /// routing is asymmetric, so it is opt-in per policy.
    ///
    /// Set together with [`Self::RPF_LOOSE`], strict wins; the data plane reads
    /// this bit first.
    pub const RPF_STRICT: u32 = 1 << 4;
    /// This policy is behind a **captive portal** (C20): a source that has not
    /// been admitted at run time may only reach the appliance itself, get an
    /// address, and find its neighbours. See [`crate::PortalGate`].
    ///
    /// The bit gates the map lookups rather than replacing them, so a policy
    /// without a portal — which is every policy on most appliances — pays
    /// nothing for the feature existing.
    pub const PORTAL: u32 = 1 << 5;
    /// Deny traffic leaving an interface when no rule matches. Used by tenant
    /// taps, where interface egress is traffic entering the guest.
    pub const EGRESS_DEFAULT_DROP: u32 = 1 << 6;
    /// The blocklist names **sources**: it refuses what a listed address sends
    /// in, and nothing else (audit DP-15). Without it a policy's blocklist also
    /// matches the destination of every packet *leaving* its interfaces, so a
    /// country blocked on the WAN could not be reached from the LAN either.
    ///
    /// With it, the egress hook never consults the blocklist, and at ingress a
    /// listed source still gets through where it is *answering*: a packet in the
    /// responder's direction of a connection this side opened, or an ICMP error
    /// about one (see [`crate::blocklist_refuses_ingress`]). Everything a listed
    /// address starts — and every packet of a connection it started before it
    /// was listed — is refused as before.
    pub const BLOCKLIST_INGRESS_ONLY: u32 = 1 << 7;
    /// [`Self::DROP_ICMP`] also holds for traffic leaving an interface. Used by
    /// tenant taps, like [`Self::EGRESS_DEFAULT_DROP`] and for the same reason:
    /// what leaves the interface enters the guest. Without it a policy that
    /// only refuses ICMP refused what the guest sends and nothing it receives.
    pub const EGRESS_DROP_ICMP: u32 = 1 << 8;

    /// The policy can refuse something that **leaves** its interfaces. Not a
    /// setting: the agent works it out when it writes the policy. A frame the
    /// data plane delivers into a port itself, and cannot judge because the
    /// packet is behind a VLAN tag, is refused where this is set.
    pub const REFUSES_LEAVING: u32 = 1 << 9;

    /// Mask of all defined flags; used to reject unknown bits.
    pub const ALL: u32 = Self::DROP_ICMP
        | Self::LOG
        | Self::STATEFUL
        | Self::RPF_LOOSE
        | Self::RPF_STRICT
        | Self::PORTAL
        | Self::EGRESS_DEFAULT_DROP
        | Self::BLOCKLIST_INGRESS_ONLY
        | Self::EGRESS_DROP_ICMP
        | Self::REFUSES_LEAVING;
}

/// Global firewall configuration shared kernel <-> user space.
///
/// `#[repr(C)]` pins the field layout so both sides agree byte-for-byte. The
/// type is deliberately POD (plain old data): two `u32`s, no padding, trivially
/// copyable into and out of a BPF map.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlobalConfig {
    /// Default [`Action`] (encoded via [`Action::as_u32`]) when no rule matches.
    pub default_action: u32,
    /// Bitmask of [`ConfigFlags`].
    pub flags: u32,
}

impl GlobalConfig {
    /// A safe fallback used by the data plane if the `CONFIG` map is somehow
    /// empty: pass everything, no special handling. Fail-open by design.
    pub const DEFAULT: Self = Self {
        default_action: Action::Pass.as_u32(),
        flags: 0,
    };

    /// Construct a config from a typed default action and a flag bitmask.
    #[inline]
    pub const fn new(default_action: Action, flags: u32) -> Self {
        Self {
            default_action: default_action.as_u32(),
            flags,
        }
    }

    /// The decoded default [`Action`].
    #[inline]
    pub const fn default_action(&self) -> Action {
        Action::from_u32(self.default_action)
    }

    /// Whether a given [`ConfigFlags`] bit (or mask) is set.
    #[inline]
    pub const fn has_flag(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }

    /// How this policy validates a packet's source address.
    #[inline]
    pub const fn source_validation(&self) -> SourceValidation {
        // Strict is checked first so a config carrying both bits enforces the
        // stronger rule rather than silently relaxing to loose.
        if self.has_flag(ConfigFlags::RPF_STRICT) {
            SourceValidation::Strict
        } else if self.has_flag(ConfigFlags::RPF_LOOSE) {
            SourceValidation::Loose
        } else {
            SourceValidation::Disabled
        }
    }
}

/// Source-address validation mode (uRPF, RFC 3704) for one policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceValidation {
    /// Accept any source address. The default — uRPF drops traffic, and which
    /// traffic depends on the routing table, so it is never turned on for you.
    Disabled,
    /// The source must be routable somewhere.
    Loose,
    /// The route back to the source must leave by the ingress interface.
    Strict,
}

impl SourceValidation {
    /// What applies on a port whose policy asks for `self` and whose
    /// [`crate::PortBinding::checks`] are `checks`: the stricter of the two.
    #[inline(always)]
    pub const fn on_port(self, checks: u8) -> Self {
        if checks & crate::PORT_CHECK_STRICT_SOURCE != 0 {
            Self::Strict
        } else {
            self
        }
    }
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

// SAFETY: `GlobalConfig` is `#[repr(C)]` and contains only `u32`s, so it is
// plain old data with no padding, invalid bit patterns, or pointers — exactly
// the contract `aya::Pod` requires for copying to/from BPF maps.
#[cfg(feature = "user")]
unsafe impl aya::Pod for GlobalConfig {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_port_can_only_make_the_source_check_of_its_policy_stricter() {
        use SourceValidation::*;
        for policy in [Disabled, Loose, Strict] {
            assert_eq!(policy.on_port(0), policy);
            assert_eq!(policy.on_port(!crate::PORT_CHECK_STRICT_SOURCE), policy);
            assert_eq!(policy.on_port(crate::PORT_CHECK_STRICT_SOURCE), Strict);
        }
    }

    #[test]
    fn default_is_fail_open() {
        let cfg = GlobalConfig::DEFAULT;
        assert_eq!(cfg.default_action(), Action::Pass);
        assert!(!cfg.has_flag(ConfigFlags::DROP_ICMP));
        assert!(!cfg.has_flag(ConfigFlags::LOG));
    }

    #[test]
    fn flags_combine_and_query() {
        let cfg = GlobalConfig::new(Action::Drop, ConfigFlags::DROP_ICMP | ConfigFlags::LOG);
        assert_eq!(cfg.default_action(), Action::Drop);
        assert!(cfg.has_flag(ConfigFlags::DROP_ICMP));
        assert!(cfg.has_flag(ConfigFlags::LOG));
    }

    #[test]
    fn layout_is_two_u32() {
        assert_eq!(core::mem::size_of::<GlobalConfig>(), 8);
        assert_eq!(core::mem::align_of::<GlobalConfig>(), 4);
    }
}
