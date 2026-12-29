//! What an uplink admits while the agent has no configuration to enforce.
//!
//! An agent that was killed in the middle of an update leaves a closed gate, and
//! with the uplink among its interfaces nobody reaches the host any more, its
//! controller included. Until a complete configuration is in force the uplink
//! admits what bringing one in takes, and from those only that it takes it from:
//! the agent writes a table of them. Nothing here is meant for a guest: overlay
//! packets are refused, and guests have closed hooks of their own.

/// How many entries the table has.
pub const MAX_RECOVERY_ENTRIES: u32 = 1024;

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;
const OSPF: u8 = 89;

const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;

/// The ports from which a host asks.
const EPHEMERAL: core::ops::RangeInclusive<u16> = 1024..=u16::MAX;

/// The start of the transport header, as far as it matters here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transport {
    pub protocol: u8,
    /// Zero for a protocol without ports.
    pub source_port: u16,
    pub destination_port: u16,
    pub tcp_flags: u8,
}

/// What to do with a packet for the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    Admit,
    Refuse,
    /// Admitted if the table has the sender for one of these.
    Ask {
        /// A service of the host: [`RecoveryUse::Service`].
        service: bool,
        /// An answer to the host: [`RecoveryUse::Answer`].
        answer: bool,
    },
}

/// What the table admits a sender for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecoveryUse {
    /// The port the packet is for.
    Service = 0,
    /// Answers to what the host asked, whatever their ports.
    Answer = 1,
}

/// An address or the start of a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverySource {
    V4([u8; 4]),
    V6([u8; 16]),
}

/// The leading bits of a [`recovery_key`] that every entry fixes.
pub const RECOVERY_KEY_BITS: u32 = 32;

/// The key of the table, a longest-prefix match on the source.
#[inline(always)]
pub fn recovery_key(
    purpose: RecoveryUse,
    protocol: u8,
    port: u16,
    source: &RecoverySource,
) -> [u8; 20] {
    let mut key = [0; 20];
    key[1] = protocol;
    let [high, low] = port.to_be_bytes();
    (key[2], key[3]) = (high, low);
    // The family is part of the key: no IPv6 sender passes as an IPv4 one.
    match source {
        RecoverySource::V4(address) => {
            key[0] = (purpose as u8) << 4 | 4;
            key[4..8].copy_from_slice(address);
        }
        RecoverySource::V6(address) => {
            key[0] = (purpose as u8) << 4 | 6;
            key[4..20].copy_from_slice(address);
        }
    }
    key
}

/// Judge one packet. A later fragment has no transport header and is worth
/// nothing without the first one, so the caller may admit it.
#[inline(always)]
pub fn recovery_verdict(packet: &Transport) -> Recovery {
    let (from, to) = (packet.source_port, packet.destination_port);
    match packet.protocol {
        // Neighbour discovery and path MTU among them.
        ICMP | ICMPV6 => Recovery::Admit,
        // The host has no address without them.
        UDP if (from == 67 && to == 68) || (from == 547 && to == 546) => Recovery::Admit,
        UDP => Recovery::Ask {
            service: true,
            answer: EPHEMERAL.contains(&to) && !is_overlay(to),
        },
        TCP => Recovery::Ask {
            service: true,
            answer: packet.tcp_flags & (TCP_SYN | TCP_ACK) != TCP_SYN,
        },
        OSPF => Recovery::Ask {
            service: true,
            answer: false,
        },
        _ => Recovery::Refuse,
    }
}

/// VXLAN and Geneve, which would reach guests.
#[inline(always)]
pub fn is_overlay(port: u16) -> bool {
    port == 4789 || port == 6081
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(protocol: u8, source_port: u16, destination_port: u16, tcp_flags: u8) -> Transport {
        Transport {
            protocol,
            source_port,
            destination_port,
            tcp_flags,
        }
    }

    fn verdict(protocol: u8, from: u16, to: u16, flags: u8) -> Recovery {
        recovery_verdict(&packet(protocol, from, to, flags))
    }

    fn ask(service: bool, answer: bool) -> Recovery {
        Recovery::Ask { service, answer }
    }

    #[test]
    fn only_diagnosis_and_dhcp_do_not_depend_on_the_sender() {
        for (protocol, from, to) in [(ICMP, 0, 0), (ICMPV6, 0, 0), (UDP, 67, 68), (UDP, 547, 546)] {
            assert_eq!(verdict(protocol, from, to, 0), Recovery::Admit);
        }
        assert_eq!(verdict(OSPF, 0, 0, 0), ask(true, false));
        assert_eq!(verdict(UDP, 50000, 3784, 0), ask(true, true));
    }

    #[test]
    fn a_new_connection_is_never_an_answer() {
        for flags in [TCP_SYN, TCP_SYN | 0xc0, TCP_SYN | 0x01] {
            assert_eq!(verdict(TCP, 50051, 40000, flags), ask(true, false));
        }
        for flags in [TCP_SYN | TCP_ACK, TCP_ACK, 0x04] {
            assert_eq!(verdict(TCP, 50051, 40000, flags), ask(true, true));
        }
    }

    #[test]
    fn no_answer_reaches_a_service_or_a_guest() {
        for to in [4789, 6081, 161, 53, 68] {
            assert_eq!(verdict(UDP, 53, to, 0), ask(true, false), "{to}");
        }
        assert_eq!(verdict(UDP, 53, 40000, 0), ask(true, true));
        // GRE, IP in IP, SRv6 with either of its headers
        for protocol in [47, 4, 41, 43] {
            assert_eq!(verdict(protocol, 0, 0, 0), Recovery::Refuse, "{protocol}");
        }
    }

    #[test]
    fn a_key_tells_everything_apart_but_the_host_part() {
        let v4 = RecoverySource::V4([10, 0, 0, 1]);
        let mut mapped = [0; 16];
        mapped[..4].copy_from_slice(&[10, 0, 0, 1]);
        let key = recovery_key(RecoveryUse::Service, TCP, 0x1234, &v4);
        assert_eq!(key[..8], [0x04, TCP, 0x12, 0x34, 10, 0, 0, 1]);
        let others = [
            recovery_key(RecoveryUse::Answer, TCP, 0x1234, &v4),
            recovery_key(RecoveryUse::Service, UDP, 0x1234, &v4),
            recovery_key(RecoveryUse::Service, TCP, 0x1235, &v4),
            recovery_key(
                RecoveryUse::Service,
                TCP,
                0x1234,
                &RecoverySource::V6(mapped),
            ),
        ];
        let fixed = RECOVERY_KEY_BITS as usize / 8;
        assert!(others.iter().all(|other| other[..fixed] != key[..fixed]));
    }
}
