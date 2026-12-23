//! What an uplink admits while the agent has no configuration to enforce.
//!
//! An agent that was killed in the middle of an update leaves a closed gate, and
//! with the uplink among its interfaces nobody reaches the host any more, its
//! controller included. Until a complete configuration is in force the uplink
//! admits what bringing one in takes: the answers the host asked for, routing,
//! and a login. Nothing here is meant for a guest: overlay packets are refused,
//! and guests have closed hooks of their own.

/// The TCP ports on which a new connection is admitted unless the operator
/// names others: ssh, BGP, and a controller on this host, for its agents and for
/// its peers. Without the last one a cell whose controllers run on its own nodes
/// might never form its cluster again after a power failure.
pub const RECOVERY_TCP_PORTS: [u16; 4] = [22, 179, 50051, 50053];
/// How many the operator can name.
pub const MAX_RECOVERY_TCP_PORTS: u32 = 8;

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;
const OSPF: u8 = 89;

const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;

const DNS: u16 = 53;
/// BFD: single hop, echo, multihop. Without it a route to the controller goes.
const BFD: [u16; 3] = [3784, 3785, 4784];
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
    /// The start of a TCP connection: admitted if its port is one of those the
    /// operator chose.
    AskPort,
}

/// Judge one packet. A later fragment has no transport header and is worth
/// nothing without the first one, so the caller may admit it.
#[inline(always)]
pub fn recovery_verdict(packet: &Transport) -> Recovery {
    let admit = match packet.protocol {
        ICMP | ICMPV6 | OSPF => true,
        TCP if packet.tcp_flags & (TCP_SYN | TCP_ACK) == TCP_SYN => return Recovery::AskPort,
        TCP => true,
        UDP => {
            let (from, to) = (packet.source_port, packet.destination_port);
            // DHCP answers, then those of a name server.
            (from == 67 && to == 68)
                || (from == 547 && to == 546)
                || (from == DNS && EPHEMERAL.contains(&to) && !overlay(to))
                || to == BFD[0]
                || to == BFD[1]
                || to == BFD[2]
        }
        _ => false,
    };
    if admit {
        Recovery::Admit
    } else {
        Recovery::Refuse
    }
}

/// VXLAN and Geneve.
#[inline(always)]
fn overlay(port: u16) -> bool {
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

    #[test]
    fn answers_routing_and_diagnosis_are_admitted() {
        for admitted in [
            packet(TCP, 50051, 40000, TCP_SYN | TCP_ACK),
            packet(TCP, 50051, 40000, TCP_ACK),
            packet(TCP, 50051, 40000, 0x04), // reset
            packet(UDP, DNS, 40000, 0),
            packet(UDP, 67, 68, 0),
            packet(UDP, 547, 546, 0),
            packet(UDP, 50000, 3784, 0),
            packet(ICMP, 0, 0, 0),
            packet(ICMPV6, 0, 0, 0),
            packet(OSPF, 0, 0, 0),
        ] {
            assert_eq!(recovery_verdict(&admitted), Recovery::Admit, "{admitted:?}");
        }
    }

    #[test]
    fn a_new_connection_depends_on_its_port() {
        for flags in [TCP_SYN, TCP_SYN | 0xc0, TCP_SYN | 0x01] {
            let start = packet(TCP, 40000, 22, flags);
            assert_eq!(recovery_verdict(&start), Recovery::AskPort);
        }
    }

    #[test]
    fn services_and_the_overlay_are_refused() {
        for refused in [
            packet(UDP, 40000, 4789, 0),
            packet(UDP, DNS, 4789, 0),
            packet(UDP, DNS, 6081, 0),
            packet(UDP, DNS, 161, 0),
            packet(UDP, 40000, DNS, 0),
            packet(UDP, 67, 53, 0),
            packet(47, 0, 0, 0), // GRE
            packet(4, 0, 0, 0),  // IP in IP
            packet(41, 0, 0, 0), // SRv6 carries it as well
            packet(43, 0, 0, 0), // routing header
        ] {
            assert_eq!(recovery_verdict(&refused), Recovery::Refuse, "{refused:?}");
        }
    }
}
