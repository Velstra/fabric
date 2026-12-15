//! Which way this host would send to an address: one rtnetlink route lookup
//! (`ip route get`) per question, no subprocess.
//!
//! The reload revalidation (#79) asks it of a tracked connection's initiator.
//! A connection the ingress hook admitted arrived from its source, so the route
//! back to that source leaves through the zone that admitted it — the same
//! reverse-path reasoning source validation (uRPF) uses. An initiator the route
//! puts on this host itself, or behind another zone, was opened at an egress
//! hook or by a NAT seed instead.

use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::Duration,
};

use anyhow::{Context, Result, ensure};

const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTN_LOCAL: u8 = 2;
const HEADER: usize = 16;
const RTMSG: usize = 12;
/// One answer is a few hundred bytes; this leaves room for extended ACKs.
const RECEIVE: usize = 8192;
/// A route lookup is answered from the kernel's FIB at once; a reply this late
/// is a kernel that is not answering.
const TIMEOUT: Duration = Duration::from_secs(1);

/// Where the route to an address leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    /// The address is this host's own.
    Local,
    /// Out of the interface with this index.
    Via(u32),
    /// No usable route (or no answer): the caller cannot place the address.
    Unknown,
}

/// An `RTM_GETROUTE` request for the IPv4 address `addr`.
fn request(sequence: u32, addr: [u8; 4]) -> Vec<u8> {
    let length = HEADER + RTMSG + 8;
    let mut message = Vec::with_capacity(length);
    message.extend_from_slice(&(length as u32).to_ne_bytes());
    message.extend_from_slice(&RTM_GETROUTE.to_ne_bytes());
    message.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    message.extend_from_slice(&sequence.to_ne_bytes());
    message.extend_from_slice(&0u32.to_ne_bytes());
    // rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags.
    message.extend_from_slice(&[libc::AF_INET as u8, 32, 0, 0, 0, 0, 0, 0]);
    message.extend_from_slice(&0u32.to_ne_bytes());
    message.extend_from_slice(&8u16.to_ne_bytes());
    message.extend_from_slice(&RTA_DST.to_ne_bytes());
    message.extend_from_slice(&addr);
    message
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_ne_bytes([bytes[offset], bytes[offset + 1]])
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(bytes[offset..offset + 4].try_into().expect("four bytes"))
}

/// Read the answer to request `sequence` out of one datagram. `None` when the
/// datagram holds no message for it (a late answer to an earlier request).
fn answer(mut datagram: &[u8], sequence: u32) -> Result<Option<Side>> {
    while !datagram.is_empty() {
        ensure!(datagram.len() >= HEADER, "truncated netlink header");
        let length = u32_at(datagram, 0) as usize;
        ensure!(
            length >= HEADER && length <= datagram.len(),
            "invalid netlink message length"
        );
        let payload = &datagram[HEADER..length];
        if u32_at(datagram, 8) == sequence {
            return match u16_at(datagram, 4) {
                // A failed lookup (no route, unreachable): nowhere to place it.
                NLMSG_ERROR => Ok(Some(Side::Unknown)),
                RTM_NEWROUTE => route(payload).map(Some),
                other => anyhow::bail!("unexpected netlink message type {other}"),
            };
        }
        let step = (length + 3) & !3;
        if step >= datagram.len() {
            break;
        }
        datagram = &datagram[step..];
    }
    Ok(None)
}

/// The side an `RTM_NEWROUTE` answer names.
fn route(payload: &[u8]) -> Result<Side> {
    ensure!(payload.len() >= RTMSG, "truncated route message");
    if payload[7] == RTN_LOCAL {
        return Ok(Side::Local);
    }
    let mut attributes = &payload[RTMSG..];
    while attributes.len() >= 4 {
        let length = usize::from(u16_at(attributes, 0));
        ensure!(
            length >= 4 && length <= attributes.len(),
            "invalid route attribute length"
        );
        if u16_at(attributes, 2) & 0x3fff == RTA_OIF {
            ensure!(length == 8, "malformed route output interface");
            return Ok(Side::Via(u32_at(attributes, 4)));
        }
        let step = (length + 3) & !3;
        if step >= attributes.len() {
            break;
        }
        attributes = &attributes[step..];
    }
    Ok(Side::Unknown)
}

/// A netlink route socket, connected to the kernel, asking one question at a
/// time.
pub(crate) struct RouteLookup {
    fd: OwnedFd,
    sequence: u32,
}

impl RouteLookup {
    pub(crate) fn open() -> Result<Self> {
        // SAFETY: socket takes no pointers; the descriptor is owned once.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        ensure!(
            raw >= 0,
            "opening route netlink socket: {}",
            io::Error::last_os_error()
        );
        // SAFETY: raw is a newly created descriptor nobody else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: an all-zero sockaddr_nl is valid; port 0 is the kernel, so
        // connecting refuses datagrams from any userspace sender.
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as u16;
        let size = std::mem::size_of_val(&kernel) as libc::socklen_t;
        // SAFETY: the address and its size are valid for the call.
        ensure!(
            unsafe { libc::connect(fd.as_raw_fd(), (&raw const kernel).cast(), size) } == 0,
            "connecting route netlink socket: {}",
            io::Error::last_os_error()
        );
        let timeout = libc::timeval {
            tv_sec: TIMEOUT.as_secs() as libc::time_t,
            tv_usec: 0,
        };
        // SAFETY: the option value points to a valid timeval of the given size.
        ensure!(
            unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&raw const timeout).cast(),
                    std::mem::size_of_val(&timeout) as libc::socklen_t,
                )
            } == 0,
            "bounding route netlink reads: {}",
            io::Error::last_os_error()
        );
        Ok(Self { fd, sequence: 0 })
    }

    /// Where this host would send a packet for `addr`.
    pub(crate) fn v4(&mut self, addr: [u8; 4]) -> Result<Side> {
        self.sequence = self.sequence.wrapping_add(1);
        let message = request(self.sequence, addr);
        // SAFETY: the buffer is valid for its length during the call.
        let sent = unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                message.as_ptr().cast(),
                message.len(),
                0,
            )
        };
        ensure!(
            usize::try_from(sent).ok() == Some(message.len()),
            "sending route lookup: {}",
            io::Error::last_os_error()
        );
        let mut buffer = vec![0u8; RECEIVE];
        loop {
            // SAFETY: the buffer is writable for its whole length.
            let received = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                )
            };
            if received < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error).context("reading route lookup answer");
            }
            if let Some(side) = answer(&buffer[..received as usize], self.sequence)? {
                return Ok(side);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(kind: u16, sequence: u32, payload: &[u8]) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(&((HEADER + payload.len()) as u32).to_ne_bytes());
        message.extend_from_slice(&kind.to_ne_bytes());
        message.extend_from_slice(&0u16.to_ne_bytes());
        message.extend_from_slice(&sequence.to_ne_bytes());
        message.extend_from_slice(&0u32.to_ne_bytes());
        message.extend_from_slice(payload);
        message
    }

    fn rtmsg(kind: u8, oif: Option<u32>) -> Vec<u8> {
        let mut payload = vec![libc::AF_INET as u8, 32, 0, 0, 254, 0, 0, kind, 0, 0, 0, 0];
        // An attribute before the one asked for, as the kernel sends RTA_TABLE.
        payload.extend_from_slice(&8u16.to_ne_bytes());
        payload.extend_from_slice(&15u16.to_ne_bytes());
        payload.extend_from_slice(&254u32.to_ne_bytes());
        if let Some(oif) = oif {
            payload.extend_from_slice(&8u16.to_ne_bytes());
            payload.extend_from_slice(&RTA_OIF.to_ne_bytes());
            payload.extend_from_slice(&oif.to_ne_bytes());
        }
        payload
    }

    #[test]
    fn the_request_asks_for_one_ipv4_host_route() {
        let message = request(7, [10, 8, 0, 7]);
        assert_eq!(u32_at(&message, 0) as usize, message.len());
        assert_eq!(u16_at(&message, 4), RTM_GETROUTE);
        assert_eq!(u32_at(&message, 8), 7);
        assert_eq!(message[HEADER], libc::AF_INET as u8);
        assert_eq!(message[HEADER + 1], 32);
        assert_eq!(&message[message.len() - 4..], &[10, 8, 0, 7]);
    }

    #[test]
    fn an_answer_names_the_output_interface_or_this_host() {
        let unicast = reply(RTM_NEWROUTE, 3, &rtmsg(1, Some(9)));
        assert_eq!(answer(&unicast, 3).unwrap(), Some(Side::Via(9)));
        let local = reply(RTM_NEWROUTE, 3, &rtmsg(RTN_LOCAL, Some(1)));
        assert_eq!(answer(&local, 3).unwrap(), Some(Side::Local));
        let blackhole = reply(RTM_NEWROUTE, 3, &rtmsg(6, None));
        assert_eq!(answer(&blackhole, 3).unwrap(), Some(Side::Unknown));
        let unreachable = reply(NLMSG_ERROR, 3, &(-libc::ENETUNREACH).to_ne_bytes());
        assert_eq!(answer(&unreachable, 3).unwrap(), Some(Side::Unknown));
    }

    #[test]
    fn a_late_answer_to_an_earlier_request_is_skipped() {
        let stale = reply(RTM_NEWROUTE, 2, &rtmsg(1, Some(4)));
        assert_eq!(answer(&stale, 3).unwrap(), None);
        let mut both = stale.clone();
        both.extend_from_slice(&reply(RTM_NEWROUTE, 3, &rtmsg(1, Some(5))));
        assert_eq!(answer(&both, 3).unwrap(), Some(Side::Via(5)));
    }

    #[test]
    fn a_malformed_answer_is_an_error_not_a_side() {
        let mut truncated = reply(RTM_NEWROUTE, 3, &rtmsg(1, Some(9)));
        truncated.truncate(HEADER + 4);
        truncated[..4].copy_from_slice(&((HEADER + 4) as u32).to_ne_bytes());
        assert!(answer(&truncated, 3).is_err());
        assert!(answer(&[0; 8], 3).is_err());
    }

    #[test]
    fn loopback_is_this_host() {
        // Unprivileged: a route lookup needs no capability.
        let mut lookup = RouteLookup::open().unwrap();
        assert_eq!(lookup.v4([127, 0, 0, 1]).unwrap(), Side::Local);
        assert_eq!(lookup.v4([127, 0, 0, 1]).unwrap(), Side::Local);
    }
}
