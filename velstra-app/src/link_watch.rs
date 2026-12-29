//! Close the port of a new guest, and the link of a new session, at once.
//!
//! The firewall looks for new interfaces every two seconds, and not at all while
//! it loads or applies a configuration. A guest may send all that time. So a
//! thread of its own waits for the kernel to report a new link, and has the
//! [`Guard`](crate::firewall::Guard) close it until the firewall has its rules.

use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use log::{error, warn};

use crate::firewall::{SharedGuard, close_new_ports, lock, prepare};

/// If what closes a port could not be loaded, try it again after this long.
const LOAD_AGAIN: Duration = Duration::from_secs(10);
/// Reports can get lost, so look again after this long without one.
const INTERVAL: Duration = Duration::from_secs(1);
const RECEIVE: usize = 64 * 1024;
/// Look at the ports after this many reads at the latest, even if there is always
/// one more report.
const READS: usize = 32;

const NLMSG_HEADER: usize = 16;
const RTM_DELLINK: u16 = 17;
/// Of `ifi_family` and `ifi_index` in `struct ifinfomsg`, which follows the
/// header.
const FAMILY: usize = NLMSG_HEADER;
const INDEX: usize = NLMSG_HEADER + 4;

pub fn start(guard: SharedGuard) -> Result<()> {
    thread::Builder::new()
        .name("link-watch".into())
        .spawn(move || run(&guard))
        .context("starting the thread that closes new ports")?;
    Ok(())
}

fn run(guard: &SharedGuard) {
    // First of all, so that no new link is missed.
    let links = LinkReports::open()
        .inspect_err(|error| warn!("looking for new ports every second only: {error:#}"))
        .ok();
    let mut prepare_at = Some(Instant::now());
    let mut has_failed = false;
    let mut gone = Vec::new();
    let mut buffer = vec![0; RECEIVE];
    let mut problem = String::new();
    loop {
        for ifindex in gone.drain(..) {
            lock(guard).forget_device(ifindex);
        }
        if prepare_at.is_some_and(|at| at <= Instant::now()) {
            match prepare(guard) {
                Ok(true) => prepare_at = None,
                Ok(false) => {}
                Err(error) => {
                    if !std::mem::replace(&mut has_failed, true) {
                        error!("new ports are not closed at once: {error:#}");
                    }
                    prepare_at = Some(Instant::now() + LOAD_AGAIN);
                }
            }
        }
        let now = close_new_ports(guard)
            .err()
            .map_or(String::new(), |e| format!("{e:#}"));
        if now != problem && !now.is_empty() {
            error!("new ports are not filtered yet: {now}");
        }
        problem = now;
        match &links {
            Some(links) => links.wait(&mut buffer, &mut gone),
            None => thread::sleep(INTERVAL),
        }
    }
}

/// What the kernel reports about its links.
struct LinkReports(OwnedFd);

impl LinkReports {
    fn open() -> Result<Self> {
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
            "opening a netlink socket: {}",
            io::Error::last_os_error()
        );
        // SAFETY: raw is a newly created descriptor nobody else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: an all-zero sockaddr_nl is valid.
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as u16;
        address.nl_groups = libc::RTMGRP_LINK as u32;
        // SAFETY: the address and its size are valid for the call.
        let bound = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const address).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        };
        ensure!(
            bound == 0,
            "listening for links: {}",
            io::Error::last_os_error()
        );
        let timeout = libc::timeval {
            tv_sec: INTERVAL.as_secs() as libc::time_t,
            tv_usec: 0,
        };
        // SAFETY: the option value points to a valid timeval of the given size.
        let set = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const timeout).cast(),
                std::mem::size_of_val(&timeout) as libc::socklen_t,
            )
        };
        ensure!(
            set == 0,
            "bounding netlink reads: {}",
            io::Error::last_os_error()
        );
        Ok(Self(fd))
    }

    /// Wait for a report, or for [`INTERVAL`], and add the links that are gone.
    fn wait(&self, buffer: &mut [u8], gone: &mut Vec<u32>) {
        let mut flags = 0;
        for _ in 0..READS {
            // SAFETY: the buffer is writable for its whole length.
            let received = unsafe {
                libc::recv(
                    self.0.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    flags,
                )
            };
            let Ok(received) = usize::try_from(received) else {
                let error = io::Error::last_os_error();
                // Nothing more for now, or reports were lost.
                if error.kind() != io::ErrorKind::WouldBlock
                    && error.raw_os_error() != Some(libc::ENOBUFS)
                {
                    warn!("waiting for new links: {error}");
                    thread::sleep(INTERVAL);
                }
                return;
            };
            gone.extend(gone_links(&buffer[..received]));
            flags = libc::MSG_DONTWAIT;
        }
    }
}

/// The interfaces that the `RTM_DELLINK` messages in `reports` name. One of
/// another family says that a port left its bridge; the device is still there.
fn gone_links(mut reports: &[u8]) -> Vec<u32> {
    let u32_at = |bytes: &[u8], at: usize| {
        (bytes.get(at..at + 4)).map(|b| u32::from_ne_bytes(b.try_into().expect("four bytes")))
    };
    let mut gone = Vec::new();
    while let Some(length) = u32_at(reports, 0).map(|length| length as usize) {
        if length < NLMSG_HEADER || length > reports.len() {
            break;
        }
        let (message, _) = reports.split_at(length);
        if message[4..6] == RTM_DELLINK.to_ne_bytes()
            && message.get(FAMILY) == Some(&(libc::AF_UNSPEC as u8))
        {
            gone.extend(u32_at(message, INDEX));
        }
        reports = reports
            .get(length.next_multiple_of(4)..)
            .unwrap_or_default();
    }
    gone
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u16, index: u32, attributes: &[u8]) -> Vec<u8> {
        let length = INDEX + 12 + attributes.len();
        let mut bytes = (length as u32).to_ne_bytes().to_vec();
        bytes.extend(kind.to_ne_bytes());
        bytes.resize(INDEX, 0);
        bytes.extend(index.to_ne_bytes());
        bytes.resize(INDEX + 12, 0);
        bytes.extend(attributes);
        bytes.resize(length.next_multiple_of(4), 0);
        bytes
    }

    #[test]
    fn only_links_that_are_gone_are_forgotten() {
        let reports = [
            message(16, 4, b"new"),
            message(RTM_DELLINK, 5, b"x"),
            message(RTM_DELLINK, 6, b""),
        ]
        .concat();
        assert_eq!(gone_links(&reports), [5, 6]);
    }

    #[test]
    fn a_port_that_leaves_its_bridge_is_not_gone() {
        let mut report = message(RTM_DELLINK, 5, b"x");
        report[FAMILY] = libc::AF_BRIDGE as u8;
        assert!(gone_links(&report).is_empty());
    }

    #[test]
    fn a_broken_report_is_the_last_one() {
        assert!(gone_links(&[]).is_empty());
        assert!(gone_links(&[0; 32]).is_empty());
        let whole = message(RTM_DELLINK, 5, b"");
        assert!(gone_links(&whole[..whole.len() - 1]).is_empty());
        let mut short = message(RTM_DELLINK, 5, b"");
        short.truncate(NLMSG_HEADER);
        short[..4].copy_from_slice(&(NLMSG_HEADER as u32).to_ne_bytes());
        assert!(gone_links(&short).is_empty());
    }
}
