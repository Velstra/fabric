//! The number of an interface.

use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use anyhow::{Result, anyhow, bail};

/// Of `struct nlmsghdr`. `struct ifinfomsg` follows, as long as that.
const HEADER: usize = 16;
const ATTRIBUTES: usize = 2 * HEADER;
/// Of `nlmsg_type` in the header, and of `ifi_index` and the error behind it.
const KIND: usize = 4;
const INDEX: usize = HEADER + 4;
const ERRNO: usize = HEADER;

/// The number of the interface `name`, from the kernel itself: some versions of
/// libc's function of that name report a failure to open a socket as an interface
/// that does not exist.
///
/// Not with `SIOCGIFINDEX`: for a name that it does not know, the kernel starts
/// modprobe then and waits for it. That takes milliseconds, and the packet gate can
/// be closed for that long.
pub(crate) fn if_nametoindex(name: &str) -> Result<u32> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.as_bytes().contains(&0) {
        bail!("invalid interface name {name:?}");
    }
    ask(name).map_err(|error| {
        let context = if interface_missing(&error) {
            format!("interface {name:?} not found")
        } else {
            format!("looking up interface {name:?}")
        };
        anyhow!(error).context(context)
    })
}

pub(crate) fn interface_missing(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENODEV | libc::ENXIO))
}

fn ask(name: &str) -> io::Result<u32> {
    // SAFETY: socket takes no pointers.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a newly created descriptor nobody else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let request = request(name);
    transfer(|| {
        // SAFETY: the buffer is valid for its whole length.
        unsafe {
            libc::send(
                socket.as_raw_fd(),
                request.as_ptr().cast(),
                request.len(),
                0,
            )
        }
    })?;
    // The kernel has answered when send returns, so nothing can block here. The rest
    // of a longer answer is not needed.
    let mut answer = [0; 2 * ATTRIBUTES];
    let received = transfer(|| {
        // SAFETY: the buffer is writable for its whole length.
        unsafe {
            libc::recv(
                socket.as_raw_fd(),
                answer.as_mut_ptr().cast(),
                answer.len(),
                libc::MSG_DONTWAIT,
            )
        }
    })?;
    index(&answer[..received])
}

fn transfer(mut call: impl FnMut() -> isize) -> io::Result<usize> {
    loop {
        if let Ok(length) = usize::try_from(call()) {
            return Ok(length);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// `RTM_GETLINK` for one name, which is shorter than `IFNAMSIZ`.
fn request(name: &str) -> Vec<u8> {
    let attribute = 4 + name.len() + 1;
    let length = ATTRIBUTES + attribute.next_multiple_of(4);
    let mut request = Vec::with_capacity(length);
    request.extend((length as u32).to_ne_bytes());
    request.extend(libc::RTM_GETLINK.to_ne_bytes());
    request.extend((libc::NLM_F_REQUEST as u16).to_ne_bytes());
    request.resize(ATTRIBUTES, 0);
    request.extend((attribute as u16).to_ne_bytes());
    request.extend(libc::IFLA_IFNAME.to_ne_bytes());
    request.extend(name.as_bytes());
    request.resize(length, 0);
    request
}

fn index(answer: &[u8]) -> io::Result<u32> {
    let word = |at: usize| {
        answer
            .get(at..at + 4)?
            .try_into()
            .ok()
            .map(i32::from_ne_bytes)
    };
    let kind = answer
        .get(KIND..KIND + 2)
        .map(|kind| u16::from_ne_bytes([kind[0], kind[1]]));
    match kind {
        Some(libc::RTM_NEWLINK) => word(INDEX).and_then(|index| u32::try_from(index).ok()),
        Some(kind) if i32::from(kind) == libc::NLMSG_ERROR => match word(ERRNO) {
            Some(error) if error < 0 => return Err(io::Error::from_raw_os_error(-error)),
            _ => None,
        },
        _ => None,
    }
    .filter(|index| *index != 0)
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unexpected answer about a link"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_the_number_the_kernel_uses() {
        let expected = std::fs::read_to_string("/sys/class/net/lo/ifindex").unwrap();
        assert_eq!(
            if_nametoindex("lo").unwrap(),
            expected.trim().parse::<u32>().unwrap()
        );
    }

    #[test]
    fn a_missing_interface_is_told_from_a_failure() {
        // One name of each length, because the kernel wants the attribute padded.
        for length in 1..libc::IFNAMSIZ {
            let name = &"~~~~~~~~~~~~~~~"[..length];
            let error = if_nametoindex(name).unwrap_err();
            let cause = error.downcast_ref::<io::Error>().unwrap();
            assert!(interface_missing(cause), "{name}: {error:#}");
        }
    }

    #[test]
    fn names_that_are_cut_off_or_empty_are_refused() {
        for name in ["", "lo\0other", "0123456789abcdef"] {
            assert!(if_nametoindex(name).is_err(), "accepted {name:?}");
        }
    }

    #[test]
    fn only_a_complete_answer_counts() {
        let message = |kind: u16, at: usize, value: i32| {
            let mut message = vec![0; ATTRIBUTES];
            message[KIND..KIND + 2].copy_from_slice(&kind.to_ne_bytes());
            message[at..at + 4].copy_from_slice(&value.to_ne_bytes());
            message
        };
        let link = message(libc::RTM_NEWLINK, INDEX, 7);
        assert_eq!(index(&link).unwrap(), 7);
        let refused = message(libc::NLMSG_ERROR as u16, ERRNO, -libc::EPERM);
        assert_eq!(
            index(&refused).unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        );
        for wrong in [
            &link[..INDEX + 3],
            &[],
            &message(libc::RTM_NEWLINK, INDEX, 0),
            &message(libc::NLMSG_ERROR as u16, ERRNO, 0),
            &message(libc::RTM_DELLINK, INDEX, 7),
        ] {
            assert_eq!(index(wrong).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }
}
