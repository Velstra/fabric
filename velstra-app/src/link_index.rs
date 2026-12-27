//! The number of an interface.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};

use anyhow::{Result, anyhow, bail};

use crate::host_inventory::Interface;

/// Of `struct nlmsghdr`. `struct ifinfomsg` follows, as long as that.
const HEADER: usize = 16;
const ATTRIBUTES: usize = 2 * HEADER;
/// Of `nlmsg_type` in the header, and of `ifi_index` and the error behind it.
const KIND: usize = 4;
const INDEX: usize = HEADER + 4;
const ERRNO: usize = HEADER;

/// The numbers of all interfaces at one moment.
#[derive(Clone, Debug, Default)]
pub(crate) struct LinkNumbers {
    by_name: BTreeMap<String, u32>,
    /// The names that somebody relied on, found or not.
    asked: Arc<Mutex<BTreeSet<String>>>,
}

impl LinkNumbers {
    pub(crate) fn of(links: &[Interface]) -> Self {
        let others =
            (links.iter()).flat_map(|link| link.other_names.iter().map(|n| (n, link.index)));
        let own = links.iter().map(|link| (&link.name, link.index));
        Self {
            by_name: others
                .chain(own)
                .map(|(name, index)| (name.clone(), index))
                .collect(),
            asked: Arc::default(),
        }
    }

    /// As [`if_nametoindex`] would have answered at that moment.
    pub(crate) fn number(&self, name: &str) -> Result<u32> {
        (self.asked.lock().unwrap_or_else(PoisonError::into_inner))
            .insert(without_alias(name).to_owned());
        self.peek(name).ok_or_else(|| {
            anyhow!(io::Error::from_raw_os_error(libc::ENODEV))
                .context(format!("interface {name:?} not found"))
        })
    }

    /// Without relying on it.
    pub(crate) fn peek(&self, name: &str) -> Option<u32> {
        self.by_name.get(without_alias(name)).copied()
    }

    pub(crate) fn asked(&self) -> BTreeSet<String> {
        (self.asked.lock().unwrap_or_else(PoisonError::into_inner)).clone()
    }

    pub(crate) fn has_index(&self, index: u32) -> bool {
        self.by_name.values().any(|known| *known == index)
    }
}

/// `eth0` of `eth0:1`, as [`if_nametoindex`] has it.
fn without_alias(name: &str) -> &str {
    name.split_once(':').map_or(name, |(link, _)| link)
}

/// The number of the interface `name`, from the kernel itself: some versions of
/// libc's function of that name report a failure to open a socket as an interface
/// that does not exist.
///
/// There are two ways to ask, and each is slow for some names:
///
/// - For a name that it does not know, `SIOCGIFINDEX` starts modprobe and waits for
///   it. That takes milliseconds.
/// - `RTM_GETLINK` waits for the lock that every change of an interface holds (RTNL),
///   up to 0.1 s for a few names while others make and remove interfaces.
///
/// The packet gate can be closed for that long. So sysfs, which does neither, tells
/// which way to take. It does not decide more than that: `/sys` can be that of another
/// network namespace, and does not have alternative names. If the interface goes away
/// between the two, modprobe runs once.
///
/// `eth0:1` was the name of a second address of `eth0`. Only the ioctl still takes it
/// for `eth0`.
///
/// If netlink gives no answer, `SIOCGIFINDEX` does.
pub(crate) fn if_nametoindex(name: &str) -> Result<u32> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.as_bytes().contains(&0) {
        bail!("invalid interface name {name:?}");
    }
    let is_known = || {
        let path = Path::new("/sys/class/net").join(name);
        path.symlink_metadata().is_ok()
    };
    let answer = if name.contains(':') || is_known() {
        with_ioctl(name)
    } else {
        settle(with_netlink(name), || with_ioctl(name))
    };
    answer.map_err(|error| {
        let context = if interface_missing(&error) {
            format!("interface {name:?} not found")
        } else {
            format!("looking up interface {name:?}")
        };
        anyhow!(error).context(context)
    })
}

/// Whether there certainly is no interface `name`. Not if the kernel could not be asked.
pub(crate) fn is_gone(name: &str) -> bool {
    if_nametoindex(name).is_err_and(|error| says_gone(&error))
}

/// Whether there certainly is no interface with this number.
pub(crate) fn is_index_gone(ifindex: u32) -> bool {
    let mut name = [0u8; libc::IF_NAMESIZE];
    // SAFETY: the buffer has the size the call asks for.
    let found = unsafe { libc::if_indextoname(ifindex, name.as_mut_ptr().cast()) };
    found.is_null() && interface_missing(&io::Error::last_os_error())
}

/// No interface can have a name that [`if_nametoindex`] refuses to ask for.
pub(crate) fn says_gone(error: &anyhow::Error) -> bool {
    (error.downcast_ref::<io::Error>()).is_none_or(interface_missing)
}

pub(crate) fn interface_missing(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENODEV | libc::ENXIO))
}

/// `answer`, or that of `otherwise` if it says neither yes nor no.
fn settle(answer: io::Result<u32>, otherwise: impl FnOnce() -> io::Result<u32>) -> io::Result<u32> {
    match answer {
        Err(error) if !interface_missing(&error) => otherwise(),
        settled => settled,
    }
}

fn with_ioctl(name: &str) -> io::Result<u32> {
    // SAFETY: socket takes no pointers.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a newly created descriptor nobody else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: an all-zero ifreq is valid.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    // The name is shorter than the field, so a zero follows it.
    for (to, from) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *to = from as libc::c_char;
    }
    transfer(|| {
        // SAFETY: request is a writable ifreq.
        let result = unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFINDEX, &mut request) };
        result as isize
    })?;
    // SAFETY: SIOCGIFINDEX has written this member.
    let index = unsafe { request.ifr_ifru.ifru_ifindex };
    u32::try_from(index)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid number of a link"))
}

fn with_netlink(name: &str) -> io::Result<u32> {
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

pub(crate) fn transfer(mut call: impl FnMut() -> isize) -> io::Result<usize> {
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
    fn without_an_answer_from_netlink_the_ioctl_decides() {
        let refused = |code| Err(io::Error::from_raw_os_error(code));
        for code in [libc::EMFILE, libc::ENOBUFS, libc::EPERM, libc::EAGAIN] {
            assert_eq!(settle(refused(code), || Ok(7)).unwrap(), 7);
            let missing = settle(refused(code), || refused(libc::ENODEV)).unwrap_err();
            assert!(interface_missing(&missing));
            let neither = settle(refused(code), || refused(libc::ENFILE)).unwrap_err();
            assert_eq!(neither.raw_os_error(), Some(libc::ENFILE));
        }
        let unexpected = Err(io::ErrorKind::InvalidData.into());
        assert_eq!(settle(unexpected, || Ok(7)).unwrap(), 7);
        let never = || -> io::Result<u32> { panic!("asked although netlink has answered") };
        assert_eq!(settle(Ok(3), never).unwrap(), 3);
        for code in [libc::ENODEV, libc::ENXIO] {
            assert!(interface_missing(
                &settle(refused(code), never).unwrap_err()
            ));
        }
    }

    #[test]
    fn both_ways_agree() {
        assert_eq!(with_ioctl("lo").unwrap(), with_netlink("lo").unwrap());
        assert!(interface_missing(
            &with_ioctl("~~~~~~~~~~~~~~~").unwrap_err()
        ));
    }

    #[test]
    fn the_name_of_a_second_address_is_that_of_the_interface() {
        assert_eq!(if_nametoindex("lo:1").unwrap(), with_ioctl("lo").unwrap());
        assert!(interface_missing(&with_netlink("lo:1").unwrap_err()));
    }

    #[test]
    fn the_numbers_of_one_moment_answer_as_the_kernel_does() {
        let link = Interface {
            name: "eth0".into(),
            index: 7,
            other_names: vec!["enp1s0".into()],
            ..Interface::default()
        };
        let numbers = LinkNumbers::of(&[link]);
        for name in ["eth0", "eth0:1", "enp1s0"] {
            assert_eq!(numbers.number(name).unwrap(), 7, "{name}");
        }
        assert!(says_gone(&numbers.number("eth1").unwrap_err()));
        let asked = ["enp1s0", "eth0", "eth1"].map(String::from);
        assert_eq!(numbers.asked(), BTreeSet::from(asked));
    }

    #[test]
    fn an_interface_that_nobody_could_ask_for_is_not_gone() {
        assert!(!is_gone("lo"));
        assert!(is_gone("~~~~~~~~~~~~~~~"));
        assert!(is_gone("0123456789abcdef"));
        assert!(!is_index_gone(if_nametoindex("lo").unwrap()));
        assert!(is_index_gone(i32::MAX as u32));
        for code in [libc::EMFILE, libc::ENOBUFS, libc::EPERM] {
            let error = anyhow!(io::Error::from_raw_os_error(code)).context("looking it up");
            assert!(!says_gone(&error));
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
