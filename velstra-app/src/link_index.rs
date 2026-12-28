//! The number of an interface, and what a VLAN is made of.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use velstra_common::vlan_tag;

use crate::host_inventory::{Interface, attributes};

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
    /// What is directly below each: what it is made on, and its members.
    below: BTreeMap<u32, Vec<u32>>,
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
            below: (links.iter())
                .map(|link| (link.index, link.below.clone()))
                .collect(),
            asked: Arc::default(),
        }
    }

    /// `name` has the number now that it has in `now`, or none.
    pub(crate) fn follow(&mut self, name: &str, now: &Self) {
        match now.peek(name) {
            Some(index) => self.by_name.insert(name.to_owned(), index),
            None => self.by_name.remove(name),
        };
        self.below.clone_from(&now.below);
    }

    pub(crate) fn forget(&mut self, name: &str) {
        self.by_name.remove(name);
    }

    /// Whether one of `upper` is on top of one of `lower`, directly or not.
    pub(crate) fn rests_on(&self, upper: &BTreeSet<u32>, lower: &BTreeSet<u32>) -> bool {
        let mut seen = BTreeSet::new();
        let mut open: Vec<u32> = upper.iter().copied().collect();
        while let Some(index) = open.pop() {
            for next in self.below.get(&index).into_iter().flatten() {
                if lower.contains(next) {
                    return true;
                }
                if seen.insert(*next) {
                    open.push(*next);
                }
            }
        }
        false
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
    // The rest of a longer answer is not needed.
    let mut answer = [0; 2 * ATTRIBUTES];
    index(ask(name, &mut answer)?)
}

/// A VLAN, the interface it is on and the tag it puts on what it sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Vlan {
    pub index: u32,
    pub below: u32,
    /// See [`vlan_tag`].
    pub tag: u32,
}

/// The VLAN `name`. `None` if it is something else, does not exist, or is on an
/// interface of another network namespace. Waits for RTNL, see [`if_nametoindex`].
pub(crate) fn vlan(name: &str) -> Result<Option<Vlan>> {
    let mut answer = vec![0; 32 * 1024];
    let answer = ask(name, &mut answer).and_then(|answer| Ok((index(answer)?, answer)));
    match answer {
        Ok((index, answer)) => {
            parse_vlan(index, answer).with_context(|| format!("reading the VLAN {name:?}"))
        }
        Err(error) if interface_missing(&error) => Ok(None),
        Err(error) => Err(error).with_context(|| format!("looking up interface {name:?}")),
    }
}

fn parse_vlan(index: u32, answer: &[u8]) -> Result<Option<Vlan>> {
    const NESTED: u16 = 0x3fff;
    const IFLA_VLAN_ID: u16 = 1;
    const IFLA_VLAN_PROTOCOL: u16 = 5;

    let (mut below, mut elsewhere, mut is_vlan) = (None, false, false);
    let (mut id, mut protocol) = (None, None);
    attributes(about_the_link(answer)?, |kind, value| {
        match kind & NESTED {
            libc::IFLA_LINK => below = Some(u32::from_ne_bytes(value.try_into()?)),
            libc::IFLA_LINK_NETNSID => elsewhere = true,
            libc::IFLA_LINKINFO => attributes(value, |kind, value| {
                match kind & NESTED {
                    libc::IFLA_INFO_KIND => is_vlan = value == b"vlan\0",
                    libc::IFLA_INFO_DATA if is_vlan => attributes(value, |kind, value| {
                        match kind & NESTED {
                            IFLA_VLAN_ID => id = Some(u16::from_ne_bytes(value.try_into()?)),
                            IFLA_VLAN_PROTOCOL => {
                                protocol = Some(u16::from_be_bytes(value.try_into()?));
                            }
                            _ => {}
                        }
                        Ok(())
                    })?,
                    _ => {}
                }
                Ok(())
            })?,
            _ => {}
        }
        Ok(())
    })?;
    if !is_vlan || elsewhere {
        return Ok(None);
    }
    let (Some(below), Some(id), Some(protocol)) = (below, id, protocol) else {
        bail!("the answer lacks its tag or the interface below");
    };
    let tag = vlan_tag(protocol, id);
    Ok(Some(Vlan { index, below, tag }))
}

/// The XDP programs that `name` has, by kernel ID. 0 stands for none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct XdpPrograms {
    pub native: u32,
    pub generic: u32,
}

/// Whoever attached them. Waits for RTNL, see [`if_nametoindex`].
pub(crate) fn xdp_programs(name: &str) -> Result<XdpPrograms> {
    let mut answer = vec![0; 32 * 1024];
    let parsed = ask(name, &mut answer).and_then(|answer| index(answer).map(|_| answer));
    let answer = parsed.with_context(|| format!("looking up interface {name:?}"))?;
    parse_xdp(answer).with_context(|| format!("reading the XDP programs of {name:?}"))
}

/// Whether `name` is one end of a veth pair. Waits for RTNL as well.
pub(crate) fn is_veth(name: &str) -> Result<bool> {
    let mut answer = vec![0; 32 * 1024];
    let parsed = ask(name, &mut answer).and_then(|answer| index(answer).map(|_| answer));
    let answer = parsed.with_context(|| format!("looking up interface {name:?}"))?;
    parse_kind(answer).map(|kind| kind.as_deref() == Some(b"veth\0"))
}

fn parse_kind(answer: &[u8]) -> Result<Option<Vec<u8>>> {
    const NESTED: u16 = 0x3fff;
    let mut found = None;
    attributes(about_the_link(answer)?, |kind, value| {
        if kind & NESTED != libc::IFLA_LINKINFO {
            return Ok(());
        }
        attributes(value, |kind, value| {
            if kind & NESTED == libc::IFLA_INFO_KIND {
                found = Some(value.to_vec());
            }
            Ok(())
        })
    })?;
    Ok(found)
}

/// The attributes in an answer, without what was cut off.
fn about_the_link(answer: &[u8]) -> Result<&[u8]> {
    let length = u32::from_ne_bytes(answer[..4].try_into()?) as usize;
    ensure!(
        (ATTRIBUTES..=answer.len()).contains(&length),
        "incomplete answer about a link"
    );
    Ok(&answer[ATTRIBUTES..length])
}

fn parse_xdp(answer: &[u8]) -> Result<XdpPrograms> {
    const NESTED: u16 = 0x3fff;
    const IFLA_XDP: u16 = 43;
    const IFLA_XDP_DRV_PROG_ID: u16 = 5;
    const IFLA_XDP_SKB_PROG_ID: u16 = 6;

    let mut found = XdpPrograms::default();
    attributes(about_the_link(answer)?, |kind, value| {
        if kind & NESTED != IFLA_XDP {
            return Ok(());
        }
        attributes(value, |kind, value| {
            match kind & NESTED {
                IFLA_XDP_DRV_PROG_ID => found.native = u32::from_ne_bytes(value.try_into()?),
                IFLA_XDP_SKB_PROG_ID => found.generic = u32::from_ne_bytes(value.try_into()?),
                _ => {}
            }
            Ok(())
        })
    })?;
    Ok(found)
}

fn ask<'a>(name: &str, answer: &'a mut [u8]) -> io::Result<&'a [u8]> {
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
    // The kernel has answered when send returns, so nothing can block here.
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
    Ok(&answer[..received])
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
    fn the_programs_of_an_interface_are_told_apart() {
        let answer = |xdp: &[u8]| {
            let mut answer = vec![0; ATTRIBUTES];
            answer.extend(attribute(43, xdp));
            let length = answer.len() as u32;
            answer[..4].copy_from_slice(&length.to_ne_bytes());
            answer
        };
        let both = [
            attribute(2, &[4]),
            attribute(5, &7u32.to_ne_bytes()),
            attribute(6, &9u32.to_ne_bytes()),
        ];
        let found = parse_xdp(&answer(&both.concat())).unwrap();
        assert_eq!((found.native, found.generic), (7, 9));
        let none = parse_xdp(&answer(&attribute(2, &[0]))).unwrap();
        assert_eq!(none, XdpPrograms::default());
        assert_eq!(xdp_programs("lo").unwrap(), XdpPrograms::default());
        assert!(!is_veth("lo").unwrap());
    }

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

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend((4 + value.len() as u16).to_ne_bytes());
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(value);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    fn vlan_answer(kind: &[u8], more: &[u8]) -> Vec<u8> {
        let data = [
            attribute(1, &20u16.to_ne_bytes()),
            attribute(5, &0x88a8u16.to_be_bytes()),
        ];
        let info = [attribute(1, kind), attribute(2, &data.concat())];
        let mut answer = vec![0; ATTRIBUTES];
        answer.extend(attribute(libc::IFLA_LINK, &3u32.to_ne_bytes()));
        answer.extend(attribute(libc::IFLA_LINKINFO | 0x8000, &info.concat()));
        answer.extend(more);
        let length = (answer.len() as u32).to_ne_bytes();
        answer[..4].copy_from_slice(&length);
        answer
    }

    #[test]
    fn a_vlan_is_read_with_its_tag_and_what_is_below() {
        let vlan = Vlan {
            index: 7,
            below: 3,
            tag: 0x88a8_0014,
        };
        let answer = vlan_answer(b"vlan\0", &[]);
        assert_eq!(parse_vlan(7, &answer).unwrap(), Some(vlan));
        assert!(parse_vlan(7, &answer[..answer.len() - 4]).is_err());
        assert_eq!(
            parse_vlan(7, &vlan_answer(b"macvlan\0", &[])).unwrap(),
            None
        );
        // The number of an interface says nothing in another namespace.
        let elsewhere = attribute(libc::IFLA_LINK_NETNSID, &0u32.to_ne_bytes());
        let elsewhere = vlan_answer(b"vlan\0", &elsewhere);
        assert_eq!(parse_vlan(7, &elsewhere).unwrap(), None);
    }

    #[test]
    fn what_is_no_vlan_is_none() {
        assert_eq!(vlan("lo").unwrap(), None);
        assert_eq!(vlan("~~missing~~").unwrap(), None);
    }
}
