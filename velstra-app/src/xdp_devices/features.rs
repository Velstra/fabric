//! The settings of a device that `ethtool -k` shows. Asking for them waits for
//! changes of interfaces (RTNL).

use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::OnceLock,
};

const ETHTOOL_GSTRINGS: u32 = 0x1b;
const ETHTOOL_GSSET_INFO: u32 = 0x37;
const ETHTOOL_GFEATURES: u32 = 0x3a;
const ETH_SS_FEATURES: u32 = 4;
const NAME: usize = 32;
/// Far more than there are. The kernel says how many it has.
const MOST: usize = 1024;

/// Whether the kernel merges the UDP datagrams that `iface` receives, also those
/// that are not for a socket of this host.
pub fn merges_datagrams(iface: &str) -> io::Result<bool> {
    // The same for every device. An old kernel does not have it.
    static NUMBER: OnceLock<Option<usize>> = OnceLock::new();
    let number = match NUMBER.get() {
        Some(number) => *number,
        None => *NUMBER.get_or_init({
            let number = number_of("rx-udp-gro-forwarding", iface)?;
            move || number
        }),
    };
    number.map_or(Ok(false), |number| is_on(iface, number))
}

fn number_of(feature: &str, iface: &str) -> io::Result<Option<usize>> {
    let count = count(iface)?;
    let mut names = vec![0u32; 3 + count * NAME / 4];
    names[..3].copy_from_slice(&[ETHTOOL_GSTRINGS, ETH_SS_FEATURES, count as u32]);
    ask(iface, &mut names)?;
    let bytes: Vec<u8> = names[3..].iter().flat_map(|w| w.to_ne_bytes()).collect();
    let (names, _) = bytes.as_chunks::<NAME>();
    Ok(names.iter().position(|name| {
        let end = name.iter().position(|byte| *byte == 0).unwrap_or(NAME);
        &name[..end] == feature.as_bytes()
    }))
}

fn count(iface: &str) -> io::Result<usize> {
    // The command, a reserved word, the set as one bit of 64, and the answer.
    let set = (1u64 << ETH_SS_FEATURES).to_ne_bytes();
    let half = |at: usize| u32::from_ne_bytes([set[at], set[at + 1], set[at + 2], set[at + 3]]);
    let mut value = [ETHTOOL_GSSET_INFO, 0, half(0), half(4), 0];
    ask(iface, &mut value)?;
    let count = value[4] as usize;
    if count == 0 || count > MOST {
        return Err(io::Error::other("unexpected number of device features"));
    }
    Ok(count)
}

fn is_on(iface: &str, number: usize) -> io::Result<bool> {
    // Of each 32 features: available, requested, active, never changed.
    const WORDS: usize = 4;
    const ACTIVE: usize = 2;
    let block = number / 32;
    let mut value = vec![0u32; 2 + (block + 1) * WORDS];
    value[0] = ETHTOOL_GFEATURES;
    value[1] = block as u32 + 1;
    ask(iface, &mut value)?;
    Ok(value[2 + block * WORDS + ACTIVE] & 1 << (number % 32) != 0)
}

fn ask(iface: &str, value: &mut [u32]) -> io::Result<()> {
    if iface.len() >= libc::IFNAMSIZ {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: socket takes no pointers.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a newly created descriptor nobody else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: an all-zero ifreq is valid; the name fits with its final zero.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in request.ifr_name.iter_mut().zip(iface.bytes()) {
        *to = from as libc::c_char;
    }
    request.ifr_ifru.ifru_data = value.as_mut_ptr().cast();
    // SAFETY: the request and the value outlive the call, and the value has the
    // room that it says it has.
    let answer =
        unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCETHTOOL as _, &raw mut request) };
    if answer != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kernel_names_its_features_and_says_which_are_on() {
        assert_eq!(number_of("no such feature", "lo").unwrap(), None);
        let on = number_of("loopback", "lo").unwrap().unwrap();
        assert!(is_on("lo", on).unwrap());
        assert!(!merges_datagrams("lo").unwrap());
        assert!(merges_datagrams("no-such-link").is_err());
    }
}
