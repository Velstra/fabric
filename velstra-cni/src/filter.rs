//! Which program filters an interface.
//!
//! The agent closes the port of a new pod at once, with a program that drops
//! everything, and puts its own there when the rules are in force. Both are XDP
//! programs; only the name tells them apart.

use std::{
    ffi::CStr,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use anyhow::{Context, Result};
use velstra_common::CLOSED_PROGRAM;

const PROG_GET_FD_BY_ID: libc::c_long = 13;
const OBJ_GET_INFO_BY_FD: libc::c_long = 15;

/// `struct bpf_prog_info` up to and including `name`.
const INFO: usize = 80;
const NAME: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Filter {
    /// Nothing filters the interface.
    #[default]
    Missing,
    /// It is closed: its rules are not in force.
    Closed,
    /// Its rules are in force.
    Rules,
}

impl Filter {
    /// The filter of the interface that `ip -details link show` printed as `link`.
    pub fn of(link: &str) -> Result<Self> {
        let Some(id) = program_id(link) else {
            return Ok(Self::Missing);
        };
        let name = program_name(id).with_context(|| format!("reading XDP program {id}"))?;
        Ok(match name == CLOSED_PROGRAM {
            true => Self::Closed,
            false => Self::Rules,
        })
    }
}

/// `prog/xdp id 214` or `xdpgeneric/id:214`. Names of pods' interfaces are `vel`
/// and hexadecimal digits, so they never contain `xdp`.
fn program_id(link: &str) -> Option<u32> {
    let mut words = link
        .split(|c: char| c.is_whitespace() || c == '/' || c == ':')
        .skip_while(|word| !word.starts_with("xdp"));
    words.find(|word| *word == "id")?;
    words.next()?.parse().ok()
}

fn program_name(id: u32) -> io::Result<String> {
    let program = {
        let mut request = [0u32; 3];
        request[0] = id;
        let raw = bpf(PROG_GET_FD_BY_ID, &mut request)?;
        // SAFETY: the kernel has just made this descriptor, nobody else owns it.
        unsafe { OwnedFd::from_raw_fd(raw) }
    };
    let mut info = [0u8; INFO];
    let mut request = InfoRequest {
        fd: program.as_raw_fd() as u32,
        length: INFO as u32,
        info: info.as_mut_ptr() as u64,
    };
    bpf(OBJ_GET_INFO_BY_FD, &mut request)?;
    let name = CStr::from_bytes_until_nul(&info[NAME..]).map_err(io::Error::other)?;
    Ok(name.to_string_lossy().into_owned())
}

#[repr(C)]
struct InfoRequest {
    fd: u32,
    length: u32,
    info: u64,
}

fn bpf<T>(command: libc::c_long, request: &mut T) -> io::Result<i32> {
    // SAFETY: the kernel reads and writes `request` within the size given, and
    // what it points to within the length it names.
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            command,
            std::ptr::from_mut(request),
            size_of::<T>(),
        )
    };
    match i32::try_from(result) {
        Ok(result) if result >= 0 => Ok(result),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real `ip -details link show` output for a veth, without a program.
    const BARE: &str = "7: vel1a2b3c4d@if6: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 \
                        qdisc noqueue state UP mode DEFAULT group default \n    \
                        link/ether 3a:9c:11:22:33:44 brd ff:ff:ff:ff:ff:ff link-netns cni-1 \n    \
                        veth addrgenmode eui64 numtxqueues 1 numrxqueues 1";

    /// If this fails, a pod starts although nothing filters its interface, or
    /// never.
    #[test]
    fn the_program_of_an_interface_is_found_in_every_mode() {
        assert_eq!(program_id(BARE), None);
        assert_eq!(Filter::of(BARE).unwrap(), Filter::Missing);
        for attached in [
            "prog/xdp id 214 tag 8f9c0f2a1b3d4e5f jited",
            "prog/xdp id 214 name velstra tag 8f9c0f2a1b3d4e5f jited",
            "xdpgeneric/id:214",
            "xdpoffload/id:214",
        ] {
            assert_eq!(program_id(&format!("{BARE}\n    {attached}")), Some(214));
        }
    }

    /// Not knowing the program is no reason to start the pod.
    #[test]
    fn a_program_that_cannot_be_read_is_an_error() {
        let link = format!("{BARE}\n    prog/xdp id {} jited", u32::MAX);
        assert!(Filter::of(&link).is_err());
    }
}
