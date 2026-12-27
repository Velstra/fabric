//! Which frames the datapath cannot deliver.
//!
//! The datapath hands a frame to another interface with a redirect. If it runs in
//! the driver of the interface where the frame arrived, the driver of the other one
//! has to have a function for that, and those of VLANs, bridges and macvlans have
//! none: the kernel drops the frame without a word to the program.
//!
//! In generic mode the redirect works to every interface, but not for every frame:
//! it takes none that is longer than the MTU of the other interface. The program on
//! a VLAN, a bond or a bridge gets such frames, because the kernel has merged TCP
//! segments on the device below. It merges none on a device that has a program in
//! generic mode itself.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use anyhow::{Context, Result, ensure};
use velstra_config::RuntimeConfig;

use crate::{
    hook_order::linked,
    host_inventory::attributes,
    link_index::{if_nametoindex, transfer},
    xdp_devices::merges_segments,
};

/// Of `struct nlmsghdr` and `struct genlmsghdr`.
const HEADER: usize = 16;
const GENERIC: usize = HEADER + 4;
/// `GENL_ID_CTRL`, `CTRL_CMD_GETFAMILY`, `CTRL_ATTR_FAMILY_ID` and `_NAME`.
const CONTROL: u16 = 16;
const GET_FAMILY: u8 = 3;
const FAMILY_ID: u16 = 1;
const FAMILY_NAME: u16 = 2;
/// `NETDEV_CMD_DEV_GET`, `NETDEV_A_DEV_IFINDEX` and `_XDP_FEATURES`, kernel 6.3.
const GET_DEVICE: u8 = 1;
const DEVICE_INDEX: u16 = 1;
const DEVICE_FEATURES: u16 = 3;
/// `NETDEV_XDP_ACT_NDO_XMIT`: a redirect in native mode can go there.
const TRANSMITS: u64 = 1 << 2;

/// Where the datapath of a configuration can send a frame, depending on where it
/// arrived. Leaves out broadcasts, which a TC program copies.
#[derive(Debug, Default)]
pub struct Paths {
    /// The segment of each port that is in one.
    segments: BTreeMap<String, u32>,
    /// Where tunnel traffic arrives. A peer is accepted on every interface, but
    /// only these are known to have any.
    tunnels: BTreeSet<String>,
    /// The segments whose frames leave through an interface in a tunnel.
    exits: BTreeMap<String, BTreeSet<u32>>,
    /// The interfaces of static routes, which hold for whatever arrives.
    routed: BTreeSet<String>,
}

impl Paths {
    pub fn of(cfg: &RuntimeConfig) -> Self {
        let exits = (cfg.tunnels.iter().map(|to| (&to.out_iface, to.vni)))
            .chain(cfg.mac_routes.iter().map(|to| (&to.out_iface, to.vni)))
            .chain(cfg.irb_routes.iter().map(|to| (&to.out_iface, to.vni)))
            .chain(cfg.srv6_routes.iter().map(|to| (&to.out_iface, to.vni)))
            .chain(cfg.srv6_irb_routes.iter().map(|to| (&to.out_iface, to.vni)))
            .fold(BTreeMap::<_, BTreeSet<_>>::new(), |mut exits, (to, vni)| {
                exits.entry(to.clone()).or_default().insert(vni);
                exits
            });
        let tunnels = (cfg.overlay.iter().map(|overlay| &overlay.underlay_iface))
            .chain(cfg.srv6.iter().map(|srv6| &srv6.underlay_iface))
            .chain(cfg.flood_vteps.iter().map(|to| &to.out_iface))
            .chain(cfg.srv6_floods.iter().map(|to| &to.out_iface))
            .chain(exits.keys())
            .cloned()
            .collect();
        Self {
            segments: (cfg.interfaces.iter())
                .filter(|port| port.vni != 0)
                .map(|port| (port.name.clone(), port.vni))
                .collect(),
            tunnels,
            exits,
            routed: cfg.routes.iter().map(|to| to.out_iface.clone()).collect(),
        }
    }

    fn ends(&self) -> BTreeSet<&str> {
        (self.segments.keys())
            .chain(self.exits.keys())
            .chain(&self.routed)
            .map(String::as_str)
            .collect()
    }

    /// Whether a frame that arrives at `from` can be sent to `to`.
    fn lead(&self, from: &str, to: &str) -> bool {
        let segment = self.segments.get(from);
        let is_neighbour = (self.segments.get(to))
            .is_some_and(|other| segment == Some(other) || self.tunnels.contains(from));
        let is_exit = || {
            (self.exits.get(to).zip(segment)).is_some_and(|(segments, own)| segments.contains(own))
        };
        from != to && (self.routed.contains(to) || is_neighbour || is_exit())
    }
}

/// Which hooks of a running agent send frames where. Its questions go to the kernel,
/// so do not hold the lock of the firewall meanwhile.
#[derive(Debug)]
pub struct Delivery {
    paths: Paths,
    native: BTreeSet<String>,
    generic: BTreeSet<String>,
    /// [`lowest`], or what a test takes for it.
    below: fn(&str) -> BTreeSet<String>,
}

/// Interfaces, each with others that belong to it.
pub type Found = BTreeMap<String, BTreeSet<String>>;

impl Delivery {
    pub fn new(cfg: &RuntimeConfig, native: BTreeSet<String>, generic: BTreeSet<String>) -> Self {
        Self {
            paths: Paths::of(cfg),
            native,
            generic,
            below: lowest,
        }
    }

    /// The interfaces that native XDP cannot send to, each with those whose frames
    /// can go there and get lost.
    pub fn unreachable(&self) -> Result<Found> {
        let ends = self.paths.ends();
        if self.native.is_empty() || ends.is_empty() {
            return Ok(Found::new());
        }
        let devices = devices().context("reading the XDP features of the interfaces")?;
        Ok(self.sources_of(|name| {
            (if_nametoindex(name).ok())
                .and_then(|index| devices.get(&index))
                .is_some_and(|features| features & TRANSMITS == 0)
        }))
    }

    fn sources_of(&self, is_unreachable: impl Fn(&str) -> bool) -> Found {
        let sources = |to: &str| {
            (self.native.iter())
                .filter(|from| self.paths.lead(from, to))
                .cloned()
                .collect::<BTreeSet<_>>()
        };
        (self.paths.ends().into_iter())
            .filter(|to| is_unreachable(to))
            .map(|to| (to.to_owned(), sources(to)))
            .filter(|(_, from)| !from.is_empty())
            .collect()
    }

    /// The interfaces in generic mode whose frames go to others, each with the
    /// devices that merge segments for it.
    pub fn merged(&self) -> Found {
        self.merged_by(|device| {
            // One that went away merges nothing.
            merges_segments(device).unwrap_or_else(|error| {
                log::debug!("asking {device} whether it merges segments: {error}");
                false
            })
        })
    }

    fn merged_by(&self, merges: impl Fn(&str) -> bool) -> Found {
        let ends = self.paths.ends();
        (self.generic.iter())
            .filter(|from| ends.iter().any(|to| self.paths.lead(from, to)))
            .map(|from| {
                let mut devices = (self.below)(from);
                devices.retain(|device| !self.generic.contains(device) && merges(device));
                (from.clone(), devices)
            })
            .filter(|(_, devices)| !devices.is_empty())
            .collect()
    }
}

/// What `iface` receives through: the devices below it that have none below
/// themselves, or itself.
fn lowest(iface: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut left = vec![iface.to_owned()];
    while let Some(name) = left.pop() {
        let below = linked(&name, "lower_").unwrap_or_default();
        if below.is_empty() {
            found.insert(name);
        } else if seen.insert(name) {
            left.extend(below);
        }
    }
    found
}

/// The XDP features of every device in this network namespace.
fn devices() -> Result<BTreeMap<u32, u64>> {
    let socket = connect().context("opening a generic netlink socket")?;
    let name = b"netdev\0";
    let mut attribute = Vec::with_capacity(12);
    attribute.extend((4 + name.len() as u16).to_ne_bytes());
    attribute.extend(FAMILY_NAME.to_ne_bytes());
    attribute.extend(name);
    attribute.resize(12, 0);
    let mut family = None;
    ask(
        &socket,
        CONTROL,
        GET_FAMILY,
        0,
        &attribute,
        |kind, value| {
            if kind == FAMILY_ID {
                family = Some(u16::from_ne_bytes(value.try_into()?));
            }
            Ok(())
        },
    )?;
    let family = family.context("no number for the family netdev")?;
    let mut devices = BTreeMap::new();
    let mut index = None;
    ask(
        &socket,
        family,
        GET_DEVICE,
        libc::NLM_F_DUMP,
        &[],
        |kind, value| {
            match kind {
                DEVICE_INDEX => index = Some(u32::from_ne_bytes(value.try_into()?)),
                DEVICE_FEATURES => {
                    let index = index.take().context("features of an unknown device")?;
                    devices.insert(index, u64::from_ne_bytes(value.try_into()?));
                }
                _ => {}
            }
            Ok(())
        },
    )?;
    Ok(devices)
}

/// A generic netlink socket that hears only the kernel, and not for ever.
fn connect() -> io::Result<OwnedFd> {
    // SAFETY: socket takes no pointers.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_GENERIC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a newly created descriptor nobody else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: an all-zero sockaddr_nl is valid; port 0 is the kernel.
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as u16;
    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    // SAFETY: both values live through the calls and have the given sizes.
    let is_set = unsafe {
        libc::connect(
            socket.as_raw_fd(),
            (&raw const kernel).cast(),
            size_of_val(&kernel) as libc::socklen_t,
        ) == 0
            && libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const timeout).cast(),
                size_of_val(&timeout) as libc::socklen_t,
            ) == 0
    };
    match is_set {
        true => Ok(socket),
        false => Err(io::Error::last_os_error()),
    }
}

/// Send one request and hand every attribute of its answers to `visit`.
fn ask(
    socket: &OwnedFd,
    family: u16,
    command: u8,
    flags: libc::c_int,
    attribute: &[u8],
    mut visit: impl FnMut(u16, &[u8]) -> Result<()>,
) -> Result<()> {
    let length = GENERIC + attribute.len();
    let mut request = Vec::with_capacity(length);
    request.extend((length as u32).to_ne_bytes());
    request.extend(family.to_ne_bytes());
    request.extend(((libc::NLM_F_REQUEST | flags) as u16).to_ne_bytes());
    request.resize(HEADER, 0);
    request.extend([command, 1, 0, 0]);
    request.extend(attribute);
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
    let mut answer = vec![0; 1 << 16];
    loop {
        let received = transfer(|| {
            // SAFETY: the buffer is writable for its whole length.
            unsafe {
                libc::recv(
                    socket.as_raw_fd(),
                    answer.as_mut_ptr().cast(),
                    answer.len(),
                    libc::MSG_TRUNC,
                )
            }
        })?;
        ensure!(received <= answer.len(), "an answer of {received} bytes");
        let is_last = messages(&answer[..received], &mut visit)?;
        if is_last || flags & libc::NLM_F_DUMP == 0 {
            return Ok(());
        }
    }
}

/// Hand the attributes in one datagram to `visit`. True after the end of a dump.
fn messages(mut datagram: &[u8], visit: &mut impl FnMut(u16, &[u8]) -> Result<()>) -> Result<bool> {
    while !datagram.is_empty() {
        ensure!(datagram.len() >= HEADER, "truncated netlink header");
        let length = u32::from_ne_bytes(datagram[..4].try_into()?) as usize;
        ensure!(
            (HEADER..=datagram.len()).contains(&length),
            "invalid netlink message length"
        );
        let message = &datagram[..length];
        let kind = i32::from(u16::from_ne_bytes(message[4..6].try_into()?));
        if matches!(kind, libc::NLMSG_DONE | libc::NLMSG_ERROR) {
            // Both begin with an error number, zero if all went well.
            let code = message.get(HEADER..GENERIC).context("truncated end")?;
            return match i32::from_ne_bytes(code.try_into()?) {
                0 => Ok(kind == libc::NLMSG_DONE),
                code => Err(io::Error::from_raw_os_error(-code).into()),
            };
        }
        attributes(
            message.get(GENERIC..).context("truncated message")?,
            &mut *visit,
        )?;
        datagram = &datagram[length.next_multiple_of(4).min(datagram.len())..];
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VNI: &str = r#"
        [overlay]
        local_vtep = "192.0.2.1"
        underlay_iface = "uplink"
        [[interface]]
        name = "port"
        policy = 0
        vni = 10
        [[interface]]
        name = "port.20"
        policy = 0
        vni = 10
        [[interface]]
        name = "other"
        policy = 0
        vni = 11
        [[interface]]
        name = "plain"
        policy = 0
        [[mac_route]]
        vni = 10
        mac = "02:00:00:00:00:01"
        remote_vtep = "192.0.2.2"
        via_mac = "02:00:00:00:00:02"
        out_iface = "uplink"
    "#;

    const HOOKED: [&str; 5] = ["port", "port.20", "other", "plain", "uplink"];

    fn delivery(text: &str) -> Delivery {
        let file = std::env::temp_dir().join(format!(
            "velstra-redirect-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&file, text).unwrap();
        let config = velstra_config::load_file(&file);
        std::fs::remove_file(file).unwrap();
        let hooked = || HOOKED.map(str::to_owned).into();
        Delivery::new(&config.unwrap(), hooked(), hooked())
    }

    fn found<const N: usize>(key: &str, values: [&str; N]) -> Found {
        Found::from([(key.to_owned(), values.map(str::to_owned).into())])
    }

    #[test]
    fn a_port_is_reached_from_its_segment_and_from_the_tunnel() {
        let lost = delivery(VNI).sources_of(|name| name == "port.20");
        assert_eq!(lost, found("port.20", ["port", "uplink"]));
    }

    #[test]
    fn an_underlay_is_reached_from_the_segments_that_have_a_route() {
        let lost = delivery(VNI).sources_of(|name| name == "uplink");
        assert_eq!(lost, found("uplink", ["port", "port.20"]));
    }

    #[test]
    fn a_static_route_is_reached_from_everywhere() {
        let route = r#"
            [[route]]
            dest = "198.51.100.0/24"
            out_iface = "lan.5"
            via_mac = "02:00:00:00:00:03"
            src_mac = "02:00:00:00:00:04"
        "#;
        let lost = delivery(&format!("{VNI}{route}")).sources_of(|name| name == "lan.5");
        assert_eq!(lost, found("lan.5", HOOKED));
    }

    #[test]
    fn nothing_gets_lost_without_paths_or_hooks() {
        assert!(delivery("").sources_of(|_| true).is_empty());
        assert!(delivery("").merged_by(|_| true).is_empty());
        let mut unhooked = delivery(VNI);
        unhooked.native.clear();
        unhooked.generic.clear();
        assert!(unhooked.unreachable().unwrap().is_empty());
        assert!(unhooked.merged_by(|_| true).is_empty());
    }

    #[test]
    fn merged_segments_matter_where_frames_go_to_another_interface() {
        let mut delivery = delivery(VNI);
        // No device merges below a program of its own.
        assert!(delivery.merged_by(|_| true).is_empty());
        delivery.below = |iface| [format!("below-{iface}")].into();
        // "other" is alone in its segment, "plain" is in none.
        let merged = delivery.merged_by(|_| true);
        let from: Vec<_> = merged.keys().map(String::as_str).collect();
        assert_eq!(from, ["port", "port.20", "uplink"]);
        let merged = delivery.merged_by(|device| device == "below-uplink");
        assert_eq!(merged, found("uplink", ["below-uplink"]));
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut message = ((HEADER + body.len()) as u32).to_ne_bytes().to_vec();
        message.extend(kind.to_ne_bytes());
        message.resize(HEADER, 0);
        message.extend(body);
        message
    }

    #[test]
    fn a_dump_is_read_to_its_end() {
        let mut device = vec![GET_DEVICE, 1, 0, 0];
        device.extend([8, 0, 1, 0, 7, 0, 0, 0]);
        device.extend([12, 0, 3, 0, 0x67, 0, 0, 0, 0, 0, 0, 0]);
        let mut seen = Vec::new();
        let mut visit = |kind, value: &[u8]| {
            seen.push((kind, value[0]));
            Ok(())
        };
        let datagram = [message(30, &device), message(30, &device)].concat();
        assert!(!messages(&datagram, &mut visit).unwrap());
        assert!(messages(&message(libc::NLMSG_DONE as u16, &[0; 4]), &mut visit).unwrap());
        assert_eq!(seen, [(1, 7), (3, 0x67), (1, 7), (3, 0x67)]);
    }

    #[test]
    fn a_refusal_and_a_broken_answer_are_errors() {
        for kind in [libc::NLMSG_ERROR, libc::NLMSG_DONE] {
            let refusal = message(kind as u16, &(-libc::ENOENT).to_ne_bytes());
            let error = messages(&refusal, &mut |_, _| Ok(())).unwrap_err();
            let code = error.downcast_ref::<io::Error>().unwrap().raw_os_error();
            assert_eq!(code, Some(libc::ENOENT));
        }
        assert!(messages(&[1, 2, 3], &mut |_, _| Ok(())).is_err());
        assert!(messages(&message(30, &[1]), &mut |_, _| Ok(())).is_err());
    }
}
