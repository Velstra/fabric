//! Pod network plumbing: create a veth pair, move one end into the container's
//! network namespace, address it, and route. Implemented by driving `ip(8)`,
//! which keeps the plugin dependency-free and easy to follow.

use std::{
    io,
    net::{Ipv4Addr, UdpSocket},
    os::fd::AsRawFd,
    path::Path,
    process::Command,
    thread::sleep,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};

/// Run an `ip` command, surfacing stderr on failure.
fn ip(args: &[&str]) -> Result<()> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .with_context(|| format!("spawning `ip {}`", args.join(" ")))?;
    if !out.status.success() {
        bail!(
            "`ip {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Run an `ip` command and return its stdout, or `None` if it failed (for
/// example because the device it names does not exist).
fn ip_output(args: &[&str]) -> Option<String> {
    let out = Command::new("ip").args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Whether an XDP program is attached to `host_veth`. `ip -details link show`
/// prints an `xdp` / `xdpgeneric` / `xdpoffload` line once the agent has attached
/// its firewall program to the interface. A transient failure to resolve the
/// interface is reported as "not yet attached", not an error, so the poll keeps
/// waiting.
fn xdp_attached(host_veth: &str) -> bool {
    let Ok(out) = Command::new("ip")
        .args(["-details", "link", "show", "dev", host_veth])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    shows_xdp(&String::from_utf8_lossy(&out.stdout))
}

/// The parse half of [`xdp_attached`], split out so the one decision that gates
/// admitting a pod can be tested without a kernel. `ip -details link show` names
/// the attached program with a `prog/xdp` (or `xdpgeneric`/`xdpoffload`) token;
/// an interface with nothing attached prints no `xdp` anywhere. Host veth names
/// are `vel` + hex, so the interface's own name can never spell it.
pub fn shows_xdp(link_show_output: &str) -> bool {
    link_show_output.contains("xdp")
}

/// Block until the agent has attached its XDP firewall to `host_veth`, or
/// `timeout` elapses (M3). Controller-mode ADD calls this *after* the pod
/// interface is up and addressed but *before* returning success: kubelet does
/// not start the pod's containers until ADD returns, so blocking here closes the
/// fail-open window in which a pod could send/receive traffic before the
/// firewall is enforcing. On timeout the caller fails the ADD closed (rolling
/// back the port + veth) rather than admitting an unenforced pod.
pub fn wait_for_xdp(host_veth: &str, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let poll = Duration::from_millis(100);
    loop {
        if xdp_attached(host_veth) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "timed out after {timeout:?} waiting for the agent to attach the XDP \
                 firewall to {host_veth}; refusing to admit an unenforced pod"
            );
        }
        sleep(poll);
    }
}

/// `ip(8)` resolves a netns by *name* under `/var/run/netns`; CNI hands us a
/// path, so we symlink it in under a temporary name for the duration of the op.
struct NetnsLink(String);

impl NetnsLink {
    fn create(netns_path: &str) -> Result<Self> {
        let dir = Path::new("/var/run/netns");
        std::fs::create_dir_all(dir).context("creating /var/run/netns")?;
        let name = format!("velcni{}", std::process::id());
        let link = dir.join(&name);
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(netns_path, &link)
            .with_context(|| format!("linking netns {netns_path}"))?;
        Ok(Self(name))
    }

    fn name(&self) -> &str {
        &self.0
    }
}

impl Drop for NetnsLink {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(Path::new("/var/run/netns").join(&self.0));
    }
}

/// Make the sender compute checksums on `iface`, an interface of this network
/// namespace. The setting stays when the interface moves to another one.
///
/// By default a veth leaves the checksum to whatever sends the packet on the
/// wire. In front of the agent nothing does: XDP encapsulates and redirects the
/// frame as it is, and the receiver drops it or gets it only after many retries.
fn disable_tx_checksum_offload(iface: &str) -> Result<()> {
    #[repr(C)]
    struct EthtoolValue {
        cmd: u32,
        data: u32,
    }
    const ETHTOOL_STXCSUM: u32 = 0x17;
    const SIOCETHTOOL: libc::c_ulong = 0x8946;

    let mut value = EthtoolValue {
        cmd: ETHTOOL_STXCSUM,
        data: 0,
    };
    // SAFETY: `ifreq` is plain data, for which zeroes are valid.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    anyhow::ensure!(iface.len() < request.ifr_name.len(), "{iface} is too long");
    for (to, from) in request.ifr_name.iter_mut().zip(iface.bytes()) {
        *to = from as libc::c_char;
    }
    request.ifr_ifru.ifru_data = (&raw mut value).cast();
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).context("opening a socket")?;
    // SAFETY: the kernel reads `request` and the `value` it points to, and both
    // outlive the call.
    if unsafe { libc::ioctl(socket.as_raw_fd(), SIOCETHTOOL as _, &raw mut request) } != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("turning off checksum offload on {iface}"));
    }
    Ok(())
}

/// Wire up the pod: a veth pair with `host_veth` on the host and `ifname` inside
/// `netns`, addressed `ip/prefix` with a default route via `gateway`, plus a
/// host route to the pod over the host veth. If `mac` is given, the pod
/// interface wears it — required in controller mode so the overlay's ARP
/// suppression (which answers with the allocated MAC) routes frames to the pod.
/// It also computes its own checksums then, because the overlay cannot.
pub fn setup(
    netns: &str,
    ifname: &str,
    host_veth: &str,
    ip_addr: Ipv4Addr,
    prefix: u8,
    gateway: Ipv4Addr,
    mac: Option<&str>,
) -> Result<()> {
    let link = NetnsLink::create(netns)?;
    let ns = link.name();
    // Temporary; renamed to `ifname` inside the ns. `vep` keeps it as short as
    // the host name and apart from every host veth (`vel`).
    let peer = format!("vep{}", host_veth.strip_prefix("vel").unwrap_or(host_veth));

    // Remove any leftover from a previous, half-finished ADD with the same id.
    let _ = ip(&["link", "del", host_veth]);

    ip(&[
        "link", "add", host_veth, "type", "veth", "peer", "name", &peer,
    ])?;
    if mac.is_some() {
        disable_tx_checksum_offload(&peer)?;
    }
    ip(&["link", "set", &peer, "netns", ns])?;
    ip(&["-n", ns, "link", "set", &peer, "name", ifname])?;
    ip(&["-n", ns, "link", "set", "lo", "up"])?;
    // Set the MAC while the interface is down, before bringing it up.
    if let Some(mac) = mac {
        ip(&["-n", ns, "link", "set", ifname, "address", mac])?;
    }
    ip(&["-n", ns, "link", "set", ifname, "up"])?;
    ip(&[
        "-n",
        ns,
        "addr",
        "add",
        &format!("{ip_addr}/{prefix}"),
        "dev",
        ifname,
    ])?;
    ip(&[
        "-n",
        ns,
        "route",
        "replace",
        "default",
        "via",
        &gateway.to_string(),
    ])?;
    ip(&["link", "set", host_veth, "up"])?;
    ip(&[
        "route",
        "replace",
        &format!("{ip_addr}/32"),
        "dev",
        host_veth,
    ])?;
    Ok(())
}

/// What the kernel currently holds for one attachment, as `ip(8)` prints it.
/// A `None` field means the query failed — the device (or netns) is gone.
#[derive(Debug, Default)]
pub struct Observed {
    /// `ip -details link show dev <host_veth>`.
    pub host_link: Option<String>,
    /// `ip -n <ns> -o -4 addr show dev <ifname>`.
    pub pod_addrs: Option<String>,
    /// `ip -n <ns> -4 route show default`.
    pub pod_default_routes: Option<String>,
    /// `ip -4 route show <ip>/32` on the host.
    pub host_routes: Option<String>,
}

/// Read the live state of an attachment for CHECK. Changes nothing.
pub fn observe(netns: &str, ifname: &str, host_veth: &str, ip_addr: Ipv4Addr) -> Result<Observed> {
    if !Path::new(netns).exists() {
        bail!("network namespace {netns} does not exist");
    }
    let link = NetnsLink::create(netns)?;
    let ns = link.name();
    Ok(Observed {
        host_link: ip_output(&["-details", "link", "show", "dev", host_veth]),
        pod_addrs: ip_output(&["-n", ns, "-o", "-4", "addr", "show", "dev", ifname]),
        pod_default_routes: ip_output(&["-n", ns, "-4", "route", "show", "default"]),
        host_routes: ip_output(&["-4", "route", "show", &format!("{ip_addr}/32")]),
    })
}

/// Whether `ip -o -4 addr show` output carries exactly `address` (`a.b.c.d/len`).
pub fn shows_inet(addr_show_output: &str, address: &str) -> bool {
    addr_show_output
        .split_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .any(|w| w[0] == "inet" && w[1] == address)
}

/// Whether one line of `ip route show` output has `key value` among its tokens
/// for every pair in `want` (e.g. `via 10.0.0.1`, `dev eth0`).
pub fn shows_route(route_show_output: &str, want: &[(&str, &str)]) -> bool {
    route_show_output.lines().any(|line| {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        want.iter()
            .all(|(k, v)| tokens.windows(2).any(|w| w[0] == *k && w[1] == *v))
    })
}

/// Tear down a pod's host-side veth (its peer goes with it). Idempotent: a
/// missing interface is success, but one that exists and could not be deleted
/// is an error — its address must not be handed out again while it lives.
pub fn teardown(host_veth: &str) -> Result<()> {
    match ip(&["link", "del", host_veth]) {
        Ok(()) => Ok(()),
        Err(_) if ip_output(&["link", "show", "dev", host_veth]).is_none() => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// If this fails, the poll that gates pod admission has stopped recognising
    /// an attached XDP program (kubelet then starts the pod's containers with no
    /// firewall on its veth), or started seeing one where there is none (the
    /// M3 fail-closed wait becomes a no-op).
    #[test]
    fn an_interface_with_no_program_attached_does_not_read_as_enforced() {
        // Real `ip -details link show dev vel1a2b3c4d` for a plain veth.
        let bare = "7: vel1a2b3c4d@if6: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 \
                    qdisc noqueue state UP mode DEFAULT group default \n    \
                    link/ether 3a:9c:11:22:33:44 brd ff:ff:ff:ff:ff:ff link-netns cni-1 \n    \
                    veth addrgenmode eui64 numtxqueues 1 numrxqueues 1";
        assert!(
            !shows_xdp(bare),
            "an unenforced pod interface read as firewalled"
        );

        // The same interface once the agent attached its program.
        for attached in [
            "prog/xdp id 214 tag 8f9c0f2a1b3d4e5f jited",
            "xdpgeneric/id:214",
            "xdpoffload/id:214",
        ] {
            assert!(
                shows_xdp(&format!("{bare}\n    {attached}")),
                "an enforced pod interface read as unenforced: {attached}"
            );
        }
    }

    /// If this fails, controller-mode ADD no longer fails closed: it would
    /// return success for a pod whose veth the agent never firewalled, and
    /// kubelet would start the containers on an unenforced interface.
    #[test]
    fn waiting_on_an_interface_that_never_gets_a_program_gives_up_rather_than_admitting_it() {
        let err = wait_for_xdp(
            // A name no interface can have: `ip` reports "does not exist".
            "vel-no-such-if",
            Duration::from_millis(150),
        )
        .expect_err("the wait returned success for an interface with no firewall");
        assert!(
            err.to_string()
                .contains("refusing to admit an unenforced pod"),
            "the failure does not say why the pod was refused: {err}"
        );
    }

    #[test]
    fn address_and_route_parsers_match_exactly() {
        let addrs = "2: eth0    inet 10.244.0.5/16 brd 10.244.255.255 scope global eth0\\       \
                     valid_lft forever preferred_lft forever";
        assert!(shows_inet(addrs, "10.244.0.5/16"));
        // A different prefix or address is a different configuration.
        assert!(!shows_inet(addrs, "10.244.0.5/24"));
        assert!(!shows_inet(addrs, "10.244.0.50/16"));
        assert!(!shows_inet("", "10.244.0.5/16"));

        let routes = "default via 10.244.0.1 dev eth0 \n10.244.0.0/16 dev eth0 proto kernel";
        assert!(shows_route(
            routes,
            &[("via", "10.244.0.1"), ("dev", "eth0")]
        ));
        assert!(!shows_route(
            routes,
            &[("via", "10.244.0.9"), ("dev", "eth0")]
        ));
        // Both tokens must be on the same line.
        assert!(!shows_route(
            "default via 10.244.0.1 dev eth1\nx dev eth0",
            &[("via", "10.244.0.1"), ("dev", "eth0")]
        ));
        assert!(shows_route(
            "10.244.0.5 dev vel1a2b3c4d scope link",
            &[("dev", "vel1a2b3c4d")]
        ));
    }

    #[test]
    fn tearing_down_an_absent_interface_succeeds() {
        teardown("vel-no-such-if").unwrap();
    }
}
