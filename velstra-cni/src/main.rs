//! # velstra-cni
//!
//! A Kubernetes/CNI plugin that wires a pod into a Velstra-managed network: on
//! `ADD` it allocates an IP (host-local IPAM), creates a veth pair into the pod
//! netns, addresses and routes it, and returns a CNI result; on `CHECK` it
//! verifies that attachment is still whole; on `DEL` it tears it down. The
//! runtime invokes it with the `CNI_*` environment variables and the network
//! config on stdin.
//!
//! This is the data-path plumbing slice. Attaching Velstra's XDP firewall/LB to
//! each pod's host veth is done by the `velstra` agent (run as a DaemonSet)
//! watching for the `vel*` interfaces this plugin creates — see `docs/`.

mod check;
mod cni;
mod controller;
mod ipam;
mod net;

use std::{
    io::Read,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;

use crate::{
    cni::{CniError, CniResult, Dns, Interface, IpConfig, NetConf, Route, SUPPORTED_VERSIONS},
    ipam::{DEFAULT_STATE_ROOT, Ipam},
};

fn main() {
    // Logs MUST go to stderr — stdout carries the CNI result JSON.
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn"))
        .target(env_logger::Target::Stderr)
        .init();
    std::process::exit(run());
}

/// CNI entry point. Returns the process exit code (0 on success).
fn run() -> i32 {
    let command = std::env::var("CNI_COMMAND").unwrap_or_default();

    let mut stdin = String::new();
    let _ = std::io::stdin().read_to_string(&mut stdin);

    // VERSION needs no network config.
    if command == "VERSION" {
        println!("{}", version_json());
        return 0;
    }

    let conf: NetConf = match serde_json::from_str(&stdin) {
        Ok(conf) => conf,
        Err(e) => return fail("1.0.0", format!("invalid network config: {e}")),
    };
    let version = conf.cni_version.clone();

    let outcome = match command.as_str() {
        "ADD" => cmd_add(&conf),
        "DEL" => cmd_del(&conf),
        "CHECK" => cmd_check(&conf).map(|()| None),
        other => Err(anyhow!("unsupported CNI_COMMAND {other:?}")),
    };

    match outcome {
        Ok(Some(result)) => {
            println!("{}", serde_json::to_string(&result).unwrap());
            0
        }
        Ok(None) => 0,
        Err(e) => fail(&version, format!("{e:#}")),
    }
}

/// Print a CNI error object and return a failing exit code.
fn fail(version: &str, msg: String) -> i32 {
    let err = CniError::new(version, msg);
    println!("{}", serde_json::to_string(&err).unwrap());
    1
}

#[derive(Serialize)]
struct VersionInfo {
    #[serde(rename = "cniVersion")]
    cni_version: &'static str,
    #[serde(rename = "supportedVersions")]
    supported_versions: &'static [&'static str],
}

fn version_json() -> String {
    serde_json::to_string(&VersionInfo {
        cni_version: "1.0.0",
        supported_versions: SUPPORTED_VERSIONS,
    })
    .unwrap()
}

/// Read a required `CNI_*` environment variable.
fn env(key: &str) -> Result<String> {
    std::env::var(key).with_context(|| format!("missing {key}"))
}

fn cmd_add(conf: &NetConf) -> Result<Option<CniResult>> {
    let netns = env("CNI_NETNS")?;
    let ifname = env("CNI_IFNAME")?;
    let container_id = env("CNI_CONTAINERID")?;
    let host_veth = net::veth_name(&container_id);

    if !conf.controllers.is_empty() {
        return cmd_add_controller(conf, &netns, &ifname, &container_id, &host_veth);
    }

    // Standalone mode: the plugin's own host-local IPAM.
    let subnet = conf
        .subnet
        .as_deref()
        .ok_or_else(|| anyhow!("network config is missing `subnet`"))?;
    let ipam = Ipam::open(&conf.name, subnet, Path::new(DEFAULT_STATE_ROOT))?;
    let (ip_addr, prefix, gateway) = ipam.allocate(&container_id, conf.gateway.as_deref())?;

    if let Err(e) = net::setup(&netns, &ifname, &host_veth, ip_addr, prefix, gateway, None) {
        // Roll back the IP so a retry can reuse it.
        let _ = ipam.release(&container_id);
        return Err(e.context("setting up pod networking"));
    }

    Ok(Some(cni_result(
        conf, &ifname, &netns, ip_addr, prefix, gateway, "",
    )))
}

/// How long controller-mode ADD waits for the agent to attach its XDP firewall
/// to the new pod veth before failing closed (M3). Generous relative to the
/// agent's config poll interval so a busy agent still completes in time.
const XDP_ENFORCE_TIMEOUT: Duration = Duration::from_secs(30);

/// Controller-integrated ADD: the controller allocates the IP/MAC and, on the
/// next derive, pushes this node's agent an interface binding for `host_veth`.
fn cmd_add_controller(
    conf: &NetConf,
    netns: &str,
    ifname: &str,
    container_id: &str,
    host_veth: &str,
) -> Result<Option<CniResult>> {
    let vni = conf
        .vni
        .ok_or_else(|| anyhow!("controller mode requires `vni`"))?;
    let subnet = conf
        .subnet
        .as_deref()
        .ok_or_else(|| anyhow!("controller mode requires `subnet` for the pod prefix/gateway"))?;
    let (prefix, gateway) = prefix_and_gateway(subnet, conf.gateway.as_deref())?;
    let node = resolve_node_id(conf)?;
    let tls = conf.tls_options();

    let port = controller::create_port(&conf.controllers, &tls, vni, &node, host_veth, None)?;
    let ip_addr: Ipv4Addr = port
        .ip
        .parse()
        .map_err(|_| anyhow!("controller returned an invalid ip {:?}", port.ip))?;

    if let Err(e) = net::setup(
        netns,
        ifname,
        host_veth,
        ip_addr,
        prefix,
        gateway,
        Some(&port.mac),
    ) {
        // Roll back the port so a retry can reuse the address.
        let _ = controller::remove_port(&conf.controllers, &tls, &port.id);
        return Err(e.context("setting up pod networking"));
    }

    // Close the fail-open window (M3): the pod veth is now up and addressed, but
    // the agent has not necessarily attached the XDP firewall to it yet. Block
    // until it has — kubelet only starts the pod's containers once ADD returns —
    // and fail *closed* (tear the pod networking down, release the port) if the
    // firewall never attaches, rather than admitting an unenforced pod.
    if let Err(e) = net::wait_for_xdp(host_veth, XDP_ENFORCE_TIMEOUT) {
        let _ = net::teardown(host_veth);
        let _ = controller::remove_port(&conf.controllers, &tls, &port.id);
        return Err(e.context("waiting for the firewall to attach to the pod interface"));
    }

    // Remember the port id so DEL (which only gets the container id) can find it.
    record_port(Path::new(DEFAULT_STATE_ROOT), container_id, &port.id)?;

    Ok(Some(cni_result(
        conf, ifname, netns, ip_addr, prefix, gateway, &port.mac,
    )))
}

fn cmd_del(conf: &NetConf) -> Result<Option<CniResult>> {
    // DEL must succeed even if the resources are already gone.
    let container_id = env("CNI_CONTAINERID")?;
    let _ = net::teardown(&net::veth_name(&container_id));

    if !conf.controllers.is_empty() {
        // Keep the port record until the controller accepts deletion. Dropping
        // it first makes a failed DEL unrecoverable: the retry no longer knows
        // which port still holds the address.
        release_recorded_port(Path::new(DEFAULT_STATE_ROOT), &container_id, |port_id| {
            controller::remove_port(&conf.controllers, &conf.tls_options(), port_id)
        })?;
        return Ok(None);
    }

    release_lease(conf, Path::new(DEFAULT_STATE_ROOT), &container_id)?;
    Ok(None)
}

/// Standalone DEL: free the IPAM lease held by `owner`. A lease that is
/// already gone is success (DEL is idempotent), but failing to open or update
/// the lease store is not: reporting success then would leak the address for
/// good, because the runtime never retries a DEL it was told succeeded.
fn release_lease(conf: &NetConf, state_root: &Path, owner: &str) -> Result<()> {
    // Without a subnet no ADD could have allocated anything to release.
    let Some(subnet) = conf.subnet.as_deref() else {
        return Ok(());
    };
    Ipam::open(&conf.name, subnet, state_root)
        .and_then(|ipam| ipam.release(owner))
        .with_context(|| format!("releasing the IPAM lease of {owner}"))
}

/// CNI CHECK: confirm the attachment the earlier ADD made is still whole —
/// this plugin's own record of it (controller port record or IPAM lease), and
/// the host veth, container address and routes the kernel holds — and fail
/// with a CNI error naming what is missing or different.
fn cmd_check(conf: &NetConf) -> Result<()> {
    let netns = env("CNI_NETNS")?;
    let ifname = env("CNI_IFNAME")?;
    let container_id = env("CNI_CONTAINERID")?;
    let host_veth = net::veth_name(&container_id);
    let state_root = Path::new(DEFAULT_STATE_ROOT);

    let prev = conf
        .prev_result
        .as_ref()
        .ok_or_else(|| anyhow!("CHECK needs the prevResult of the earlier ADD"))?;
    let (address, prefix) = prev.address_for(&ifname, &netns)?;
    let subnet = conf
        .subnet
        .as_deref()
        .ok_or_else(|| anyhow!("network config is missing `subnet`"))?;
    let (subnet_prefix, gateway) = prefix_and_gateway(subnet, conf.gateway.as_deref())?;
    if prefix != subnet_prefix {
        bail!("prevResult gives {address}/{prefix}, but the network is a /{subnet_prefix}");
    }

    check_recorded(conf, state_root, &container_id, address)?;
    let observed = net::observe(&netns, &ifname, &host_veth, address)?;
    check::verify(
        &check::Expected {
            host_veth: &host_veth,
            ifname: &ifname,
            address,
            prefix,
            gateway,
            require_xdp: !conf.controllers.is_empty(),
        },
        &observed,
    )
}

/// The plugin's own record of the attachment: in controller mode the port
/// record DEL needs to release the controller port; standalone, the IPAM lease
/// for exactly the address the runtime was told about.
fn check_recorded(
    conf: &NetConf,
    state_root: &Path,
    container_id: &str,
    address: Ipv4Addr,
) -> Result<()> {
    if !conf.controllers.is_empty() {
        if read_port(state_root, container_id).is_none() {
            bail!("CHECK failed: no controller port is recorded for container {container_id}");
        }
        return Ok(());
    }
    let subnet = conf
        .subnet
        .as_deref()
        .ok_or_else(|| anyhow!("network config is missing `subnet`"))?;
    let ipam = Ipam::open(&conf.name, subnet, state_root)?;
    match ipam.lookup(container_id)? {
        Some(leased) if leased == address => Ok(()),
        Some(leased) => {
            bail!("CHECK failed: container {container_id} holds lease {leased}, not {address}")
        }
        None => bail!("CHECK failed: no IPAM lease is recorded for container {container_id}"),
    }
}

/// Build the CNI ADD result. An empty `mac` is omitted by the serializer.
fn cni_result(
    conf: &NetConf,
    ifname: &str,
    netns: &str,
    ip_addr: Ipv4Addr,
    prefix: u8,
    gateway: Ipv4Addr,
    mac: &str,
) -> CniResult {
    CniResult {
        cni_version: conf.cni_version.clone(),
        interfaces: vec![Interface {
            name: ifname.to_string(),
            mac: mac.to_string(),
            sandbox: netns.to_string(),
        }],
        ips: vec![IpConfig {
            address: format!("{ip_addr}/{prefix}"),
            gateway: Some(gateway.to_string()),
            interface: 0,
        }],
        routes: vec![Route {
            dst: "0.0.0.0/0".into(),
            gw: None,
        }],
        dns: Dns::default(),
    }
}

/// Parse a subnet into the pod's prefix length and default gateway (the first
/// usable address of the subnet, unless `gateway_override` is given).
fn prefix_and_gateway(subnet: &str, gateway_override: Option<&str>) -> Result<(u8, Ipv4Addr)> {
    let cidr = velstra_common::parse_cidr_v4(subnet)
        .map_err(|e| anyhow!("invalid subnet {subnet:?}: {e}"))?;
    let gateway = match gateway_override {
        Some(g) => g.parse().map_err(|_| anyhow!("invalid gateway {g:?}"))?,
        None => Ipv4Addr::from(u32::from_be_bytes(cidr.octets) + 1),
    };
    Ok((cidr.prefix, gateway))
}

/// Resolve this node's host id: `node`, else `node_file` (default
/// `/run/velstra/node`), else the system hostname.
fn resolve_node_id(conf: &NetConf) -> Result<String> {
    if let Some(node) = conf.node.as_deref().filter(|n| !n.is_empty()) {
        return Ok(node.to_string());
    }
    let path = conf.node_file.as_deref().unwrap_or("/run/velstra/node");
    if let Ok(s) = std::fs::read_to_string(path) {
        let s = s.trim();
        if !s.is_empty() {
            return Ok(s.to_string());
        }
    }
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let host = host.trim();
    if !host.is_empty() {
        return Ok(host.to_string());
    }
    bail!("could not determine node id (set `node`, `nodeFile`, or a hostname)")
}

/// Path of the per-container record mapping a container id to its port id.
fn port_record_path(state_root: &Path, container_id: &str) -> PathBuf {
    state_root.join("ports").join(container_id)
}

/// Persist `container_id -> port_id` so DEL can later find the port to remove.
fn record_port(state_root: &Path, container_id: &str, port_id: &str) -> Result<()> {
    let path = port_record_path(state_root, container_id);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    std::fs::write(&path, port_id).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Read and delete the port id recorded for `container_id` (idempotent).
#[cfg(test)]
fn take_port(state_root: &Path, container_id: &str) -> Option<String> {
    let id = read_port(state_root, container_id)?;
    forget_port(state_root, container_id);
    Some(id)
}

fn read_port(state_root: &Path, container_id: &str) -> Option<String> {
    let path = port_record_path(state_root, container_id);
    let id = std::fs::read_to_string(&path).ok()?.trim().to_string();
    (!id.is_empty()).then_some(id)
}

fn forget_port(state_root: &Path, container_id: &str) {
    let _ = std::fs::remove_file(port_record_path(state_root, container_id));
}

/// Delete the controller port, then the local record. `remove` failing leaves
/// the record in place so the next DEL can retry the same port id.
fn release_recorded_port(
    state_root: &Path,
    container_id: &str,
    mut remove: impl FnMut(&str) -> Result<()>,
) -> Result<Option<String>> {
    let Some(port_id) = read_port(state_root, container_id) else {
        return Ok(None);
    };
    remove(&port_id)?;
    forget_port(state_root, container_id);
    Ok(Some(port_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_and_gateway_defaults_to_first_usable() {
        let (prefix, gw) = prefix_and_gateway("192.168.100.0/24", None).unwrap();
        assert_eq!(prefix, 24);
        assert_eq!(gw, "192.168.100.1".parse::<Ipv4Addr>().unwrap());

        // An explicit gateway overrides the default.
        let (_, gw) = prefix_and_gateway("10.0.0.0/8", Some("10.9.9.9")).unwrap();
        assert_eq!(gw, "10.9.9.9".parse::<Ipv4Addr>().unwrap());

        assert!(prefix_and_gateway("not-a-cidr", None).is_err());
    }

    fn test_conf(controllers: &[&str]) -> NetConf {
        NetConf {
            cni_version: "1.0.0".into(),
            name: "check-net".into(),
            plugin_type: "velstra-cni".into(),
            subnet: Some("10.0.0.0/29".into()),
            gateway: None,
            controllers: controllers.iter().map(|c| c.to_string()).collect(),
            vni: Some(5000),
            node: Some("node-a".into()),
            node_file: None,
            tls_ca: None,
            tls_cert: None,
            tls_key: None,
            tls_domain: None,
            prev_result: None,
        }
    }

    fn test_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "velstra-cni-main-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    /// If this fails, CHECK passes an attachment whose ownership record is gone
    /// — exactly the state in which a later DEL can no longer release it.
    #[test]
    fn check_requires_the_recorded_lease_or_port() {
        let root = test_root("check");
        let standalone = test_conf(&[]);
        let ipam = Ipam::open(&standalone.name, "10.0.0.0/29", &root).unwrap();
        let (ip, ..) = ipam.allocate("pod-a", None).unwrap();

        check_recorded(&standalone, &root, "pod-a", ip).unwrap();
        let wrong = Ipv4Addr::new(10, 0, 0, 6);
        let err = check_recorded(&standalone, &root, "pod-a", wrong).unwrap_err();
        assert!(err.to_string().contains("holds lease"), "{err}");
        ipam.release("pod-a").unwrap();
        let err = check_recorded(&standalone, &root, "pod-a", ip).unwrap_err();
        assert!(err.to_string().contains("no IPAM lease"), "{err}");

        let controller = test_conf(&["http://127.0.0.1:1"]);
        let err = check_recorded(&controller, &root, "pod-b", ip).unwrap_err();
        assert!(err.to_string().contains("no controller port"), "{err}");
        record_port(&root, "pod-b", "port-5000-10.0.0.2").unwrap();
        check_recorded(&controller, &root, "pod-b", ip).unwrap();

        let _ = std::fs::remove_dir_all(&root);
    }

    /// If this fails, a standalone DEL either reports success while the lease
    /// store could not be read or written (leaking the address, since the
    /// runtime will not retry), or stops being idempotent for an attachment
    /// that is already gone.
    #[test]
    fn standalone_del_reports_storage_failures_but_not_absent_leases() {
        let root = test_root("release");
        let conf = test_conf(&[]);

        // Nothing allocated yet: DEL of an unknown container succeeds.
        release_lease(&conf, &root, "never-added").unwrap();

        let ipam = Ipam::open(&conf.name, "10.0.0.0/29", &root).unwrap();
        let (mine, ..) = ipam.allocate("pod-a", None).unwrap();
        let (theirs, ..) = ipam.allocate("pod-b", None).unwrap();
        release_lease(&conf, &root, "pod-a").unwrap();
        assert_eq!(ipam.lookup("pod-a").unwrap(), None);
        assert_eq!(ipam.lookup("pod-b").unwrap(), Some(theirs));
        // A repeated DEL is still success.
        release_lease(&conf, &root, "pod-a").unwrap();

        // An unreadable lease entry is a storage failure, not "nothing to do".
        std::fs::create_dir(root.join(&conf.name).join("10.0.0.6")).unwrap();
        let err = release_lease(&conf, &root, "pod-b").unwrap_err();
        assert!(format!("{err:#}").contains("releasing the IPAM lease of pod-b"));
        // Once storage recovers, the retried DEL completes.
        std::fs::remove_dir(root.join(&conf.name).join("10.0.0.6")).unwrap();
        release_lease(&conf, &root, "pod-b").unwrap();
        assert_eq!(ipam.lookup("pod-b").unwrap(), None);
        assert_eq!(ipam.allocate("pod-c", None).unwrap().0, mine);

        // A state root that cannot be opened at all is a failure too.
        let blocked = test_root("release-blocked");
        std::fs::write(&blocked, b"not a directory").unwrap();
        assert!(release_lease(&conf, &blocked, "pod-a").is_err());
        let _ = std::fs::remove_file(&blocked);

        // No subnet: no ADD could have allocated, so there is nothing to free.
        let mut no_subnet = test_conf(&[]);
        no_subnet.subnet = None;
        release_lease(&no_subnet, &blocked, "pod-a").unwrap();

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn port_record_roundtrips_then_is_consumed() {
        let root = std::env::temp_dir().join(format!("velstra-cni-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);

        record_port(&root, "container-xyz", "port-5000-192.168.100.5").unwrap();
        // First take returns the id; a second take finds nothing (consumed).
        assert_eq!(
            take_port(&root, "container-xyz").as_deref(),
            Some("port-5000-192.168.100.5")
        );
        assert_eq!(take_port(&root, "container-xyz"), None);
        // Unknown container ids are simply absent.
        assert_eq!(take_port(&root, "never-seen"), None);

        record_port(&root, "container-retry", "port-5001").unwrap();
        let failure = release_recorded_port(&root, "container-retry", |_| {
            bail!("controller unavailable")
        });
        assert!(failure.is_err());
        assert_eq!(
            read_port(&root, "container-retry").as_deref(),
            Some("port-5001")
        );
        assert_eq!(
            release_recorded_port(&root, "container-retry", |_| Ok(()))
                .unwrap()
                .as_deref(),
            Some("port-5001")
        );
        assert_eq!(read_port(&root, "container-retry"), None);
        assert_eq!(
            release_recorded_port(&root, "container-retry", |_| bail!("must not be called"))
                .unwrap(),
            None
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
