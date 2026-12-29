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

mod attach;
mod check;
mod cni;
mod controller;
mod filter;
mod ipam;
mod key;
mod net;
mod record;

use std::{io::Read, net::Ipv4Addr, path::Path};

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;

use crate::{
    cni::{CniError, CniResult, Dns, Interface, IpConfig, NetConf, Route, SUPPORTED_VERSIONS},
    controller::operation_deadline,
    ipam::{DEFAULT_STATE_ROOT, Ipam},
    key::{AttachmentKey, Located},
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
    let key = AttachmentKey::new(&conf.name, &env("CNI_CONTAINERID")?, &ifname)?;
    let host_veth = key.host_veth();
    let state_root = Path::new(DEFAULT_STATE_ROOT);
    let plumbing = attach::HostNet {
        netns: &netns,
        ifname: &ifname,
    };

    if !conf.controllers.is_empty() {
        let vni = conf
            .vni
            .ok_or_else(|| anyhow!("controller mode requires `vni`"))?;
        let subnet = conf.subnet.as_deref().ok_or_else(|| {
            anyhow!("controller mode requires `subnet` for the pod prefix/gateway")
        })?;
        let (prefix, gateway) = prefix_and_gateway(subnet, conf.gateway.as_deref())?;
        let ports = attach::ControllerPorts {
            endpoints: &conf.controllers,
            tls: conf.tls_options(),
            vni,
            host: resolve_node_id(conf)?,
        };
        let added = attach::add_controller(
            state_root,
            &key.id(),
            &host_veth,
            prefix,
            gateway,
            &ports,
            &plumbing,
        )?;
        return Ok(Some(cni_result(
            conf,
            &ifname,
            &netns,
            added.ip_addr,
            prefix,
            gateway,
            &added.mac,
        )));
    }

    // Standalone mode: the plugin's own host-local IPAM.
    let subnet = conf
        .subnet
        .as_deref()
        .ok_or_else(|| anyhow!("network config is missing `subnet`"))?;
    let ipam = Ipam::open(&conf.name, subnet, state_root)?;
    let (ip_addr, prefix, gateway) = attach::add_standalone(
        &ipam,
        &key.id(),
        conf.gateway.as_deref(),
        &host_veth,
        &plumbing,
    )?;
    Ok(Some(cni_result(
        conf, &ifname, &netns, ip_addr, prefix, gateway, "",
    )))
}

fn cmd_del(conf: &NetConf) -> Result<Option<CniResult>> {
    // DEL must succeed even if the resources are already gone.
    let key = AttachmentKey::new(&conf.name, &env("CNI_CONTAINERID")?, &env("CNI_IFNAME")?)?;
    let state_root = Path::new(DEFAULT_STATE_ROOT);
    let located = locate(conf, state_root, &key)?;
    // The interface goes first: its address must not be released (to the
    // controller or the lease pool) while an interface still wears it.
    net::teardown(&located.host_veth)?;

    if !conf.controllers.is_empty() {
        // Keep the port record until the controller accepts deletion. Dropping
        // it first makes a failed DEL unrecoverable: the retry no longer knows
        // which port still holds the address.
        // A pending record is a create whose outcome ADD never learned; the
        // port is found again through the leader and removed.
        let tls = conf.tls_options();
        record::release(
            state_root,
            &located.record,
            |port_id| {
                controller::remove_port(&conf.controllers, &tls, port_id, operation_deadline())
                    .map_err(|f| anyhow!("removing controller port {port_id}: {f}"))
            },
            |host, tap| {
                let vni = conf
                    .vni
                    .ok_or_else(|| anyhow!("controller mode requires `vni`"))?;
                controller::reclaim_port(
                    &conf.controllers,
                    &tls,
                    vni,
                    host,
                    tap,
                    operation_deadline(),
                )
                .map_err(|f| anyhow!("reclaiming the port of a timed-out create on {tap}: {f}"))
            },
        )?;
        return Ok(None);
    }

    release_lease(conf, state_root, &located.record)?;
    Ok(None)
}

/// Where the state of `key` lives: this version's layout, or the container-id
/// layout of earlier versions for an attachment made before an upgrade.
fn locate(conf: &NetConf, state_root: &Path, key: &AttachmentKey) -> Result<Located> {
    let located = if !conf.controllers.is_empty() {
        key::locate_port_record(state_root, key)
    } else if let Some(subnet) = conf.subnet.as_deref() {
        Ipam::open(&conf.name, subnet, state_root).and_then(|ipam| key::locate_lease(&ipam, key))
    } else {
        // Without a subnet no ADD could have allocated anything.
        Ok(key.current())
    };
    located.with_context(|| format!("finding the state of attachment {}", key.id()))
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
    let key = AttachmentKey::new(&conf.name, &env("CNI_CONTAINERID")?, &ifname)?;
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

    let located = locate(conf, state_root, &key)?;
    check_recorded(conf, state_root, &located.record, address)?;
    let observed = net::observe(&netns, &ifname, &located.host_veth, address)?;
    check::verify(
        &check::Expected {
            host_veth: &located.host_veth,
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
/// `record` is the port record name or lease owner [`locate`] found.
fn check_recorded(
    conf: &NetConf,
    state_root: &Path,
    record: &str,
    address: Ipv4Addr,
) -> Result<()> {
    if !conf.controllers.is_empty() {
        // A pending record is a create whose outcome ADD never learned; only a
        // recorded port id is the attachment a successful ADD leaves behind.
        return match record::read(state_root, record)? {
            Some(record::PortRecord::Port(_)) => Ok(()),
            Some(record::PortRecord::Pending { .. }) => bail!(
                "CHECK failed: the controller port of attachment {record} was never confirmed"
            ),
            None => bail!("CHECK failed: no controller port is recorded for attachment {record}"),
        };
    }
    let subnet = conf
        .subnet
        .as_deref()
        .ok_or_else(|| anyhow!("network config is missing `subnet`"))?;
    let ipam = Ipam::open(&conf.name, subnet, state_root)?;
    match ipam.lookup(record)? {
        Some(leased) if leased == address => Ok(()),
        Some(leased) => {
            bail!("CHECK failed: attachment {record} holds lease {leased}, not {address}")
        }
        None => bail!("CHECK failed: no IPAM lease is recorded for attachment {record}"),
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

    fn test_root(tag: &str) -> std::path::PathBuf {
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
        let pending = record::PortRecord::Pending {
            host: "node-a".into(),
            tap: "vel0123abcd".into(),
        };
        record::write(&root, "pod-b", &pending).unwrap();
        let err = check_recorded(&controller, &root, "pod-b", ip).unwrap_err();
        assert!(err.to_string().contains("never confirmed"), "{err}");
        record::write(
            &root,
            "pod-b",
            &record::PortRecord::Port("port-5000-10.0.0.2".into()),
        )
        .unwrap();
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

    /// If this fails, attaching one container to two networks, or to one
    /// network through two interfaces, makes the second attachment share the
    /// first's lease or port record, and deleting either breaks the other.
    #[test]
    fn two_attachments_of_one_container_are_released_separately() {
        let root = test_root("attachments");
        let blue_eth0 = AttachmentKey::new("blue", "pod-x", "eth0").unwrap();
        let blue_net1 = AttachmentKey::new("blue", "pod-x", "net1").unwrap();
        let red_eth0 = AttachmentKey::new("red", "pod-x", "eth0").unwrap();

        // Standalone: two leases in one network, one in another.
        let mut blue = test_conf(&[]);
        blue.name = "blue".into();
        let mut red = test_conf(&[]);
        red.name = "red".into();
        let blue_ipam = Ipam::open("blue", "10.0.0.0/29", &root).unwrap();
        let red_ipam = Ipam::open("red", "10.0.0.0/29", &root).unwrap();
        let a = blue_ipam.allocate(&blue_eth0.id(), None).unwrap().0;
        let b = blue_ipam.allocate(&blue_net1.id(), None).unwrap().0;
        let c = red_ipam.allocate(&red_eth0.id(), None).unwrap().0;
        assert_ne!(a, b);

        let located = locate(&blue, &root, &blue_eth0).unwrap();
        assert_eq!(located.host_veth, blue_eth0.host_veth());
        release_lease(&blue, &root, &located.record).unwrap();
        assert_eq!(blue_ipam.lookup(&blue_eth0.id()).unwrap(), None);
        assert_eq!(blue_ipam.lookup(&blue_net1.id()).unwrap(), Some(b));
        assert_eq!(red_ipam.lookup(&red_eth0.id()).unwrap(), Some(c));

        // Controller mode: one port record per attachment.
        let controller = test_conf(&["http://127.0.0.1:1"]);
        for (key, port) in [(&blue_eth0, "port-1"), (&blue_net1, "port-2")] {
            record::write(&root, &key.id(), &record::PortRecord::Port(port.into())).unwrap();
        }
        let located = locate(&controller, &root, &blue_net1).unwrap();
        let mut removed = Vec::new();
        record::release(
            &root,
            &located.record,
            |id| {
                removed.push(id.to_string());
                Ok(())
            },
            |_, _| bail!("nothing is pending"),
        )
        .unwrap();
        assert_eq!(removed, ["port-2"]);
        assert_eq!(
            record::read(&root, &blue_eth0.id()).unwrap(),
            Some(record::PortRecord::Port("port-1".into()))
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// If this fails, DEL after an upgrade cannot find the lease or veth of a
    /// pod attached by an earlier version, and its address leaks.
    #[test]
    fn del_finds_a_lease_taken_before_attachment_keys() {
        let root = test_root("legacy");
        let conf = test_conf(&[]);
        let ipam = Ipam::open(&conf.name, "10.0.0.0/29", &root).unwrap();
        ipam.allocate("pod-old", None).unwrap();
        let key = AttachmentKey::new(&conf.name, "pod-old", "eth0").unwrap();
        let located = locate(&conf, &root, &key).unwrap();
        assert!(located.legacy);
        assert_ne!(located.host_veth, key.host_veth());
        release_lease(&conf, &root, &located.record).unwrap();
        assert_eq!(ipam.lookup("pod-old").unwrap(), None);
        let _ = std::fs::remove_dir_all(&root);
    }
}
