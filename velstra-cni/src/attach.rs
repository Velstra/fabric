//! CNI ADD as a transaction: every side effect (controller port or IPAM lease,
//! port record, veth pair, firewall readiness) is undone in reverse when a
//! later step fails, and an undo that itself fails is reported after the
//! original error — and leaves behind the state DEL needs to finish the job.
//!
//! The side effects sit behind [`Plumbing`] and [`Ports`] so that a failure can
//! be injected after each one in tests, without root or a controller.

use std::{net::Ipv4Addr, path::Path, time::Duration};

use anyhow::{Result, anyhow};
use log::warn;

use crate::{
    controller::{self, AllocatedPort, RpcFailure, TlsOptions, operation_deadline},
    ipam::Ipam,
    net,
    record::{self, PortRecord},
};

/// How long controller-mode ADD waits for the agent to attach its XDP firewall
/// to the new pod veth before failing closed (M3). Generous relative to the
/// agent's config poll interval so a busy agent still completes in time.
const XDP_ENFORCE_TIMEOUT: Duration = Duration::from_secs(30);

/// The kernel side of an attachment.
pub trait Plumbing {
    /// Create the veth pair for `host_veth`, with everything on the pod side. The
    /// host side stays down.
    fn setup(
        &self,
        host_veth: &str,
        ip_addr: Ipv4Addr,
        prefix: u8,
        gateway: Ipv4Addr,
        mac: Option<&str>,
    ) -> Result<()>;
    /// Remove the veth pair; an absent pair is success.
    fn teardown(&self, host_veth: &str) -> Result<()>;
    /// Wait until the agent's XDP firewall is attached to `host_veth`.
    fn wait_for_xdp(&self, host_veth: &str) -> Result<()>;
    /// Set `host_veth` up and route the pod over it.
    fn open(&self, host_veth: &str, ip_addr: Ipv4Addr) -> Result<()>;
}

/// The controller's ports for this node and network.
pub trait Ports {
    /// The host id ports are created on.
    fn host(&self) -> &str;
    fn create(&self, tap: &str) -> Result<AllocatedPort, RpcFailure>;
    fn remove(&self, id: &str) -> Result<(), RpcFailure>;
    /// Settle a create whose outcome is unknown (see [`controller::reclaim_port`]).
    fn reclaim(&self, tap: &str) -> Result<(), RpcFailure>;
}

/// [`Plumbing`] via `ip(8)` into the container's network namespace.
pub struct HostNet<'a> {
    pub netns: &'a str,
    pub ifname: &'a str,
}

impl Plumbing for HostNet<'_> {
    fn setup(
        &self,
        host_veth: &str,
        ip_addr: Ipv4Addr,
        prefix: u8,
        gateway: Ipv4Addr,
        mac: Option<&str>,
    ) -> Result<()> {
        net::setup(
            self.netns,
            self.ifname,
            host_veth,
            ip_addr,
            prefix,
            gateway,
            mac,
        )
    }

    fn teardown(&self, host_veth: &str) -> Result<()> {
        net::teardown(host_veth)
    }

    fn wait_for_xdp(&self, host_veth: &str) -> Result<()> {
        net::wait_for_xdp(host_veth, XDP_ENFORCE_TIMEOUT)
    }

    fn open(&self, host_veth: &str, ip_addr: Ipv4Addr) -> Result<()> {
        net::open(host_veth, ip_addr)
    }
}

/// [`Ports`] on the controller cluster, each call under its own deadline.
pub struct ControllerPorts<'a> {
    pub endpoints: &'a [String],
    pub tls: Option<TlsOptions>,
    pub vni: u32,
    pub host: String,
}

impl Ports for ControllerPorts<'_> {
    fn host(&self) -> &str {
        &self.host
    }

    fn create(&self, tap: &str) -> Result<AllocatedPort, RpcFailure> {
        controller::create_port(
            self.endpoints,
            &self.tls,
            self.vni,
            &self.host,
            tap,
            operation_deadline(),
        )
    }

    fn remove(&self, id: &str) -> Result<(), RpcFailure> {
        controller::remove_port(self.endpoints, &self.tls, id, operation_deadline())
    }

    fn reclaim(&self, tap: &str) -> Result<(), RpcFailure> {
        controller::reclaim_port(
            self.endpoints,
            &self.tls,
            self.vni,
            &self.host,
            tap,
            operation_deadline(),
        )
    }
}

/// `original`, followed by every rollback step that failed. The original error
/// comes first: it is the reason the ADD failed.
fn with_rollback(original: anyhow::Error, failures: Vec<anyhow::Error>) -> anyhow::Error {
    if failures.is_empty() {
        return original;
    }
    let failures: Vec<String> = failures.iter().map(|e| format!("{e:#}")).collect();
    anyhow!(
        "{original:#}; rollback also failed: {}",
        failures.join("; ")
    )
}

/// What a controller-mode ADD produced.
#[derive(Debug, PartialEq, Eq)]
pub struct ControllerAttachment {
    pub ip_addr: Ipv4Addr,
    pub mac: String,
}

/// Controller-mode ADD: the controller allocates the IP/MAC and, on the next
/// derive, pushes this node's agent an interface binding for `host_veth`.
/// `record_key` names the port record DEL reads.
pub fn add_controller(
    state_root: &Path,
    record_key: &str,
    host_veth: &str,
    prefix: u8,
    gateway: Ipv4Addr,
    ports: &impl Ports,
    plumbing: &impl Plumbing,
) -> Result<ControllerAttachment> {
    // A port already recorded for this attachment (an earlier ADD whose
    // rollback could not remove it, or a repeated ADD) stays recorded until
    // the create succeeds: CreatePort answers with that same port, and if it
    // fails, the existing record is still what lets DEL remove the port.
    let recorded_port = matches!(
        record::read(state_root, record_key)?,
        Some(PortRecord::Port(_))
    );
    if !recorded_port {
        // Record the create before sending it: if it times out after the
        // leader committed it, this is what lets DEL find the port again.
        let pending = PortRecord::Pending {
            host: ports.host().to_string(),
            tap: host_veth.to_string(),
        };
        record::write(state_root, record_key, &pending)?;
    }
    let port = match ports.create(host_veth) {
        Ok(port) => port,
        Err(failure) if recorded_port => {
            return Err(anyhow!(
                "creating the controller port: {failure}; the port already recorded for \
                 this attachment is kept for DEL"
            ));
        }
        Err(failure) => {
            return Err(record::settle_failed_create(
                state_root,
                record_key,
                failure,
                || ports.reclaim(host_veth),
            ));
        }
    };

    // Undo for everything after the create: the veth (if `veth` is set), then
    // the port. The port is not released while a veth that may wear its address
    // survives, and the record is dropped only once the port is gone; whatever
    // is kept, DEL (veth first, then port) can finish.
    let rollback = |original: anyhow::Error, veth: bool| {
        let mut failures = Vec::new();
        if veth && let Err(e) = plumbing.teardown(host_veth) {
            failures.push(e.context(format!(
                "removing {host_veth} (controller port {} is kept for DEL)",
                port.id
            )));
            return with_rollback(original, failures);
        }
        match ports.remove(&port.id) {
            Ok(()) => {
                if let Err(e) = record::forget(state_root, record_key) {
                    // Harmless: DEL finds the port already gone.
                    warn!("{e:#}");
                }
            }
            Err(f) => failures.push(anyhow!("removing controller port {}: {f}", port.id)),
        }
        with_rollback(original, failures)
    };

    // Remember the port id first, so that from here on any failure — ours, or
    // the process dying — leaves DEL a record of the port to remove.
    if let Err(e) = record::write(state_root, record_key, &PortRecord::Port(port.id.clone())) {
        return Err(rollback(e, false));
    }
    let Ok(ip_addr) = port.ip.parse::<Ipv4Addr>() else {
        let e = anyhow!("controller returned an invalid ip {:?}", port.ip);
        return Err(rollback(e, false));
    };
    if let Err(e) = plumbing.setup(host_veth, ip_addr, prefix, gateway, Some(&port.mac)) {
        // A partial setup may have created the pair already.
        return Err(rollback(e.context("setting up pod networking"), true));
    }
    // Nothing passes the pod's interface before its rules are in force (M3). The
    // agent learns of a device only after it exists, however quick it is, so the
    // host side stays down until the firewall is on it. If that never happens,
    // fail *closed*: tear the pod networking down and release the port.
    if let Err(e) = plumbing.wait_for_xdp(host_veth) {
        let e = e.context("waiting for the firewall to attach to the pod interface");
        return Err(rollback(e, true));
    }
    if let Err(e) = plumbing.open(host_veth, ip_addr) {
        return Err(rollback(e.context("setting the pod interface up"), true));
    }
    Ok(ControllerAttachment {
        ip_addr,
        mac: port.mac,
    })
}

/// Standalone ADD: an address from the plugin's own IPAM, held by `owner`.
/// Returns `(address, prefix, gateway)`.
pub fn add_standalone(
    ipam: &Ipam,
    owner: &str,
    gateway_override: Option<&str>,
    host_veth: &str,
    plumbing: &impl Plumbing,
) -> Result<(Ipv4Addr, u8, Ipv4Addr)> {
    let (ip_addr, prefix, gateway) = ipam.allocate(owner, gateway_override)?;
    let connected = plumbing
        .setup(host_veth, ip_addr, prefix, gateway, None)
        .and_then(|()| plumbing.open(host_veth, ip_addr));
    if let Err(e) = connected {
        // Tear down whatever part of the pair exists, then free the address so
        // a retry can reuse it. Never free an address a live interface wears.
        let mut failures = Vec::new();
        match plumbing.teardown(host_veth) {
            Ok(()) => {
                if let Err(e) = ipam.release(owner) {
                    failures.push(e.context(format!("releasing the lease of {owner}")));
                }
            }
            Err(e) => failures.push(e.context(format!(
                "removing {host_veth} (the lease of {owner} is kept for DEL)"
            ))),
        }
        return Err(with_rollback(
            e.context("setting up pod networking"),
            failures,
        ));
    }
    Ok((ip_addr, prefix, gateway))
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, path::PathBuf};

    use anyhow::bail;

    use super::*;
    use crate::controller::Outcome;

    const VETH: &str = "vel0123abcd";
    const KEY: &str = "container-1";

    #[derive(Default)]
    struct FakeNet {
        fail_setup: bool,
        fail_teardown: bool,
        fail_xdp: bool,
        fail_open: bool,
        log: RefCell<Vec<String>>,
    }

    impl Plumbing for FakeNet {
        fn setup(
            &self,
            veth: &str,
            ip: Ipv4Addr,
            _: u8,
            _: Ipv4Addr,
            _: Option<&str>,
        ) -> Result<()> {
            self.log.borrow_mut().push(format!("setup {veth} {ip}"));
            if self.fail_setup {
                bail!("RTNETLINK answers: File exists");
            }
            Ok(())
        }

        fn teardown(&self, veth: &str) -> Result<()> {
            self.log.borrow_mut().push(format!("teardown {veth}"));
            if self.fail_teardown {
                bail!("RTNETLINK answers: Operation not permitted");
            }
            Ok(())
        }

        fn wait_for_xdp(&self, veth: &str) -> Result<()> {
            self.log.borrow_mut().push(format!("xdp {veth}"));
            if self.fail_xdp {
                bail!("timed out waiting for the agent");
            }
            Ok(())
        }

        fn open(&self, veth: &str, _: Ipv4Addr) -> Result<()> {
            self.log.borrow_mut().push(format!("open {veth}"));
            if self.fail_open {
                bail!("RTNETLINK answers: No such device");
            }
            Ok(())
        }
    }

    struct FakePorts {
        ip: &'static str,
        fail_create: Option<Outcome>,
        fail_remove: bool,
        /// Runs inside `create`, after the pending record was written.
        on_create: Box<dyn Fn()>,
        log: RefCell<Vec<String>>,
    }

    impl Default for FakePorts {
        fn default() -> Self {
            Self {
                ip: "10.0.0.5",
                fail_create: None,
                fail_remove: false,
                on_create: Box::new(|| {}),
                log: RefCell::default(),
            }
        }
    }

    impl Ports for FakePorts {
        fn host(&self) -> &str {
            "node-a"
        }

        fn create(&self, tap: &str) -> Result<AllocatedPort, RpcFailure> {
            self.log.borrow_mut().push(format!("create {tap}"));
            (self.on_create)();
            if let Some(outcome) = self.fail_create {
                return Err(RpcFailure {
                    outcome,
                    error: anyhow!("ctl-1: create failed"),
                });
            }
            Ok(AllocatedPort {
                id: "port-5000-10.0.0.5".into(),
                ip: self.ip.into(),
                mac: "02:00:0a:00:00:05".into(),
            })
        }

        fn remove(&self, id: &str) -> Result<(), RpcFailure> {
            self.log.borrow_mut().push(format!("remove {id}"));
            if self.fail_remove {
                return Err(RpcFailure {
                    outcome: Outcome::Unknown,
                    error: anyhow!("ctl-1: no answer within 10s"),
                });
            }
            Ok(())
        }

        fn reclaim(&self, tap: &str) -> Result<(), RpcFailure> {
            self.log.borrow_mut().push(format!("reclaim {tap}"));
            Ok(())
        }
    }

    fn root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "velstra-cni-attach-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    fn add(root: &Path, ports: &FakePorts, net: &FakeNet) -> Result<ControllerAttachment> {
        add_controller(root, KEY, VETH, 24, Ipv4Addr::new(10, 0, 0, 1), ports, net)
    }

    fn log(entries: &RefCell<Vec<String>>) -> Vec<String> {
        entries.borrow().clone()
    }

    #[test]
    fn a_successful_add_records_the_port_and_undoes_nothing() {
        let root = root("ok");
        let (ports, net) = (FakePorts::default(), FakeNet::default());
        let added = add(&root, &ports, &net).unwrap();
        assert_eq!(added.ip_addr, Ipv4Addr::new(10, 0, 0, 5));
        assert_eq!(log(&ports.log), ["create vel0123abcd"]);
        assert_eq!(
            log(&net.log),
            [
                "setup vel0123abcd 10.0.0.5",
                "xdp vel0123abcd",
                "open vel0123abcd"
            ],
            "the interface goes up only with its rules"
        );
        assert_eq!(
            record::read(&root, KEY).unwrap(),
            Some(PortRecord::Port("port-5000-10.0.0.5".into()))
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// If this fails, an unparseable controller address leaves the
    /// controller port allocated with nothing on this node to release it.
    #[test]
    fn an_invalid_controller_ip_removes_the_port() {
        let root = root("bad-ip");
        let ports = FakePorts {
            ip: "10.0.0.300",
            ..FakePorts::default()
        };
        let net = FakeNet::default();
        let err = add(&root, &ports, &net).unwrap_err();
        assert!(err.to_string().contains("invalid ip"), "{err}");
        assert_eq!(
            log(&ports.log),
            ["create vel0123abcd", "remove port-5000-10.0.0.5"]
        );
        assert!(log(&net.log).is_empty(), "no interface was ever needed");
        assert_eq!(record::read(&root, KEY).unwrap(), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// If this fails, a setup that broke half-way leaves a live host veth
    /// behind while its address goes back to the pool.
    #[test]
    fn a_partial_setup_removes_the_veth_and_the_port() {
        let root = root("setup");
        let ports = FakePorts::default();
        let net = FakeNet {
            fail_setup: true,
            ..FakeNet::default()
        };
        let err = add(&root, &ports, &net).unwrap_err();
        assert!(format!("{err:#}").starts_with("setting up pod networking"));
        assert_eq!(
            log(&net.log),
            ["setup vel0123abcd 10.0.0.5", "teardown vel0123abcd"]
        );
        assert_eq!(
            log(&ports.log),
            ["create vel0123abcd", "remove port-5000-10.0.0.5"]
        );
        assert_eq!(record::read(&root, KEY).unwrap(), None);

        // The retry reaches a consistent attachment.
        let net = FakeNet::default();
        add(&root, &ports, &net).unwrap();
        assert_eq!(
            record::read(&root, KEY).unwrap(),
            Some(PortRecord::Port("port-5000-10.0.0.5".into()))
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_firewall_that_never_attaches_removes_the_veth_and_the_port() {
        let root = root("xdp");
        let ports = FakePorts::default();
        let net = FakeNet {
            fail_xdp: true,
            ..FakeNet::default()
        };
        let err = add(&root, &ports, &net).unwrap_err();
        assert!(format!("{err:#}").contains("waiting for the firewall"));
        assert_eq!(
            log(&net.log),
            [
                "setup vel0123abcd 10.0.0.5",
                "xdp vel0123abcd",
                "teardown vel0123abcd"
            ]
        );
        assert_eq!(
            log(&ports.log),
            ["create vel0123abcd", "remove port-5000-10.0.0.5"]
        );
        assert_eq!(record::read(&root, KEY).unwrap(), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_interface_that_does_not_go_up_is_removed_with_its_port() {
        let root = root("open");
        let ports = FakePorts::default();
        let net = FakeNet {
            fail_open: true,
            ..FakeNet::default()
        };
        let err = add(&root, &ports, &net).unwrap_err();
        assert!(format!("{err:#}").contains("setting the pod interface up"));
        assert_eq!(log(&net.log).last().unwrap(), "teardown vel0123abcd");
        assert_eq!(
            log(&ports.log),
            ["create vel0123abcd", "remove port-5000-10.0.0.5"]
        );
        assert_eq!(record::read(&root, KEY).unwrap(), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// If this fails, a port whose id could not be recorded is left on the
    /// controller with nothing on this node that knows about it.
    #[test]
    fn an_unwritable_port_record_removes_the_port_before_any_interface_exists() {
        let root = root("record");
        let record_path = record::path(&root, KEY);
        let blocker = record_path.clone();
        let ports = FakePorts {
            // After the pending record is written, make the final record
            // unwritable: a non-empty directory where the file goes.
            on_create: Box::new(move || {
                std::fs::remove_file(&blocker).unwrap();
                std::fs::create_dir_all(blocker.join("x")).unwrap();
            }),
            ..FakePorts::default()
        };
        let net = FakeNet::default();
        let err = add(&root, &ports, &net).unwrap_err();
        assert!(
            format!("{err:#}").contains("writing port record"),
            "{err:#}"
        );
        assert_eq!(
            log(&ports.log),
            ["create vel0123abcd", "remove port-5000-10.0.0.5"]
        );
        assert!(log(&net.log).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// If this fails, a rollback that could not remove the port is either
    /// silent or loses the record DEL needs to remove it later.
    #[test]
    fn a_failed_port_removal_is_reported_after_the_cause_and_keeps_the_record() {
        let root = root("rollback-port");
        let ports = FakePorts {
            fail_remove: true,
            ..FakePorts::default()
        };
        let net = FakeNet {
            fail_setup: true,
            ..FakeNet::default()
        };
        let text = format!("{:#}", add(&root, &ports, &net).unwrap_err());
        let cause = text.find("File exists").expect(&text);
        let port = text.find("removing controller port").expect(&text);
        assert!(cause < port, "{text}");
        assert!(text.contains("rollback also failed"), "{text}");
        assert_eq!(
            record::read(&root, KEY).unwrap(),
            Some(PortRecord::Port("port-5000-10.0.0.5".into()))
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// If this fails, the controller can hand this pod's address to another
    /// pod while the veth that still wears it is alive.
    #[test]
    fn a_veth_that_cannot_be_removed_keeps_its_port_for_del() {
        let root = root("rollback-veth");
        let ports = FakePorts::default();
        let net = FakeNet {
            fail_xdp: true,
            fail_teardown: true,
            ..FakeNet::default()
        };
        let text = format!("{:#}", add(&root, &ports, &net).unwrap_err());
        let cause = text.find("waiting for the firewall").expect(&text);
        let veth = text.find("removing vel0123abcd").expect(&text);
        assert!(cause < veth, "{text}");
        assert!(text.contains("is kept for DEL"), "{text}");
        assert_eq!(log(&ports.log), ["create vel0123abcd"]);
        assert_eq!(
            record::read(&root, KEY).unwrap(),
            Some(PortRecord::Port("port-5000-10.0.0.5".into()))
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// If this fails, a repeated ADD that cannot reach the controller drops
    /// the only record of a port an earlier ADD left behind, or reclaims a
    /// port it never created.
    #[test]
    fn a_failed_repeat_add_keeps_the_port_already_recorded() {
        let root = root("repeat");
        let existing = PortRecord::Port("port-5000-10.0.0.5".into());
        for outcome in [Outcome::NotApplied, Outcome::Rejected, Outcome::Unknown] {
            record::write(&root, KEY, &existing).unwrap();
            let ports = FakePorts {
                fail_create: Some(outcome),
                ..FakePorts::default()
            };
            let net = FakeNet::default();
            let err = add(&root, &ports, &net).unwrap_err();
            assert!(err.to_string().contains("kept for DEL"), "{err}");
            assert_eq!(log(&ports.log), ["create vel0123abcd"], "{outcome:?}");
            assert_eq!(record::read(&root, KEY).unwrap(), Some(existing.clone()));
        }
        // When the create answers (with the same port), ADD completes.
        add(&root, &FakePorts::default(), &FakeNet::default()).unwrap();
        assert_eq!(record::read(&root, KEY).unwrap(), Some(existing));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn standalone_setup_failure_tears_down_then_frees_the_address() {
        let root = root("standalone");
        let ipam = Ipam::open("net", "10.0.0.0/29", &root).unwrap();
        let net = FakeNet {
            fail_setup: true,
            ..FakeNet::default()
        };
        let err = add_standalone(&ipam, "pod-a", None, VETH, &net).unwrap_err();
        assert!(format!("{err:#}").starts_with("setting up pod networking"));
        assert_eq!(
            log(&net.log),
            ["setup vel0123abcd 10.0.0.2", "teardown vel0123abcd"]
        );
        assert_eq!(ipam.lookup("pod-a").unwrap(), None);
        // The retry gets the same address.
        let net = FakeNet::default();
        let (ip, ..) = add_standalone(&ipam, "pod-a", None, VETH, &net).unwrap();
        assert_eq!(ip, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(
            log(&net.log),
            ["setup vel0123abcd 10.0.0.2", "open vel0123abcd"],
            "without a controller there is no agent to wait for"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// If this fails, an address goes back to the pool while an interface
    /// that may still wear it is alive — or the failure to remove it is
    /// silent.
    #[test]
    fn standalone_keeps_the_lease_when_the_veth_cannot_be_removed() {
        let root = root("standalone-stuck");
        let ipam = Ipam::open("net", "10.0.0.0/29", &root).unwrap();
        let net = FakeNet {
            fail_setup: true,
            fail_teardown: true,
            ..FakeNet::default()
        };
        let text = format!(
            "{:#}",
            add_standalone(&ipam, "pod-a", None, VETH, &net).unwrap_err()
        );
        assert!(text.starts_with("setting up pod networking"), "{text}");
        assert!(text.contains("rollback also failed"), "{text}");
        assert!(text.contains("lease of pod-a is kept"), "{text}");
        assert_eq!(
            ipam.lookup("pod-a").unwrap(),
            Some(Ipv4Addr::new(10, 0, 0, 2))
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
