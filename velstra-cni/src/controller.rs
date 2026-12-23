//! gRPC client to the controller's `VelstraOrchestrator` service: create and
//! remove the fabric port that backs a pod.
//!
//! In controller-integrated mode the controller (its Raft leader) is the source
//! of truth for IP/MAC allocation. On `ADD` we call [`create_port`]; the leader
//! allocates the address, replicates it through Raft, and on the next derive
//! pushes the agent on *this* node an `[[interface]]` binding for the pod veth —
//! which is what attaches the XDP firewall/LB. On `DEL` we call [`remove_port`].
//!
//! Writes must reach the leader. We try the configured endpoints in order;
//! followers reject a write with a redirect [`tonic::Status`], so we simply move
//! on to the next endpoint until one (the leader) accepts.
//!
//! Every call is bounded twice: each attempt (connect, then the RPC) by
//! [`RPC_TIMEOUT`], and the whole operation across all endpoints by a deadline
//! the caller passes in — so a controller that accepts the connection and never
//! answers cannot hold an ADD or DEL forever, and the remaining endpoints still
//! get their turn. A timed-out RPC is *ambiguous*: the leader may have applied
//! it. [`RpcFailure::outcome`] says whether that can be the case, and
//! [`reclaim_port`] settles an ambiguous `CreatePort`.

use std::{
    fmt,
    future::Future,
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use tonic::{
    Code, Status,
    transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity},
};
use velstra_proto::{
    CreatePortRequest, PortInfo, RemovePortRequest,
    velstra_orchestrator_client::VelstraOrchestratorClient,
};

/// Bound on establishing one controller connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Bound on one RPC against one endpoint, once connected.
pub const RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Bound on one controller operation across every configured endpoint. ADD
/// makes at most two operations (a create, then a rollback or a reclaim) plus
/// the 30 s firewall wait, so even a wholly silent control plane ends the
/// invocation in about 90 s — inside the kubelet's default 2-minute runtime
/// request timeout, so it is the plugin that reports the failure.
pub const OPERATION_BUDGET: Duration = Duration::from_secs(30);

/// The deadline for a controller operation starting now.
pub fn operation_deadline() -> Instant {
    Instant::now() + OPERATION_BUDGET
}

/// Whether a failed write may nevertheless have been applied by the leader.
/// Ordered by how much it leaves unknown, so attempts combine with `max`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    /// No endpoint applied it: none was reached, or every one that answered
    /// refused before applying (not the leader, not authorised).
    NotApplied,
    /// The leader evaluated the request and refused it.
    Rejected,
    /// An attempt timed out or broke after the request may have been sent:
    /// the write may have been committed.
    Unknown,
}

/// A controller operation that did not succeed on any endpoint.
#[derive(Debug)]
pub struct RpcFailure {
    pub outcome: Outcome,
    pub error: anyhow::Error,
}

impl fmt::Display for RpcFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#}", self.error)
    }
}

impl std::error::Error for RpcFailure {}

/// What a `Status` from one endpoint says about whether the write happened.
fn classify(status: &Status) -> Outcome {
    match status.code() {
        // The controller maps a refused Raft proposal to InvalidArgument; it is
        // only ever returned by the leader after evaluating the request.
        Code::InvalidArgument => Outcome::Rejected,
        // Refused before anything was proposed: a follower's redirect, an
        // authorisation or authentication failure, an unknown method.
        Code::FailedPrecondition
        | Code::PermissionDenied
        | Code::Unauthenticated
        | Code::Unimplemented
        | Code::NotFound
        | Code::AlreadyExists
        | Code::OutOfRange => Outcome::NotApplied,
        // Transport breakage, a lost leader mid-proposal, a server-side
        // deadline: the proposal may have been committed.
        _ => Outcome::Unknown,
    }
}

/// Per-attempt and overall bounds for one controller operation.
#[derive(Clone, Copy, Debug)]
struct Limits {
    rpc: Duration,
    deadline: Instant,
}

impl Limits {
    fn until(deadline: Instant) -> Self {
        Self {
            rpc: RPC_TIMEOUT,
            deadline,
        }
    }

    /// Time left for the next step, capped at `cap`; `None` once the overall
    /// deadline has passed.
    fn remaining(&self, cap: Duration) -> Option<Duration> {
        let left = self.deadline.checked_duration_since(Instant::now())?;
        (!left.is_zero()).then(|| left.min(cap))
    }
}

/// TLS settings for the controller (orchestrator) channel.
#[derive(Clone, Debug)]
pub struct TlsOptions {
    /// PEM CA certificate used to verify the controller.
    pub ca: PathBuf,
    /// Client certificate + key for mutual TLS (both or neither).
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    /// Server name to validate against the controller's certificate.
    pub domain: Option<String>,
}

/// The port the controller allocated for a pod.
#[derive(Debug, Clone)]
pub struct AllocatedPort {
    pub id: String,
    /// Inner IPv4 address, e.g. `"10.244.0.5"`.
    pub ip: String,
    /// MAC, e.g. `"02:00:0a:f4:00:05"` — the pod interface must wear this so the
    /// overlay's ARP suppression (which answers with this MAC) routes to it.
    pub mac: String,
}

/// Build a current-thread runtime and run `fut` to completion. The CNI is a
/// one-shot process, so a runtime per invocation is fine.
fn block_on<F: Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("building tokio runtime")
        .block_on(fut)
}

/// Build an (optionally TLS-secured) channel to a controller endpoint.
async fn connect(endpoint: &str, tls: &Option<TlsOptions>) -> Result<Channel> {
    let mut ep: Endpoint = Channel::from_shared(endpoint.to_string())
        .context("invalid controller endpoint")?
        .connect_timeout(CONNECT_TIMEOUT);

    if let Some(tls) = tls {
        let ca = std::fs::read(&tls.ca).with_context(|| format!("reading {}", tls.ca.display()))?;
        let mut cfg = ClientTlsConfig::new().ca_certificate(Certificate::from_pem(ca));
        if let (Some(cert), Some(key)) = (&tls.client_cert, &tls.client_key) {
            let identity = Identity::from_pem(
                std::fs::read(cert).with_context(|| format!("reading {}", cert.display()))?,
                std::fs::read(key).with_context(|| format!("reading {}", key.display()))?,
            );
            cfg = cfg.identity(identity);
        }
        if let Some(domain) = &tls.domain {
            cfg = cfg.domain_name(domain.clone());
        }
        ep = ep.tls_config(cfg).context("client TLS config")?;
    }

    ep.connect()
        .await
        .with_context(|| format!("connecting to controller {endpoint}"))
}

/// Try each endpoint in order until one accepts, within `limits`. On failure
/// every endpoint's error is reported, together with the combined [`Outcome`].
/// `f` runs one attempt against a connected client.
async fn on_first_leader<T, F, Fut>(
    endpoints: &[String],
    tls: &Option<TlsOptions>,
    limits: Limits,
    f: F,
) -> Result<T, RpcFailure>
where
    F: Fn(VelstraOrchestratorClient<Channel>) -> Fut,
    Fut: Future<Output = Result<T, Status>>,
{
    let mut outcome = Outcome::NotApplied;
    let mut errors = Vec::new();
    for endpoint in endpoints {
        let Some(budget) = limits.remaining(CONNECT_TIMEOUT.min(limits.rpc)) else {
            errors.push(format!("deadline reached before trying {endpoint}"));
            break;
        };
        let channel = match tokio::time::timeout(budget, connect(endpoint, tls)).await {
            Ok(Ok(channel)) => channel,
            Ok(Err(e)) => {
                errors.push(format!("{e:#}"));
                continue;
            }
            Err(_) => {
                errors.push(format!("{endpoint}: no connection within {budget:?}"));
                continue;
            }
        };
        let Some(budget) = limits.remaining(limits.rpc) else {
            errors.push(format!("deadline reached before calling {endpoint}"));
            break;
        };
        match tokio::time::timeout(budget, f(VelstraOrchestratorClient::new(channel))).await {
            Ok(Ok(value)) => return Ok(value),
            Ok(Err(status)) => {
                outcome = outcome.max(classify(&status));
                errors.push(format!(
                    "{endpoint}: {:?}: {}",
                    status.code(),
                    status.message()
                ));
            }
            Err(_) => {
                outcome = Outcome::Unknown;
                errors.push(format!("{endpoint}: no answer within {budget:?}"));
            }
        }
    }
    let error = if errors.is_empty() {
        anyhow!("no controller endpoints configured")
    } else {
        anyhow!(errors.join("; "))
    };
    Err(RpcFailure { outcome, error })
}

/// Create the port backing a pod on the first controller that accepts the write
/// (the leader), allocating an IP/MAC, before `deadline`.
///
/// The controller answers a `CreatePort` for a `(host, tap)` that already
/// carries a port on the same network with that port instead of allocating a
/// second one, and `tap` is derived from the attachment — so a retry after an
/// ambiguous failure cannot leak a duplicate.
pub fn create_port(
    endpoints: &[String],
    tls: &Option<TlsOptions>,
    vni: u32,
    host: &str,
    tap: &str,
    deadline: Instant,
) -> Result<AllocatedPort, RpcFailure> {
    create_port_within(endpoints, tls, vni, host, tap, Limits::until(deadline))
}

fn create_port_within(
    endpoints: &[String],
    tls: &Option<TlsOptions>,
    vni: u32,
    host: &str,
    tap: &str,
    limits: Limits,
) -> Result<AllocatedPort, RpcFailure> {
    block_on(on_first_leader(endpoints, tls, limits, |mut client| {
        let req = CreatePortRequest {
            router: false,
            network: vni,
            host: host.to_string(),
            tap: tap.to_string(),
            // Empty: the controller allocates the address.
            ip: String::new(),
            // CNI-created pod ports default their firewall policy to the VNI (M4);
            // a distinct security-group policy is a K8s NetworkPolicy follow-up.
            policy: None,
            // A pod's veth gets whatever address this orchestrator derives: the
            // CNI has no opinion, and nothing above it has already chosen one.
            mac: None,
            security_group: None,
        };
        async move {
            let info: PortInfo = client.create_port(req).await?.into_inner();
            Ok(AllocatedPort {
                id: info.id,
                ip: info.ip,
                mac: info.mac,
            })
        }
    }))
}

/// Remove the port backing a pod by id, before `deadline`. Idempotent on the
/// controller side.
pub fn remove_port(
    endpoints: &[String],
    tls: &Option<TlsOptions>,
    id: &str,
    deadline: Instant,
) -> Result<(), RpcFailure> {
    block_on(on_first_leader(
        endpoints,
        tls,
        Limits::until(deadline),
        |mut client| {
            let req = RemovePortRequest { id: id.to_string() };
            async move {
                client.remove_port(req).await?;
                Ok(())
            }
        },
    ))
}

/// Make sure no port exists for `(vni, host, tap)` after a `CreatePort` whose
/// outcome is unknown, before `deadline`.
///
/// The port id is not known, and a read from a follower may predate the
/// commit, so the port is found through the leader: `CreatePort` again — it
/// answers with the existing port, or allocates one if the first never
/// committed — then removed by id. A leader refusing that `CreatePort` proves
/// no port of ours exists (it returns an existing match before any check that
/// could refuse), so there is nothing to remove.
pub fn reclaim_port(
    endpoints: &[String],
    tls: &Option<TlsOptions>,
    vni: u32,
    host: &str,
    tap: &str,
    deadline: Instant,
) -> Result<(), RpcFailure> {
    match create_port(endpoints, tls, vni, host, tap, deadline) {
        Ok(port) => remove_port(endpoints, tls, &port.id, deadline),
        Err(failure) if failure.outcome == Outcome::Rejected => Ok(()),
        Err(failure) => Err(failure),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::TcpListener,
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use velstra_proto::ListPortsRequest;

    use super::*;

    /// A controller that accepts connections and never says anything.
    fn silent_controller() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming() {
                held.push(stream);
            }
        });
        format!("http://{addr}")
    }

    /// An address nothing listens on: the connection is refused.
    fn refusing_controller() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        format!("http://{addr}")
    }

    fn limits(rpc_ms: u64, overall_ms: u64) -> Limits {
        Limits {
            rpc: Duration::from_millis(rpc_ms),
            deadline: Instant::now() + Duration::from_millis(overall_ms),
        }
    }

    /// If this fails, a controller that accepts the connection and then stops
    /// answering hangs CNI ADD/DEL forever — or a timed-out write is reported
    /// as one that certainly did not happen, and a committed port leaks.
    #[test]
    fn a_silent_controller_times_out_with_an_unknown_outcome() {
        let started = Instant::now();
        let failure = create_port_within(
            &[silent_controller()],
            &None,
            5000,
            "node-a",
            "vel0123456789ab",
            limits(300, 5_000),
        )
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
        assert_eq!(failure.outcome, Outcome::Unknown);
        assert!(
            failure.to_string().contains("no answer within"),
            "{failure}"
        );
    }

    #[test]
    fn a_refused_connection_is_not_applied() {
        let failure = create_port_within(
            &[refusing_controller()],
            &None,
            5000,
            "node-a",
            "vel0123456789ab",
            limits(1_000, 5_000),
        )
        .unwrap_err();
        assert_eq!(failure.outcome, Outcome::NotApplied);
    }

    /// If this fails, one wedged controller stops ADD/DEL from reaching the
    /// leader behind it.
    #[test]
    fn a_hung_endpoint_falls_back_to_the_next() {
        type Attempt = Pin<Box<dyn Future<Output = Result<u32, Status>>>>;
        let calls = AtomicUsize::new(0);
        let started = Instant::now();
        let value = block_on(on_first_leader(
            &[silent_controller(), silent_controller()],
            &None,
            limits(300, 5_000),
            |_client| -> Attempt {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Box::pin(std::future::pending())
                } else {
                    Box::pin(async { Ok(7) })
                }
            },
        ))
        .unwrap();
        assert_eq!(value, 7);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// If this fails, a list of silent endpoints multiplies the per-RPC
    /// timeout instead of being bounded by the operation deadline.
    #[test]
    fn the_overall_deadline_bounds_every_endpoint_together() {
        let endpoints: Vec<String> = (0..6).map(|_| silent_controller()).collect();
        let started = Instant::now();
        let failure = block_on(on_first_leader(
            &endpoints,
            &None,
            limits(400, 900),
            |mut client| async move {
                client.list_ports(ListPortsRequest {}).await?;
                Ok(())
            },
        ))
        .unwrap_err();
        let took = started.elapsed();
        assert!(took < Duration::from_millis(1_500), "took {took:?}");
        assert_eq!(failure.outcome, Outcome::Unknown);
        assert!(
            failure.to_string().contains("deadline reached"),
            "{failure}"
        );
    }

    #[test]
    fn statuses_are_classified_by_whether_the_write_may_have_happened() {
        assert_eq!(
            classify(&Status::invalid_argument("unknown network")),
            Outcome::Rejected
        );
        for definite in [
            Status::failed_precondition("not the leader"),
            Status::permission_denied("no"),
            Status::unauthenticated("no"),
        ] {
            assert_eq!(classify(&definite), Outcome::NotApplied, "{definite:?}");
        }
        for ambiguous in [
            Status::unavailable("reset"),
            Status::internal("raft: leader lost"),
            Status::deadline_exceeded("slow"),
            Status::cancelled("gone"),
            Status::unknown("?"),
        ] {
            assert_eq!(classify(&ambiguous), Outcome::Unknown, "{ambiguous:?}");
        }
        // Combining attempts keeps the least certain outcome.
        assert_eq!(Outcome::NotApplied.max(Outcome::Unknown), Outcome::Unknown);
        assert_eq!(
            Outcome::Rejected.max(Outcome::NotApplied),
            Outcome::Rejected
        );
    }
}
