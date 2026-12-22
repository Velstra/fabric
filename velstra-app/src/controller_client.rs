//! gRPC client: fetch this node's config from the controller, watch for live
//! updates, and report statistics back — optionally over (m)TLS.

use std::{future::Future, path::PathBuf, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use tokio::time::timeout;
use tonic::{
    Streaming,
    transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity},
};
use velstra_proto::{
    Counter as ProtoCounter, HostSpec, NodeConfig, NodeRequest, StatsReport,
    velstra_control_client::VelstraControlClient,
    velstra_orchestrator_client::VelstraOrchestratorClient,
};

use crate::firewall::Stats;

/// Longest wait for a connection, TLS and HTTP/2 set-up included.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Longest wait for the answer to a call; for `WatchConfig`, for its start and
/// again for the first config.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// A connection on which nothing arrived for `KEEP_ALIVE_INTERVAL` is probed
/// with an HTTP/2 ping and closed if the answer takes `KEEP_ALIVE_TIMEOUT`.
/// The agent only reads from its config stream, so without the ping TCP never
/// notices that a controller lost power or its network.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(5);

/// TLS settings for the controller connection.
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

/// Build a (optionally TLS-secured) channel to the controller.
async fn connect(endpoint: &str, tls: &Option<TlsOptions>) -> Result<Channel> {
    let mut ep: Endpoint = Channel::from_shared(endpoint.to_string())
        .context("invalid controller endpoint")?
        .http2_keep_alive_interval(KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(KEEP_ALIVE_TIMEOUT)
        .keep_alive_while_idle(true);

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

    // `Endpoint::connect_timeout` would leave the TLS handshake unbounded.
    timeout(CONNECT_TIMEOUT, ep.connect())
        .await
        .with_context(|| format!("connecting to controller {endpoint} timed out"))?
        .with_context(|| format!("connecting to controller {endpoint}"))
}

/// Run one call with the deadline every call has.
async fn call<T>(
    endpoint: &str,
    name: &str,
    rpc: impl Future<Output = Result<tonic::Response<T>, tonic::Status>>,
) -> Result<T> {
    let response = timeout(CALL_TIMEOUT, rpc)
        .await
        .with_context(|| format!("{endpoint}: {name} RPC timed out"))?
        .with_context(|| format!("{endpoint}: {name} RPC"))?;
    Ok(response.into_inner())
}

/// Open a `WatchConfig` stream for `node_id` against the **first reachable**
/// controller in `endpoints`, returning the stream and the index of the one
/// that answered. The search starts at index `first` and wraps around. Config
/// reads are served by any cluster member (leader or follower), so the agent
/// simply uses whichever controller is up — this is its HA failover.
pub async fn watch_any(
    endpoints: &[String],
    first: usize,
    node_id: &str,
    tls: &Option<TlsOptions>,
) -> Result<(Streaming<NodeConfig>, usize)> {
    let mut refusals = Vec::new();
    for index in (0..endpoints.len()).map(|offset| (first + offset) % endpoints.len()) {
        let endpoint = &endpoints[index];
        let opened = async {
            let mut client = VelstraControlClient::new(connect(endpoint, tls).await?);
            let request = NodeRequest {
                node_id: node_id.to_string(),
            };
            call(endpoint, "WatchConfig", client.watch_config(request)).await
        };
        match opened.await {
            Ok(stream) => return Ok((stream, index)),
            Err(e) => refusals.push(format!("{e:#}")),
        }
    }
    if refusals.is_empty() {
        bail!("no controller endpoints configured");
    }
    Err(anyhow!(refusals.join("; ")))
}

/// Register (or replace) this node's Host (VTEP) with the controller, trying
/// each orchestrator endpoint until the leader accepts (followers redirect, so
/// we move on). `AddHost` is replace-idempotent, so re-registration is safe.
pub async fn register_host(
    endpoints: &[String],
    tls: &Option<TlsOptions>,
    spec: &HostSpec,
) -> Result<()> {
    let mut last_err = None;
    for endpoint in endpoints {
        let registered = async {
            let mut client = VelstraOrchestratorClient::new(connect(endpoint, tls).await?);
            call(endpoint, "AddHost", client.add_host(spec.clone())).await
        };
        match registered.await {
            Ok(_) => return Ok(()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("no orchestrator endpoints configured")))
}

/// Pushes periodic statistics to one of the controllers. After a failure the
/// next report goes to the next controller.
pub struct Reporter {
    endpoints: Vec<String>,
    node_id: String,
    tls: Option<TlsOptions>,
    /// Index of the controller to report to.
    next: usize,
    client: Option<VelstraControlClient<Channel>>,
}

impl Reporter {
    /// A reporter for a non-empty list of controllers. Connects on first use.
    pub fn new(endpoints: Vec<String>, node_id: String, tls: Option<TlsOptions>) -> Self {
        Self {
            endpoints,
            node_id,
            tls,
            next: 0,
            client: None,
        }
    }

    /// Send the current per-counter statistics to the controller.
    pub async fn report(&mut self, stats: &Stats) -> Result<()> {
        let counters = stats
            .rows
            .iter()
            .map(|(counter, value)| ProtoCounter {
                name: counter.label().to_string(),
                value: *value,
            })
            .collect();
        let report = StatsReport {
            node_id: self.node_id.clone(),
            counters,
        };
        let sent = self.send(report).await;
        if sent.is_err() {
            self.client = None;
            self.next = (self.next + 1) % self.endpoints.len();
        }
        sent
    }

    /// Optional telemetry must not hold the main service loop for long,
    /// including when SIGTERM is waiting to be handled: one controller per
    /// report, and a deadline on both steps.
    async fn send(&mut self, report: StatsReport) -> Result<()> {
        let endpoint = &self.endpoints[self.next];
        let client = match &mut self.client {
            Some(client) => client,
            None => {
                let channel = connect(endpoint, &self.tls).await?;
                self.client.insert(VelstraControlClient::new(channel))
            }
        };
        call(endpoint, "ReportStats", client.report_stats(report)).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unresponsive_controller_cannot_hold_statistics_reporting_forever() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        // A real connected socket which never answers the HTTP/2 preface.
        // This also covers a request waiting for the transport to become ready.
        let (accepted, mut connection_seen) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (connection, _) = listener.accept().await.unwrap();
            accepted.send(()).unwrap();
            tokio::time::sleep(Duration::from_secs(15)).await;
            drop(connection);
        });
        let mut reporter = Reporter::new(
            vec![format!("http://{address}")],
            "deadline-test".into(),
            None,
        );
        let result = tokio::time::timeout(
            Duration::from_secs(8),
            reporter.report(&Stats { rows: Vec::new() }),
        )
        .await
        .expect("the RPC exceeded its application deadline");
        assert!(format!("{:#}", result.unwrap_err()).contains("ReportStats RPC timed out"));
        connection_seen
            .try_recv()
            .expect("the RPC never connected to the peer");
        assert!(!server.is_finished(), "the peer closed instead of stalling");
        server.abort();
    }

    #[tokio::test]
    async fn statistics_move_to_the_next_controller() {
        let (first, second) = (
            fake::Controller::start(1).await,
            fake::Controller::start(1).await,
        );
        let endpoints = vec![first.url.clone(), second.url.clone()];
        let mut reporter = Reporter::new(endpoints, "node".into(), None);
        let stats = Stats { rows: Vec::new() };
        reporter.report(&stats).await.unwrap();
        assert_eq!((first.reports(), second.reports()), (1, 0));

        first.silence();
        reporter.report(&stats).await.unwrap_err();
        reporter.report(&stats).await.unwrap();
        reporter.report(&stats).await.unwrap();
        assert_eq!((first.reports(), second.reports()), (1, 2));
    }

    #[tokio::test]
    async fn host_registration_passes_over_a_silent_controller() {
        let silent = fake::Controller::start(1).await;
        silent.silence();
        let endpoints = [silent.url.clone(), "http://127.0.0.1:1".into()];
        let result = timeout(
            Duration::from_secs(8),
            register_host(&endpoints, &None, &HostSpec::default()),
        )
        .await
        .expect("the silent controller was waited for");
        // The error is the one of the last endpoint, so that one was tried.
        assert!(format!("{:#}", result.unwrap_err()).contains("127.0.0.1:1"));
    }
}

/// A controller for tests that can go silent like one without power.
#[cfg(test)]
pub mod fake;
