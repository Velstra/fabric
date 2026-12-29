//! The Raft network transport: a tiny gRPC service that carries openraft's RPCs
//! as serde-serialized bytes between controllers. The [`NetworkFactory`] is the
//! client side (openraft calls it to reach peers); [`RaftServer`] is the server
//! side (it hands incoming RPCs to the local [`Raft`]).

use std::{collections::HashSet, sync::Arc, time::Duration};

use anyhow::{Result, anyhow};
use openraft::{
    BasicNode, Raft,
    error::{InstallSnapshotError, RPCError, RaftError, Unreachable},
    network::{RPCOption, RaftNetwork, RaftNetworkFactory},
    raft::{
        AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest,
        InstallSnapshotResponse, VoteRequest, VoteResponse,
    },
};
use tonic::{
    Request, Response, Status,
    transport::{Channel, ClientTlsConfig},
};

use crate::{
    Member,
    confirm::Confirmed,
    settings::Report,
    store::{NodeId, TypeConfig},
};

pub mod pb {
    #![allow(clippy::all)]
    tonic::include_proto!("velstra.raft.v1");
}

use pb::{RaftMsg, raft_service_client::RaftServiceClient, raft_service_server::RaftService};

/// Server side: turns incoming gRPC bytes back into openraft RPCs and applies
/// them to the local Raft instance.
pub struct RaftServer {
    raft: Raft<TypeConfig>,
    member: Arc<Member>,
    /// The Common Names permitted to drive this node's Raft state (the other
    /// controllers). `None` disables the check — any peer the transport TLS already
    /// authenticated is accepted, matching the plaintext / single-CA deployments.
    /// `Some(set)` requires the caller's client-certificate CN to be listed, so a
    /// compromised agent that merely shares the cluster CA cannot inject
    /// AppendEntries/Vote and hijack consensus.
    allowed_cns: Option<Arc<HashSet<String>>>,
}

impl RaftServer {
    pub(crate) fn new(
        raft: Raft<TypeConfig>,
        member: Arc<Member>,
        allowed_cns: Option<Arc<HashSet<String>>>,
    ) -> Self {
        Self {
            raft,
            member,
            allowed_cns,
        }
    }

    /// Reject an RPC whose client-certificate CN is not on the allowlist. A `None`
    /// allowlist accepts everyone (the check is off); a `Some` allowlist requires a
    /// peer certificate whose CN is listed.
    fn authorize<T>(&self, req: &Request<T>) -> Result<(), Status> {
        let Some(allowed) = &self.allowed_cns else {
            return Ok(());
        };
        let cn = peer_cn(req);
        if cn_permitted(allowed, cn.as_deref()) {
            Ok(())
        } else {
            Err(Status::permission_denied(match cn {
                Some(cn) => format!("raft peer CN {cn:?} is not an authorized controller"),
                None => "raft peer presented no client certificate".to_string(),
            }))
        }
    }
}

/// Whether a client CN is permitted by the allowlist: it must be present *and*
/// listed. An absent CN (no client certificate) is never permitted once an
/// allowlist is in force.
fn cn_permitted(allowed: &HashSet<String>, cn: Option<&str>) -> bool {
    cn.is_some_and(|cn| allowed.contains(cn))
}

/// The subject Common Name of the request's client (leaf) certificate, if the
/// transport carried one.
fn peer_cn<T>(req: &Request<T>) -> Option<String> {
    let certs = req.peer_certs()?;
    let leaf = certs.first()?;
    let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref()).ok()?;
    cert.subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string)
}

fn decode<T: serde::de::DeserializeOwned>(msg: &RaftMsg) -> Result<T, Status> {
    serde_json::from_slice(&msg.data).map_err(|e| Status::invalid_argument(e.to_string()))
}

fn encode<T: serde::Serialize>(value: &T) -> Result<Response<RaftMsg>, Status> {
    let data = serde_json::to_vec(value).map_err(|e| Status::internal(e.to_string()))?;
    Ok(Response::new(RaftMsg { data }))
}

#[tonic::async_trait]
impl RaftService for RaftServer {
    async fn append(&self, req: Request<RaftMsg>) -> Result<Response<RaftMsg>, Status> {
        self.authorize(&req)?;
        let rpc: AppendEntriesRequest<TypeConfig> = decode(&req.into_inner())?;
        let resp = self
            .raft
            .append_entries(rpc)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        encode(&resp)
    }

    async fn vote(&self, req: Request<RaftMsg>) -> Result<Response<RaftMsg>, Status> {
        self.authorize(&req)?;
        let rpc: VoteRequest<NodeId> = decode(&req.into_inner())?;
        let resp = self
            .raft
            .vote(rpc)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        encode(&resp)
    }

    async fn snapshot(&self, req: Request<RaftMsg>) -> Result<Response<RaftMsg>, Status> {
        self.authorize(&req)?;
        let rpc: InstallSnapshotRequest<TypeConfig> = decode(&req.into_inner())?;
        let resp = self
            .raft
            .install_snapshot(rpc)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        encode(&resp)
    }

    async fn confirm(&self, req: Request<RaftMsg>) -> Result<Response<RaftMsg>, Status> {
        self.authorize(&req)?;
        let report: Report = decode(&req.into_inner())?;
        let confirmed = (self.member.confirmed_now(&self.raft).await)
            .map_err(|e| Status::unavailable(e.to_string()))?;
        self.member.reports.add(report);
        encode(&confirmed)
    }
}

/// The gRPC server type the controller mounts on its raft port.
pub type RaftServiceServer = pb::raft_service_server::RaftServiceServer<RaftServer>;

/// Build the tonic service for a Raft instance, restricting incoming RPCs to the
/// controller CNs in `allowed_cns` (or accepting any TLS-authenticated peer when
/// `None`).
pub(crate) fn service(
    raft: Raft<TypeConfig>,
    member: Arc<Member>,
    allowed_cns: Option<Arc<HashSet<String>>>,
) -> RaftServiceServer {
    RaftServiceServer::new(RaftServer::new(raft, member, allowed_cns))
}

// --- Client side ------------------------------------------------------------

/// Longest wait for a TCP connection to a peer.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// openraft gives up on a call to a silent peer, but the cached connection
/// stays, and TCP retries on it ever more rarely. The probe closes it, so a
/// peer whose network comes back is reached over a new connection at once.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(2);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(3);

/// Creates a [`Network`] client per peer on demand. Carries the optional client
/// TLS config so peer connections use the **same** TLS/mTLS as the agent/admin
/// channels instead of plaintext (C5).
#[derive(Clone, Default)]
pub struct NetworkFactory {
    tls: Option<ClientTlsConfig>,
}

impl NetworkFactory {
    /// A factory that dials peers with `tls` (mTLS when the config carries a
    /// client identity); `None` keeps the legacy plaintext transport (dev /
    /// single-node / trusted network).
    pub fn new(tls: Option<ClientTlsConfig>) -> Self {
        Self { tls }
    }
}

impl RaftNetworkFactory<TypeConfig> for NetworkFactory {
    type Network = Network;

    async fn new_client(&mut self, target: NodeId, node: &BasicNode) -> Self::Network {
        Network::new(target, node, self.tls.clone())
    }
}

/// A connection to one peer. Lazily dials and caches the channel.
pub struct Network {
    target: NodeId,
    addr: String,
    tls: Option<ClientTlsConfig>,
    channel: Option<Channel>,
}

impl Network {
    async fn client<E>(
        &mut self,
    ) -> Result<RaftServiceClient<Channel>, RPCError<NodeId, BasicNode, E>>
    where
        E: std::error::Error,
    {
        if self.channel.is_none() {
            // Match the scheme to the transport: https when TLS is configured so
            // AppendEntries/Vote/InstallSnapshot can't be injected in the clear.
            let scheme = if self.tls.is_some() { "https" } else { "http" };
            let endpoint = format!("{scheme}://{}", self.addr);
            let mut ep = Channel::from_shared(endpoint)
                .map_err(unreachable)?
                .connect_timeout(CONNECT_TIMEOUT)
                .http2_keep_alive_interval(KEEP_ALIVE_INTERVAL)
                .keep_alive_timeout(KEEP_ALIVE_TIMEOUT)
                .keep_alive_while_idle(true);
            if let Some(tls) = &self.tls {
                ep = ep.tls_config(tls.clone()).map_err(unreachable)?;
            }
            let channel = ep.connect().await.map_err(unreachable)?;
            self.channel = Some(channel);
        }
        Ok(RaftServiceClient::new(self.channel.clone().unwrap()))
    }
}

impl Network {
    pub(crate) fn new(target: NodeId, node: &BasicNode, tls: Option<ClientTlsConfig>) -> Self {
        Self {
            target,
            addr: node.addr.clone(),
            tls,
            channel: None,
        }
    }

    /// Whether this is a connection to `target` at the address in `node`.
    pub(crate) fn leads_to(&self, target: NodeId, node: &BasicNode) -> bool {
        self.target == target && self.addr == node.addr
    }

    /// Ask the peer, which must be the leader, for its confirmation.
    pub(crate) async fn confirm(&mut self, report: &Report) -> Result<Confirmed> {
        let data = serde_json::to_vec(report)?;
        let mut client = self
            .client::<RaftError<NodeId>>()
            .await
            .map_err(|e| anyhow!("{e}"))?;
        let reply = client.confirm(RaftMsg { data }).await;
        if reply.is_err() {
            self.channel = None;
        }
        Ok(serde_json::from_slice(&reply?.into_inner().data)?)
    }
}

fn unreachable<E, RE>(e: E) -> RPCError<NodeId, BasicNode, RE>
where
    E: std::error::Error + 'static,
    RE: std::error::Error,
{
    // Drop the cached channel implicitly by reporting unreachable; openraft retries.
    RPCError::Unreachable(Unreachable::new(&e))
}

impl RaftNetwork<TypeConfig> for Network {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        let data = serde_json::to_vec(&rpc).map_err(unreachable)?;
        let mut client = self.client().await?;
        let reply = client
            .append(RaftMsg { data })
            .await
            .map_err(|e| {
                self.channel = None;
                unreachable(e)
            })?
            .into_inner();
        serde_json::from_slice(&reply.data).map_err(unreachable)
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        _option: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        let data = serde_json::to_vec(&rpc).map_err(unreachable)?;
        let mut client = self.client().await?;
        let reply = client
            .vote(RaftMsg { data })
            .await
            .map_err(|e| {
                self.channel = None;
                unreachable(e)
            })?
            .into_inner();
        serde_json::from_slice(&reply.data).map_err(unreachable)
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, BasicNode, RaftError<NodeId, InstallSnapshotError>>,
    > {
        let data = serde_json::to_vec(&rpc).map_err(unreachable)?;
        let mut client = self.client().await?;
        let reply = client
            .snapshot(RaftMsg { data })
            .await
            .map_err(|e| {
                self.channel = None;
                unreachable(e)
            })?
            .into_inner();
        serde_json::from_slice(&reply.data).map_err(unreachable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cn_allowlist_admits_only_listed_controllers() {
        let allowed: HashSet<String> = ["ctrl-a".to_string(), "ctrl-b".to_string()]
            .into_iter()
            .collect();
        // A listed controller passes.
        assert!(cn_permitted(&allowed, Some("ctrl-a")));
        assert!(cn_permitted(&allowed, Some("ctrl-b")));
        // A compromised agent that merely shares the CA (its own CN) is rejected.
        assert!(!cn_permitted(&allowed, Some("agent-node-7")));
        // No client certificate is never admitted once an allowlist is in force.
        assert!(!cn_permitted(&allowed, None));
        // An empty allowlist admits nothing (callers use `None` to disable instead).
        assert!(!cn_permitted(&HashSet::new(), Some("ctrl-a")));
    }
}
