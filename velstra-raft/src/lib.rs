//! # velstra-raft
//!
//! Embedded Raft consensus for the Velstra controllers (Track D). The replicated
//! state machine **is** the orchestrator [`Topology`] (see [`store`]): a committed
//! fabric mutation is applied, in log order, on every controller, so they all hold
//! one consistent fabric — no split brain, no external datastore, no message
//! queue. The leader accepts writes ([`RaftNode::propose`]); followers replicate
//! and apply.
//!
//! Peers talk over a tiny gRPC transport ([`network`]) that carries openraft's
//! RPCs as serialized bytes, so a controller mounts [`RaftNode::service`] on its
//! raft port and the cluster forms over normal gRPC.
//!
//! [`Topology`]: velstra_orchestrator::Topology

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    hash::{BuildHasher, RandomState},
    path::PathBuf,
    sync::{Arc, PoisonError},
    time::Duration,
};

use anyhow::{Result, anyhow, bail};
use openraft::{BasicNode, Config, Raft, ServerState, SnapshotPolicy};
use tokio::sync::{Mutex, watch};
use tonic::transport::ClientTlsConfig;
use velstra_orchestrator::Topology;

mod confirm;
mod durable;
pub mod network;
mod settings;
pub mod store;

pub use confirm::Confirmed;
pub use durable::replace as replace_file;
pub use network::RaftServiceServer;
use network::{Network, NetworkFactory};
use settings::{Report, Reports, restatement};
pub use store::{
    Applied, ClusterRequest, FloatingIpRecord, HostSpec, IpVrfSpec, LbMemberSpec, LoadBalancerSpec,
    Mark, NetworkSpec, NodeId, PortRecord, SecurityGroupSpec, Settings, SubnetSpec, TopoRequest,
    TopoResponse, TypeConfig, apply, read_applied,
};
use store::{LogStore, StateMachineStore};

/// A running Raft node wrapping an orchestrator topology state machine.
pub struct RaftNode {
    /// The underlying openraft instance.
    pub raft: Raft<TypeConfig>,
    sm: StateMachineStore,
    /// This node's id.
    pub id: NodeId,
    /// The controller CNs allowed to drive this node's Raft state, if the peer
    /// transport is CN-restricted (`None` accepts any TLS-authenticated peer).
    allowed_cns: Option<Arc<HashSet<String>>>,
    client_tls: Option<ClientTlsConfig>,
    leader: Mutex<Leader>,
    member: Arc<Member>,
    /// Held while this node, as the leader, changes the settings.
    settling: Mutex<()>,
}

/// How [`RaftNode::confirm`] asks the leader, and what it said last.
#[derive(Default)]
struct Leader {
    connection: Option<Network>,
    answer: Confirmed,
}

/// What the peer service needs to know beside the log.
pub(crate) struct Member {
    sm: StateMachineStore,
    reports: Reports,
    /// See [`RaftNode::confirm`].
    files: std::sync::Mutex<BTreeMap<String, u64>>,
}

impl Member {
    fn files(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, u64>> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn confirmed_now(&self, raft: &Raft<TypeConfig>) -> Result<Confirmed> {
        let confirmed = confirm::confirmed_now(raft).await?;
        let (settings, _) = self.sm.settings().await;
        Ok(Confirmed {
            cluster: settings.cluster,
            changed: settings.changed,
            files: confirm::hash_of(&self.files()),
            ..confirmed
        })
    }
}

fn raft_config() -> Result<Arc<Config>> {
    let config = Config {
        cluster_name: "velstra".to_string(),
        heartbeat_interval: 250,
        election_timeout_min: 500,
        election_timeout_max: 1000,
        // Committed writes are durable via the write-ahead log (LogStore persists
        // every append/vote/commit under `--raft-dir`), so a full-cluster restart
        // no longer loses the topology. Snapshots still bound the log's growth and
        // speed up recovery; keep them eager (openraft's default is every 5000
        // logs) and also snapshot on graceful shutdown (see RaftNode::shutdown).
        snapshot_policy: SnapshotPolicy::LogsSinceLast(100),
        ..Default::default()
    }
    .validate()?;
    Ok(Arc::new(config))
}

impl RaftNode {
    /// Start a Raft instance with the gRPC peer network, keeping all state in
    /// memory (no snapshot durability). Not yet a member of any cluster — call
    /// [`RaftNode::bootstrap`] on exactly one node to form it.
    pub async fn start(id: NodeId) -> Result<Self> {
        Self::start_with_dir(id, None).await
    }

    /// Like [`RaftNode::start`], but persisting snapshots under `dir` (created if
    /// missing) and resuming from one already there. This gives the cluster
    /// durability across a full restart: every controller reloads the last
    /// snapshot — the committed fabric — instead of coming up empty.
    pub async fn start_with_dir(id: NodeId, dir: Option<PathBuf>) -> Result<Self> {
        Self::start_with_opts(id, dir, None, None).await
    }

    /// Like [`RaftNode::start_with_dir`], but dialing peers with `client_tls`
    /// (the same TLS/mTLS material as the agent/admin channels) so the Raft peer
    /// transport is encrypted+authenticated rather than plaintext (C5). `None`
    /// keeps the plaintext transport for dev / single-node / trusted networks.
    ///
    /// `allowed_cns` restricts which client-certificate CNs may drive this node's
    /// Raft state — the other controllers. `None` accepts any TLS-authenticated
    /// peer (backwards-compatible); `Some` blocks a compromised agent that merely
    /// shares the cluster CA from injecting AppendEntries/Vote.
    pub async fn start_with_opts(
        id: NodeId,
        dir: Option<PathBuf>,
        client_tls: Option<ClientTlsConfig>,
        allowed_cns: Option<Arc<HashSet<String>>>,
    ) -> Result<Self> {
        let loaded = match &dir {
            Some(d) => {
                std::fs::create_dir_all(d)
                    .map_err(|e| anyhow!("creating raft dir {}: {e}", d.display()))?;
                store::load_snapshot(d)?
            }
            None => None,
        };
        // Seed the (volatile) log's purge point so its reported last_log_id lines
        // up with the state machine's restored last_applied.
        let last_purged = loaded.as_ref().and_then(|s| s.meta.last_log_id);
        let log = LogStore::new(dir.clone(), last_purged)?;
        let sm = StateMachineStore::new(dir, loaded)?;
        let raft = Raft::new(
            id,
            raft_config()?,
            NetworkFactory::new(client_tls.clone()),
            log,
            sm.clone(),
        )
        .await?;
        let member = Arc::new(Member {
            sm: sm.clone(),
            reports: Reports::default(),
            files: std::sync::Mutex::default(),
        });
        Ok(Self {
            raft,
            sm,
            id,
            allowed_cns,
            client_tls,
            leader: Mutex::default(),
            member,
            settling: Mutex::default(),
        })
    }

    /// The gRPC service to mount on this node's raft listen address so peers can
    /// reach it. It enforces this node's CN allowlist (if any) on every RPC.
    pub fn service(&self) -> RaftServiceServer {
        network::service(
            self.raft.clone(),
            self.member.clone(),
            self.allowed_cns.clone(),
        )
    }

    /// Initialise the cluster with `members` (`id -> raft address`). Run this on
    /// exactly one node, once; all listed members must already be serving their
    /// raft service. A single-element map forms a one-node cluster.
    pub async fn bootstrap(&self, members: BTreeMap<NodeId, String>) -> Result<()> {
        let members: BTreeMap<NodeId, BasicNode> = members
            .into_iter()
            .map(|(id, addr)| (id, BasicNode::new(addr)))
            .collect();
        self.raft
            .initialize(members)
            .await
            .map_err(|e| anyhow!("initialize: {e}"))?;
        Ok(())
    }

    /// Block until this node is the leader (or `timeout` elapses).
    pub async fn wait_leader(&self, timeout: Duration) -> Result<()> {
        self.raft
            .wait(Some(timeout))
            .state(ServerState::Leader, "become leader")
            .await
            .map_err(|e| anyhow!("waiting for leadership: {e}"))?;
        Ok(())
    }

    /// The id of the node this one currently believes is leader, if any.
    pub fn current_leader(&self) -> Option<NodeId> {
        self.raft.metrics().borrow().current_leader
    }

    /// Whether this node is the current leader.
    pub fn is_leader(&self) -> bool {
        self.current_leader() == Some(self.id)
    }

    /// Propose a fabric mutation through Raft. On the leader it replicates and
    /// applies the request and returns its response; on a follower it errors with
    /// a redirect to the leader (see [`RaftNode::current_leader`]).
    pub async fn propose(&self, req: TopoRequest) -> Result<TopoResponse> {
        let resp = self
            .raft
            .client_write(req)
            .await
            .map_err(|e| anyhow!("client_write: {e}"))?;
        Ok(resp.data)
    }

    /// A clone of the current applied topology (for deriving per-host configs).
    pub async fn topology(&self) -> Topology {
        self.sm.topology().await
    }

    /// Everything that was applied, taken at one moment.
    pub async fn applied(&self) -> Applied {
        self.sm.applied().await
    }

    /// What was committed in the cluster, and how long ago a majority confirmed
    /// it. Fails without a leader. May wait as long as the network lets it.
    /// `files` has a hash of each node file in force here; the leader compares
    /// them, see [`RaftNode::differing_files`].
    pub async fn confirm(&self, files: BTreeMap<String, u64>) -> Result<Confirmed> {
        let metrics = self.raft.metrics().borrow().clone();
        let Some(leader) = metrics.current_leader else {
            bail!("no leader");
        };
        let (settings, applied) = self.sm.settings().await;
        let mut known = self.leader.lock().await;
        let mut report = Report {
            member: self.id,
            applied,
            cluster: settings.cluster,
            changed: settings.changed,
            settings: None,
            files: None,
        };
        // The rest is sent only if the last answer gives a reason.
        if known.answer.files != confirm::hash_of(&files) {
            report.files = Some(files.clone());
        }
        *self.member.files() = files;
        if leader == self.id {
            return self.member.confirmed_now(&self.raft).await;
        }
        let answer = known.answer;
        if (answer.changed, answer.cluster != 0) < (settings.changed, settings.cluster != 0) {
            report.settings = Some(settings);
        }
        let node = metrics
            .membership_config
            .membership()
            .get_node(&leader)
            .ok_or_else(|| anyhow!("the leader is not a member"))?;
        let connection = match known.connection.take() {
            Some(connection) if connection.leads_to(leader, node) => connection,
            _ => Network::new(leader, node, self.client_tls.clone()),
        };
        known.answer = (known.connection.insert(connection))
            .confirm(&report)
            .await?;
        Ok(known.answer)
    }

    /// Whether this member, or as the leader itself, lacks settings that others
    /// have, and would give agents a config without them. The next reports bring
    /// them.
    pub async fn lacks_settings(&self, confirmed: &Confirmed) -> bool {
        let (settings, applied) = self.sm.settings().await;
        settings::missed_a_change(&settings, applied, confirmed)
            || (self.is_leader() && settings::lacks_some(&settings, &self.member.reports.recent()))
    }

    /// As the leader, give every member the newest settings, and the cluster its
    /// random ID once all members can take it. Returns the members it waits for
    /// before it can give the ID.
    pub async fn settle(&self) -> Result<Vec<NodeId>> {
        if !self.is_leader() {
            return Ok(Vec::new());
        }
        let _turn = self.settling.lock().await;
        let (settings, applied) = self.sm.settings().await;
        let reports = self.member.reports.recent();
        let missing = self.members_without_report(&reports);
        let id = self.random_id();
        let complete = missing.is_empty();
        if let Some(best) = restatement(&settings, applied, &reports, complete, id) {
            self.propose(ClusterRequest::Restate(best).into()).await?;
        }
        Ok(if settings.cluster == 0 {
            missing
        } else {
            Vec::new()
        })
    }

    fn random_id(&self) -> u64 {
        // The keys of a `RandomState` come from the operating system.
        RandomState::new().hash_one(self.id).max(1)
    }

    /// As the leader, give the cluster a new random ID, so that agents of the
    /// cluster it was copied from do not take it for that one. If it has none
    /// yet, `without` names the members that are not coming back, or that will
    /// get the ID once they run this version.
    pub async fn set_new_id(&self, without: &[NodeId]) -> Result<TopoResponse> {
        let (settings, _) = self.sm.settings().await;
        let missing = self.members_without_report(&self.member.reports.recent());
        match settings.cluster {
            0 if missing != without => bail!(
                "the cluster has no ID yet, and gets one by itself once every controller has \
                 reported. Controller {missing:?} has not; to go on without, name exactly these"
            ),
            0 => {}
            _ if !without.is_empty() => bail!("the cluster has an ID already"),
            _ => {}
        }
        let id = self.random_id();
        self.change_settings(|after| ClusterRequest::SetId { id, after })
            .await
    }

    fn members_without_report(&self, reports: &[Report]) -> Vec<NodeId> {
        let metrics = self.raft.metrics().borrow().clone();
        (metrics.membership_config.membership().voter_ids())
            .filter(|id| *id != self.id && reports.iter().all(|report| report.member != *id))
            .collect()
    }

    /// As the leader, set the config of `node` on every member, or let go of it
    /// with `None`. The encoding of `config` is the caller's.
    pub async fn set_override(&self, node: String, config: Option<String>) -> Result<TopoResponse> {
        self.change_settings(|after| ClusterRequest::SetOverride {
            node,
            config,
            after,
        })
        .await
    }

    /// As the leader, declare this cluster's state valid although agents have
    /// applied a newer one. `epoch` is the wall clock in seconds.
    pub async fn adopt_restored_state(&self, epoch: u64) -> Result<TopoResponse> {
        self.change_settings(|after| ClusterRequest::AdoptRestoredState { epoch, after })
            .await
    }

    async fn change_settings(
        &self,
        request: impl FnOnce(u64) -> ClusterRequest,
    ) -> Result<TopoResponse> {
        let _turn = self.settling.lock().await;
        let (settings, _) = self.sm.settings().await;
        if settings::lacks_some(&settings, &self.member.reports.recent()) {
            bail!("this controller is still collecting the cluster's settings; try again");
        }
        self.propose(request(settings.changed).into()).await
    }

    /// As the leader, the nodes whose file is not the same on every controller
    /// that has reported, and the controllers that differ from this one.
    pub fn differing_files(&self) -> BTreeMap<String, Vec<NodeId>> {
        let own = self.member.files().clone();
        let mut differing = BTreeMap::<_, Vec<_>>::new();
        for report in self.member.reports.recent() {
            let Some(files) = &report.files else {
                continue;
            };
            let nodes: BTreeSet<_> = own.keys().chain(files.keys()).collect();
            for node in nodes {
                if own.get(node) != files.get(node) {
                    let members = differing.entry(node.clone()).or_default();
                    members.push(report.member);
                }
            }
        }
        differing
    }

    /// Subscribe to "the applied topology changed" notifications.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.sm.subscribe()
    }

    /// Gracefully stop the Raft instance. Triggers a final snapshot first (best
    /// effort) so the committed topology is persisted before exit rather than
    /// relying on the periodic snapshot policy having fired recently.
    pub async fn shutdown(&self) -> Result<()> {
        // Only the leader can build a snapshot; on followers/errors this is a
        // no-op we intentionally ignore, since their state is reconstructed from
        // the leader on restart.
        let _ = self.raft.trigger().snapshot().await;
        self.raft
            .shutdown()
            .await
            .map_err(|e| anyhow!("shutdown: {e}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use velstra_config::{ActionName, EncapName};

    use super::*;

    fn host_spec(id: &str, vtep: &str, mac: &str) -> HostSpec {
        HostSpec {
            id: id.into(),
            vtep: vtep.into(),
            underlay_iface: "eth0".into(),
            underlay_mac: mac.into(),
            encap: EncapName::Vxlan,
            udp_port: None,
            underlay_mtu: None,
            srv6_locator: String::new(),
        }
    }

    /// Spawn a node's gRPC raft server on `addr` and return immediately.
    async fn spawn_server(node: &RaftNode, addr: std::net::SocketAddr) {
        let svc = node.service();
        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(svc)
                .serve(addr)
                .await;
        });
    }

    #[tokio::test]
    async fn a_member_that_missed_a_change_lacks_settings() {
        let node = RaftNode::start(1).await.unwrap();
        assert!(!node.lacks_settings(&Confirmed::default()).await);
        let changed = Confirmed {
            changed: 5,
            ..Confirmed::default()
        };
        assert!(node.lacks_settings(&changed).await);
    }

    #[tokio::test]
    async fn three_node_cluster_replicates_a_port_to_all_members() {
        // Three nodes, each with a raft gRPC server on a localhost port.
        let addrs = ["127.0.0.1:24021", "127.0.0.1:24022", "127.0.0.1:24023"];
        let mut nodes = Vec::new();
        for (i, addr) in addrs.iter().enumerate() {
            let node = RaftNode::start(i as u64 + 1).await.unwrap();
            spawn_server(&node, addr.parse().unwrap()).await;
            nodes.push(node);
        }
        // Give the servers a moment to bind.
        tokio::time::sleep(Duration::from_millis(300)).await;

        // Form the 3-node cluster from node 1.
        let members: BTreeMap<NodeId, String> = addrs
            .iter()
            .enumerate()
            .map(|(i, a)| (i as u64 + 1, a.to_string()))
            .collect();
        nodes[0].bootstrap(members).await.unwrap();

        // Wait for a leader to emerge.
        let mut leader = None;
        for _ in 0..50 {
            if let Some(l) = nodes[0].current_leader() {
                leader = Some(l);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let leader_id = leader.expect("a leader was elected");
        let leader = nodes.iter().find(|n| n.id == leader_id).unwrap();

        // Write a host, a network, and a port on the leader.
        assert!(
            leader
                .propose(TopoRequest::AddHost(host_spec(
                    "h1",
                    "10.10.0.1",
                    "02:00:00:00:00:11"
                )))
                .await
                .unwrap()
                .ok
        );
        assert!(
            leader
                .propose(TopoRequest::AddNetwork(NetworkSpec {
                    strict_link_local: false,
                    vni: 5000,
                    name: "blue".into(),
                    subnet: "192.168.100.0/24".into(),
                    default_action: ActionName::Pass,
                    inbound_default: None,
                    drop_icmp: false,
                }))
                .await
                .unwrap()
                .ok
        );
        let port = leader
            .propose(TopoRequest::CreatePort {
                router: false,
                vni: 5000,
                host: "h1".into(),
                tap: "tapA".into(),
                ip: None,
                policy: None,
                mac: None,
            })
            .await
            .unwrap();
        assert!(port.ok, "create_port failed: {:?}", port.error);

        // Every node — leader and followers — must converge on the same port.
        for node in &nodes {
            let mut ok = false;
            for _ in 0..50 {
                let topo = node.topology().await;
                if topo.ports().len() == 1 && topo.ports()[0].ip.to_string() == "192.168.100.1" {
                    ok = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(ok, "node {} never received the replicated port", node.id);
        }

        // B5: register a security group on the leader and bind the port to it.
        let port_id = port.port.expect("create returns a port").id;
        assert!(
            leader
                .propose(TopoRequest::AddSecurityGroup(SecurityGroupSpec {
                    name: "web".into(),
                    default_action: ActionName::Drop,
                    inbound_default: None,
                    egress_default_drop: false,
                    drop_icmp: false,
                    stateful: true,
                    blocklist: vec![],
                    rules: vec![],
                }))
                .await
                .unwrap()
                .ok
        );
        assert!(
            leader
                .propose(TopoRequest::SetPortSecurityGroup {
                    port_id: port_id.clone(),
                    group: Some("web".into()),
                })
                .await
                .unwrap()
                .ok
        );
        let pid = velstra_orchestrator::security_group_policy_id("web");

        // The group and the port's binding must replicate to every member.
        for node in &nodes {
            let mut ok = false;
            for _ in 0..50 {
                let topo = node.topology().await;
                let has_group = topo.security_group("web").is_some();
                let bound = topo.ports().first().map(|p| p.policy) == Some(Some(pid));
                if has_group && bound {
                    ok = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(
                ok,
                "node {} never received the replicated security group",
                node.id
            );
        }
    }

    #[tokio::test]
    async fn snapshot_persists_and_reloads_across_a_restart() {
        // A unique scratch dir for this node's persisted snapshots.
        let dir =
            std::env::temp_dir().join(format!("velstra-raft-durability-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // First boot: a single-node cluster, write a fabric, snapshot it, stop.
        {
            let node = RaftNode::start_with_dir(1, Some(dir.clone()))
                .await
                .unwrap();
            let mut members = BTreeMap::new();
            members.insert(1u64, "127.0.0.1:24031".to_string());
            node.bootstrap(members).await.unwrap();
            node.wait_leader(Duration::from_secs(5)).await.unwrap();

            node.propose(TopoRequest::AddHost(host_spec(
                "h1",
                "10.10.0.1",
                "02:00:00:00:00:11",
            )))
            .await
            .unwrap();
            node.propose(TopoRequest::AddNetwork(NetworkSpec {
                strict_link_local: false,
                vni: 5000,
                name: "blue".into(),
                subnet: "192.168.100.0/24".into(),
                default_action: ActionName::Pass,
                inbound_default: None,
                drop_icmp: false,
            }))
            .await
            .unwrap();
            node.propose(TopoRequest::CreatePort {
                router: false,
                vni: 5000,
                host: "h1".into(),
                tap: "tapA".into(),
                ip: None,
                policy: None,
                mac: None,
            })
            .await
            .unwrap();

            // Force a snapshot and wait for it to be built and persisted.
            node.raft.trigger().snapshot().await.unwrap();
            let mut built = false;
            for _ in 0..50 {
                if node.raft.metrics().borrow().snapshot.is_some() {
                    built = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(built, "snapshot was never built");
            node.shutdown().await.unwrap();
        }

        // The snapshot file must exist on disk.
        assert!(
            dir.join("snapshot.json").exists(),
            "no snapshot file was persisted"
        );

        // Second boot from the same dir: the fabric is restored without any peer.
        let node = RaftNode::start_with_dir(1, Some(dir.clone()))
            .await
            .unwrap();
        let topo = node.topology().await;
        assert_eq!(topo.ports().len(), 1, "port did not survive the restart");
        assert_eq!(topo.ports()[0].ip.to_string(), "192.168.100.1");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
