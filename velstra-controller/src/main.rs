//! # Velstra controller
//!
//! A gRPC control plane for a fleet of Velstra data planes. It serves each node
//! its desired policy and pushes live updates. Config comes from two layered
//! sources:
//!
//! * **files** — one `<node_id>.toml` per node in `--config-dir`, rescanned
//!   periodically (the declarative, version-controllable baseline), and
//! * **admin overrides** — config pushed at runtime over the admin API, which
//!   takes precedence over a node's file until deleted.
//!
//! The agent-facing channel (`--listen`) can require **mTLS**; the admin channel
//! (`--admin-listen`) binds to localhost by default.
//!
//! ```text
//! velstra-controller serve --config-dir /etc/velstra/nodes \
//!     --tls-cert server.pem --tls-key server.key --client-ca ca.pem
//! velstra-controller admin set    --node web-1 --file web-1.toml
//! velstra-controller admin delete --node web-1
//! velstra-controller admin list
//! ```
//!
//! `result_large_err` is allowed: the gRPC handlers return `tonic::Status`,
//! which is a large error enum by design.
#![allow(clippy::result_large_err)]
// clap's derived `FromArgMatches` for the large subcommand enums builds every
// variant's arguments on the stack in unoptimised builds; that is clap's
// generated code, not ours, and an item-level allow does not reach it.
#![allow(clippy::large_unopt_stack_frames)]

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use log::{error, info, warn};
use node_files::NodeFiles;
use readiness::Readiness;
use tokio::sync::{Mutex, RwLock, mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{
    Code, Request, Response, Status,
    transport::{
        Certificate, Channel, ClientTlsConfig, Endpoint, Identity, Server, ServerTlsConfig,
    },
};
use velstra_config::{
    ActionName, EncapName, FileConfig, PortRule as ConfigPortRule, ProtoName, file_config_to_proto,
};
use velstra_orchestrator::{InboundDefault, Topology};
use velstra_proto::{
    Ack, Action, AdoptRestoredStateRequest, AllocateAddressRequest, AllocateAddressResponse,
    AllocateFloatingIpRequest, AssociateFloatingIpRequest, BindPortSecurityGroupRequest,
    BindPortSubnetRequest, Counter as ProtoCounter, CreatePortRequest,
    DisassociateFloatingIpRequest, Encap, FabricMark, FloatingIpInfo, GetStatsRequest,
    GetStatsResponse, HostSpec, InboundDefault as ProtoInbound, IpVrfSpec, LbMember, LeaderRequest,
    LeaderResponse, LimitPortRequest, ListFloatingIpsRequest, ListFloatingIpsResponse,
    ListIpVrfsRequest, ListIpVrfsResponse, ListLoadBalancersRequest, ListLoadBalancersResponse,
    ListNodesRequest, ListNodesResponse, ListPortsRequest, ListPortsResponse,
    ListSecurityGroupsRequest, ListSecurityGroupsResponse, ListSubnetsRequest, ListSubnetsResponse,
    LoadBalancerSpec, MigratePortRequest, NetworkSpec, NewClusterIdRequest, NodeConfig,
    NodeRequest, NodeStats, NodeSummary, PortAddrInfo, PortInfo, PortRule, Proto,
    ReleaseAddressRequest, ReleaseFloatingIpRequest, RemoveHostRequest, RemoveIpVrfRequest,
    RemoveLoadBalancerRequest, RemoveNetworkRequest, RemovePortRequest, RemoveSecurityGroupRequest,
    RemoveSubnetRequest, SecurityGroupInfo, SecurityGroupSpec, SetConfigRequest, SetConfigResponse,
    StatsReport, SubnetInfo, SubnetSpec, UnbindPortAddressRequest,
    velstra_admin_client::VelstraAdminClient,
    velstra_admin_server::{VelstraAdmin, VelstraAdminServer},
    velstra_control_server::{VelstraControl, VelstraControlServer},
    velstra_orchestrator_client::VelstraOrchestratorClient,
    velstra_orchestrator_server::{VelstraOrchestrator, VelstraOrchestratorServer},
};

mod authz;
mod evpn;
mod node_files;
mod overrides;
mod readiness;
mod rest;
mod topology;
mod webhook;

use authz::{Authz, caller_of};
use evpn::EvpnLearned;

/// A `permission_denied` status for a caller not authorized for `what`.
fn deny(what: &str) -> Status {
    Status::permission_denied(format!("not authorized to {what}"))
}

/// Velstra controller — serve config to a fleet, or administer it.
#[derive(Debug, Parser)]
#[command(name = "velstra-controller", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the controller server.
    Serve(Box<ServeArgs>),
    /// Administer a running controller over its admin API.
    Admin(AdminArgs),
    /// Orchestrate the fabric (hosts/networks/ports) over the admin API.
    Orch(OrchArgs),
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Agent-facing address (the fleet connects here).
    #[arg(long, default_value = "0.0.0.0:50051")]
    listen: String,

    /// Admin-facing address. Defaults to localhost so admin is local-only.
    #[arg(long, default_value = "127.0.0.1:50052")]
    admin_listen: String,

    /// Directory of per-node `<node_id>.toml` config files. Optional if a
    /// `--topology` is given.
    #[arg(long)]
    config_dir: Option<PathBuf>,

    /// Declarative fabric topology file (`[[host]]`/`[[network]]`/`[[port]]`).
    /// The orchestrator derives each host's config from it (Track C).
    #[arg(long)]
    topology: Option<PathBuf>,

    /// Where a single controller keeps the configurations set with `admin set`.
    /// A cluster keeps them in its log.
    #[arg(long, default_value = "/var/lib/velstra-controller")]
    state_dir: PathBuf,

    /// Seconds between rescans of the config directory / topology file.
    #[arg(long, default_value_t = 2)]
    poll_interval: u64,

    /// PEM server certificate for the agent **and** admin/orchestrator channels
    /// (enables TLS on both).
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// PEM server private key for the agent and admin channels.
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// PEM CA used to verify client certificates on both channels (enables mTLS).
    #[arg(long, requires = "tls_cert")]
    client_ca: Option<PathBuf>,

    /// Certificate CN allowed to perform ANY fabric write on the admin/
    /// orchestrator channel (operators / CI), repeatable. With mTLS enabled
    /// (`--client-ca`) authorization is enforced: an admin CN may write any
    /// host, any other client may only mutate the host whose id equals its own
    /// CN, and fleet-wide writes (networks, port migration) are admin-only.
    #[arg(long = "admin-cn")]
    admin_cn: Vec<String>,

    // --- Cluster mode (Track D, embedded Raft) ------------------------------
    /// This controller's Raft node id. Presence enables **cluster mode**: the
    /// fabric is replicated across controllers and the file/`--topology`
    /// persistence is superseded by Raft.
    #[arg(long)]
    node_id: Option<u64>,

    /// Address this controller's Raft peer service listens on (cluster mode).
    #[arg(long, default_value = "0.0.0.0:50053", requires = "node_id")]
    raft_listen: String,

    /// Cluster members as `id=host:port` (repeatable), including this node.
    /// Used with `--bootstrap` to form the cluster.
    #[arg(long = "peer", requires = "node_id")]
    peers: Vec<String>,

    /// Initialise the cluster from this node using `--peer` (run once, on one
    /// node). Other nodes just start and wait to be contacted.
    #[arg(long, requires = "node_id")]
    bootstrap: bool,

    /// Directory for persisted Raft snapshots (cluster mode). With it, the node
    /// survives a full restart by reloading the committed fabric; without it,
    /// state is in-memory only and a node comes up empty (re-replicating from a
    /// surviving peer, or losing the fabric on a full-cluster restart).
    #[arg(long, requires = "node_id")]
    raft_dir: Option<PathBuf>,

    /// Server-name to validate against a peer's certificate when dialing the
    /// Raft peer transport over TLS (cluster mode). Needed when peers are
    /// addressed by IP but the shared server cert only carries a DNS SAN.
    #[arg(long, requires = "node_id")]
    raft_tls_domain: Option<String>,

    /// Common Name of a controller allowed to drive this node's Raft state
    /// (repeatable, cluster mode). When at least one is given, an incoming Raft
    /// RPC is rejected unless its client-certificate CN is listed — so a
    /// compromised agent that shares the cluster CA cannot inject AppendEntries or
    /// Vote. With none given, any TLS-authenticated peer is accepted (unchanged).
    #[arg(long = "raft-peer-cn", requires = "node_id")]
    raft_peer_cns: Vec<String>,

    /// Path to a Wren routing-daemon control socket to subscribe to for EVPN
    /// updates (roadmap B4a). When set, the controller runs a background task
    /// that folds EVPN-learned type-2 MAC/IP routes into every host's derived
    /// config. Unset ⇒ the feature is entirely inert.
    #[arg(long)]
    wren_socket: Option<PathBuf>,

    // --- REST/JSON northbound gateway (roadmap D1) --------------------------
    /// REST/JSON northbound gateway listen address. Serves the same fabric
    /// operations as the gRPC orchestrator over HTTP so both Velstra products
    /// can drive the fabric without gRPC. Unset ⇒ the gateway is not started
    /// (gRPC-only, back-compat).
    #[arg(long)]
    rest_listen: Option<String>,

    /// Bearer token → caller identity for the REST gateway, as `CN=TOKEN`
    /// (repeatable). A token authenticates as the mTLS CN it maps to; admin CNs
    /// (`--admin-cn`) may perform any write, a node CN may write only its own
    /// host, reads are open. None ⇒ the gateway is open (localhost / single-
    /// operator default, mirroring the admin channel with no `--client-ca`).
    #[arg(long = "rest-token", requires = "rest_listen")]
    rest_tokens: Vec<String>,

    /// File the REST gateway appends audit records to (newline-delimited JSON),
    /// in addition to the in-memory ring exposed at `GET /v1/audit`.
    #[arg(long, requires = "rest_listen")]
    rest_audit_log: Option<PathBuf>,

    /// POST every change event to this URL as JSON (repeatable). The push
    /// counterpart of the `GET /v1/events` stream, for consumers that cannot
    /// hold a connection open. Delivery is best-effort with bounded retries;
    /// reconcile against `GET /v1/audit` if completeness matters.
    #[arg(long = "webhook", requires = "rest_listen")]
    webhooks: Vec<String>,

    /// Serve the REST gateway over plaintext HTTP even when `--tls-cert`/
    /// `--tls-key` are configured — the dev / loopback escape hatch. By default
    /// the gateway inherits the agent channel's certs and serves **HTTPS**
    /// whenever they are present (and requires a client cert when `--client-ca`
    /// is set, transport-level mTLS); this flag opts back out, mirroring the
    /// tls=false decision on the gRPC side.
    #[arg(long, requires = "rest_listen")]
    rest_plaintext: bool,
}

/// Client TLS options for the admin/orchestrator CLIs (use an `https://`
/// endpoint when a CA is given).
#[derive(Debug, Args)]
struct ClientTls {
    /// PEM CA certificate to verify the controller (enables TLS).
    #[arg(long)]
    tls_ca: Option<PathBuf>,
    /// Client certificate for mutual TLS.
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// Client private key for mutual TLS.
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Server name to validate against the controller's certificate.
    #[arg(long)]
    tls_domain: Option<String>,
}

#[derive(Debug, Args)]
struct AdminArgs {
    /// Admin endpoint of the running controller.
    #[arg(long, default_value = "http://127.0.0.1:50052")]
    endpoint: String,

    #[command(flatten)]
    tls: ClientTls,

    #[command(subcommand)]
    action: AdminAction,
}

#[derive(Debug, Args)]
struct OrchArgs {
    /// Admin endpoint of the running controller.
    #[arg(long, default_value = "http://127.0.0.1:50052")]
    endpoint: String,

    #[command(flatten)]
    tls: ClientTls,

    #[command(subcommand)]
    action: OrchAction,
}

#[derive(Debug, Subcommand)]
enum OrchAction {
    /// Make agents accept this cluster's state although it is older than what
    /// they have. Run it once on the leader after restoring the cluster from a
    /// backup or building it anew, when its state is complete again. Until then
    /// agents keep their configuration.
    AdoptRestoredState,
    /// Give the cluster a new random ID. Run it on the leader as the first thing
    /// after restoring a cluster from a backup: agents that follow the cluster of
    /// the backup then ignore this one until `adopt-restored-state`.
    NewClusterId {
        /// For a cluster that waits for its first ID: go on without these
        /// controllers, for example `--without 3`. Name all that are missing.
        #[arg(long, value_delimiter = ',')]
        without: Vec<u64>,
    },
    /// Register a host (VTEP).
    AddHost(AddHostArgs),
    /// Define a network (tenant).
    AddNetwork {
        #[arg(long)]
        vni: u32,
        #[arg(long)]
        name: String,
        #[arg(long)]
        subnet: String,
        /// Default action for traffic of ports without a security group, into
        /// and out of the guest: `pass` (default) or `drop`.
        #[arg(long, default_value = "pass")]
        default_action: String,
        /// The same for traffic into the guest alone: `allow` or `drop`.
        #[arg(long, value_parser = parse_inbound)]
        inbound_default: Option<InboundDefault>,
        /// Drop ICMP in this network's policy. Takes an explicit value
        /// (`--drop-icmp true` / `--drop-icmp false`); defaults to false.
        #[arg(long, action = clap::ArgAction::Set, default_value_t = false)]
        drop_icmp: bool,
        /// Hold the guests to the IPv6 link-local address their MAC gives.
        /// Systems that choose one at random then have no IPv6.
        #[arg(long)]
        strict_link_local: bool,
    },
    /// Create a port (VM NIC); IP/MAC auto-allocated if `--ip` is omitted.
    CreatePort {
        #[arg(long)]
        network: u32,
        #[arg(long)]
        host: String,
        #[arg(long)]
        tap: String,
        #[arg(long)]
        ip: Option<String>,
        /// Security-group policy id (M4); omitted ⇒ defaults to the network VNI.
        #[arg(long)]
        policy: Option<u32>,
        /// Security group to create the port in, by name.
        #[arg(long, conflicts_with = "policy")]
        group: Option<String>,
        /// The workload's hardware address. Omitted ⇒ derived from the address,
        /// which is right unless something above has already chosen one.
        #[arg(long)]
        mac: Option<String>,
        /// The guest routes or hands out addresses for the network: let its
        /// router advertisements, redirects and DHCP answers through.
        #[arg(long)]
        router: bool,
    },
    /// Remove a port by id.
    RemovePort {
        #[arg(long)]
        id: String,
    },
    /// Move a port to another host, keeping its IP/MAC (live migration).
    MigratePort {
        #[arg(long)]
        id: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        tap: String,
    },
    /// List all ports in the fabric.
    ListPorts,
    /// Register a named security group (B5). Rules are given as repeated
    /// `--allow proto:port` / `--deny proto:port` (e.g. `--allow tcp:80`).
    AddSecurityGroup(AddSecurityGroupArgs),
    /// Remove a security group by name.
    RemoveSecurityGroup {
        #[arg(long)]
        name: String,
    },
    /// List all security groups in the fabric.
    ListSecurityGroups,
    /// Bind a port to a security group (`--group`), or clear it (`--clear`).
    BindPort {
        #[arg(long)]
        port: String,
        #[arg(long)]
        group: Option<String>,
        /// Clear the binding (revert to the VNI default); overrides `--group`.
        #[arg(long)]
        clear: bool,
    },
    /// Define a tenant IP-VRF (B7): the routed context a set of L2 segments
    /// share, behind one anycast gateway MAC. Repeat `--network` per segment.
    AddIpVrf {
        #[arg(long)]
        l3_vni: u32,
        #[arg(long)]
        name: String,
        /// The anycast gateway MAC, identical on every host of this tenant.
        #[arg(long)]
        gateway_mac: String,
        /// An L2 VNI routed in this context, repeatable.
        #[arg(long = "network")]
        network: Vec<u32>,
    },
    /// Remove an IP-VRF by its L3 VNI; its segments stay, unrouted.
    RemoveIpVrf {
        #[arg(long)]
        l3_vni: u32,
    },
    /// List all tenant IP-VRFs in the fabric.
    ListIpVrfs,
    /// Define a load-balanced service (D2 LBaaS): a VIP fronting a pool of
    /// fabric ports. Members are `port-id[:backend-port]`, repeatable.
    AddLoadBalancer(AddLoadBalancerArgs),
    /// Remove a load-balanced service by id.
    RemoveLoadBalancer {
        #[arg(long)]
        id: String,
    },
    /// List all load-balanced services in the fabric.
    ListLoadBalancers,
    /// Define a first-class subnet under a network (D2).
    AddSubnet(AddSubnetArgs),
    /// Remove a subnet by id.
    RemoveSubnet {
        #[arg(long)]
        id: String,
    },
    /// List all subnets in the fabric.
    ListSubnets,
    /// Bind a port to a subnet, allocating (or requesting `--ip`) an address.
    BindSubnet {
        #[arg(long)]
        port: String,
        #[arg(long)]
        subnet: String,
        #[arg(long)]
        ip: Option<String>,
    },
    /// Release one of a port's bound addresses back to its subnet's pool.
    UnbindAddr {
        #[arg(long)]
        port: String,
        #[arg(long)]
        subnet: String,
        #[arg(long)]
        addr: String,
    },
    /// Allocate a standalone address from a subnet's pool (or a requested one).
    AllocAddr {
        #[arg(long)]
        subnet: String,
        #[arg(long)]
        ip: Option<String>,
    },
    /// Release a standalone address back to a subnet's pool.
    ReleaseAddr {
        #[arg(long)]
        subnet: String,
        #[arg(long)]
        addr: String,
    },
    /// Allocate a floating/secondary IP from a floating subnet (B6).
    AllocFloatingIp {
        #[arg(long)]
        subnet: String,
        #[arg(long)]
        ip: Option<String>,
    },
    /// Associate a floating IP to a port's fixed address (1:1).
    AssociateFloatingIp {
        #[arg(long)]
        id: String,
        #[arg(long)]
        port: String,
        #[arg(long)]
        fixed: String,
    },
    /// Clear a floating IP's association, leaving it allocated.
    DisassociateFloatingIp {
        #[arg(long)]
        id: String,
    },
    /// Release a floating IP (blocked while it is still associated).
    ReleaseFloatingIp {
        #[arg(long)]
        id: String,
    },
    /// List all floating IPs in the fabric.
    ListFloatingIps,
}

// Keep large argument builders in separate functions so the generated
// orchestration parser does not require one oversized debug stack frame.
#[derive(Debug, Args)]
struct AddHostArgs {
    #[arg(long)]
    id: String,
    #[arg(long)]
    vtep: String,
    #[arg(long)]
    iface: String,
    #[arg(long)]
    mac: String,
    /// `vxlan` (default), `geneve` or `srv6`.
    #[arg(long, default_value = "vxlan")]
    encap: String,
    /// SRv6 locator as `prefix/len` (e.g. `fc00:0:1::/64`). Required with
    /// `--encap srv6`, refused without it: every service SID this host
    /// instantiates is derived from it.
    #[arg(long)]
    srv6_locator: Option<String>,
}

#[derive(Debug, Args)]
struct AddSecurityGroupArgs {
    #[arg(long)]
    name: String,
    /// Default action for unmatched traffic, into and out of the guest: `pass`
    /// (default) or `drop`.
    #[arg(long, default_value = "pass")]
    default_action: String,
    /// What to do with unmatched traffic into the guest, where it differs from
    /// `--default-action`: `allow` or `drop`. With `drop` the guest may open
    /// connections and gets their answers, but cannot be reached.
    #[arg(long, value_parser = parse_inbound)]
    inbound_default: Option<InboundDefault>,
    /// Drop all ICMP, into and out of the guest.
    #[arg(long, action = clap::ArgAction::Set, default_value_t = false)]
    drop_icmp: bool,
    #[arg(long, action = clap::ArgAction::Set, default_value_t = false)]
    stateful: bool,
    /// Allow a `proto:port` (e.g. `tcp:80`), repeatable.
    #[arg(long = "allow")]
    allow: Vec<String>,
    /// Deny a `proto:port` (e.g. `tcp:22`), repeatable.
    #[arg(long = "deny")]
    deny: Vec<String>,
    /// Source CIDR to blocklist, repeatable.
    #[arg(long = "block")]
    block: Vec<String>,
}

#[derive(Debug, Args)]
struct AddLoadBalancerArgs {
    #[arg(long)]
    id: String,
    #[arg(long)]
    vni: u32,
    #[arg(long)]
    vip: String,
    #[arg(long)]
    port: u16,
    /// `tcp` (default) or `udp`.
    #[arg(long, default_value = "tcp")]
    proto: String,
    /// A pool member as `port-id`, `port-id:backend-port`, or either with
    /// `:draining` appended — take no new connections there and let the
    /// ones it has finish. Repeatable.
    #[arg(long = "member")]
    member: Vec<String>,
    /// Send every connection from one client address to the same backend.
    ///
    /// Off by default, which is the even spread: one client's four
    /// connections reach four backends. Turn it on for a service that
    /// keeps something per client between connections. The cost is that
    /// one client is one backend, so a pool fronting few busy clients
    /// spreads worse.
    #[arg(long)]
    client_affinity: bool,
}

#[derive(Debug, Args)]
struct AddSubnetArgs {
    #[arg(long)]
    id: String,
    #[arg(long)]
    vni: u32,
    /// CIDR, IPv4 or IPv6 (e.g. `192.168.50.0/24` or `2001:db8::/64`).
    #[arg(long)]
    cidr: String,
    #[arg(long)]
    gateway: Option<String>,
    #[arg(long)]
    pool_start: Option<String>,
    #[arg(long)]
    pool_end: Option<String>,
    #[arg(long, action = clap::ArgAction::Set, default_value_t = false)]
    enable_dhcp: bool,
}

#[derive(Debug, Subcommand)]
enum AdminAction {
    /// Push a node's config from a TOML file (overrides its file).
    Set {
        #[arg(long)]
        node: String,
        #[arg(long)]
        file: PathBuf,
    },
    /// Remove a runtime override, reverting the node to its file.
    Delete {
        #[arg(long)]
        node: String,
    },
    /// List the nodes the controller serves.
    List,
}

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

/// The controller's config sources. `served` is the merged, versioned result the
/// gRPC handlers read; `files`, `derived`, and `overrides` are the (version-less)
/// inputs, in increasing precedence. `derived` is computed by the orchestrator
/// from the declarative topology (Track C).
#[derive(Default)]
struct State {
    files: NodeFiles,
    derived: HashMap<String, NodeConfig>,
    /// Set by operators, in a cluster by way of its log.
    overrides: HashMap<String, NodeConfig>,
    served: HashMap<String, NodeConfig>,
    /// Nodes whose host or override someone deleted, or whose file says that they
    /// are removed. Unless another source names them, they are served an empty
    /// config that says it is meant.
    emptied: HashSet<String>,
    /// The point in the cluster's history `derived` stands for; `None` without
    /// a cluster.
    mark: Option<velstra_raft::Mark>,
    /// Nodes that an agent asked for and no source names.
    unknown: BTreeSet<String>,
    /// Nodes whose file is not the same on all controllers, and those that
    /// differ from this one. Only a leader knows.
    differing: BTreeMap<String, Vec<velstra_raft::NodeId>>,
}

impl State {
    /// What an operator should know about `node`, if anything.
    fn problem(&self, node: &str) -> Option<String> {
        if let Some(problem) = self.files.problems.get(node) {
            return Some(problem.clone());
        }
        if let Some(members) = self.differing.get(node) {
            return Some(format!(
                "its file is not the same on controller {members:?}"
            ));
        }
        if let Some(set) = self.overrides.get(node) {
            return self.left_out(node, set);
        }
        (self.unknown.contains(node) && !self.served.contains_key(node))
            .then(|| UNKNOWN_NODE.to_string())
    }

    /// What `node` would have without an override, and does not have with `set`.
    fn left_out(&self, node: &str, set: &NodeConfig) -> Option<String> {
        let beneath = (self.derived.get(node)).or_else(|| self.files.configs.get(node))?;
        overrides::left_out(beneath, set)
    }

    fn summary(&self, node_id: &str) -> NodeSummary {
        let from_admin = self.overrides.contains_key(node_id);
        let source = if from_admin {
            "admin"
        } else if self.derived.contains_key(node_id) {
            "derived"
        } else if self.files.configs.contains_key(node_id)
            || self.files.problems.contains_key(node_id)
        {
            "file"
        } else {
            "default"
        };
        NodeSummary {
            node_id: node_id.to_string(),
            version: self.served.get(node_id).map_or(0, |config| config.version),
            from_admin,
            source: source.to_string(),
            problem: self.problem(node_id).unwrap_or_default(),
        }
    }
}

const UNKNOWN_NODE: &str = "its agent asks for a configuration, but no file, host or override \
                            names it. If its file was deleted, put it back or write `removed = true` \
                            into it";
/// Agents that ask under ever new names must not fill the memory.
const MAX_UNKNOWN: usize = 1024;

struct Shared {
    state: RwLock<State>,
    /// The live fabric model in **single-controller mode** (Track C). Seeded from
    /// `--topology` and mutated by the orchestration API. In **cluster mode** the
    /// fabric lives in the Raft state machine (`raft`) instead and this is unused.
    topology: RwLock<Topology>,
    /// Where to persist the topology after each mutation (single-controller mode).
    /// `None` in cluster mode — Raft snapshots are the durability there.
    topology_path: Option<PathBuf>,
    /// Where overrides are kept without a cluster.
    overrides: Option<overrides::Store>,
    /// The embedded Raft node in **cluster mode** (Track D); `None` for a single
    /// controller. When set, the fabric is replicated: the leader serves writes,
    /// followers redirect, and `state.derived` is recomputed on every Raft apply.
    raft: Option<Arc<velstra_raft::RaftNode>>,
    /// EVPN state learned from a Wren `monitor evpn` feed (roadmap B4a). Folded
    /// into `state.derived` by `re_derive`. Empty (and unused) unless
    /// `--wren-socket` is set.
    evpn_learned: RwLock<EvpnLearned>,
    /// The most recent counters each node reported, keyed by node id.
    ///
    /// A sample, not state: never replicated, never persisted, and dropped with
    /// the process. Bounded by the number of nodes, because a node replaces its
    /// own entry rather than appending — this is "what is it doing now", not a
    /// time series, and a controller that grew a history in memory would be a
    /// controller that eventually stops.
    stats: RwLock<BTreeMap<String, (u64, Vec<ProtoCounter>)>>,
    /// EVPN-learned SRv6 SIDs that diverge from what this fabric's locator math
    /// would derive — the early warning that a peer *allocates* SIDs rather than
    /// deriving them (an external RFC 9252 PE). Recomputed on every re-derive, so
    /// `current` is a gauge of the fleet's present heterogeneity; `seen` only
    /// grows, giving a monotonic `total` and a once-per-divergence log. A sample,
    /// never replicated, never persisted — the same contract as [`Self::stats`].
    srv6_divergence: RwLock<Srv6DivergenceState>,
    /// EVPN-learned type-5 `End.DT4`/`End.DT6` SIDs the datapath cannot terminate,
    /// refused as authoritative in favour of the derived L3-VNI `End.DT2U` SID
    /// (Stage 3 of the EVPN-over-SRv6 convergence plan, gap G3). Same sample-not-state
    /// contract as [`Self::srv6_divergence`]: `current` is the live gate, `seen` grows
    /// for a monotonic `total` and a once-per-SID log.
    srv6_irb_gated: RwLock<Srv6IrbGatedState>,
    /// Groups and networks already named in the log for refusing unmatched
    /// traffic into their guests by `default_action` alone.
    closed_by_default: RwLock<BTreeSet<String>>,
    generation: AtomicU64,
    notify: watch::Sender<u64>,
    /// Held while [`re_derive`] runs.
    deriving: Mutex<()>,
    readiness: Readiness,
}

/// Controller-side view of SRv6 SID divergence (Stage 1 of the EVPN-over-SRv6
/// convergence plan, gap G1). See [`Shared::srv6_divergence`].
#[derive(Default)]
struct Srv6DivergenceState {
    /// Every distinct divergence ever observed. Backs the monotonic `total` and
    /// deduplicates the log so an external PE's allocation is announced once, not
    /// on every re-derive.
    seen: BTreeSet<topology::Srv6Divergence>,
    /// The most recent re-derive's snapshot — the divergences live *now*.
    current: Vec<topology::Srv6Divergence>,
}

/// Controller-side view of the Stage-3 IRB gate (EVPN-over-SRv6 convergence plan,
/// gap G3): learned type-5 `End.DT4`/`End.DT6` SIDs the datapath cannot yet terminate.
/// See [`Shared::srv6_irb_gated`].
#[derive(Default)]
struct Srv6IrbGatedState {
    /// Every distinct gated SID ever observed. Backs the monotonic `total` and
    /// deduplicates the log so a third-party PE's L3 SID is announced once, not on
    /// every re-derive.
    seen: BTreeSet<topology::Srv6IrbGatedSid>,
    /// The most recent re-derive's snapshot — the gated SIDs live *now*.
    current: Vec<topology::Srv6IrbGatedSid>,
}

impl Shared {
    fn new(topology_path: Option<PathBuf>, raft: Option<Arc<velstra_raft::RaftNode>>) -> Self {
        Self {
            state: RwLock::new(State::default()),
            topology: RwLock::new(Topology::new()),
            // In cluster mode the Raft state machine owns durability, not a file.
            topology_path: if raft.is_some() { None } else { topology_path },
            overrides: None,
            deriving: Mutex::new(()),
            readiness: Readiness::new(raft.is_some()),
            raft,
            evpn_learned: RwLock::new(EvpnLearned::default()),
            stats: RwLock::new(BTreeMap::new()),
            srv6_divergence: RwLock::new(Srv6DivergenceState::default()),
            srv6_irb_gated: RwLock::new(Srv6IrbGatedState::default()),
            closed_by_default: RwLock::new(BTreeSet::new()),
            generation: AtomicU64::new(0),
            notify: watch::channel(0).0,
        }
    }

    /// Read the live fabric model, wherever this mode keeps it.
    async fn with_topology<T>(&self, read: impl FnOnce(&Topology) -> T) -> T {
        match &self.raft {
            Some(raft) => read(&raft.topology().await),
            None => read(&*self.topology.read().await),
        }
    }

    fn next_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// The config to give `node`, or why there is none to give. A config is
    /// never made up, because an agent applies what it gets.
    /// `has_config` is what the agent said when it asked.
    async fn config_for(&self, node: &str, has_config: bool) -> Result<NodeConfig, Status> {
        self.readiness
            .check(has_config)
            .map_err(Status::unavailable)?;
        let state = self.state.read().await;
        let Some(mut config) = state.served.get(node).cloned() else {
            // The files come last, so they can only matter for a node that no
            // other source names.
            return Err(if !state.files.loaded {
                Status::unavailable("the node files have not been read yet")
            } else if let Some(problem) = state.files.problems.get(node) {
                Status::failed_precondition(format!("node {node:?}: {problem}"))
            } else {
                Status::not_found(format!("node {node:?} is not known"))
            });
        };
        config.mark = state.mark.map(|mark| FabricMark {
            cluster: mark.cluster,
            epoch: mark.epoch,
            index: mark.index,
        });
        config.intentionally_empty = config.is_without_content();
        Ok(config)
    }

    /// Note that the agent of `node`, which no source names, asks for it. That is
    /// how a file shows up that was deleted while no controller was running.
    async fn report_unknown(&self, node: &str) {
        let mut state = self.state.write().await;
        let is_new = !state.unknown.contains(node);
        if is_new && state.unknown.len() < MAX_UNKNOWN {
            warn!("node {node:?}: {UNKNOWN_NODE}");
            state.unknown.insert(node.to_owned());
        }
    }

    /// Every node this controller serves or should serve, by name.
    async fn node_summaries(&self) -> Vec<NodeSummary> {
        let state = self.state.read().await;
        // A node whose file never was valid is served nothing, and is what an
        // operator looks for here.
        let names: BTreeSet<_> = state
            .served
            .keys()
            .chain(state.files.problems.keys())
            .chain(&state.unknown)
            .chain(state.differing.keys())
            .collect();
        names.into_iter().map(|node| state.summary(node)).collect()
    }

    /// Set the config of `node` whatever its other sources say, or let go of it
    /// with `None`. Returns whether it had one before. In a cluster every
    /// controller does so, or none.
    async fn set_override(&self, node: String, config: Option<NodeConfig>) -> Result<bool, Status> {
        if let Some(raft) = &self.raft {
            must_lead(raft)?;
            // Without this a deletion right after the start might find nothing.
            self.readiness.check(false).map_err(Status::unavailable)?;
            let existed = raft.applied().await.overrides.contains_key(&node);
            if config.is_some() || existed {
                let config = config.as_ref().map(overrides::encode);
                accepted(raft.set_override(node, config).await)?;
            }
            return Ok(existed);
        }
        let mut state = self.state.write().await;
        let is_deletion = config.is_none();
        let mut overrides = state.overrides.clone();
        let existed = match config {
            Some(config) => overrides.insert(node.clone(), config),
            None => overrides.remove(&node),
        }
        .is_some();
        // First on disk: what an agent got must not be gone after a restart.
        if let Some(store) = &self.overrides
            && (existed || !is_deletion)
        {
            store.save(&overrides).map_err(|e| {
                warn!("node {node:?}: its override was not changed: {e:#}");
                Status::failed_precondition(format!(
                    "not changed, because it would not survive a restart: {e:#}"
                ))
            })?;
        }
        state.overrides = overrides;
        if existed && is_deletion {
            state.emptied.insert(node);
        }
        self.recompute(&mut state);
        Ok(existed)
    }

    /// The state of the cluster in one line, for an operator.
    async fn cluster_summary(&self) -> String {
        let Some(raft) = &self.raft else {
            return String::new();
        };
        let mark = self.state.read().await.mark.unwrap_or_default();
        let id = match mark.cluster {
            0 => "without an ID until every controller runs this version".to_string(),
            id => format!("{id:016x}"),
        };
        let leader = match raft.current_leader() {
            Some(leader) => format!("leader {leader}"),
            None => "no leader".into(),
        };
        format!(
            "{id}, epoch {}, entry {}, {leader}, asked controller {}",
            mark.epoch, mark.index, raft.id
        )
    }

    /// Make every config stream look at the state again.
    fn wake_watchers(&self) {
        self.notify
            .send_replace(self.generation.load(Ordering::SeqCst));
    }

    /// Recompute `served` from `overrides` layered over `files`, assigning a new
    /// version to anything that changed, and wake watchers. Caller holds the
    /// write lock.
    fn recompute(&self, state: &mut State) {
        let nodes: HashSet<String> = state
            .files
            .configs
            .keys()
            .chain(state.derived.keys())
            .chain(state.overrides.keys())
            .cloned()
            .collect();

        let mut changed = false;
        for node in &nodes {
            // Precedence: a runtime admin override beats the orchestrator's
            // derived config, which beats a static per-node file.
            let desired = state
                .overrides
                .get(node)
                .or_else(|| state.derived.get(node))
                .or_else(|| state.files.configs.get(node))
                .cloned()
                .expect("node came from files, derived, or overrides");
            let differs = state
                .served
                .get(node)
                .is_none_or(|cur| !same_except_version(cur, &desired));
            if differs {
                let mut desired = desired;
                desired.version = self.next_generation();
                info!("node {node:?}: now serving v{}", desired.version);
                state.served.insert(node.clone(), desired);
                changed = true;
            }
        }

        // A node no source names any more, because someone deleted it. It gets
        // an empty config that says so. If that is not certain, the node is
        // unknown and its agent keeps what it has.
        state.emptied.retain(|node| !nodes.contains(node));
        state.unknown.retain(|node| !nodes.contains(node));
        let stale: BTreeSet<String> = state
            .served
            .keys()
            .filter(|n| !nodes.contains(*n))
            .chain(&state.emptied)
            .cloned()
            .collect();
        for node in stale {
            let served = state.served.get(&node);
            if !state.emptied.contains(&node) {
                warn!("node {node:?}: no longer known; its agent keeps its configuration");
                state.served.remove(&node);
            } else if served.is_none_or(|config| !config.is_without_content()) {
                let version = self.next_generation();
                info!("node {node:?}: deleted, now empty (v{version})");
                let empty = NodeConfig {
                    version,
                    ..Default::default()
                };
                state.served.insert(node, empty);
                changed = true;
            }
        }

        if changed {
            self.wake_watchers();
        }
    }
}

/// Re-derive every host's config from the live topology and, if anything
/// changed, swap it into `state.derived` and recompute. In single-controller mode
/// it reads the local model; in cluster mode it reads the Raft state machine's
/// applied topology (called from the Raft apply-notification task).
async fn re_derive(shared: &Shared) -> Result<()> {
    derive(shared, None).await
}

/// [`re_derive`] after the local model was changed: write it to `save_to` once
/// it has proved valid, and serve it only after that.
async fn derive(shared: &Shared, save_to: Option<&Path>) -> Result<()> {
    // A raft apply and an EVPN change can ask at once. Whoever read the older
    // topology must not win by finishing last.
    let _turn = shared.deriving.lock().await;
    // Fold in any EVPN-learned routes (empty/None-equivalent when the feature is
    // off, so the derived output is unchanged in that case).
    let evpn = shared.evpn_learned.read().await;
    // Alongside the derive, recompute which learned SIDs diverge from what this
    // fabric would derive. Same `(topology, learned)` inputs, computed under the
    // same read of each, so the gauge can never describe a topology the served
    // configs were not derived from.
    let (derived, divergences, irb_gated, applied) = if let Some(raft) = &shared.raft {
        // Cluster mode: derive from the replicated, committed topology.
        let applied = raft.applied().await;
        let topo = &applied.topology;
        (
            topology::derive_configs(topo, Some(&evpn))?,
            topology::srv6_divergences(topo, &evpn),
            topology::srv6_irb_gated_sids(topo, &evpn),
            Some(applied),
        )
    } else {
        let topo = shared.topology.read().await;
        let derived = topology::derive_configs(&topo, Some(&evpn))?;
        let divergences = topology::srv6_divergences(&topo, &evpn);
        let irb_gated = topology::srv6_irb_gated_sids(&topo, &evpn);
        // Single-controller mode: persist the mutated model atomically.
        if let Some(path) = save_to {
            topology::save_model(&topo, path).context("persisting topology")?;
        }
        (derived, divergences, irb_gated, None)
    };
    drop(evpn);
    announce_closed_by_default(shared).await;
    update_srv6_divergence(shared, divergences).await;
    update_srv6_irb_gated(shared, irb_gated).await;
    let mut state = shared.state.write().await;
    let overrides = match applied {
        Some(applied) => {
            let known_cluster = applied.mark.map_or(0, |mark| mark.cluster);
            if state.mark.map_or(0, |mark| mark.cluster) != known_cluster {
                info!("the cluster's ID is {known_cluster:016x}");
                // Agents that have a configuration without it get it again.
                shared.wake_watchers();
            }
            state.mark = applied.mark;
            decode_overrides(&applied.overrides)
        }
        None => state.overrides.clone(),
    };
    if state.derived != derived || state.overrides != overrides {
        let State {
            derived: old_derived,
            overrides: old_overrides,
            emptied,
            ..
        } = &mut *state;
        let gone = (old_derived
            .keys()
            .filter(|node| !derived.contains_key(*node)))
        .chain(
            old_overrides
                .keys()
                .filter(|node| !overrides.contains_key(*node)),
        );
        emptied.extend(gone.cloned());
        state.derived = derived;
        state.overrides = overrides;
        shared.recompute(&mut state);
    }
    Ok(())
}

fn decode_overrides(overrides: &BTreeMap<String, String>) -> HashMap<String, NodeConfig> {
    let mut configs = HashMap::new();
    for (node, text) in overrides {
        match overrides::decode(text) {
            Ok(config) => {
                configs.insert(node.clone(), config);
            }
            Err(e) => error!("node {node:?}: cannot read its override: {e:#}"),
        }
    }
    configs
}

/// Name every group and network whose guests refuse unmatched traffic only
/// because of `default_action`, once each. 0.5.0 and 0.6.0 let it in.
async fn announce_closed_by_default(shared: &Shared) {
    let closed = shared
        .with_topology(Topology::closed_by_default_action)
        .await;
    let mut seen = shared.closed_by_default.write().await;
    for name in closed {
        if seen.insert(name.clone()) {
            warn!(
                "{name}: default_action also refuses unmatched traffic into its guests, which \
                 0.5.0 and 0.6.0 let in; add rules for what they serve, or set \
                 inbound_default to \"drop\" to confirm this or to \"allow\" to open them"
            );
        }
    }
}

/// Fold a fresh divergence snapshot into `Shared`, announcing any newly-seen
/// divergence exactly once.
///
/// `current` always reflects the latest re-derive (a gauge). `seen` only grows,
/// so the `total` an operator alerts on is monotonic and the warning fires once
/// per distinct `(vni, behaviour, peer, learned, derived)` — an external PE that
/// allocates a SID should page someone the first time, not on every reconcile.
async fn update_srv6_divergence(shared: &Shared, divergences: Vec<topology::Srv6Divergence>) {
    let mut st = shared.srv6_divergence.write().await;
    for d in &divergences {
        if st.seen.insert(d.clone()) {
            warn!(
                "srv6 sid divergence: vni {} {} peer {} advertised {} but this fabric \
                 derives {} — a peer is allocating SIDs rather than deriving them; the \
                 advertised SID is programmed as-is",
                d.vni, d.behavior, d.vtep, d.learned_sid, d.derived_sid
            );
        }
    }
    st.current = divergences;
}

/// Fold a fresh IRB-gate snapshot into `Shared`, announcing any newly-seen gated
/// learned L3 SID exactly once.
///
/// Mirrors [`update_srv6_divergence`]: `current` is a gauge of the fleet's present
/// L3-interop state, `seen` only grows so `total` is monotonic, and the warning fires
/// once per distinct gated SID — a third-party PE advertising an End.DT4/DT6 route the
/// datapath cannot terminate should page someone the first time, not every reconcile.
async fn update_srv6_irb_gated(shared: &Shared, gated: Vec<topology::Srv6IrbGatedSid>) {
    let mut st = shared.srv6_irb_gated.write().await;
    for g in &gated {
        if st.seen.insert(g.clone()) {
            warn!(
                "srv6 irb gate: vni {} prefix {} peer {} advertised {} ({}) but this fabric's \
                 datapath terminates only End.DT2U/DT2M — the L3 SID is refused and the derived \
                 L3-VNI End.DT2U SID {} is programmed instead (Stage 3 DT4/DT6 decap pending)",
                g.l3_vni, g.prefix, g.vtep, g.learned_sid, g.behavior, g.programmed_sid
            );
        }
    }
    st.current = gated;
}

/// Two configs are equal apart from their `version` stamp.
fn same_except_version(a: &NodeConfig, b: &NodeConfig) -> bool {
    let (mut a, mut b) = (a.clone(), b.clone());
    a.version = 0;
    b.version = 0;
    a == b
}

// ---------------------------------------------------------------------------
// Agent-facing service
// ---------------------------------------------------------------------------

struct ControlSvc {
    shared: Arc<Shared>,
    authz: Authz,
}

#[tonic::async_trait]
impl VelstraControl for ControlSvc {
    async fn get_config(
        &self,
        request: Request<NodeRequest>,
    ) -> Result<Response<NodeConfig>, Status> {
        let caller = caller_of(&request);
        let NodeRequest {
            node_id: node,
            has_config,
        } = request.into_inner();
        // A node's derived config exposes the whole fabric from its vantage — peer
        // VTEP IPs, underlay/neighbour MACs and inner IPs, policy/SG rules — so a
        // read must be scoped to the caller's own host, mirroring the write path
        // (H6). Disabled authz (no --client-ca) stays localhost-open for the
        // single-operator default.
        if !self.authz.allow_host(&caller, &node) {
            return Err(deny(&format!("get config for node {node:?}")));
        }
        let config = self.shared.config_for(&node, has_config).await;
        match &config {
            Ok(config) => info!("GetConfig({node:?}) -> v{}", config.version),
            Err(status) => info!("GetConfig({node:?}) -> {}", status.message()),
        }
        config.map(Response::new)
    }

    type WatchConfigStream = ReceiverStream<Result<NodeConfig, Status>>;

    async fn watch_config(
        &self,
        request: Request<NodeRequest>,
    ) -> Result<Response<Self::WatchConfigStream>, Status> {
        let caller = caller_of(&request);
        let NodeRequest {
            node_id: node,
            has_config,
        } = request.into_inner();
        // Same scoping as get_config: a node may only watch its own config stream.
        if !self.authz.allow_host(&caller, &node) {
            return Err(deny(&format!("watch config for node {node:?}")));
        }
        let shared = self.shared.clone();
        // Before the first look, so that no change falls in between.
        let mut notify = shared.notify.subscribe();
        // An agent that gets no config is told so at once and asks elsewhere.
        let first = match shared.config_for(&node, has_config).await {
            Ok(first) => first,
            Err(status) => {
                info!("WatchConfig({node:?}) refused: {}", status.message());
                if status.code() == Code::NotFound {
                    shared.report_unknown(&node).await;
                }
                return Err(status);
            }
        };
        info!("WatchConfig({node:?}) subscribed");
        let (tx, rx) = mpsc::channel(8);

        tokio::spawn(async move {
            let id_of = |config: &NodeConfig| (config.version, config.mark.map(|m| m.cluster));
            let mut last_sent = id_of(&first);
            if tx.send(Ok(first)).await.is_err() {
                return;
            }
            loop {
                tokio::select! {
                    changed = notify.changed() => if changed.is_err() {
                        break; // controller shutting down
                    },
                    // Without this, an agent that left would keep its task
                    // until the next change.
                    _ = tx.closed() => break,
                }
                let config = match shared.config_for(&node, has_config).await {
                    Ok(config) if id_of(&config) == last_sent => continue,
                    Ok(config) => config,
                    // Nobody knows better, so the agent may as well stay.
                    Err(status) if status.code() != Code::Unavailable => continue,
                    Err(status) => {
                        info!("WatchConfig({node:?}) ended: {}", status.message());
                        let _ = tx.send(Err(status)).await;
                        break;
                    }
                };
                last_sent = id_of(&config);
                if tx.send(Ok(config)).await.is_err() {
                    break; // agent disconnected
                }
            }
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn report_stats(&self, request: Request<StatsReport>) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        let report = request.into_inner();
        // A node reports stats only as itself, so an enrolled node cannot forge
        // another node's identity.
        if !self.authz.allow_host(&caller, &report.node_id) {
            return Err(deny(&format!("report stats for node {:?}", report.node_id)));
        }
        let active: Vec<String> = report
            .counters
            .iter()
            .filter(|c| c.value > 0)
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();
        info!("stats from {:?}: {}", report.node_id, active.join(" "));
        // Kept, not only logged. This used to end here, so every node reported
        // on a timer into a log line and nothing could be *asked* about a
        // running fabric. The node replaces its own entry: the question is what
        // it is doing now, and a history held in a controller's memory is a
        // controller that eventually stops.
        self.shared.stats.write().await.insert(
            report.node_id,
            (
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0),
                report.counters,
            ),
        );
        Ok(Response::new(Ack { ok: true }))
    }
}

// ---------------------------------------------------------------------------
// Admin service
// ---------------------------------------------------------------------------

struct AdminSvc {
    shared: Arc<Shared>,
    authz: Authz,
}

#[tonic::async_trait]
impl VelstraAdmin for AdminSvc {
    async fn set_config(
        &self,
        request: Request<SetConfigRequest>,
    ) -> Result<Response<SetConfigResponse>, Status> {
        let caller = caller_of(&request);
        let req = request.into_inner();
        // A per-node config override is a write scoped to that node.
        if !self.authz.allow_host(&caller, &req.node_id) {
            return Err(deny(&format!("set config for node {:?}", req.node_id)));
        }
        let Some(config) = req.config else {
            return Err(Status::invalid_argument("missing config"));
        };
        // Validate the pushed config the same way a file is validated.
        if let Err(e) = velstra_config::runtime_from_proto(&config) {
            return Err(Status::invalid_argument(format!("invalid config: {e}")));
        }
        info!("admin SetConfig({:?})", req.node_id);
        // These are the controller's to say, not the sender's.
        let config = NodeConfig {
            mark: None,
            intentionally_empty: false,
            ..config
        };
        let warning = {
            let state = self.shared.state.read().await;
            state.left_out(&req.node_id, &config).unwrap_or_default()
        };
        if !warning.is_empty() {
            warn!("node {:?}: {warning}", req.node_id);
        }
        self.shared.set_override(req.node_id, Some(config)).await?;
        Ok(Response::new(SetConfigResponse { ok: true, warning }))
    }

    async fn delete_config(&self, request: Request<NodeRequest>) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        let node = request.into_inner().node_id;
        if !self.authz.allow_host(&caller, &node) {
            return Err(deny(&format!("delete config for node {node:?}")));
        }
        info!("admin DeleteConfig({node:?})");
        let existed = self.shared.set_override(node, None).await?;
        Ok(Response::new(Ack { ok: existed }))
    }

    async fn get_stats(
        &self,
        request: Request<GetStatsRequest>,
    ) -> Result<Response<GetStatsResponse>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("read node statistics (admin only)"));
        }
        let wanted = request.into_inner().node_id;
        let stats = self.shared.stats.read().await;
        let nodes = stats
            .iter()
            // An empty id is "every node I have heard from". A named one that
            // has never reported comes back empty rather than as an error: a
            // node that exists and has said nothing is an ordinary thing to be,
            // and it is exactly what a reader is trying to find out.
            .filter(|(node_id, _)| wanted.is_empty() || *node_id == &wanted)
            .map(|(node_id, (at, counters))| NodeStats {
                node_id: node_id.clone(),
                counters: counters.clone(),
                reported_at_ms: *at,
            })
            .collect();
        Ok(Response::new(GetStatsResponse { nodes }))
    }

    async fn list_nodes(
        &self,
        _request: Request<ListNodesRequest>,
    ) -> Result<Response<ListNodesResponse>, Status> {
        let nodes = self.shared.node_summaries().await;
        let cluster = self.shared.cluster_summary().await;
        Ok(Response::new(ListNodesResponse { nodes, cluster }))
    }
}

// ---------------------------------------------------------------------------
// Orchestration service (Track C)
// ---------------------------------------------------------------------------

struct OrchestratorSvc {
    shared: Arc<Shared>,
    authz: Authz,
}

pub(crate) fn fmt_mac(mac: [u8; 6]) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

// Convert the gRPC orchestration specs into the replicated [`velstra_raft`]
// request form. Strings/enums only — validation happens when the request is
// applied to the topology (on every replica), so it is deterministic.
fn raft_host_spec(s: HostSpec) -> velstra_raft::HostSpec {
    velstra_raft::HostSpec {
        id: s.id.clone(),
        vtep: s.vtep.clone(),
        underlay_iface: s.underlay_iface.clone(),
        underlay_mac: s.underlay_mac.clone(),
        encap: match s.encap() {
            Encap::Geneve => EncapName::Geneve,
            Encap::Vxlan => EncapName::Vxlan,
            Encap::Srv6 => EncapName::Srv6,
        },
        udp_port: (s.udp_port != 0).then_some(s.udp_port as u16),
        underlay_mtu: (s.underlay_mtu != 0).then_some(s.underlay_mtu as u16),
        srv6_locator: s.srv6_locator.clone(),
    }
}

fn raft_network_spec(s: NetworkSpec) -> velstra_raft::NetworkSpec {
    velstra_raft::NetworkSpec {
        vni: s.vni,
        name: s.name.clone(),
        subnet: s.subnet.clone(),
        default_action: action_from_proto(s.default_action()),
        inbound_default: inbound_from_proto(s.inbound_default()),
        drop_icmp: s.drop_icmp,
        strict_link_local: s.strict_link_local,
    }
}

fn inbound_from_proto(d: ProtoInbound) -> Option<InboundDefault> {
    match d {
        ProtoInbound::Unspecified => None,
        ProtoInbound::Allow => Some(InboundDefault::Allow),
        ProtoInbound::Drop => Some(InboundDefault::Drop),
    }
}

pub(crate) fn inbound_to_proto(d: Option<InboundDefault>) -> ProtoInbound {
    match d {
        None => ProtoInbound::Unspecified,
        Some(InboundDefault::Allow) => ProtoInbound::Allow,
        Some(InboundDefault::Drop) => ProtoInbound::Drop,
    }
}

/// `allow` or `drop`, as the command line and the REST gateway spell it.
pub(crate) fn parse_inbound(text: &str) -> Result<InboundDefault> {
    match text {
        "allow" => Ok(InboundDefault::Allow),
        "drop" => Ok(InboundDefault::Drop),
        other => bail!("unknown inbound_default {other:?} (use allow or drop)"),
    }
}

fn action_from_proto(a: Action) -> ActionName {
    match a {
        Action::Drop => ActionName::Drop,
        Action::Pass => ActionName::Pass,
    }
}

// The proto Action enum has no Reject variant, so a config Reject narrows to
// Drop on the wire — mirroring `velstra_config::proto_convert`.
fn action_to_proto(a: ActionName) -> Action {
    match a {
        ActionName::Pass => Action::Pass,
        ActionName::Drop | ActionName::Reject => Action::Drop,
    }
}

fn proto_from_proto(p: Proto) -> ProtoName {
    match p {
        Proto::Tcp => ProtoName::Tcp,
        Proto::Udp => ProtoName::Udp,
        Proto::Icmp => ProtoName::Icmp,
        Proto::Icmpv6 => ProtoName::Icmpv6,
        Proto::Vrrp => ProtoName::Vrrp,
        Proto::Esp => ProtoName::Esp,
        Proto::Ah => ProtoName::Ah,
        Proto::Gre => ProtoName::Gre,
        Proto::Ospf => ProtoName::Ospf,
        Proto::Pim => ProtoName::Pim,
    }
}

fn proto_to_proto(p: ProtoName) -> Proto {
    match p {
        ProtoName::Tcp => Proto::Tcp,
        ProtoName::Udp => Proto::Udp,
        ProtoName::Icmp => Proto::Icmp,
        ProtoName::Icmpv6 => Proto::Icmpv6,
        ProtoName::Vrrp => Proto::Vrrp,
        ProtoName::Esp => Proto::Esp,
        ProtoName::Ah => Proto::Ah,
        ProtoName::Gre => Proto::Gre,
        ProtoName::Ospf => Proto::Ospf,
        ProtoName::Pim => Proto::Pim,
    }
}

fn config_rule_from_proto(r: &PortRule) -> ConfigPortRule {
    ConfigPortRule {
        name: r.name.clone(),
        src_mac: None,
        in_interface: (!r.in_interface.is_empty()).then(|| r.in_interface.clone()),
        proto: proto_from_proto(r.proto()),
        port: r.port as u16,
        action: action_from_proto(r.action()),
        log: r.log,
        src: (!r.src.is_empty()).then(|| r.src.clone()),
        dst: (!r.dst.is_empty()).then(|| r.dst.clone()),
        dst_local: false,
        limit: (r.limit != 0).then_some(r.limit),
        burst: (r.burst != 0).then_some(r.burst),
        icmp_type: (r.icmp_type != 0).then(|| r.icmp_type.min(u8::MAX as u32) as u8),
        family: (!r.family.is_empty()).then(|| r.family.clone()),
        direction: (!r.direction.is_empty()).then(|| r.direction.clone()),
    }
}

fn proto_rule_from_config(r: &ConfigPortRule) -> PortRule {
    PortRule {
        name: r.name.clone(),
        proto: proto_to_proto(r.proto) as i32,
        port: r.port as u32,
        icmp_type: u32::from(r.icmp_type.unwrap_or(0)),
        in_interface: r.in_interface.clone().unwrap_or_default(),
        family: r.family.clone().unwrap_or_default(),
        direction: r.direction.clone().unwrap_or_default(),
        action: action_to_proto(r.action) as i32,
        log: r.log,
        src: r.src.clone().unwrap_or_default(),
        dst: r.dst.clone().unwrap_or_default(),
        limit: r.limit.unwrap_or(0),
        burst: r.burst.unwrap_or(0),
        src_mac: r.src_mac.clone().unwrap_or_default(),
    }
}

// Convert a gRPC security-group spec into the replicated raft form (validation
// happens when applied to the topology, on every replica). Mirrors
// `raft_network_spec`.
fn raft_security_group_spec(s: SecurityGroupSpec) -> velstra_raft::SecurityGroupSpec {
    velstra_raft::SecurityGroupSpec {
        name: s.name.clone(),
        default_action: action_from_proto(s.default_action()),
        inbound_default: inbound_from_proto(s.inbound_default()),
        egress_default_drop: s.egress_default_drop,
        drop_icmp: s.drop_icmp,
        stateful: s.stateful,
        blocklist: s.blocklist.clone(),
        rules: s.rules.iter().map(config_rule_from_proto).collect(),
    }
}

fn raft_ip_vrf_spec(s: IpVrfSpec) -> velstra_raft::IpVrfSpec {
    velstra_raft::IpVrfSpec {
        l3_vni: s.l3_vni,
        name: s.name,
        gateway_mac: s.gateway_mac,
        networks: s.networks,
    }
}

/// An IP-VRF as reported by ListIpVrfs. The spec message doubles as the info
/// message: unlike a security group, a VRF has no controller-derived field, so a
/// separate one would only be a copy that can drift.
fn ip_vrf_to_spec(v: &velstra_orchestrator::IpVrf) -> IpVrfSpec {
    IpVrfSpec {
        l3_vni: v.l3_vni,
        name: v.name.clone(),
        gateway_mac: fmt_mac(v.gateway_mac),
        networks: v.networks.clone(),
    }
}

pub(crate) fn raft_load_balancer_spec(s: LoadBalancerSpec) -> velstra_raft::LoadBalancerSpec {
    let proto = proto_from_proto(s.proto());
    velstra_raft::LoadBalancerSpec {
        id: s.id,
        vni: s.vni,
        vip: s.vip,
        port: s.port as u16,
        proto,
        members: s
            .members
            .into_iter()
            .map(|m| velstra_raft::LbMemberSpec {
                port_id: m.port_id,
                port: m.port as u16,
                // Absent is the default a client that never heard of draining
                // means: take new connections.
                draining: m.draining.unwrap_or(false),
            })
            .collect(),
        client_affinity: s.client_affinity.unwrap_or(false),
    }
}

/// A load balancer as reported by ListLoadBalancers. Like an IP-VRF, every field
/// is operator-supplied, so the spec message doubles as the info message.
fn lb_to_spec(lb: &velstra_orchestrator::LoadBalancer) -> LoadBalancerSpec {
    LoadBalancerSpec {
        id: lb.id.clone(),
        vni: lb.vni,
        vip: lb.vip.to_string(),
        port: lb.port as u32,
        proto: proto_to_proto(lb.proto) as i32,
        members: lb
            .members
            .iter()
            .map(|m| LbMember {
                port_id: m.port_id.clone(),
                port: m.port as u32,
                draining: Some(m.draining),
            })
            .collect(),
        client_affinity: Some(lb.client_affinity),
    }
}

fn sg_to_info(g: &velstra_orchestrator::SecurityGroup) -> SecurityGroupInfo {
    SecurityGroupInfo {
        name: g.name.clone(),
        policy_id: g.policy_id(),
        default_action: action_to_proto(g.default_action) as i32,
        egress_default_drop: g.closes_inbound(),
        inbound_default: inbound_to_proto(g.inbound_default) as i32,
        drop_icmp: g.drop_icmp,
        stateful: g.tracks_connections(),
        blocklist: g.blocklist.clone(),
        rules: g.rules.iter().map(proto_rule_from_config).collect(),
    }
}

fn port_record_to_info(p: velstra_raft::PortRecord) -> PortInfo {
    PortInfo {
        id: p.id,
        vni: p.vni,
        host: p.host,
        ip: p.ip,
        mac: p.mac,
        tap: p.tap,
        rate_limit_mbit: p.rate_limit_mbit,
        router: p.router,
    }
}

// Convert a gRPC subnet spec into the replicated raft form (empty strings map to
// `None`; validation happens when applied to the topology, on every replica).
fn raft_subnet_spec(s: SubnetSpec) -> velstra_raft::SubnetSpec {
    let opt = |v: String| (!v.is_empty()).then_some(v);
    velstra_raft::SubnetSpec {
        id: s.id,
        vni: s.vni,
        cidr: s.cidr,
        gateway: opt(s.gateway),
        pool_start: opt(s.pool_start),
        pool_end: opt(s.pool_end),
        enable_dhcp: s.enable_dhcp,
    }
}

fn subnet_cidr_to_string(c: &velstra_orchestrator::SubnetCidr) -> String {
    match c {
        velstra_orchestrator::SubnetCidr::V4(c) => c.to_string(),
        velstra_orchestrator::SubnetCidr::V6(c) => c.to_string(),
    }
}

fn subnet_to_info(s: &velstra_orchestrator::Subnet) -> SubnetInfo {
    let (pool_start, pool_end) = match s.pool {
        Some(r) => (r.start.to_string(), r.end.to_string()),
        None => (String::new(), String::new()),
    };
    SubnetInfo {
        id: s.id.clone(),
        vni: s.vni,
        cidr: subnet_cidr_to_string(&s.cidr),
        gateway: s.gateway.map(|g| g.to_string()).unwrap_or_default(),
        pool_start,
        pool_end,
        enable_dhcp: s.enable_dhcp,
    }
}

fn fip_to_info(f: &velstra_orchestrator::FloatingIp) -> FloatingIpInfo {
    FloatingIpInfo {
        id: f.id.clone(),
        vni: f.vni,
        subnet_id: f.subnet_id.clone(),
        addr: f.addr.to_string(),
        assoc_port: f
            .association
            .as_ref()
            .map(|a| a.port_id.clone())
            .unwrap_or_default(),
        assoc_fixed: f
            .association
            .as_ref()
            .map(|a| a.fixed_addr.to_string())
            .unwrap_or_default(),
    }
}

fn fip_record_to_info(r: velstra_raft::FloatingIpRecord) -> FloatingIpInfo {
    FloatingIpInfo {
        id: r.id,
        vni: r.vni,
        subnet_id: r.subnet_id,
        addr: r.addr,
        assoc_port: r.assoc_port.unwrap_or_default(),
        assoc_fixed: r.assoc_fixed.unwrap_or_default(),
    }
}

/// Writes go to the leader.
fn must_lead(raft: &velstra_raft::RaftNode) -> Result<(), Status> {
    if raft.is_leader() {
        return Ok(());
    }
    Err(Status::failed_precondition(format!(
        "not the leader; current leader is node {:?} — send writes there",
        raft.current_leader()
    )))
}

/// Whether the cluster took a change of its settings.
fn accepted(answer: Result<velstra_raft::TopoResponse>) -> Result<(), Status> {
    let answer = answer.map_err(|e| Status::unavailable(format!("{e:#}")))?;
    match answer.error {
        Some(error) => Err(Status::aborted(error)),
        None => Ok(()),
    }
}

/// The policy id a new port gets: the group named, or the id given.
///
/// Resolved before the request is replicated, so that the log keeps its format
/// and controllers of different versions apply the same thing.
pub(crate) async fn port_policy(
    shared: &Shared,
    policy: Option<u32>,
    group: Option<&str>,
) -> Result<Option<u32>> {
    let Some(name) = group else {
        return Ok(policy);
    };
    let id = shared
        .with_topology(|t| t.security_group(name).map(|g| g.policy_id()))
        .await
        .ok_or_else(|| anyhow::anyhow!("unknown security group {name:?}"))?;
    if policy.is_some_and(|given| given != id) {
        bail!("policy and security_group name different policies");
    }
    Ok(Some(id))
}

/// Creating a port that exists returns it as it is. Whoever asked for a group
/// must not take that for the group being in force.
pub(crate) async fn check_port_group(shared: &Shared, port_id: &str, group: &str) -> Result<()> {
    let bound = shared
        .with_topology(|t| {
            let wanted = t.security_group(group).map(|g| g.policy_id());
            t.ports()
                .iter()
                .any(|p| p.id == port_id && wanted.is_some() && p.policy == wanted)
        })
        .await;
    if !bound {
        bail!("port {port_id:?} exists and is not in security group {group:?}; bind it instead");
    }
    Ok(())
}

/// Apply a fabric mutation, in whichever mode the controller runs:
/// - **cluster mode**: propose through Raft (leader only; a follower returns a
///   redirect to the current leader). The Raft apply-notification task re-derives.
/// - **single-controller mode**: apply to the local model and re-derive inline.
async fn propose(
    shared: &Shared,
    req: velstra_raft::TopoRequest,
) -> Result<velstra_raft::TopoResponse, Status> {
    if let Some(raft) = &shared.raft {
        must_lead(raft)?;
        raft.propose(req)
            .await
            .map_err(|e| Status::internal(e.to_string()))
    } else {
        let resp = {
            let mut topo = shared.topology.write().await;
            velstra_raft::apply(&mut topo, &req)
        };
        derive(shared, shared.topology_path.as_deref())
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(resp)
    }
}

fn port_to_info(p: &velstra_orchestrator::Port) -> PortInfo {
    PortInfo {
        id: p.id.clone(),
        vni: p.vni,
        host: p.host.clone(),
        ip: p.ip.to_string(),
        mac: fmt_mac(p.mac),
        tap: p.tap.clone(),
        rate_limit_mbit: p.rate_limit_mbit,
        router: p.router,
    }
}

#[tonic::async_trait]
impl VelstraOrchestrator for OrchestratorSvc {
    async fn get_leader(
        &self,
        request: Request<LeaderRequest>,
    ) -> Result<Response<LeaderResponse>, Status> {
        if !self.authz.allow_leader_probe(&caller_of(&request)) {
            return Err(deny("discover the leader"));
        }
        let response = match &self.shared.raft {
            Some(raft) => LeaderResponse {
                leader: raft.is_leader(),
                node_id: raft.id,
                leader_id: raft.current_leader().unwrap_or_default(),
            },
            None => LeaderResponse {
                leader: true,
                node_id: 0,
                leader_id: 0,
            },
        };
        Ok(Response::new(response))
    }

    async fn add_host(&self, request: Request<HostSpec>) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        let spec = request.into_inner();
        // Registering/updating a host is a write scoped to that host id — this
        // is the VTEP-impersonation vector (idempotent AddHost), so a node may
        // only (re)register itself.
        if !self.authz.allow_host(&caller, &spec.id) {
            return Err(deny(&format!("add/update host {:?}", spec.id)));
        }
        info!("AddHost({:?})", spec.id);
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::AddHost(raft_host_spec(spec)),
        )
        .await?;
        if !resp.ok {
            return Err(Status::invalid_argument(resp.error.unwrap_or_default()));
        }
        Ok(Response::new(Ack { ok: true }))
    }

    async fn add_network(&self, request: Request<NetworkSpec>) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("define networks (admin only)"));
        }
        let spec = request.into_inner();
        info!("AddNetwork(vni {} {:?})", spec.vni, spec.name);
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::AddNetwork(raft_network_spec(spec)),
        )
        .await?;
        if !resp.ok {
            return Err(Status::invalid_argument(resp.error.unwrap_or_default()));
        }
        Ok(Response::new(Ack { ok: true }))
    }

    async fn create_port(
        &self,
        request: Request<CreatePortRequest>,
    ) -> Result<Response<PortInfo>, Status> {
        let caller = caller_of(&request);
        let req = request.into_inner();
        // Creating a port lands a tap on a specific host — a node may only place
        // ports on itself.
        if !self.authz.allow_host(&caller, &req.host) {
            return Err(deny(&format!("create ports on host {:?}", req.host)));
        }
        info!("CreatePort(vni {} on {:?})", req.network, req.host);
        let policy = port_policy(&self.shared, req.policy, req.security_group.as_deref())
            .await
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::CreatePort {
                vni: req.network,
                host: req.host,
                tap: req.tap,
                ip: (!req.ip.is_empty()).then_some(req.ip),
                policy,
                mac: req.mac,
                router: req.router,
            },
        )
        .await?;
        if !resp.ok {
            return Err(Status::invalid_argument(resp.error.unwrap_or_default()));
        }
        let port = resp
            .port
            .ok_or_else(|| Status::internal("create_port returned no port"))?;
        if let Some(group) = &req.security_group {
            check_port_group(&self.shared, &port.id, group)
                .await
                .map_err(|e| Status::failed_precondition(e.to_string()))?;
        }
        Ok(Response::new(port_record_to_info(port)))
    }

    async fn remove_port(
        &self,
        request: Request<RemovePortRequest>,
    ) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        let id = request.into_inner().id;
        // A port id doesn't name its owning host here, so removing one is
        // admin-only rather than node-scoped.
        if !self.authz.allow_admin(&caller) {
            return Err(deny("remove ports (admin only)"));
        }
        info!("RemovePort({id:?})");
        let resp = propose(&self.shared, velstra_raft::TopoRequest::RemovePort { id }).await?;
        Ok(Response::new(Ack { ok: resp.ok }))
    }

    async fn limit_port(
        &self,
        request: Request<LimitPortRequest>,
    ) -> Result<Response<PortInfo>, Status> {
        let caller = caller_of(&request);
        // A port id doesn't name its owning host here, so a ceiling is
        // admin-only (same rationale as RemovePort).
        if !self.authz.allow_admin(&caller) {
            return Err(deny("set port rate limits (admin only)"));
        }
        let req = request.into_inner();
        info!("LimitPort({:?} -> {:?})", req.id, req.rate_limit_mbit);
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::SetPortRateLimit {
                port_id: req.id,
                mbit: req.rate_limit_mbit,
            },
        )
        .await?;
        if !resp.ok {
            return Err(Status::invalid_argument(resp.error.unwrap_or_default()));
        }
        let port = resp
            .port
            .ok_or_else(|| Status::internal("limit_port returned no port"))?;
        Ok(Response::new(port_record_to_info(port)))
    }

    async fn migrate_port(
        &self,
        request: Request<MigratePortRequest>,
    ) -> Result<Response<PortInfo>, Status> {
        let caller = caller_of(&request);
        // Migration moves a port between hosts (two owners), so it is admin-only.
        if !self.authz.allow_admin(&caller) {
            return Err(deny("migrate ports (admin only)"));
        }
        let req = request.into_inner();
        info!("MigratePort({:?} -> {:?})", req.id, req.host);
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::MigratePort {
                id: req.id,
                host: req.host,
                tap: req.tap,
            },
        )
        .await?;
        if !resp.ok {
            return Err(Status::invalid_argument(resp.error.unwrap_or_default()));
        }
        let port = resp
            .port
            .ok_or_else(|| Status::internal("migrate_port returned no port"))?;
        Ok(Response::new(port_record_to_info(port)))
    }

    async fn list_ports(
        &self,
        _request: Request<ListPortsRequest>,
    ) -> Result<Response<ListPortsResponse>, Status> {
        // Read from the Raft state machine in cluster mode, else the local model.
        let ports = if let Some(raft) = &self.shared.raft {
            raft.topology()
                .await
                .ports()
                .iter()
                .map(port_to_info)
                .collect()
        } else {
            self.shared
                .topology
                .read()
                .await
                .ports()
                .iter()
                .map(port_to_info)
                .collect()
        };
        Ok(Response::new(ListPortsResponse { ports }))
    }

    async fn adopt_restored_state(
        &self,
        request: Request<AdoptRestoredStateRequest>,
    ) -> Result<Response<Ack>, Status> {
        if !self.authz.allow_admin(&caller_of(&request)) {
            return Err(deny("adopt a restored state (admin only)"));
        }
        warn!("AdoptRestoredState: agents will go back to this cluster's state");
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Status::failed_precondition("this controller's clock is before 1970"))?
            .as_secs();
        let Some(raft) = &self.shared.raft else {
            let reason = "only a cluster has a state to restore";
            return Err(Status::failed_precondition(reason));
        };
        must_lead(raft)?;
        accepted(raft.adopt_restored_state(epoch).await)?;
        Ok(Response::new(Ack { ok: true }))
    }

    async fn new_cluster_id(
        &self,
        request: Request<NewClusterIdRequest>,
    ) -> Result<Response<Ack>, Status> {
        if !self.authz.allow_admin(&caller_of(&request)) {
            return Err(deny("give the cluster a new ID (admin only)"));
        }
        let Some(raft) = &self.shared.raft else {
            return Err(Status::failed_precondition("only a cluster has an ID"));
        };
        must_lead(raft)?;
        let mut without = request.into_inner().without;
        without.sort_unstable();
        without.dedup();
        accepted(raft.set_new_id(&without).await)?;
        warn!("NewClusterId: the cluster has a new ID, given without controller {without:?}");
        Ok(Response::new(Ack { ok: true }))
    }

    async fn remove_host(
        &self,
        request: Request<RemoveHostRequest>,
    ) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        let id = request.into_inner().id;
        if !self.authz.allow_host(&caller, &id) {
            return Err(deny(&format!("remove host {id:?}")));
        }
        info!("RemoveHost({id:?})");
        let request = velstra_raft::TopoRequest::RemoveHost { id, instead: None };
        let resp = propose(&self.shared, request).await?;
        if !resp.ok {
            return Err(Status::failed_precondition(resp.error.unwrap_or_default()));
        }
        Ok(Response::new(Ack { ok: true }))
    }

    async fn remove_network(
        &self,
        request: Request<RemoveNetworkRequest>,
    ) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("remove networks (admin only)"));
        }
        let vni = request.into_inner().vni;
        info!("RemoveNetwork({vni})");
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::RemoveNetwork { vni },
        )
        .await?;
        if !resp.ok {
            return Err(Status::failed_precondition(resp.error.unwrap_or_default()));
        }
        Ok(Response::new(Ack { ok: true }))
    }

    async fn add_security_group(
        &self,
        request: Request<SecurityGroupSpec>,
    ) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("define security groups (admin only)"));
        }
        let spec = request.into_inner();
        info!("AddSecurityGroup({:?})", spec.name);
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::AddSecurityGroup(raft_security_group_spec(spec)),
        )
        .await?;
        if !resp.ok {
            return Err(Status::invalid_argument(resp.error.unwrap_or_default()));
        }
        Ok(Response::new(Ack { ok: true }))
    }

    async fn remove_security_group(
        &self,
        request: Request<RemoveSecurityGroupRequest>,
    ) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("remove security groups (admin only)"));
        }
        let name = request.into_inner().name;
        info!("RemoveSecurityGroup({name:?})");
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::RemoveSecurityGroup { name },
        )
        .await?;
        if !resp.ok {
            return Err(Status::failed_precondition(resp.error.unwrap_or_default()));
        }
        Ok(Response::new(Ack { ok: true }))
    }

    async fn bind_port_security_group(
        &self,
        request: Request<BindPortSecurityGroupRequest>,
    ) -> Result<Response<PortInfo>, Status> {
        let caller = caller_of(&request);
        // A port id doesn't name its owning host here, so binding is admin-only
        // (same rationale as RemovePort).
        if !self.authz.allow_admin(&caller) {
            return Err(deny("bind ports to security groups (admin only)"));
        }
        let req = request.into_inner();
        info!(
            "BindPortSecurityGroup({:?} -> {:?})",
            req.port_id, req.group
        );
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::SetPortSecurityGroup {
                port_id: req.port_id,
                group: req.group,
            },
        )
        .await?;
        if !resp.ok {
            return Err(Status::invalid_argument(resp.error.unwrap_or_default()));
        }
        let port = resp
            .port
            .ok_or_else(|| Status::internal("bind_port_security_group returned no port"))?;
        Ok(Response::new(port_record_to_info(port)))
    }

    async fn list_security_groups(
        &self,
        _request: Request<ListSecurityGroupsRequest>,
    ) -> Result<Response<ListSecurityGroupsResponse>, Status> {
        // Read from the Raft state machine in cluster mode, else the local model.
        let groups = if let Some(raft) = &self.shared.raft {
            raft.topology()
                .await
                .security_groups()
                .map(sg_to_info)
                .collect()
        } else {
            self.shared
                .topology
                .read()
                .await
                .security_groups()
                .map(sg_to_info)
                .collect()
        };
        Ok(Response::new(ListSecurityGroupsResponse { groups }))
    }

    // --- Tenant IP-VRFs (B7) ------------------------------------------------

    async fn add_ip_vrf(&self, request: Request<IpVrfSpec>) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("define IP-VRFs (admin only)"));
        }
        let spec = request.into_inner();
        info!("AddIpVrf({:?} l3vni {})", spec.name, spec.l3_vni);
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::AddIpVrf(raft_ip_vrf_spec(spec)),
        )
        .await?;
        if !resp.ok {
            return Err(Status::invalid_argument(resp.error.unwrap_or_default()));
        }
        Ok(Response::new(Ack { ok: true }))
    }

    async fn remove_ip_vrf(
        &self,
        request: Request<RemoveIpVrfRequest>,
    ) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("remove IP-VRFs (admin only)"));
        }
        let l3_vni = request.into_inner().l3_vni;
        info!("RemoveIpVrf({l3_vni})");
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::RemoveIpVrf { l3_vni },
        )
        .await?;
        if !resp.ok {
            return Err(Status::failed_precondition(resp.error.unwrap_or_default()));
        }
        Ok(Response::new(Ack { ok: true }))
    }

    async fn list_ip_vrfs(
        &self,
        _request: Request<ListIpVrfsRequest>,
    ) -> Result<Response<ListIpVrfsResponse>, Status> {
        // Read from the Raft state machine in cluster mode, else the local model.
        let ip_vrfs = if let Some(raft) = &self.shared.raft {
            raft.topology()
                .await
                .ip_vrfs()
                .map(ip_vrf_to_spec)
                .collect()
        } else {
            self.shared
                .topology
                .read()
                .await
                .ip_vrfs()
                .map(ip_vrf_to_spec)
                .collect()
        };
        Ok(Response::new(ListIpVrfsResponse { ip_vrfs }))
    }

    // --- Load-balanced services (D2 LBaaS) ----------------------------------

    async fn add_load_balancer(
        &self,
        request: Request<LoadBalancerSpec>,
    ) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("define load balancers (admin only)"));
        }
        let spec = request.into_inner();
        info!("AddLoadBalancer({:?} {}:{})", spec.id, spec.vip, spec.port);
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::AddLoadBalancer(raft_load_balancer_spec(spec)),
        )
        .await?;
        if !resp.ok {
            return Err(Status::invalid_argument(resp.error.unwrap_or_default()));
        }
        Ok(Response::new(Ack { ok: true }))
    }

    async fn remove_load_balancer(
        &self,
        request: Request<RemoveLoadBalancerRequest>,
    ) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("remove load balancers (admin only)"));
        }
        let id = request.into_inner().id;
        info!("RemoveLoadBalancer({id:?})");
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::RemoveLoadBalancer { id },
        )
        .await?;
        if !resp.ok {
            return Err(Status::failed_precondition(resp.error.unwrap_or_default()));
        }
        Ok(Response::new(Ack { ok: true }))
    }

    async fn list_load_balancers(
        &self,
        _request: Request<ListLoadBalancersRequest>,
    ) -> Result<Response<ListLoadBalancersResponse>, Status> {
        // Read from the Raft state machine in cluster mode, else the local model.
        let load_balancers = if let Some(raft) = &self.shared.raft {
            raft.topology()
                .await
                .load_balancers()
                .map(lb_to_spec)
                .collect()
        } else {
            self.shared
                .topology
                .read()
                .await
                .load_balancers()
                .map(lb_to_spec)
                .collect()
        };
        Ok(Response::new(ListLoadBalancersResponse { load_balancers }))
    }

    // --- Subnets + IPAM (D2) ------------------------------------------------

    async fn add_subnet(&self, request: Request<SubnetSpec>) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("define subnets (admin only)"));
        }
        let spec = request.into_inner();
        info!("AddSubnet({:?} vni {})", spec.id, spec.vni);
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::AddSubnet(raft_subnet_spec(spec)),
        )
        .await?;
        if !resp.ok {
            return Err(Status::invalid_argument(resp.error.unwrap_or_default()));
        }
        Ok(Response::new(Ack { ok: true }))
    }

    async fn remove_subnet(
        &self,
        request: Request<RemoveSubnetRequest>,
    ) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("remove subnets (admin only)"));
        }
        let id = request.into_inner().id;
        info!("RemoveSubnet({id:?})");
        let resp = propose(&self.shared, velstra_raft::TopoRequest::RemoveSubnet { id }).await?;
        if !resp.ok {
            return Err(Status::failed_precondition(resp.error.unwrap_or_default()));
        }
        Ok(Response::new(Ack { ok: true }))
    }

    async fn list_subnets(
        &self,
        _request: Request<ListSubnetsRequest>,
    ) -> Result<Response<ListSubnetsResponse>, Status> {
        let subnets = if let Some(raft) = &self.shared.raft {
            raft.topology()
                .await
                .subnets()
                .map(subnet_to_info)
                .collect()
        } else {
            self.shared
                .topology
                .read()
                .await
                .subnets()
                .map(subnet_to_info)
                .collect()
        };
        Ok(Response::new(ListSubnetsResponse { subnets }))
    }

    async fn bind_port_subnet(
        &self,
        request: Request<BindPortSubnetRequest>,
    ) -> Result<Response<PortAddrInfo>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("bind ports to subnets (admin only)"));
        }
        let req = request.into_inner();
        let subnet_id = req.subnet_id.clone();
        info!("BindPortSubnet({:?} -> {:?})", req.port_id, subnet_id);
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::BindPortSubnet {
                port_id: req.port_id,
                subnet_id: req.subnet_id,
                ip: (!req.ip.is_empty()).then_some(req.ip),
            },
        )
        .await?;
        if !resp.ok {
            return Err(Status::invalid_argument(resp.error.unwrap_or_default()));
        }
        let addr = resp
            .addr
            .ok_or_else(|| Status::internal("bind_port_subnet returned no address"))?;
        Ok(Response::new(PortAddrInfo { subnet_id, addr }))
    }

    async fn unbind_port_address(
        &self,
        request: Request<UnbindPortAddressRequest>,
    ) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("unbind port addresses (admin only)"));
        }
        let req = request.into_inner();
        info!("UnbindPortAddress({:?} {})", req.port_id, req.addr);
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::UnbindPortAddress {
                port_id: req.port_id,
                subnet_id: req.subnet_id,
                addr: req.addr,
            },
        )
        .await?;
        if !resp.ok {
            return Err(Status::failed_precondition(resp.error.unwrap_or_default()));
        }
        Ok(Response::new(Ack { ok: true }))
    }

    async fn allocate_address(
        &self,
        request: Request<AllocateAddressRequest>,
    ) -> Result<Response<AllocateAddressResponse>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("allocate addresses (admin only)"));
        }
        let req = request.into_inner();
        let subnet_id = req.subnet_id.clone();
        info!("AllocateAddress({subnet_id:?})");
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::AllocateAddress {
                subnet_id: req.subnet_id,
                ip: (!req.ip.is_empty()).then_some(req.ip),
            },
        )
        .await?;
        if !resp.ok {
            return Err(Status::invalid_argument(resp.error.unwrap_or_default()));
        }
        let addr = resp
            .addr
            .ok_or_else(|| Status::internal("allocate_address returned no address"))?;
        Ok(Response::new(AllocateAddressResponse { subnet_id, addr }))
    }

    async fn release_address(
        &self,
        request: Request<ReleaseAddressRequest>,
    ) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("release addresses (admin only)"));
        }
        let req = request.into_inner();
        info!("ReleaseAddress({:?} {})", req.subnet_id, req.addr);
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::ReleaseAddress {
                subnet_id: req.subnet_id,
                addr: req.addr,
            },
        )
        .await?;
        if !resp.ok {
            return Err(Status::failed_precondition(resp.error.unwrap_or_default()));
        }
        Ok(Response::new(Ack { ok: true }))
    }

    // --- Floating IPs (B6) --------------------------------------------------

    async fn allocate_floating_ip(
        &self,
        request: Request<AllocateFloatingIpRequest>,
    ) -> Result<Response<FloatingIpInfo>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("allocate floating ips (admin only)"));
        }
        let req = request.into_inner();
        info!("AllocateFloatingIp({:?})", req.subnet_id);
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::AllocateFloatingIp {
                subnet_id: req.subnet_id,
                ip: (!req.ip.is_empty()).then_some(req.ip),
            },
        )
        .await?;
        if !resp.ok {
            return Err(Status::invalid_argument(resp.error.unwrap_or_default()));
        }
        let f = resp
            .floating
            .ok_or_else(|| Status::internal("allocate_floating_ip returned no floating ip"))?;
        Ok(Response::new(fip_record_to_info(f)))
    }

    async fn associate_floating_ip(
        &self,
        request: Request<AssociateFloatingIpRequest>,
    ) -> Result<Response<FloatingIpInfo>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("associate floating ips (admin only)"));
        }
        let req = request.into_inner();
        info!("AssociateFloatingIp({:?} -> {:?})", req.id, req.port_id);
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::AssociateFloatingIp {
                id: req.id,
                port_id: req.port_id,
                fixed_addr: req.fixed_addr,
            },
        )
        .await?;
        if !resp.ok {
            return Err(Status::invalid_argument(resp.error.unwrap_or_default()));
        }
        let f = resp
            .floating
            .ok_or_else(|| Status::internal("associate_floating_ip returned no floating ip"))?;
        Ok(Response::new(fip_record_to_info(f)))
    }

    async fn disassociate_floating_ip(
        &self,
        request: Request<DisassociateFloatingIpRequest>,
    ) -> Result<Response<FloatingIpInfo>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("disassociate floating ips (admin only)"));
        }
        let id = request.into_inner().id;
        info!("DisassociateFloatingIp({id:?})");
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::DisassociateFloatingIp { id },
        )
        .await?;
        if !resp.ok {
            return Err(Status::invalid_argument(resp.error.unwrap_or_default()));
        }
        let f = resp
            .floating
            .ok_or_else(|| Status::internal("disassociate_floating_ip returned no floating ip"))?;
        Ok(Response::new(fip_record_to_info(f)))
    }

    async fn release_floating_ip(
        &self,
        request: Request<ReleaseFloatingIpRequest>,
    ) -> Result<Response<Ack>, Status> {
        let caller = caller_of(&request);
        if !self.authz.allow_admin(&caller) {
            return Err(deny("release floating ips (admin only)"));
        }
        let id = request.into_inner().id;
        info!("ReleaseFloatingIp({id:?})");
        let resp = propose(
            &self.shared,
            velstra_raft::TopoRequest::ReleaseFloatingIp { id },
        )
        .await?;
        if !resp.ok {
            return Err(Status::failed_precondition(resp.error.unwrap_or_default()));
        }
        Ok(Response::new(Ack { ok: true }))
    }

    async fn list_floating_ips(
        &self,
        _request: Request<ListFloatingIpsRequest>,
    ) -> Result<Response<ListFloatingIpsResponse>, Status> {
        let floating_ips = if let Some(raft) = &self.shared.raft {
            raft.topology()
                .await
                .floating_ips()
                .map(fip_to_info)
                .collect()
        } else {
            self.shared
                .topology
                .read()
                .await
                .floating_ips()
                .map(fip_to_info)
                .collect()
        };
        Ok(Response::new(ListFloatingIpsResponse { floating_ips }))
    }
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    match Cli::parse().command {
        Command::Serve(args) => serve(*args).await,
        Command::Admin(args) => admin(args).await,
        Command::Orch(args) => orch(args).await,
    }
}

/// Build the agent-channel TLS config from the serve args, if any.
fn server_tls(args: &ServeArgs) -> Result<Option<ServerTlsConfig>> {
    let (Some(cert), Some(key)) = (&args.tls_cert, &args.tls_key) else {
        return Ok(None);
    };
    let identity = Identity::from_pem(
        std::fs::read(cert).with_context(|| format!("reading {}", cert.display()))?,
        std::fs::read(key).with_context(|| format!("reading {}", key.display()))?,
    );
    let mut tls = ServerTlsConfig::new().identity(identity);
    if let Some(ca) = &args.client_ca {
        let ca = std::fs::read(ca).with_context(|| format!("reading {}", ca.display()))?;
        tls = tls.client_ca_root(Certificate::from_pem(ca));
        info!("agent channel: mTLS (client certificates required)");
    } else {
        info!("agent channel: TLS (no client-cert verification)");
    }
    Ok(Some(tls))
}

/// Build the client TLS config used to dial Raft peers, from the same cert
/// material as the agent/admin channels. TLS is enabled exactly when a server
/// cert+key are configured (so securing the agent channel secures Raft too);
/// mTLS is added when a `--client-ca` is present (all controllers share that CA
/// in this model, so it doubles as the peer-verification CA). Returns `None`
/// (plaintext, legacy) when no cert is configured — dev / single-node.
fn raft_client_tls(args: &ServeArgs) -> Result<Option<ClientTlsConfig>> {
    let (Some(cert), Some(key)) = (&args.tls_cert, &args.tls_key) else {
        return Ok(None);
    };
    let Some(ca) = &args.client_ca else {
        // A server cert with no shared CA can't authenticate peers to each
        // other; require --client-ca to turn on Raft TLS rather than trusting
        // the system roots for internal peers.
        return Ok(None);
    };
    let ca = std::fs::read(ca).with_context(|| format!("reading {}", ca.display()))?;
    let identity = Identity::from_pem(
        std::fs::read(cert).with_context(|| format!("reading {}", cert.display()))?,
        std::fs::read(key).with_context(|| format!("reading {}", key.display()))?,
    );
    let mut tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca))
        .identity(identity);
    if let Some(domain) = &args.raft_tls_domain {
        tls = tls.domain_name(domain);
    }
    Ok(Some(tls))
}

/// Parse `--peer id=host:port` entries into a member map; default to a
/// single-node cluster of `self_id` at `self_addr` if none are given.
fn parse_peers(peers: &[String], self_id: u64, self_addr: &str) -> Result<BTreeMap<u64, String>> {
    let mut members = BTreeMap::new();
    for p in peers {
        let (id, addr) = p
            .split_once('=')
            .ok_or_else(|| anyhow!("--peer must be id=host:port, got {p:?}"))?;
        let id: u64 = id
            .parse()
            .with_context(|| format!("bad peer id in {p:?}"))?;
        members.insert(id, addr.to_string());
    }
    if members.is_empty() {
        members.insert(self_id, self_addr.to_string());
    }
    Ok(members)
}

/// Parse `--rest-token CN=TOKEN` entries into a `token → CN` lookup map (the
/// bearer-token stand-in for an mTLS client-cert CN on the REST gateway).
fn parse_rest_tokens(specs: &[String]) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();
    for spec in specs {
        let (cn, token) = spec
            .split_once('=')
            .ok_or_else(|| anyhow!("--rest-token must be CN=TOKEN, got {spec:?}"))?;
        if cn.is_empty() || token.is_empty() {
            bail!("--rest-token {spec:?} has an empty CN or token");
        }
        map.insert(token.to_string(), cn.to_string());
    }
    Ok(map)
}

/// Build the REST gateway's rustls `ServerConfig` from the same PEM material as
/// the gRPC channel (`--tls-cert`/`--tls-key`). When `client_ca` is set, clients
/// must present a certificate signed by it — transport-level mTLS, so only
/// fabric-CA peers can open the connection. The ring crypto provider is selected
/// explicitly (not via a process-wide default), matching the tonic stack so the
/// two TLS servers in this process never fight over a global provider.
fn load_rest_server_config(
    cert: &Path,
    key: &Path,
    client_ca: Option<&Path>,
) -> Result<rustls::ServerConfig> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let cert_bytes = std::fs::read(cert).with_context(|| format!("reading {}", cert.display()))?;
    let key_bytes = std::fs::read(key).with_context(|| format!("reading {}", key.display()))?;

    let cert_chain: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_bytes.as_slice())
            .collect::<Result<_, _>>()
            .with_context(|| format!("parsing certificates in {}", cert.display()))?;
    if cert_chain.is_empty() {
        bail!("no certificates found in {}", cert.display());
    }
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_bytes.as_slice())
        .with_context(|| format!("parsing private key in {}", key.display()))?
        .ok_or_else(|| anyhow!("no private key found in {}", key.display()))?;

    // rustls 0.23.48 deprecates the ring provider because it has no
    // post-quantum key exchange. Moving to aws-lc-rs is a separate decision
    // (a C toolchain in every build); until then ring stays, deliberately.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("rustls protocol versions")?;

    let config = if let Some(ca) = client_ca {
        let ca_bytes = std::fs::read(ca).with_context(|| format!("reading {}", ca.display()))?;
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls_pemfile::certs(&mut ca_bytes.as_slice()) {
            let c = c.with_context(|| format!("parsing CA in {}", ca.display()))?;
            roots
                .add(c)
                .with_context(|| format!("adding CA from {}", ca.display()))?;
        }
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .context("building client-certificate verifier")?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(cert_chain, key)
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(cert_chain, key)
    }
    .context("building REST server TLS config")?;

    Ok(config)
}

/// The REST gateway's TLS decision, factored out of [`ServeArgs`] so it is unit
/// testable: HTTPS reusing the agent-channel certs whenever both are set and
/// `plaintext` is false; `None` (plaintext) otherwise — no certs, only one of the
/// pair, or the explicit `--rest-plaintext` opt-out.
fn rest_tls_decision(
    tls_cert: Option<&Path>,
    tls_key: Option<&Path>,
    client_ca: Option<&Path>,
    plaintext: bool,
) -> Result<Option<Arc<rustls::ServerConfig>>> {
    if plaintext {
        return Ok(None);
    }
    let (Some(cert), Some(key)) = (tls_cert, tls_key) else {
        return Ok(None);
    };
    Ok(Some(Arc::new(load_rest_server_config(
        cert, key, client_ca,
    )?)))
}

/// The REST gateway's TLS config from the serve args (see [`rest_tls_decision`]).
fn rest_tls(args: &ServeArgs) -> Result<Option<Arc<rustls::ServerConfig>>> {
    rest_tls_decision(
        args.tls_cert.as_deref(),
        args.tls_key.as_deref(),
        args.client_ca.as_deref(),
        args.rest_plaintext,
    )
}

/// A peer from which nothing arrived for this long is probed with an HTTP/2
/// ping, and its connection is closed if no answer comes within the timeout. A
/// config stream may be quiet for days, so without the probe a node that lost
/// power would stay connected.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// The base of every gRPC server of this process.
fn grpc_server() -> Server {
    Server::builder()
        .http2_keepalive_interval(Some(KEEP_ALIVE_INTERVAL))
        .http2_keepalive_timeout(Some(KEEP_ALIVE_TIMEOUT))
}

async fn serve(args: ServeArgs) -> Result<()> {
    if args.config_dir.is_none() && args.topology.is_none() && args.node_id.is_none() {
        bail!("provide --config-dir, --topology, or --node-id (cluster mode)");
    }

    // Cluster mode: start the embedded Raft node and its peer service.
    let raft = if let Some(id) = args.node_id {
        // Peer transport TLS/mTLS from the same certs as the agent/admin
        // channels — never plaintext when the deployment is secured (C5).
        let client_tls = raft_client_tls(&args)?;
        let server_tls = server_tls(&args)?;
        if client_tls.is_some() {
            info!("raft peer transport: TLS (mTLS between controllers)");
        } else {
            warn!(
                "raft peer transport: PLAINTEXT (no --tls-cert/--client-ca) — secure the network"
            );
        }
        // Restrict the Raft peer transport to the listed controller CNs, if any.
        let allowed_cns = if args.raft_peer_cns.is_empty() {
            None
        } else {
            info!(
                "raft peer transport: CN allowlist ({} controllers)",
                args.raft_peer_cns.len()
            );
            Some(Arc::new(args.raft_peer_cns.iter().cloned().collect()))
        };
        let node = Arc::new(
            velstra_raft::RaftNode::start_with_opts(
                id,
                args.raft_dir.clone(),
                client_tls,
                allowed_cns,
            )
            .await?,
        );
        if let Some(dir) = &args.raft_dir {
            info!("raft snapshots persisted under {}", dir.display());
        } else {
            warn!(
                "no --raft-dir: the fabric is only in memory. If all controllers stop, it is \
                 lost and has to be built anew; nodes keep their last configuration until then"
            );
        }
        let raft_addr = args
            .raft_listen
            .parse()
            .with_context(|| format!("invalid raft address {:?}", args.raft_listen))?;
        let svc = node.service();
        tokio::spawn(async move {
            info!("raft peer service listening on {raft_addr}");
            let mut builder = grpc_server();
            if let Some(tls) = server_tls {
                match builder.tls_config(tls) {
                    Ok(b) => builder = b,
                    Err(e) => {
                        warn!("raft server TLS config failed: {e}");
                        return;
                    }
                }
            }
            if let Err(e) = builder.add_service(svc).serve(raft_addr).await {
                warn!("raft server stopped: {e}");
            }
        });
        info!("cluster mode: node {id}");
        Some(node)
    } else {
        None
    };

    let mut shared = Shared::new(args.topology.clone(), raft.clone());
    let store = overrides::Store::new(&args.state_dir);
    if raft.is_none() {
        let overrides = store.load().await?;
        if !overrides.is_empty() {
            let (count, path) = (overrides.len(), store.path());
            info!("loaded {count} override(s) from {}", path.display());
        }
        shared.state.get_mut().overrides = overrides;
        shared.overrides = Some(store);
    } else {
        store.leave_to_cluster(args.raft_dir.as_deref())?;
    }
    let shared = Arc::new(shared);
    if args.wren_socket.is_some() {
        shared.readiness.wait_for_routes();
    }

    // Single-controller mode: load the topology file (the persistent store).
    if raft.is_none()
        && let Some(path) = &args.topology
    {
        if path.exists() {
            let model = topology::load_model(path).context("loading topology")?;
            let n = model.ports().len();
            *shared.topology.write().await = model;
            info!("loaded topology from {} ({n} port(s))", path.display());
        } else {
            info!(
                "topology store {} does not exist yet; starting empty",
                path.display()
            );
        }
    }

    // Cluster mode: re-derive on every Raft apply (replicated topology changes).
    if raft.is_some() {
        let shared2 = shared.clone();
        tokio::spawn(async move {
            let mut rx = shared2.raft.as_ref().unwrap().subscribe();
            while rx.changed().await.is_ok() {
                if let Err(e) = re_derive(&shared2).await {
                    warn!("re-derive after raft apply failed: {e}");
                }
            }
        });
    }

    // Load everything before the first agent can ask. Until the directory can be
    // read, only nodes that another source names are served.
    match &args.config_dir {
        Some(dir) => {
            node_files::refresh(&shared, dir).await;
            let files = &shared.state.read().await.files;
            if files.loaded {
                let count = files.configs.len();
                info!("loaded {count} node config(s) from {}", dir.display());
            }
        }
        None => shared.state.write().await.files.loaded = true,
    }
    re_derive(&shared).await.context("deriving topology")?;
    {
        let mut state = shared.state.write().await;
        shared.recompute(&mut state);
    }
    if let Some(raft) = &raft {
        tokio::spawn(readiness::follow_cluster(shared.clone(), raft.clone()));
    }
    // What the topology file or the replicated snapshot already holds. A log
    // entry replayed later goes through `re_derive`.
    announce_closed_by_default(&shared).await;

    // Bootstrap the cluster (run once, on one node). On a restart the cluster is
    // already initialised — bootstrapping again is a harmless no-op, so a failure
    // here is logged and ignored rather than crashing the controller (this is
    // what lets a StatefulSet always pass --bootstrap on ordinal 0).
    if args.bootstrap {
        let raft = raft.as_ref().expect("--bootstrap requires --node-id");
        let members = parse_peers(&args.peers, args.node_id.unwrap(), &args.raft_listen)?;
        info!("bootstrapping cluster with {} member(s)", members.len());
        if let Err(e) = raft.bootstrap(members).await {
            warn!("bootstrap skipped (cluster likely already initialised): {e:#}");
        }
    }

    if let Some(dir) = &args.config_dir {
        tokio::spawn(node_files::watch(
            shared.clone(),
            dir.clone(),
            Duration::from_secs(args.poll_interval.max(1)),
        ));
    }

    // EVPN bridge (roadmap B4a): subscribe to a Wren `monitor evpn` feed and
    // fold learned type-2 routes into the derived configs. Opt-in via flag; when
    // unset the controller behaves exactly as before.
    if let Some(socket) = &args.wren_socket {
        tokio::spawn(evpn::run_evpn_monitor(socket.clone(), shared.clone()));
        tokio::spawn(evpn::settled::wait_for_routes(
            socket.clone(),
            shared.clone(),
        ));
    }

    // Admin + orchestrator server on its own (localhost-by-default) port. It
    // carries fabric-mutating RPCs (AddHost/CreatePort/…), so in a cluster where
    // it is exposed to agents and the CNI it gets the **same** TLS/mTLS as the
    // agent channel — not plaintext.
    let admin_addr = args
        .admin_listen
        .parse()
        .with_context(|| format!("invalid admin address {:?}", args.admin_listen))?;
    let admin_tls = server_tls(&args)?;
    // Authorize writes by client-cert identity when the admin channel enforces
    // mTLS (a --client-ca is set). Without it we can't identify the caller, so
    // the localhost-only default stays open (single-operator, back-compat).
    let authz = if args.client_ca.is_some() {
        info!(
            "admin/orchestrator authorization: ENFORCED ({} admin CN(s); nodes scoped to own host)",
            args.admin_cn.len()
        );
        Authz::new(args.admin_cn.clone(), true)
    } else {
        Authz::disabled()
    };
    // The agent-facing ControlSvc scopes reads with the same policy as the admin
    // writes, so clone the authz handle before the admin task moves it.
    let control_authz = authz.clone();
    let admin_shared = shared.clone();
    tokio::spawn(async move {
        info!("admin/orchestrator API listening on {admin_addr}");
        let mut builder = grpc_server();
        if let Some(tls) = admin_tls {
            match builder.tls_config(tls) {
                Ok(b) => builder = b,
                Err(e) => {
                    warn!("admin TLS config failed: {e}");
                    return;
                }
            }
        }
        if let Err(e) = builder
            .add_service(VelstraAdminServer::new(AdminSvc {
                shared: admin_shared.clone(),
                authz: authz.clone(),
            }))
            .add_service(VelstraOrchestratorServer::new(OrchestratorSvc {
                shared: admin_shared,
                authz,
            }))
            .serve(admin_addr)
            .await
        {
            warn!("admin server stopped: {e}");
        }
    });

    // REST/JSON northbound gateway (roadmap D1). Opt-in via --rest-listen; it
    // drives the SAME controller path (propose-through-Raft / local Topology) as
    // the gRPC orchestrator, with a bearer-token stand-in for the mTLS CN authz.
    if let Some(rest_listen) = &args.rest_listen {
        let rest_addr: std::net::SocketAddr = rest_listen
            .parse()
            .with_context(|| format!("invalid rest address {rest_listen:?}"))?;
        let tokens = parse_rest_tokens(&args.rest_tokens)?;
        let rest_authz = if tokens.is_empty() {
            info!("REST gateway authorization: OPEN (no --rest-token configured)");
            Authz::disabled()
        } else {
            info!(
                "REST gateway authorization: ENFORCED ({} token(s); {} admin CN(s))",
                tokens.len(),
                args.admin_cn.len()
            );
            Authz::new(args.admin_cn.clone(), true)
        };
        let audit = Arc::new(rest::Audit::new(args.rest_audit_log.as_ref()));
        // One delivery task per webhook URL, each on its own subscription, so a
        // hung endpoint lags only itself and never the API.
        webhook::spawn(&audit, &args.webhooks);
        let rest_state = Arc::new(rest::RestState {
            shared: shared.clone(),
            authz: rest_authz,
            tokens,
            audit,
        });
        let app = rest::router(rest_state);
        // HTTPS whenever the agent-channel certs are present (unless
        // --rest-plaintext); plaintext otherwise. Built before the spawn so a bad
        // cert fails startup loudly rather than in a detached task.
        match rest_tls(&args)? {
            Some(tls) => {
                let mtls = args.client_ca.is_some();
                let tls_cfg = axum_server::tls_rustls::RustlsConfig::from_config(tls);
                tokio::spawn(async move {
                    info!(
                        "REST gateway listening on {rest_addr} (https{})",
                        if mtls { ", client certs required" } else { "" }
                    );
                    if let Err(e) = axum_server::bind_rustls(rest_addr, tls_cfg)
                        .serve(app.into_make_service())
                        .await
                    {
                        warn!("REST gateway stopped: {e}");
                    }
                });
            }
            None => {
                warn!(
                    "REST gateway on {rest_addr} is PLAINTEXT http (no --tls-cert, or --rest-plaintext) — front it with TLS termination or supply certs"
                );
                tokio::spawn(async move {
                    match tokio::net::TcpListener::bind(rest_addr).await {
                        Ok(listener) => {
                            info!("REST gateway listening on {rest_addr} (http)");
                            if let Err(e) = axum::serve(listener, app).await {
                                warn!("REST gateway stopped: {e}");
                            }
                        }
                        Err(e) => warn!("REST gateway bind {rest_addr} failed: {e}"),
                    }
                });
            }
        }
    }

    // Agent-facing server (optionally with TLS/mTLS).
    let addr = args
        .listen
        .parse()
        .with_context(|| format!("invalid listen address {:?}", args.listen))?;
    let mut builder = grpc_server();
    if let Some(tls) = server_tls(&args)? {
        builder = builder.tls_config(tls).context("configuring TLS")?;
    }
    info!("agent API listening on {addr}");
    let (stopping_tx, stopping_rx) = tokio::sync::oneshot::channel();
    let stopped = shared.clone();
    let server = builder
        .add_service(VelstraControlServer::new(ControlSvc {
            shared,
            authz: control_authz,
        }))
        .serve_with_shutdown(addr, async move {
            shutdown_signal().await;
            stopped.readiness.stop();
            stopped.wake_watchers();
            let _ = stopping_tx.send(());
        });
    tokio::pin!(server);
    tokio::select! {
        result = &mut server => result?,
        _ = async {
            let _ = stopping_rx.await;
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        } => warn!("agent streams did not close within 10 seconds; ending controller shutdown"),
    }
    info!("shutting down");
    Ok(())
}

/// Complete on the first **SIGINT** (Ctrl-C) or **SIGTERM** so the controller
/// shuts the server down cleanly under a process manager (systemd / k8s), not
/// just at a terminal.
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal as unix_signal};
    let term = async {
        match unix_signal(SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => warn!("cannot install SIGTERM handler: {e}"),
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term => {}
    }
}

/// Longest wait of a command for its connection, TLS included.
const CLIENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Interval and timeout of the probe while a command waits for its answer.
const CLIENT_KEEP_ALIVE: Duration = Duration::from_secs(5);

/// Build a channel to the admin/orchestrator endpoint, with optional (m)TLS.
async fn client_channel(endpoint: &str, tls: &ClientTls) -> Result<Channel> {
    // A controller that went silent must end the command, not hang it.
    let mut ep: Endpoint = Channel::from_shared(endpoint.to_string())
        .context("invalid endpoint")?
        .http2_keep_alive_interval(CLIENT_KEEP_ALIVE)
        .keep_alive_timeout(CLIENT_KEEP_ALIVE);
    if let Some(ca) = &tls.tls_ca {
        let ca = std::fs::read(ca).with_context(|| format!("reading {}", ca.display()))?;
        let mut cfg = ClientTlsConfig::new().ca_certificate(Certificate::from_pem(ca));
        if let (Some(cert), Some(key)) = (&tls.tls_cert, &tls.tls_key) {
            cfg = cfg.identity(Identity::from_pem(
                std::fs::read(cert).with_context(|| format!("reading {}", cert.display()))?,
                std::fs::read(key).with_context(|| format!("reading {}", key.display()))?,
            ));
        }
        if let Some(domain) = &tls.tls_domain {
            cfg = cfg.domain_name(domain.clone());
        }
        ep = ep.tls_config(cfg).context("client TLS config")?;
    }
    tokio::time::timeout(CLIENT_CONNECT_TIMEOUT, ep.connect())
        .await
        .with_context(|| format!("connecting to {endpoint} timed out"))?
        .with_context(|| format!("connecting to {endpoint}"))
}

async fn admin(args: AdminArgs) -> Result<()> {
    let mut client = VelstraAdminClient::new(client_channel(&args.endpoint, &args.tls).await?);

    match args.action {
        AdminAction::Set { node, file } => {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?;
            let parsed: FileConfig = toml::from_str(&text).context("parsing config")?;
            parsed.resolve().context("invalid config")?;
            let config = file_config_to_proto(&parsed, 0);
            let ack = client
                .set_config(SetConfigRequest {
                    node_id: node.clone(),
                    config: Some(config),
                })
                .await?
                .into_inner();
            if !ack.ok {
                bail!("controller rejected the config");
            }
            println!("set config for node {node:?}");
            if !ack.warning.is_empty() {
                println!("warning: {}", ack.warning);
            }
        }
        AdminAction::Delete { node } => {
            let ack = client
                .delete_config(NodeRequest {
                    node_id: node.clone(),
                    ..Default::default()
                })
                .await?
                .into_inner();
            println!(
                "{} override for node {node:?}",
                if ack.ok { "removed" } else { "no" }
            );
        }
        AdminAction::List => {
            let resp = client.list_nodes(ListNodesRequest {}).await?.into_inner();
            if !resp.cluster.is_empty() {
                println!("cluster {}", resp.cluster);
            }
            println!("{:<20} {:>8}  {:<8} problem", "node", "version", "source");
            for node in resp.nodes {
                println!(
                    "{:<20} {:>8}  {:<8} {}",
                    node.node_id, node.version, node.source, node.problem
                );
            }
        }
    }
    Ok(())
}

async fn orch(args: OrchArgs) -> Result<()> {
    let mut client =
        VelstraOrchestratorClient::new(client_channel(&args.endpoint, &args.tls).await?);

    match args.action {
        OrchAction::AddHost(AddHostArgs {
            id,
            vtep,
            srv6_locator,
            iface,
            mac,
            encap,
        }) => {
            let encap = match encap.as_str() {
                "geneve" => Encap::Geneve,
                "vxlan" => Encap::Vxlan,
                "srv6" => Encap::Srv6,
                other => bail!("unknown encap {other:?} (use vxlan, geneve or srv6)"),
            };
            client
                .add_host(HostSpec {
                    id: id.clone(),
                    vtep,
                    underlay_iface: iface,
                    underlay_mac: mac,
                    encap: encap as i32,
                    udp_port: 0,
                    underlay_mtu: 0,
                    srv6_locator: srv6_locator.unwrap_or_default(),
                })
                .await?;
            println!("added host {id:?}");
        }
        OrchAction::AddNetwork {
            vni,
            name,
            subnet,
            default_action,
            inbound_default,
            drop_icmp,
            strict_link_local,
        } => {
            client
                .add_network(NetworkSpec {
                    vni,
                    name,
                    subnet,
                    default_action: parse_default_action(&default_action)? as i32,
                    inbound_default: inbound_to_proto(inbound_default) as i32,
                    drop_icmp,
                    strict_link_local,
                })
                .await?;
            println!("added network vni {vni}");
        }
        OrchAction::CreatePort {
            network,
            host,
            tap,
            ip,
            policy,
            group,
            mac,
            router,
        } => {
            let port = client
                .create_port(CreatePortRequest {
                    network,
                    host,
                    tap,
                    ip: ip.unwrap_or_default(),
                    policy,
                    mac,
                    security_group: group,
                    router,
                })
                .await?
                .into_inner();
            println!(
                "created port {} : {} ({}) on {} via {}",
                port.id, port.ip, port.mac, port.host, port.tap
            );
        }
        OrchAction::RemovePort { id } => {
            let ack = client
                .remove_port(RemovePortRequest { id: id.clone() })
                .await?
                .into_inner();
            println!("{} port {id:?}", if ack.ok { "removed" } else { "no such" });
        }
        OrchAction::MigratePort { id, host, tap } => {
            let port = client
                .migrate_port(MigratePortRequest { id, host, tap })
                .await?
                .into_inner();
            println!(
                "migrated port {} : {} ({}) now on {} via {}",
                port.id, port.ip, port.mac, port.host, port.tap
            );
        }
        OrchAction::AdoptRestoredState => {
            client
                .adopt_restored_state(AdoptRestoredStateRequest {})
                .await?;
            println!(
                "Agents now accept this cluster's state, also where it is older than what they \
                 have. Guests' ports that it does not name are closed. Until now agents ignored \
                 it wherever it was older."
            );
        }
        OrchAction::NewClusterId { without } => {
            let is_first = !without.is_empty();
            client
                .new_cluster_id(NewClusterIdRequest { without })
                .await?;
            println!(
                "The cluster has a new ID.{}",
                if is_first {
                    ""
                } else {
                    " Agents that followed the old one ignore this cluster now. When its \
                     fabric is complete, run `adopt-restored-state`."
                }
            );
        }
        OrchAction::ListPorts => {
            let resp = client.list_ports(ListPortsRequest {}).await?.into_inner();
            println!(
                "{:<22} {:>6}  {:<15} {:<17} {:<10} host",
                "id", "vni", "ip", "mac", "tap"
            );
            for p in resp.ports {
                println!(
                    "{:<22} {:>6}  {:<15} {:<17} {:<10} {}",
                    p.id, p.vni, p.ip, p.mac, p.tap, p.host
                );
            }
        }
        OrchAction::AddSecurityGroup(AddSecurityGroupArgs {
            name,
            default_action,
            inbound_default,
            drop_icmp,
            stateful,
            allow,
            deny,
            block,
        }) => {
            let default_action = parse_default_action(&default_action)?;
            let mut rules = Vec::new();
            for spec in &allow {
                rules.push(parse_cli_rule(spec, Action::Pass)?);
            }
            for spec in &deny {
                rules.push(parse_cli_rule(spec, Action::Drop)?);
            }
            client
                .add_security_group(SecurityGroupSpec {
                    name: name.clone(),
                    default_action: default_action as i32,
                    egress_default_drop: false,
                    inbound_default: inbound_to_proto(inbound_default) as i32,
                    drop_icmp,
                    stateful,
                    blocklist: block,
                    rules,
                })
                .await?;
            println!("added security group {name:?}");
        }
        OrchAction::RemoveSecurityGroup { name } => {
            let ack = client
                .remove_security_group(RemoveSecurityGroupRequest { name: name.clone() })
                .await?
                .into_inner();
            println!(
                "{} security group {name:?}",
                if ack.ok { "removed" } else { "no such" }
            );
        }
        OrchAction::ListSecurityGroups => {
            let resp = client
                .list_security_groups(ListSecurityGroupsRequest {})
                .await?
                .into_inner();
            println!(
                "{:<24} {:>12}  {:<14} {:<15} rules",
                "name", "policy_id", "default_action", "inbound_default"
            );
            for g in resp.groups {
                let inbound = match (g.inbound_default(), g.egress_default_drop) {
                    (ProtoInbound::Unspecified, true) => "drop (implied)",
                    (_, true) => "drop",
                    (_, false) => "allow",
                };
                println!(
                    "{:<24} {:>12}  {:<14} {:<15} {}",
                    g.name,
                    g.policy_id,
                    match g.default_action() {
                        Action::Pass => "pass",
                        Action::Drop => "drop",
                    },
                    inbound,
                    g.rules.len()
                );
            }
        }
        OrchAction::BindPort { port, group, clear } => {
            let group = if clear { None } else { group };
            let info = client
                .bind_port_security_group(BindPortSecurityGroupRequest {
                    port_id: port.clone(),
                    group: group.clone(),
                })
                .await?
                .into_inner();
            match group {
                Some(g) => println!("bound port {:?} to security group {g:?}", info.id),
                None => println!("cleared security group on port {:?}", info.id),
            }
        }
        OrchAction::AddIpVrf {
            l3_vni,
            name,
            gateway_mac,
            network,
        } => {
            client
                .add_ip_vrf(IpVrfSpec {
                    l3_vni,
                    name: name.clone(),
                    gateway_mac,
                    networks: network,
                })
                .await?;
            println!("added ip-vrf {name:?} (l3vni {l3_vni})");
        }
        OrchAction::RemoveIpVrf { l3_vni } => {
            let ack = client
                .remove_ip_vrf(RemoveIpVrfRequest { l3_vni })
                .await?
                .into_inner();
            println!(
                "{} ip-vrf l3vni {l3_vni}",
                if ack.ok { "removed" } else { "no such" }
            );
        }
        OrchAction::ListIpVrfs => {
            let resp = client
                .list_ip_vrfs(ListIpVrfsRequest {})
                .await?
                .into_inner();
            println!(
                "{:<24} {:>8}  {:<18} networks",
                "name", "l3vni", "gateway_mac"
            );
            for v in resp.ip_vrfs {
                let nets: Vec<String> = v.networks.iter().map(|n| n.to_string()).collect();
                println!(
                    "{:<24} {:>8}  {:<18} {}",
                    v.name,
                    v.l3_vni,
                    v.gateway_mac,
                    nets.join(",")
                );
            }
        }
        OrchAction::AddLoadBalancer(AddLoadBalancerArgs {
            id,
            vni,
            vip,
            port,
            proto,
            member,
            client_affinity,
        }) => {
            let proto = match proto.as_str() {
                "tcp" => Proto::Tcp,
                "udp" => Proto::Udp,
                other => bail!("unknown proto {other:?} (use tcp or udp)"),
            };
            let mut members = Vec::with_capacity(member.len());
            for m in &member {
                // `port-id[:backend-port][:draining]`, or a bare port id to
                // keep the client's original destination port. The suffix is a
                // word rather than a flag because it belongs to *one* member,
                // and a flag would have to say which.
                let (m, draining) = match m.strip_suffix(":draining") {
                    Some(rest) => (rest, true),
                    None => (m.as_str(), false),
                };
                let (port_id, backend) = match m.split_once(':') {
                    Some((p, b)) => (
                        p,
                        b.parse::<u16>()
                            .map_err(|_| anyhow!("bad backend port in member {m:?}"))?,
                    ),
                    None => (m, 0),
                };
                members.push(LbMember {
                    port_id: port_id.to_string(),
                    port: backend as u32,
                    draining: Some(draining),
                });
            }
            client
                .add_load_balancer(LoadBalancerSpec {
                    id: id.clone(),
                    vni,
                    vip: vip.clone(),
                    port: port as u32,
                    proto: proto as i32,
                    members,
                    client_affinity: Some(client_affinity),
                })
                .await?;
            println!("added load balancer {id:?} ({vip}:{port})");
        }
        OrchAction::RemoveLoadBalancer { id } => {
            let ack = client
                .remove_load_balancer(RemoveLoadBalancerRequest { id: id.clone() })
                .await?
                .into_inner();
            println!(
                "{} load balancer {id:?}",
                if ack.ok { "removed" } else { "no such" }
            );
        }
        OrchAction::ListLoadBalancers => {
            let resp = client
                .list_load_balancers(ListLoadBalancersRequest {})
                .await?
                .into_inner();
            println!("{:<20} {:>8}  {:<22} members", "id", "vni", "vip:port");
            for lb in resp.load_balancers {
                println!(
                    "{:<20} {:>8}  {:<22} {}",
                    lb.id,
                    lb.vni,
                    format!("{}:{}", lb.vip, lb.port),
                    lb.members.len()
                );
            }
        }
        OrchAction::AddSubnet(AddSubnetArgs {
            id,
            vni,
            cidr,
            gateway,
            pool_start,
            pool_end,
            enable_dhcp,
        }) => {
            client
                .add_subnet(SubnetSpec {
                    id: id.clone(),
                    vni,
                    cidr,
                    gateway: gateway.unwrap_or_default(),
                    pool_start: pool_start.unwrap_or_default(),
                    pool_end: pool_end.unwrap_or_default(),
                    enable_dhcp,
                })
                .await?;
            println!("added subnet {id:?}");
        }
        OrchAction::RemoveSubnet { id } => {
            let ack = client
                .remove_subnet(RemoveSubnetRequest { id: id.clone() })
                .await?
                .into_inner();
            println!(
                "{} subnet {id:?}",
                if ack.ok { "removed" } else { "no such" }
            );
        }
        OrchAction::ListSubnets => {
            let resp = client
                .list_subnets(ListSubnetsRequest {})
                .await?
                .into_inner();
            println!(
                "{:<16} {:>6}  {:<20} {:<16} dhcp",
                "id", "vni", "cidr", "gateway"
            );
            for s in resp.subnets {
                println!(
                    "{:<16} {:>6}  {:<20} {:<16} {}",
                    s.id, s.vni, s.cidr, s.gateway, s.enable_dhcp
                );
            }
        }
        OrchAction::BindSubnet { port, subnet, ip } => {
            let info = client
                .bind_port_subnet(BindPortSubnetRequest {
                    port_id: port.clone(),
                    subnet_id: subnet,
                    ip: ip.unwrap_or_default(),
                })
                .await?
                .into_inner();
            println!(
                "bound port {port:?} to subnet {:?} at {}",
                info.subnet_id, info.addr
            );
        }
        OrchAction::UnbindAddr { port, subnet, addr } => {
            let ack = client
                .unbind_port_address(UnbindPortAddressRequest {
                    port_id: port.clone(),
                    subnet_id: subnet,
                    addr: addr.clone(),
                })
                .await?
                .into_inner();
            println!(
                "{} address {addr} from port {port:?}",
                if ack.ok { "unbound" } else { "did not unbind" }
            );
        }
        OrchAction::AllocAddr { subnet, ip } => {
            let resp = client
                .allocate_address(AllocateAddressRequest {
                    subnet_id: subnet,
                    ip: ip.unwrap_or_default(),
                })
                .await?
                .into_inner();
            println!("allocated {} in subnet {:?}", resp.addr, resp.subnet_id);
        }
        OrchAction::ReleaseAddr { subnet, addr } => {
            let ack = client
                .release_address(ReleaseAddressRequest {
                    subnet_id: subnet.clone(),
                    addr: addr.clone(),
                })
                .await?
                .into_inner();
            println!(
                "{} address {addr} in subnet {subnet:?}",
                if ack.ok {
                    "released"
                } else {
                    "did not release"
                }
            );
        }
        OrchAction::AllocFloatingIp { subnet, ip } => {
            let info = client
                .allocate_floating_ip(AllocateFloatingIpRequest {
                    subnet_id: subnet,
                    ip: ip.unwrap_or_default(),
                })
                .await?
                .into_inner();
            println!("allocated floating ip {} : {}", info.id, info.addr);
        }
        OrchAction::AssociateFloatingIp { id, port, fixed } => {
            let info = client
                .associate_floating_ip(AssociateFloatingIpRequest {
                    id: id.clone(),
                    port_id: port,
                    fixed_addr: fixed,
                })
                .await?
                .into_inner();
            println!(
                "associated floating ip {} -> {} ({})",
                info.id, info.assoc_fixed, info.assoc_port
            );
        }
        OrchAction::DisassociateFloatingIp { id } => {
            let info = client
                .disassociate_floating_ip(DisassociateFloatingIpRequest { id: id.clone() })
                .await?
                .into_inner();
            println!("disassociated floating ip {}", info.id);
        }
        OrchAction::ReleaseFloatingIp { id } => {
            let ack = client
                .release_floating_ip(ReleaseFloatingIpRequest { id: id.clone() })
                .await?
                .into_inner();
            println!(
                "{} floating ip {id:?}",
                if ack.ok {
                    "released"
                } else {
                    "did not release"
                }
            );
        }
        OrchAction::ListFloatingIps => {
            let resp = client
                .list_floating_ips(ListFloatingIpsRequest {})
                .await?
                .into_inner();
            println!(
                "{:<24} {:>6}  {:<16} {:<22} fixed",
                "id", "vni", "addr", "port"
            );
            for f in resp.floating_ips {
                println!(
                    "{:<24} {:>6}  {:<16} {:<22} {}",
                    f.id, f.vni, f.addr, f.assoc_port, f.assoc_fixed
                );
            }
        }
    }
    Ok(())
}

/// `pass` or `drop`, as the command line spells a default action.
fn parse_default_action(text: &str) -> Result<Action> {
    match text {
        "pass" => Ok(Action::Pass),
        "drop" => Ok(Action::Drop),
        other => bail!("unknown default_action {other:?} (use pass or drop)"),
    }
}

/// Parse a CLI rule spec `proto:port` (e.g. `tcp:80`) into a proto [`PortRule`]
/// with the given action.
fn parse_cli_rule(spec: &str, action: Action) -> Result<PortRule> {
    let (proto, port) = spec
        .split_once(':')
        .ok_or_else(|| anyhow!("rule {spec:?} must be proto:port (e.g. tcp:80)"))?;
    let proto = match proto {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        "icmp" => Proto::Icmp,
        other => bail!("unknown proto {other:?} in rule {spec:?} (use tcp/udp/icmp)"),
    };
    let port: u16 = port
        .parse()
        .with_context(|| format!("bad port in rule {spec:?}"))?;
    Ok(PortRule {
        name: String::new(),
        src_mac: String::new(),
        proto: proto as i32,
        port: port as u32,
        // The one-line rule spec names a protocol and a port; there is no place
        // in it for a type, a family or a direction, so each means "all" like it
        // always did.
        icmp_type: 0,
        family: String::new(),
        direction: String::new(),
        in_interface: String::new(),
        action: action as i32,
        log: false,
        src: String::new(),
        dst: String::new(),
        limit: 0,
        burst: 0,
    })
}

/// Creating a port in its security group, and what the log says once.
#[cfg(test)]
mod port_group_tests {
    use velstra_raft::TopoRequest;

    use super::*;

    fn group(name: &str, default_action: ActionName) -> TopoRequest {
        TopoRequest::AddSecurityGroup(velstra_raft::SecurityGroupSpec {
            name: name.into(),
            default_action,
            inbound_default: None,
            egress_default_drop: false,
            drop_icmp: false,
            stateful: false,
            blocklist: Vec::new(),
            rules: Vec::new(),
        })
    }

    async fn shared() -> Shared {
        let shared = Shared::new(None, None);
        {
            let mut topo = shared.topology.write().await;
            topo.add_host(velstra_orchestrator::Host {
                id: "h1".into(),
                vtep_ip: "192.0.2.1".parse().unwrap(),
                underlay_iface: "eth0".into(),
                underlay_mac: [2, 0, 0, 0, 0, 1],
                encap: Default::default(),
                udp_port: None,
                underlay_mtu: None,
                srv6_locator: None,
            })
            .unwrap();
        }
        for request in [
            TopoRequest::AddNetwork(velstra_raft::NetworkSpec {
                strict_link_local: false,
                vni: 7,
                name: "blue".into(),
                subnet: "198.51.100.0/24".into(),
                default_action: ActionName::Pass,
                inbound_default: None,
                drop_icmp: false,
            }),
            group("web", ActionName::Drop),
            group("db", ActionName::Pass),
        ] {
            assert!(propose(&shared, request).await.unwrap().ok);
        }
        shared
    }

    #[tokio::test]
    async fn a_port_is_in_its_group_from_the_start() {
        let shared = shared().await;
        let policy = port_policy(&shared, None, Some("web")).await.unwrap();
        let port = propose(
            &shared,
            TopoRequest::CreatePort {
                router: false,
                vni: 7,
                host: "h1".into(),
                tap: "tap0".into(),
                ip: None,
                policy,
                mac: None,
            },
        )
        .await
        .unwrap()
        .port
        .unwrap();
        assert!(check_port_group(&shared, &port.id, "web").await.is_ok());
        // The port exists: another group is an error, not a silent "yes".
        assert!(check_port_group(&shared, &port.id, "db").await.is_err());
    }

    #[tokio::test]
    async fn an_unknown_or_contradicting_group_is_refused() {
        let shared = shared().await;
        assert!(port_policy(&shared, None, Some("nope")).await.is_err());
        assert!(port_policy(&shared, Some(1), Some("web")).await.is_err());
        assert_eq!(port_policy(&shared, Some(1), None).await.unwrap(), Some(1));
    }

    #[tokio::test]
    async fn a_group_closed_by_its_default_action_is_named_once() {
        let shared = shared().await;
        let named = shared.closed_by_default.read().await.clone();
        assert_eq!(
            named.into_iter().collect::<Vec<_>>(),
            [r#"security group "web""#]
        );
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn parse(args: &[&str]) -> OrchAction {
        let Command::Orch(args) = Cli::try_parse_from(
            ["velstra-controller", "orch"]
                .into_iter()
                .chain(args.iter().copied()),
        )
        .expect("valid orchestration arguments")
        .command
        else {
            panic!("expected orchestration command");
        };
        args.action
    }

    #[test]
    fn extracted_argument_groups_preserve_defaults() {
        let OrchAction::AddHost(host) = parse(&[
            "add-host",
            "--id",
            "host-a",
            "--vtep",
            "192.0.2.10",
            "--iface",
            "eth0",
            "--mac",
            "02:00:00:00:00:01",
        ]) else {
            panic!("expected host");
        };
        assert_eq!(host.encap, "vxlan");
        assert_eq!(host.srv6_locator, None);
        let OrchAction::AddSecurityGroup(group) = parse(&["add-security-group", "--name", "web"])
        else {
            panic!("expected security group");
        };
        assert_eq!(group.default_action, "pass");
        assert!(!group.drop_icmp && !group.stateful);
        assert!(group.allow.is_empty() && group.deny.is_empty() && group.block.is_empty());
        let OrchAction::AddLoadBalancer(lb) = parse(&[
            "add-load-balancer",
            "--id",
            "web",
            "--vni",
            "100",
            "--vip",
            "192.0.2.20",
            "--port",
            "443",
        ]) else {
            panic!("expected load balancer");
        };
        assert_eq!(lb.proto, "tcp");
        assert!(!lb.client_affinity);
        assert!(lb.member.is_empty());
        let OrchAction::AddSubnet(subnet) = parse(&[
            "add-subnet",
            "--id",
            "lan",
            "--vni",
            "100",
            "--cidr",
            "192.0.2.0/24",
        ]) else {
            panic!("expected subnet");
        };
        assert!(!subnet.enable_dhcp);
        assert!(
            subnet.gateway.is_none() && subnet.pool_start.is_none() && subnet.pool_end.is_none()
        );
    }

    #[test]
    fn extracted_argument_groups_preserve_repeated_flags_and_booleans() {
        let OrchAction::AddSecurityGroup(group) = parse(&[
            "add-security-group",
            "--name",
            "web",
            "--allow",
            "tcp:80",
            "--allow",
            "tcp:443",
            "--deny",
            "tcp:22",
            "--block",
            "198.51.100.0/24",
            "--stateful",
            "true",
            "--drop-icmp",
            "false",
            "--default-action",
            "drop",
            "--inbound-default",
            "allow",
        ]) else {
            panic!("expected security group");
        };
        assert_eq!(group.allow, ["tcp:80", "tcp:443"]);
        assert_eq!(group.deny, ["tcp:22"]);
        assert_eq!(group.block, ["198.51.100.0/24"]);
        assert!(group.stateful && !group.drop_icmp);
        assert_eq!(group.default_action, "drop");
        assert_eq!(group.inbound_default, Some(InboundDefault::Allow));
    }

    #[test]
    fn extracted_argument_groups_reject_missing_and_invalid_values() {
        for args in [
            vec!["add-host", "--id", "host-a"],
            vec!["add-security-group", "--name", "web", "--stateful", "maybe"],
            vec![
                "add-load-balancer",
                "--id",
                "web",
                "--vni",
                "100",
                "--vip",
                "192.0.2.20",
                "--port",
                "65536",
            ],
            vec![
                "add-subnet",
                "--id",
                "lan",
                "--vni",
                "bad",
                "--cidr",
                "192.0.2.0/24",
            ],
        ] {
            assert!(
                Cli::try_parse_from(["velstra-controller", "orch"].into_iter().chain(args))
                    .is_err()
            );
        }
    }
}

#[cfg(test)]
mod rest_tls_tests {
    use super::*;

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name)
    }

    #[test]
    fn builds_server_only_tls_from_certs() {
        // A server cert + key with no client CA builds a valid server-auth config.
        load_rest_server_config(&fixture("server.pem"), &fixture("server.key"), None)
            .expect("server-only TLS config builds");
    }

    #[test]
    fn builds_mtls_config_when_a_client_ca_is_given() {
        // With a client CA the config additionally requires and verifies client
        // certs (transport-level mTLS). Building it proves the CA parsed into a
        // verifier and the identity loaded.
        load_rest_server_config(
            &fixture("server.pem"),
            &fixture("server.key"),
            Some(&fixture("ca.pem")),
        )
        .expect("mTLS config builds with a client CA");
    }

    #[test]
    fn a_keyless_key_file_is_refused() {
        // The cert file has no private key; the builder must error, not serve a
        // config with no usable identity.
        let err = load_rest_server_config(&fixture("server.pem"), &fixture("server.pem"), None)
            .expect_err("a keyless key file must be refused");
        assert!(
            err.chain().any(|c| c.to_string().contains("private key")),
            "the error names the missing private key: {err:#}"
        );
    }

    #[test]
    fn decision_is_https_when_both_certs_present() {
        let cfg = rest_tls_decision(
            Some(&fixture("server.pem")),
            Some(&fixture("server.key")),
            None,
            false,
        )
        .expect("decision builds");
        assert!(cfg.is_some(), "certs present ⇒ HTTPS");
    }

    #[test]
    fn decision_plaintext_flag_wins_over_certs() {
        // The explicit dev/loopback opt-out disables TLS even with certs present.
        let cfg = rest_tls_decision(
            Some(&fixture("server.pem")),
            Some(&fixture("server.key")),
            Some(&fixture("ca.pem")),
            true,
        )
        .expect("decision builds");
        assert!(cfg.is_none(), "--rest-plaintext overrides configured certs");
    }

    #[test]
    fn decision_is_plaintext_without_certs() {
        let cfg = rest_tls_decision(None, None, None, false).expect("decision builds");
        assert!(cfg.is_none(), "no certs ⇒ plaintext");
    }

    #[test]
    fn decision_needs_both_cert_and_key() {
        // A cert without its key is not enough to serve TLS — plaintext, not a
        // half-configured server that fails at handshake time.
        let cfg = rest_tls_decision(Some(&fixture("server.pem")), None, None, false)
            .expect("decision builds");
        assert!(cfg.is_none(), "cert without key ⇒ plaintext");
    }
}
