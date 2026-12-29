//! The Raft type config, the replicated request/response, and the storage —
//! an in-memory log plus a state machine whose state **is** the orchestrator
//! [`Topology`]. Applying a committed log entry mutates the fabric; a snapshot
//! is the serialized fabric. Because every replica applies the same entries in
//! the same order, IPAM allocations are deterministic across the cluster.

use std::{
    collections::BTreeMap,
    fmt::Debug,
    io::Cursor,
    net::IpAddr,
    ops::RangeBounds,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use anyhow::{Result, anyhow, bail};
use openraft::{
    BasicNode, Entry, EntryPayload, LogId, LogState, OptionalSend, RaftLogReader,
    RaftSnapshotBuilder, Snapshot, SnapshotMeta, StorageError, StorageIOError, StoredMembership,
    Vote,
    storage::{LogFlushed, RaftLogStorage, RaftStateMachine},
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, watch};
use velstra_common::{parse_cidr_v4, parse_cidr_v6, parse_mac};
use velstra_config::{ActionName, EncapName, PortRule, ProtoName};
use velstra_orchestrator::{
    AllocRange, FloatingIp, Host, InboundDefault, IpVrf, LbMember, LoadBalancer, Network,
    SecurityGroup, Subnet, SubnetCidr, Topology,
};

pub use crate::settings::Settings;

pub type NodeId = u64;

openraft::declare_raft_types!(
    /// The Raft type configuration for the Velstra fabric.
    pub TypeConfig:
        D = TopoRequest,
        R = TopoResponse,
        NodeId = NodeId,
        Node = BasicNode,
        Entry = Entry<TypeConfig>,
        SnapshotData = Cursor<Vec<u8>>,
);

// --- Replicated request / response -----------------------------------------

/// A serializable host description carried in [`TopoRequest::AddHost`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSpec {
    pub id: String,
    pub vtep: String,
    pub underlay_iface: String,
    pub underlay_mac: String,
    pub encap: EncapName,
    pub udp_port: Option<u16>,
    pub underlay_mtu: Option<u16>,
    /// B9 SRv6 locator as `prefix/len` (e.g. `"fc00:0:1::/64"`), empty on a host
    /// that is not on the SRv6 wire family. `#[serde(default)]` so a log entry
    /// written before SRv6 existed still replays — it describes a VXLAN host,
    /// which is what it was.
    #[serde(default)]
    pub srv6_locator: String,
}

/// A serializable network description carried in [`TopoRequest::AddNetwork`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSpec {
    pub vni: u32,
    pub name: String,
    pub subnet: String,
    pub default_action: ActionName,
    #[serde(default)]
    pub inbound_default: Option<InboundDefault>,
    pub drop_icmp: bool,
    #[serde(default)]
    pub strict_link_local: bool,
}

/// A serializable security-group description carried in
/// [`TopoRequest::AddSecurityGroup`] (B5). Mirrors [`NetworkSpec`]: a plain,
/// wire-friendly form validated when applied to the topology (on every replica).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityGroupSpec {
    pub name: String,
    pub default_action: ActionName,
    #[serde(default)]
    pub inbound_default: Option<InboundDefault>,
    #[serde(default)]
    pub egress_default_drop: bool,
    pub drop_icmp: bool,
    pub stateful: bool,
    pub blocklist: Vec<String>,
    pub rules: Vec<PortRule>,
}

/// A serializable IP-VRF description carried in [`TopoRequest::AddIpVrf`] (B7):
/// the routed context a set of L2 segments share. Wire-friendly (the anycast
/// gateway MAC as a string), validated when applied to the topology — on every
/// replica, so an invalid tenant is rejected identically everywhere.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpVrfSpec {
    pub l3_vni: u32,
    pub name: String,
    pub gateway_mac: String,
    pub networks: Vec<u32>,
}

/// A serializable load-balancer description carried in
/// [`TopoRequest::AddLoadBalancer`] (D2 LBaaS). The VIP is a string, parsed and
/// validated when applied — on every replica, so an invalid service is rejected
/// identically everywhere.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadBalancerSpec {
    pub id: String,
    pub vni: u32,
    pub vip: String,
    pub port: u16,
    pub proto: ProtoName,
    pub members: Vec<LbMemberSpec>,
    /// Send every connection from one client address to the same backend.
    ///
    /// `#[serde(default)]` because this is replicated state: a log entry
    /// written by a member that predates the field has to apply on one that
    /// does not, and the answer for such an entry is the spread it was running.
    #[serde(default)]
    pub client_affinity: bool,
}

/// One member of a [`LoadBalancerSpec`]'s pool: a fabric port plus its L4 port.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LbMemberSpec {
    pub port_id: String,
    /// Backend port, or `0` to keep the client's original destination port.
    pub port: u16,
    /// Take no new connections and let the ones it has finish.
    ///
    /// `#[serde(default)]` for the reason above it: an older member's log entry
    /// applies here as a live backend, which is what it was.
    #[serde(default)]
    pub draining: bool,
}

/// A serializable subnet description carried in [`TopoRequest::AddSubnet`] (D2).
/// Wire-friendly strings validated when applied to the topology (on every
/// replica). An empty `gateway`/`pool_*` is represented as `None`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubnetSpec {
    pub id: String,
    pub vni: u32,
    /// CIDR, IPv4 (`192.168.50.0/24`) or IPv6 (`2001:db8::/64`).
    pub cidr: String,
    pub gateway: Option<String>,
    pub pool_start: Option<String>,
    pub pool_end: Option<String>,
    pub enable_dhcp: bool,
}

/// A serializable view of a floating IP (the result of allocate/associate/
/// disassociate, B6). `assoc_*` are `None` when the floating IP is unassociated.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FloatingIpRecord {
    pub id: String,
    pub vni: u32,
    pub subnet_id: String,
    pub addr: String,
    pub assoc_port: Option<String>,
    pub assoc_fixed: Option<String>,
}

/// A request about the cluster's [`Settings`] rather than its fabric. `after` is
/// what [`Settings::changed`] was when the request was made.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ClusterRequest {
    /// Declare the present state valid although agents have applied a newer one.
    /// `epoch` is the wall clock in seconds: a restored state does not know
    /// which epoch was reached before, and time has passed since.
    AdoptRestoredState { epoch: u64, after: u64 },
    /// Give the cluster this ID, also in place of the one it has.
    SetId { id: u64, after: u64 },
    /// Set the config of a node, or let go of it with `None`.
    SetOverride {
        node: String,
        config: Option<String>,
        after: u64,
    },
    /// The newest settings, for members that lack some of them.
    Restate(Settings),
}

impl From<ClusterRequest> for TopoRequest {
    fn from(request: ClusterRequest) -> Self {
        TopoRequest::RemoveHost {
            id: String::new(),
            instead: Some(request),
        }
    }
}

/// A fabric mutation — the unit of replication. Every committed request is
/// applied, in log order, to every replica's [`Topology`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TopoRequest {
    AddHost(HostSpec),
    AddNetwork(NetworkSpec),
    CreatePort {
        vni: u32,
        host: String,
        tap: String,
        ip: Option<String>,
        /// Explicit security-group policy, or `None` to default to the VNI (M4).
        #[serde(default)]
        policy: Option<u32>,
        /// The workload's hardware address, when the caller has already chosen
        /// one. `None` derives it from the address, as it always did.
        ///
        /// `serde(default)` so a log written before this field existed still
        /// replays: a replica that could not read its own history is a replica
        /// that cannot restart.
        #[serde(default)]
        mac: Option<String>,
        /// Mark the port as its network's router; `false` states nothing.
        #[serde(default)]
        router: bool,
    },
    RemovePort {
        id: String,
    },
    MigratePort {
        id: String,
        host: String,
        tap: String,
    },
    RemoveHost {
        id: String,
        /// Something else entirely, with an `id` that names no host. A member of
        /// an earlier version could not read a new kind of request, and with it
        /// not its own log. This one it reads, and removes nothing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        instead: Option<ClusterRequest>,
    },
    RemoveNetwork {
        vni: u32,
    },
    /// Register a named security group (B5).
    AddSecurityGroup(SecurityGroupSpec),
    /// Remove a security group by name (fails while any port binds it).
    RemoveSecurityGroup {
        name: String,
    },
    /// Bind a port to a security group by name, or clear it (`group = None`).
    SetPortSecurityGroup {
        port_id: String,
        group: Option<String>,
    },
    /// Give a port a send ceiling in Mbit/s, or take it away (`mbit = None`).
    ///
    /// Replicated like any other decision about a port: the ceiling ends up in
    /// the interface assignment every agent is handed, so a follower that
    /// becomes leader must already know it or the ceiling quietly comes off.
    SetPortRateLimit {
        port_id: String,
        mbit: Option<u32>,
    },
    // --- Tenant IP-VRFs (B7) ------------------------------------------------
    /// Define a tenant's routed context over a set of L2 segments.
    AddIpVrf(IpVrfSpec),
    /// Remove an IP-VRF by its L3 VNI; its segments stop being routed.
    RemoveIpVrf {
        l3_vni: u32,
    },
    // --- Load-balanced services (D2 LBaaS) ----------------------------------
    /// Define a VIP fronting a pool of fabric ports.
    AddLoadBalancer(LoadBalancerSpec),
    /// Remove a load-balanced service by id.
    RemoveLoadBalancer {
        id: String,
    },
    // --- Subnets + IPAM (D2) ------------------------------------------------
    /// Define a first-class subnet under a network.
    AddSubnet(SubnetSpec),
    /// Remove a subnet by id (fails while any address is still allocated).
    RemoveSubnet {
        id: String,
    },
    /// Bind a port to a subnet, allocating (or requesting `ip`) an address.
    BindPortSubnet {
        port_id: String,
        subnet_id: String,
        ip: Option<String>,
    },
    /// Release one of a port's bound addresses back to its subnet's pool.
    UnbindPortAddress {
        port_id: String,
        subnet_id: String,
        addr: String,
    },
    /// Allocate a standalone address from a subnet's pool (or a requested one).
    AllocateAddress {
        subnet_id: String,
        ip: Option<String>,
    },
    /// Release a standalone address back to a subnet's pool.
    ReleaseAddress {
        subnet_id: String,
        addr: String,
    },
    // --- Floating IPs (B6) --------------------------------------------------
    /// Allocate a floating IP from a floating subnet via IPAM.
    AllocateFloatingIp {
        subnet_id: String,
        ip: Option<String>,
    },
    /// Associate a floating IP to a port's fixed address (1:1).
    AssociateFloatingIp {
        id: String,
        port_id: String,
        fixed_addr: String,
    },
    /// Clear a floating IP's association, leaving it allocated.
    DisassociateFloatingIp {
        id: String,
    },
    /// Release a floating IP (blocked while it is still associated).
    ReleaseFloatingIp {
        id: String,
    },
}

/// A serializable view of an allocated port (the result of `CreatePort`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortRecord {
    pub id: String,
    pub vni: u32,
    pub host: String,
    pub ip: String,
    pub mac: String,
    pub tap: String,
    /// The send ceiling in Mbit/s, `None` when there is none. Carried so the
    /// answer to `LimitPort` is the port as it now stands rather than the port
    /// as it was before the decision it just made.
    #[serde(default)]
    pub rate_limit_mbit: Option<u32>,
    #[serde(default)]
    pub router: bool,
}

/// The result of applying a [`TopoRequest`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TopoResponse {
    pub ok: bool,
    pub error: Option<String>,
    /// The created/updated port, for `CreatePort`/`MigratePort`/
    /// `SetPortSecurityGroup`/`SetPortRateLimit`.
    pub port: Option<PortRecord>,
    /// The allocated address, for `AllocateAddress`/`BindPortSubnet` (D2).
    #[serde(default)]
    pub addr: Option<String>,
    /// The affected floating IP, for the B6 allocate/associate/disassociate ops.
    #[serde(default)]
    pub floating: Option<FloatingIpRecord>,
}

impl TopoResponse {
    fn ok() -> Self {
        Self {
            ok: true,
            ..Default::default()
        }
    }
    fn ok_port(port: PortRecord) -> Self {
        Self {
            ok: true,
            port: Some(port),
            ..Default::default()
        }
    }
    fn ok_addr(addr: String) -> Self {
        Self {
            ok: true,
            addr: Some(addr),
            ..Default::default()
        }
    }
    fn ok_floating(floating: FloatingIpRecord) -> Self {
        Self {
            ok: true,
            floating: Some(floating),
            ..Default::default()
        }
    }
    fn err(e: impl ToString) -> Self {
        Self {
            ok: false,
            error: Some(e.to_string()),
            ..Default::default()
        }
    }
}

fn fmt_mac(mac: [u8; 6]) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

fn host_from_spec(s: &HostSpec) -> Result<Host> {
    Ok(Host {
        id: s.id.clone(),
        vtep_ip: s
            .vtep
            .parse()
            .map_err(|_| anyhow!("invalid vtep {:?}", s.vtep))?,
        underlay_iface: s.underlay_iface.clone(),
        underlay_mac: parse_mac(&s.underlay_mac).map_err(|e| anyhow!("invalid mac: {e}"))?,
        encap: s.encap,
        udp_port: s.udp_port,
        underlay_mtu: s.underlay_mtu,
        srv6_locator: parse_srv6_locator(&s.srv6_locator)?,
    })
}

/// Parse an SRv6 locator written as `prefix/len`, or `None` for an empty string.
///
/// A malformed locator is an error rather than a silent `None`: `None` means "a
/// VXLAN host", and turning a typo into that would have `add_host` reject the
/// entry with "srv6 encapsulation but no locator" — a message pointing at the
/// wrong field.
fn parse_srv6_locator(text: &str) -> Result<Option<(std::net::Ipv6Addr, u8)>> {
    if text.is_empty() {
        return Ok(None);
    }
    let (addr, len) = text
        .split_once('/')
        .ok_or_else(|| anyhow!("srv6 locator {text:?} must be written as prefix/len"))?;
    let addr: std::net::Ipv6Addr = addr
        .parse()
        .map_err(|_| anyhow!("invalid srv6 locator prefix in {text:?}"))?;
    let len: u8 = len
        .parse()
        .map_err(|_| anyhow!("invalid srv6 locator length in {text:?}"))?;
    Ok(Some((addr, len)))
}

fn network_from_spec(s: &NetworkSpec) -> Result<Network> {
    Ok(Network {
        vni: s.vni,
        name: s.name.clone(),
        subnet: parse_cidr_v4(&s.subnet).map_err(|e| anyhow!("invalid subnet: {e}"))?,
        default_action: s.default_action,
        inbound_default: s.inbound_default,
        drop_icmp: s.drop_icmp,
        strict_link_local: s.strict_link_local,
    })
}

fn sg_from_spec(s: &SecurityGroupSpec) -> SecurityGroup {
    SecurityGroup {
        name: s.name.clone(),
        default_action: s.default_action,
        inbound_default: s.inbound_default,
        egress_default_drop: s.egress_default_drop,
        drop_icmp: s.drop_icmp,
        stateful: s.stateful,
        blocklist: s.blocklist.clone(),
        rules: s.rules.clone(),
    }
}

fn ip_vrf_from_spec(s: &IpVrfSpec) -> Result<IpVrf> {
    Ok(IpVrf {
        l3_vni: s.l3_vni,
        name: s.name.clone(),
        gateway_mac: parse_mac(&s.gateway_mac)
            .map_err(|e| anyhow!("invalid gateway_mac {:?}: {e}", s.gateway_mac))?,
        networks: s.networks.clone(),
    })
}

fn lb_from_spec(s: &LoadBalancerSpec) -> Result<LoadBalancer> {
    Ok(LoadBalancer {
        id: s.id.clone(),
        vni: s.vni,
        vip: s
            .vip
            .parse()
            .map_err(|_| anyhow!("invalid vip {:?}", s.vip))?,
        port: s.port,
        proto: s.proto,
        members: s
            .members
            .iter()
            .map(|m| LbMember {
                port_id: m.port_id.clone(),
                port: m.port,
                draining: m.draining,
            })
            .collect(),
        client_affinity: s.client_affinity,
    })
}

/// Parse an optional address string; `None` (auto-allocate) stays `None`.
fn parse_opt_ip(s: &Option<String>) -> Result<Option<IpAddr>> {
    match s {
        Some(s) => Ok(Some(s.parse().map_err(|_| anyhow!("invalid ip {s:?}"))?)),
        None => Ok(None),
    }
}

fn subnet_from_spec(s: &SubnetSpec) -> Result<Subnet> {
    // Detect the family by the CIDR text: a ':' means IPv6.
    let cidr = if s.cidr.contains(':') {
        SubnetCidr::V6(
            parse_cidr_v6(&s.cidr).map_err(|e| anyhow!("invalid cidr {:?}: {e}", s.cidr))?,
        )
    } else {
        SubnetCidr::V4(
            parse_cidr_v4(&s.cidr).map_err(|e| anyhow!("invalid cidr {:?}: {e}", s.cidr))?,
        )
    };
    let gateway = match &s.gateway {
        Some(g) => Some(
            g.parse::<IpAddr>()
                .map_err(|_| anyhow!("invalid gateway {g:?}"))?,
        ),
        None => None,
    };
    let pool = match (&s.pool_start, &s.pool_end) {
        (Some(a), Some(b)) => Some(AllocRange {
            start: a.parse().map_err(|_| anyhow!("invalid pool start {a:?}"))?,
            end: b.parse().map_err(|_| anyhow!("invalid pool end {b:?}"))?,
        }),
        (None, None) => None,
        _ => bail!("subnet {:?}: pool requires both start and end", s.id),
    };
    Ok(Subnet {
        id: s.id.clone(),
        vni: s.vni,
        cidr,
        gateway,
        pool,
        enable_dhcp: s.enable_dhcp,
    })
}

fn port_record(p: &velstra_orchestrator::Port) -> PortRecord {
    PortRecord {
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

fn fip_record(f: &FloatingIp) -> FloatingIpRecord {
    FloatingIpRecord {
        id: f.id.clone(),
        vni: f.vni,
        subnet_id: f.subnet_id.clone(),
        addr: f.addr.to_string(),
        assoc_port: f.association.as_ref().map(|a| a.port_id.clone()),
        assoc_fixed: f.association.as_ref().map(|a| a.fixed_addr.to_string()),
    }
}

/// Apply one request to the fabric, producing its response. Pure given the
/// current `topo`, so it is deterministic across replicas. Exposed so the
/// controller can run the *same* mutation logic in its non-Raft single-node mode.
pub fn apply(topo: &mut Topology, req: &TopoRequest) -> TopoResponse {
    let outcome: Result<TopoResponse> = (|| match req {
        TopoRequest::AddHost(s) => {
            topo.add_host(host_from_spec(s)?)?;
            Ok(TopoResponse::ok())
        }
        TopoRequest::AddNetwork(s) => {
            topo.add_network(network_from_spec(s)?)?;
            Ok(TopoResponse::ok())
        }
        TopoRequest::CreatePort {
            vni,
            host,
            tap,
            ip,
            policy,
            mac,
            router,
        } => {
            let ip = match ip {
                Some(s) => Some(s.parse().map_err(|_| anyhow!("invalid ip {s:?}"))?),
                None => None,
            };
            let mac = match mac {
                Some(s) => Some(parse_mac(s)?),
                None => None,
            };
            let mut p = topo.create_port(*vni, host, tap, ip, *policy, mac)?;
            if *router {
                p = topo.mark_router(&p.id)?;
            }
            Ok(TopoResponse::ok_port(port_record(&p)))
        }
        TopoRequest::RemovePort { id } => {
            topo.remove_port(id);
            Ok(TopoResponse::ok())
        }
        // Concerns the cluster's history, not the fabric: the state machine
        // handles it, and a single controller has no use for it.
        TopoRequest::RemoveHost {
            instead: Some(_), ..
        } => bail!("only a cluster has settings"),
        TopoRequest::RemoveHost { id, instead: None } => {
            topo.remove_host(id)?;
            Ok(TopoResponse::ok())
        }
        TopoRequest::RemoveNetwork { vni } => {
            topo.remove_network(*vni)?;
            Ok(TopoResponse::ok())
        }
        TopoRequest::MigratePort { id, host, tap } => {
            let p = topo.migrate_port(id, host, tap)?;
            Ok(TopoResponse::ok_port(port_record(&p)))
        }
        TopoRequest::AddSecurityGroup(s) => {
            topo.add_security_group(sg_from_spec(s))?;
            Ok(TopoResponse::ok())
        }
        TopoRequest::RemoveSecurityGroup { name } => {
            topo.remove_security_group(name)?;
            Ok(TopoResponse::ok())
        }
        TopoRequest::SetPortSecurityGroup { port_id, group } => {
            let p = topo.set_port_security_group(port_id, group.as_deref())?;
            Ok(TopoResponse::ok_port(port_record(&p)))
        }
        TopoRequest::SetPortRateLimit { port_id, mbit } => {
            let p = topo.limit_port(port_id, *mbit)?;
            Ok(TopoResponse::ok_port(port_record(&p)))
        }
        // --- Tenant IP-VRFs (B7) --------------------------------------------
        TopoRequest::AddIpVrf(s) => {
            topo.add_ip_vrf(ip_vrf_from_spec(s)?)?;
            Ok(TopoResponse::ok())
        }
        TopoRequest::RemoveIpVrf { l3_vni } => {
            topo.remove_ip_vrf(*l3_vni)?;
            Ok(TopoResponse::ok())
        }
        // --- Load-balanced services (D2 LBaaS) ------------------------------
        TopoRequest::AddLoadBalancer(s) => {
            topo.add_load_balancer(lb_from_spec(s)?)?;
            Ok(TopoResponse::ok())
        }
        TopoRequest::RemoveLoadBalancer { id } => {
            topo.remove_load_balancer(id)?;
            Ok(TopoResponse::ok())
        }
        // --- Subnets + IPAM (D2) --------------------------------------------
        TopoRequest::AddSubnet(s) => {
            topo.add_subnet(subnet_from_spec(s)?)?;
            Ok(TopoResponse::ok())
        }
        TopoRequest::RemoveSubnet { id } => {
            topo.remove_subnet(id)?;
            Ok(TopoResponse::ok())
        }
        TopoRequest::BindPortSubnet {
            port_id,
            subnet_id,
            ip,
        } => {
            let pa = topo.bind_port_subnet(port_id, subnet_id, parse_opt_ip(ip)?)?;
            Ok(TopoResponse::ok_addr(pa.addr.to_string()))
        }
        TopoRequest::UnbindPortAddress {
            port_id,
            subnet_id,
            addr,
        } => {
            let a = addr
                .parse::<IpAddr>()
                .map_err(|_| anyhow!("invalid addr {addr:?}"))?;
            if topo.unbind_port_address(port_id, subnet_id, a) {
                Ok(TopoResponse::ok())
            } else {
                bail!("address {addr} was not bound to port {port_id:?}")
            }
        }
        TopoRequest::AllocateAddress { subnet_id, ip } => {
            let a = topo.allocate(subnet_id, parse_opt_ip(ip)?)?;
            Ok(TopoResponse::ok_addr(a.to_string()))
        }
        TopoRequest::ReleaseAddress { subnet_id, addr } => {
            let a = addr
                .parse::<IpAddr>()
                .map_err(|_| anyhow!("invalid addr {addr:?}"))?;
            if topo.release(subnet_id, a) {
                Ok(TopoResponse::ok())
            } else {
                bail!("address {addr} was not allocated in subnet {subnet_id:?}")
            }
        }
        // --- Floating IPs (B6) ----------------------------------------------
        TopoRequest::AllocateFloatingIp { subnet_id, ip } => {
            let f = topo.allocate_floating_ip(subnet_id, parse_opt_ip(ip)?)?;
            Ok(TopoResponse::ok_floating(fip_record(&f)))
        }
        TopoRequest::AssociateFloatingIp {
            id,
            port_id,
            fixed_addr,
        } => {
            let a = fixed_addr
                .parse::<IpAddr>()
                .map_err(|_| anyhow!("invalid fixed addr {fixed_addr:?}"))?;
            let f = topo.associate_floating_ip(id, port_id, a)?;
            Ok(TopoResponse::ok_floating(fip_record(&f)))
        }
        TopoRequest::DisassociateFloatingIp { id } => {
            let f = topo.disassociate_floating_ip(id)?;
            Ok(TopoResponse::ok_floating(fip_record(&f)))
        }
        TopoRequest::ReleaseFloatingIp { id } => {
            if topo.release_floating_ip(id)? {
                Ok(TopoResponse::ok())
            } else {
                bail!("no floating ip {id:?}")
            }
        }
    })();
    outcome.unwrap_or_else(TopoResponse::err)
}

/// A point in the cluster's history, counted alike by every member.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mark {
    /// The cluster this history belongs to, chosen at random when it was formed.
    /// Zero as long as it has none.
    pub cluster: u64,
    /// Raised by [`ClusterRequest::AdoptRestoredState`] and by nothing else.
    pub epoch: u64,
    /// Index of the last applied log entry.
    pub index: u64,
}

/// What a member has applied, taken at one moment.
pub struct Applied {
    pub topology: Topology,
    /// See [`Settings::overrides`].
    pub overrides: BTreeMap<String, String>,
    /// The point in history all of it stands for, `None` before the first entry.
    pub mark: Option<Mark>,
}

// --- Log store --------------------------------------------------------------

#[derive(Debug, Default, Serialize, Deserialize)]
struct LogInner {
    log: BTreeMap<u64, Entry<TypeConfig>>,
    last_purged: Option<LogId<NodeId>>,
    committed: Option<LogId<NodeId>>,
    vote: Option<Vote<NodeId>>,
}

/// The on-disk write-ahead log file inside the raft dir.
const LOG_FILE: &str = "raftlog.json";

/// Load a persisted log (write-ahead log) from `dir`, if one is present. Returns
/// `Ok(None)` when the directory holds no log yet (a fresh node, or one that only
/// ever persisted snapshots).
fn load_log(dir: &Path) -> Result<Option<LogInner>> {
    let path = dir.join(LOG_FILE);
    match std::fs::read(&path) {
        Ok(bytes) => {
            let inner: LogInner = serde_json::from_slice(&bytes)
                .map_err(|e| anyhow!("parsing {}: {e}", path.display()))?;
            Ok(Some(inner))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!("reading {}: {e}", path.display())),
    }
}

/// Raft log store with a durable write-ahead log. Every mutation — appended
/// entries, the vote, the committed marker, truncation and purge — is written
/// through to `raftlog.json` (atomic temp+rename, fsynced) before it is
/// acknowledged, so a committed+acked write survives a correlated full-cluster
/// power loss instead of vanishing when it happened <100 entries since the last
/// snapshot. With `dir == None` the log is purely in-memory (dev / single-node /
/// trusted use), matching the previous behaviour.
#[derive(Clone, Debug, Default)]
pub struct LogStore {
    inner: Arc<Mutex<LogInner>>,
    dir: Option<Arc<PathBuf>>,
}

impl LogStore {
    /// Build a log store under `dir`, resuming from the persisted write-ahead log
    /// there if one exists. With no persisted log the store starts empty but with
    /// its `last_purged` seeded from `last_purged` (the reloaded snapshot's last
    /// log id) so the reported `last_log_id` stays consistent with the state
    /// machine's `last_applied`. `dir == None` keeps the log volatile.
    pub fn new(dir: Option<PathBuf>, last_purged: Option<LogId<NodeId>>) -> Result<Self> {
        let inner = match &dir {
            Some(d) => match load_log(d)? {
                Some(loaded) => loaded,
                None => LogInner {
                    last_purged,
                    ..Default::default()
                },
            },
            None => LogInner {
                last_purged,
                ..Default::default()
            },
        };
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
            dir: dir.map(Arc::new),
        })
    }

    /// Atomically persist the current log state to `raftlog.json`, if a directory
    /// is configured. Writes a temp file, fsyncs its contents, renames it over the
    /// live file, then fsyncs the directory — so a crash at any point leaves either
    /// the old complete log or the new complete log, never a torn one, and a
    /// power-loss after the return still has the bytes on stable storage.
    fn persist(&self, inner: &LogInner) -> Result<(), StorageError<NodeId>> {
        let Some(dir) = &self.dir else {
            return Ok(());
        };
        let bytes = serde_json::to_vec(inner).map_err(io_err)?;
        crate::durable::replace(&dir.join(LOG_FILE), &bytes).map_err(io_err)
    }
}

impl RaftLogReader<TypeConfig> for LogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<TypeConfig>>, StorageError<NodeId>> {
        let inner = self.inner.lock().await;
        Ok(inner.log.range(range).map(|(_, e)| e.clone()).collect())
    }
}

impl RaftLogStorage<TypeConfig> for LogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, StorageError<NodeId>> {
        let inner = self.inner.lock().await;
        let last = inner
            .log
            .iter()
            .next_back()
            .map(|(_, e)| e.log_id)
            .or(inner.last_purged);
        Ok(LogState {
            last_purged_log_id: inner.last_purged,
            last_log_id: last,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<NodeId>) -> Result<(), StorageError<NodeId>> {
        let mut inner = self.inner.lock().await;
        inner.vote = Some(*vote);
        // The vote MUST be durable before we act on it (RFC: a granted vote may
        // never be forgotten across a restart, or two leaders could form).
        self.persist(&inner)
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<NodeId>>, StorageError<NodeId>> {
        Ok(self.inner.lock().await.vote)
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<NodeId>>,
    ) -> Result<(), StorageError<NodeId>> {
        let mut inner = self.inner.lock().await;
        inner.committed = committed;
        self.persist(&inner)
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<NodeId>>, StorageError<NodeId>> {
        Ok(self.inner.lock().await.committed)
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<TypeConfig>,
    ) -> Result<(), StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut inner = self.inner.lock().await;
        for entry in entries {
            inner.log.insert(entry.log_id.index, entry);
        }
        // Flush the appended tail to stable storage before acknowledging it: the
        // callback is what lets the leader count this replica toward the commit
        // quorum, so it must not fire until the bytes are durable.
        let res = self.persist(&inner);
        drop(inner);
        match res {
            Ok(()) => {
                callback.log_io_completed(Ok(()));
                Ok(())
            }
            Err(e) => {
                callback.log_io_completed(Err(std::io::Error::other("raft log persist failed")));
                Err(e)
            }
        }
    }

    async fn truncate(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        let mut inner = self.inner.lock().await;
        inner.log.split_off(&log_id.index); // drops [index, +oo)
        self.persist(&inner)
    }

    async fn purge(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        let mut inner = self.inner.lock().await;
        inner.last_purged = Some(log_id);
        let keep = inner.log.split_off(&(log_id.index + 1)); // keep (index, +oo)
        inner.log = keep;
        self.persist(&inner)
    }
}

// --- State machine ----------------------------------------------------------

/// What a snapshot serialises to: the whole fabric.
#[derive(Serialize, Deserialize)]
struct SnapshotPayload {
    fabric: velstra_orchestrator::FabricSnapshot,
    /// Absent from snapshots of older versions.
    #[serde(flatten)]
    settings: Settings,
}

#[derive(Clone, Debug)]
pub struct StoredSnapshot {
    pub meta: SnapshotMeta<NodeId, BasicNode>,
    pub data: Vec<u8>,
}

/// On-disk form of a snapshot: its metadata plus the serialized fabric. Written
/// atomically so a crash mid-write never leaves a torn file.
#[derive(Serialize, Deserialize)]
struct PersistedSnapshot {
    meta: SnapshotMeta<NodeId, BasicNode>,
    data: Vec<u8>,
}

const SNAPSHOT_FILE: &str = "snapshot.json";

/// Read the persisted snapshot from `dir`, if one exists. Returns `Ok(None)`
/// when the directory holds no snapshot yet (a fresh node).
pub fn load_snapshot(dir: &Path) -> Result<Option<StoredSnapshot>> {
    let path = dir.join(SNAPSHOT_FILE);
    match std::fs::read(&path) {
        Ok(bytes) => {
            let p: PersistedSnapshot = serde_json::from_slice(&bytes)
                .map_err(|e| anyhow!("parsing {}: {e}", path.display()))?;
            Ok(Some(StoredSnapshot {
                meta: p.meta,
                data: p.data,
            }))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!("reading {}: {e}", path.display())),
    }
}

/// What a member that no longer runs had applied, read from its directory without
/// changing it. Entries that it did not know to be committed are left out.
pub async fn read_applied(dir: &Path) -> Result<Applied> {
    let snapshot = load_snapshot(dir)?;
    let log = load_log(dir)?;
    if snapshot.is_none() && log.is_none() {
        bail!("{} has no state of a cluster", dir.display());
    }
    let mut sm = StateMachineStore::new(None, snapshot)?;
    if let Some(log) = log
        && let Some(committed) = log.committed
    {
        let applied = (sm.inner.lock().await.last_applied).map_or(0, |log| log.index);
        let entries = log.log.into_values().filter(|entry| {
            let index = entry.log_id.index;
            index > applied && index <= committed.index
        });
        sm.apply(entries.collect::<Vec<_>>()).await?;
    }
    Ok(sm.applied().await)
}

#[derive(Default)]
struct SmInner {
    last_applied: Option<LogId<NodeId>>,
    last_membership: StoredMembership<NodeId, BasicNode>,
    topology: Topology,
    settings: Settings,
    current_snapshot: Option<StoredSnapshot>,
}

/// The replicated state machine: the fabric topology. Cloneable (Arc-backed) so
/// the controller can hold a handle to read the applied topology and subscribe
/// to change notifications.
#[derive(Clone)]
pub struct StateMachineStore {
    inner: Arc<Mutex<SmInner>>,
    snapshot_idx: Arc<AtomicU64>,
    changed: Arc<watch::Sender<u64>>,
    /// Where snapshots are persisted, if durability is enabled.
    dir: Option<Arc<PathBuf>>,
}

impl Default for StateMachineStore {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(SmInner::default())),
            snapshot_idx: Arc::new(AtomicU64::new(0)),
            changed: Arc::new(watch::channel(0).0),
            dir: None,
        }
    }
}

impl StateMachineStore {
    /// Build a state machine, optionally persisting snapshots under `dir` and
    /// resuming from a previously persisted snapshot (`loaded`). With no `loaded`
    /// snapshot it starts empty; with one it restores the fabric, `last_applied`,
    /// and membership so the node rejoins the cluster from where it left off.
    pub fn new(dir: Option<PathBuf>, loaded: Option<StoredSnapshot>) -> Result<Self> {
        let inner = match &loaded {
            Some(s) => {
                let payload: SnapshotPayload = serde_json::from_slice(&s.data)
                    .map_err(|e| anyhow!("parsing persisted snapshot payload: {e}"))?;
                SmInner {
                    last_applied: s.meta.last_log_id,
                    last_membership: s.meta.last_membership.clone(),
                    topology: Topology::from_snapshot(&payload.fabric),
                    settings: payload.settings,
                    current_snapshot: Some(s.clone()),
                }
            }
            None => SmInner::default(),
        };
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
            snapshot_idx: Arc::new(AtomicU64::new(0)),
            changed: Arc::new(watch::channel(0).0),
            dir: dir.map(Arc::new),
        })
    }

    /// Atomically persist `snap` to the snapshot directory, if one is configured.
    /// Syncs the complete file, renames it and syncs its directory before Raft
    /// may publish the snapshot or purge the covered log entries.
    fn persist(&self, snap: &StoredSnapshot) -> Result<(), StorageError<NodeId>> {
        let Some(dir) = &self.dir else {
            return Ok(());
        };
        let payload = PersistedSnapshot {
            meta: snap.meta.clone(),
            data: snap.data.clone(),
        };
        let bytes = serde_json::to_vec(&payload).map_err(io_err)?;
        crate::durable::replace(&dir.join(SNAPSHOT_FILE), &bytes).map_err(io_err)
    }

    /// A clone of the current applied topology (for deriving per-host configs).
    pub async fn topology(&self) -> Topology {
        self.inner.lock().await.topology.clone()
    }

    /// Everything that was applied.
    pub async fn applied(&self) -> Applied {
        let inner = self.inner.lock().await;
        let mark = inner.last_applied.map(|log| Mark {
            cluster: inner.settings.cluster,
            epoch: inner.settings.epoch,
            index: log.index,
        });
        Applied {
            topology: inner.topology.clone(),
            overrides: inner.settings.overrides.clone(),
            mark,
        }
    }

    /// The current settings, and the index of the last applied entry.
    pub(crate) async fn settings(&self) -> (Settings, u64) {
        let inner = self.inner.lock().await;
        let applied = inner.last_applied.map_or(0, |log| log.index);
        (inner.settings.clone(), applied)
    }

    /// Subscribe to "the applied topology changed" notifications.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    fn notify(&self) {
        self.changed.send_modify(|v| *v = v.wrapping_add(1));
    }
}

fn io_err<E: std::error::Error + 'static>(e: E) -> StorageError<NodeId> {
    StorageIOError::read_state_machine(&e).into()
}

impl RaftSnapshotBuilder<TypeConfig> for StateMachineStore {
    async fn build_snapshot(&mut self) -> Result<Snapshot<TypeConfig>, StorageError<NodeId>> {
        let (data, last_applied, last_membership) = {
            let inner = self.inner.lock().await;
            let payload = SnapshotPayload {
                fabric: inner.topology.to_snapshot(),
                settings: inner.settings.clone(),
            };
            let data = serde_json::to_vec(&payload).map_err(io_err)?;
            (data, inner.last_applied, inner.last_membership.clone())
        };

        let idx = self.snapshot_idx.fetch_add(1, Ordering::SeqCst) + 1;
        let snapshot_id = match last_applied {
            Some(l) => format!("{}-{}-{idx}", l.leader_id, l.index),
            None => format!("--{idx}"),
        };
        let meta = SnapshotMeta {
            last_log_id: last_applied,
            last_membership,
            snapshot_id,
        };
        let stored = StoredSnapshot {
            meta: meta.clone(),
            data: data.clone(),
        };
        self.persist(&stored)?;
        self.inner.lock().await.current_snapshot = Some(stored);
        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(data)),
        })
    }
}

impl RaftStateMachine<TypeConfig> for StateMachineStore {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId<NodeId>>, StoredMembership<NodeId, BasicNode>), StorageError<NodeId>>
    {
        let inner = self.inner.lock().await;
        Ok((inner.last_applied, inner.last_membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<TopoResponse>, StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut responses = Vec::new();
        {
            let mut inner = self.inner.lock().await;
            for entry in entries {
                inner.last_applied = Some(entry.log_id);
                let resp = match entry.payload {
                    EntryPayload::Blank => TopoResponse::ok(),
                    EntryPayload::Normal(TopoRequest::RemoveHost {
                        instead: Some(request),
                        ..
                    }) => match inner.settings.apply(request, entry.log_id.index) {
                        Ok(()) => TopoResponse::ok(),
                        Err(e) => TopoResponse::err(e),
                    },
                    EntryPayload::Normal(ref req) => apply(&mut inner.topology, req),
                    EntryPayload::Membership(mem) => {
                        inner.last_membership = StoredMembership::new(Some(entry.log_id), mem);
                        TopoResponse::ok()
                    }
                };
                responses.push(resp);
            }
        }
        self.notify();
        Ok(responses)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<NodeId>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<NodeId, BasicNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<NodeId>> {
        let data = snapshot.into_inner();
        let payload: SnapshotPayload = serde_json::from_slice(&data).map_err(io_err)?;
        let stored = StoredSnapshot {
            meta: meta.clone(),
            data,
        };
        self.persist(&stored)?;
        {
            let mut inner = self.inner.lock().await;
            inner.topology = Topology::from_snapshot(&payload.fabric);
            inner.settings = payload.settings;
            inner.last_applied = meta.last_log_id;
            inner.last_membership = meta.last_membership.clone();
            inner.current_snapshot = Some(stored);
        }
        self.notify();
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<TypeConfig>>, StorageError<NodeId>> {
        let inner = self.inner.lock().await;
        Ok(inner.current_snapshot.as_ref().map(|s| Snapshot {
            meta: s.meta.clone(),
            snapshot: Box::new(Cursor::new(s.data.clone())),
        }))
    }
}

#[cfg(test)]
mod tests {
    use velstra_config::{ActionName, EncapName};
    use velstra_orchestrator::Topology;

    use super::*;

    fn host_spec(id: &str, vtep: &str) -> HostSpec {
        HostSpec {
            id: id.into(),
            vtep: vtep.into(),
            underlay_iface: "eth0".into(),
            underlay_mac: "02:00:00:00:00:11".into(),
            encap: EncapName::Vxlan,
            srv6_locator: String::new(),
            udp_port: None,
            underlay_mtu: None,
        }
    }

    #[test]
    fn apply_migrate_port_moves_host_keeping_identity() {
        let mut t = Topology::new();
        assert!(apply(&mut t, &TopoRequest::AddHost(host_spec("h1", "10.0.0.1"))).ok);
        assert!(apply(&mut t, &TopoRequest::AddHost(host_spec("h2", "10.0.0.2"))).ok);
        assert!(
            apply(
                &mut t,
                &TopoRequest::AddNetwork(NetworkSpec {
                    strict_link_local: false,
                    vni: 5000,
                    name: "blue".into(),
                    subnet: "192.168.100.0/24".into(),
                    default_action: ActionName::Pass,
                    inbound_default: None,
                    drop_icmp: false,
                })
            )
            .ok
        );
        let port = apply(
            &mut t,
            &TopoRequest::CreatePort {
                router: false,
                vni: 5000,
                host: "h1".into(),
                tap: "tapA".into(),
                ip: None,
                policy: None,
                mac: None,
            },
        )
        .port
        .expect("create returns a port");
        assert_eq!(port.host, "h1");

        // Migrate to h2 with a new tap; identity (id/ip/mac) is preserved.
        let migrated = apply(
            &mut t,
            &TopoRequest::MigratePort {
                id: port.id.clone(),
                host: "h2".into(),
                tap: "tapA2".into(),
            },
        );
        assert!(migrated.ok, "migrate failed: {:?}", migrated.error);
        let mp = migrated.port.expect("migrate returns the port");
        assert_eq!(mp.id, port.id);
        assert_eq!(mp.ip, port.ip);
        assert_eq!(mp.mac, port.mac);
        assert_eq!(mp.host, "h2");
        assert_eq!(mp.tap, "tapA2");

        // Migrating onto an unknown host is a failed response, not a panic.
        assert!(
            !apply(
                &mut t,
                &TopoRequest::MigratePort {
                    id: port.id,
                    host: "ghost".into(),
                    tap: "x".into(),
                },
            )
            .ok
        );
    }

    /// A tenant's routed context has to survive replication like any other
    /// entity, and an invalid one must be refused identically on every replica —
    /// a follower that accepted what the leader rejected diverges the fabric.
    #[test]
    fn apply_ip_vrf_add_and_remove_roundtrip() {
        let mut t = Topology::new();
        for (vni, name) in [(5000, "blue"), (5001, "green")] {
            assert!(
                apply(
                    &mut t,
                    &TopoRequest::AddNetwork(NetworkSpec {
                        strict_link_local: false,
                        vni,
                        name: name.into(),
                        subnet: format!("192.168.{}.0/24", vni - 4900),
                        default_action: ActionName::Pass,
                        inbound_default: None,
                        drop_icmp: false,
                    })
                )
                .ok
            );
        }

        let spec = |l3_vni: u32, mac: &str, networks: Vec<u32>| IpVrfSpec {
            l3_vni,
            name: "tenant-a".into(),
            gateway_mac: mac.into(),
            networks,
        };

        assert!(
            apply(
                &mut t,
                &TopoRequest::AddIpVrf(spec(50100, "02:00:5e:00:00:aa", vec![5000, 5001]))
            )
            .ok
        );
        assert_eq!(t.ip_vrf_of_network(5001).unwrap().l3_vni, 50100);

        // An unparsable gateway MAC fails in the state machine, not at the API
        // edge, so every replica reaches the same verdict.
        let bad = apply(
            &mut t,
            &TopoRequest::AddIpVrf(spec(50200, "nonsense", vec![])),
        );
        assert!(!bad.ok);
        assert!(
            bad.error.unwrap().contains("gateway_mac"),
            "bad mac message"
        );

        // Removing the VRF leaves its segments in place, just unrouted.
        assert!(apply(&mut t, &TopoRequest::RemoveIpVrf { l3_vni: 50100 }).ok);
        assert!(t.ip_vrf_of_network(5001).is_none());
        assert_eq!(t.networks().count(), 2);
    }

    /// A ceiling asked for over the wire reaches the interface assignment the
    /// agent is handed.
    ///
    /// The orchestrator could already hold one and already put it in the derived
    /// config — and **nothing outside its own tests ever called `limit_port`**.
    /// There was no RPC and no REST route, so `port.rateLimitMbit` in the cloud
    /// was carried, stored, echoed and inexpressible: built, tested and inert,
    /// the same shape as `securityGroups` before it. This is the path that was
    /// missing, tested where the decision is replicated rather than only where
    /// it is computed.
    #[test]
    fn apply_port_rate_limit_reaches_the_interface_an_agent_is_handed() {
        let mut t = Topology::new();
        assert!(apply(&mut t, &TopoRequest::AddHost(host_spec("h1", "10.0.0.1"))).ok);
        assert!(
            apply(
                &mut t,
                &TopoRequest::AddNetwork(NetworkSpec {
                    strict_link_local: false,
                    vni: 5000,
                    name: "blue".into(),
                    subnet: "192.168.100.0/24".into(),
                    default_action: ActionName::Pass,
                    inbound_default: None,
                    drop_icmp: false,
                })
            )
            .ok
        );
        let port = apply(
            &mut t,
            &TopoRequest::CreatePort {
                router: false,
                vni: 5000,
                host: "h1".into(),
                tap: "tapA".into(),
                ip: None,
                policy: None,
                mac: None,
            },
        )
        .port
        .expect("create returns a port");
        // Asked again with the mark, the same port is a router; asked again
        // without it, it stays one.
        for (mark, router) in [(false, false), (true, true), (false, true)] {
            let again = apply(
                &mut t,
                &TopoRequest::CreatePort {
                    router: mark,
                    vni: 5000,
                    host: "h1".into(),
                    tap: "tapA".into(),
                    ip: None,
                    policy: None,
                    mac: None,
                },
            );
            assert_eq!(again.port.expect("the port").router, router);
        }
        // A port is created without one: creating and deciding what it may send
        // are two decisions, and a create that carried both would make the
        // second unaskable on its own.
        assert_eq!(port.rate_limit_mbit, None);

        let limited = apply(
            &mut t,
            &TopoRequest::SetPortRateLimit {
                port_id: port.id.clone(),
                mbit: Some(250),
            },
        );
        assert!(limited.ok, "{:?}", limited.error);
        // The answer is the port as it now stands. A ceiling that cannot be read
        // back is a ceiling nobody can check is on.
        assert_eq!(
            limited.port.as_ref().unwrap().rate_limit_mbit,
            Some(250),
            "the answer does not carry the decision it just made"
        );

        let rt = t
            .derive("h1")
            .unwrap()
            .resolve()
            .expect("derived config resolves");
        assert_eq!(
            rt.interfaces
                .iter()
                .find(|i| i.name == "tapA")
                .unwrap()
                .rate_limit_mbit,
            Some(250),
            "the ceiling never reached the agent's interface"
        );

        // Zero is not "may send nothing". It is what an unset number looks like
        // coming off a wire, and a guest that silently stopped passing traffic
        // because a field defaulted is the worst reading of it.
        let cleared = apply(
            &mut t,
            &TopoRequest::SetPortRateLimit {
                port_id: port.id.clone(),
                mbit: Some(0),
            },
        );
        assert!(cleared.ok);
        assert_eq!(cleared.port.unwrap().rate_limit_mbit, None);
        assert_eq!(
            t.derive("h1")
                .unwrap()
                .resolve()
                .unwrap()
                .interfaces
                .iter()
                .find(|i| i.name == "tapA")
                .unwrap()
                .rate_limit_mbit,
            None
        );

        // A ceiling on a port that is not there is a mistake, not a no-op: a
        // refusal the caller can ignore is how an unenforced ceiling becomes
        // invisible.
        let missing = apply(
            &mut t,
            &TopoRequest::SetPortRateLimit {
                port_id: "port-does-not-exist".into(),
                mbit: Some(100),
            },
        );
        assert!(
            !missing.ok,
            "a ceiling was set on a port that does not exist"
        );
    }

    #[test]
    fn apply_security_group_add_bind_and_remove_roundtrip() {
        use velstra_config::ProtoName;

        let mut t = Topology::new();
        assert!(apply(&mut t, &TopoRequest::AddHost(host_spec("h1", "10.0.0.1"))).ok);
        assert!(
            apply(
                &mut t,
                &TopoRequest::AddNetwork(NetworkSpec {
                    strict_link_local: false,
                    vni: 5000,
                    name: "blue".into(),
                    subnet: "192.168.100.0/24".into(),
                    default_action: ActionName::Pass,
                    inbound_default: None,
                    drop_icmp: false,
                })
            )
            .ok
        );
        let port = apply(
            &mut t,
            &TopoRequest::CreatePort {
                router: false,
                vni: 5000,
                host: "h1".into(),
                tap: "tapA".into(),
                ip: None,
                policy: None,
                mac: None,
            },
        )
        .port
        .expect("create returns a port");

        // Add a "web" group (default-drop, allow tcp/80).
        assert!(
            apply(
                &mut t,
                &TopoRequest::AddSecurityGroup(SecurityGroupSpec {
                    name: "web".into(),
                    default_action: ActionName::Drop,
                    inbound_default: None,
                    egress_default_drop: false,
                    drop_icmp: false,
                    stateful: true,
                    blocklist: vec![],
                    rules: vec![PortRule {
                        name: String::new(),
                        icmp_type: None,
                        src_mac: None,
                        in_interface: None,
                        family: None,
                        direction: None,
                        proto: ProtoName::Tcp,
                        port: 80,
                        action: ActionName::Pass,
                        log: false,
                        src: None,
                        dst: None,
                        dst_local: false,
                        limit: None,
                        burst: None,
                    }],
                })
            )
            .ok
        );
        // Restating a group under the same name replaces it. It used to be
        // refused, which left "these are the rules now" inexpressible for
        // anything declarative above this — see `Topology::add_security_group`.
        assert!(
            apply(
                &mut t,
                &TopoRequest::AddSecurityGroup(SecurityGroupSpec {
                    name: "web".into(),
                    default_action: ActionName::Drop,
                    inbound_default: None,
                    egress_default_drop: false,
                    drop_icmp: false,
                    stateful: false,
                    blocklist: vec![],
                    rules: vec![],
                })
            )
            .ok
        );

        // Bind the port → its policy becomes the group's deterministic id, and
        // the derived config for h1 resolves with the group's rules.
        let bound = apply(
            &mut t,
            &TopoRequest::SetPortSecurityGroup {
                port_id: port.id.clone(),
                group: Some("web".into()),
            },
        );
        assert!(bound.ok, "bind failed: {:?}", bound.error);
        let pid = velstra_orchestrator::security_group_policy_id("web");
        let rt = t
            .derive("h1")
            .unwrap()
            .resolve()
            .expect("derived config resolves");
        assert!(rt.policies.iter().any(|p| p.id == pid));
        assert_eq!(
            rt.interfaces
                .iter()
                .find(|i| i.name == "tapA")
                .unwrap()
                .policy,
            pid
        );

        // Removing a bound group fails; clearing the binding then allows removal.
        assert!(
            !apply(
                &mut t,
                &TopoRequest::RemoveSecurityGroup { name: "web".into() }
            )
            .ok
        );
        assert!(
            apply(
                &mut t,
                &TopoRequest::SetPortSecurityGroup {
                    port_id: port.id,
                    group: None,
                },
            )
            .ok
        );
        assert!(
            apply(
                &mut t,
                &TopoRequest::RemoveSecurityGroup { name: "web".into() }
            )
            .ok
        );
    }

    /// Seed a topology (one host + one network) via `apply`, returning it.
    fn seeded() -> Topology {
        let mut t = Topology::new();
        assert!(apply(&mut t, &TopoRequest::AddHost(host_spec("h1", "10.0.0.1"))).ok);
        assert!(
            apply(
                &mut t,
                &TopoRequest::AddNetwork(NetworkSpec {
                    strict_link_local: false,
                    vni: 5000,
                    name: "blue".into(),
                    subnet: "192.168.100.0/24".into(),
                    default_action: ActionName::Pass,
                    inbound_default: None,
                    drop_icmp: false,
                })
            )
            .ok
        );
        t
    }

    fn subnet_spec(id: &str, cidr: &str, gateway: Option<&str>) -> SubnetSpec {
        SubnetSpec {
            id: id.into(),
            vni: 5000,
            cidr: cidr.into(),
            gateway: gateway.map(|g| g.into()),
            pool_start: None,
            pool_end: None,
            enable_dhcp: false,
        }
    }

    #[test]
    fn apply_subnet_add_bind_allocate_and_remove_roundtrip() {
        let mut t = seeded();

        // Add a v4 and a v6 subnet (dual stack), each with a gateway.
        assert!(
            apply(
                &mut t,
                &TopoRequest::AddSubnet(subnet_spec(
                    "s4",
                    "192.168.100.0/24",
                    Some("192.168.100.1")
                ))
            )
            .ok
        );
        assert!(
            apply(
                &mut t,
                &TopoRequest::AddSubnet(subnet_spec("s6", "2001:db8::/64", Some("2001:db8::1")))
            )
            .ok
        );
        // An unknown-VNI subnet fails (validated on apply, deterministically).
        let bad = SubnetSpec {
            vni: 999,
            ..subnet_spec("bad", "10.9.0.0/24", None)
        };
        assert!(!apply(&mut t, &TopoRequest::AddSubnet(bad)).ok);
        assert_eq!(t.subnets().count(), 2);

        // A standalone allocation returns the address (gateway .1 reserved → .2).
        let alloc = apply(
            &mut t,
            &TopoRequest::AllocateAddress {
                subnet_id: "s4".into(),
                ip: None,
            },
        );
        assert!(alloc.ok);
        assert_eq!(alloc.addr.as_deref(), Some("192.168.100.2"));
        // Releasing it back succeeds; a double release fails.
        assert!(
            apply(
                &mut t,
                &TopoRequest::ReleaseAddress {
                    subnet_id: "s4".into(),
                    addr: "192.168.100.2".into()
                }
            )
            .ok
        );
        assert!(
            !apply(
                &mut t,
                &TopoRequest::ReleaseAddress {
                    subnet_id: "s4".into(),
                    addr: "192.168.100.2".into()
                }
            )
            .ok
        );

        // Create a port and bind it dual-stack.
        let port = apply(
            &mut t,
            &TopoRequest::CreatePort {
                router: false,
                vni: 5000,
                host: "h1".into(),
                tap: "tapA".into(),
                ip: None,
                policy: None,
                mac: None,
            },
        )
        .port
        .expect("create returns a port");
        let b4 = apply(
            &mut t,
            &TopoRequest::BindPortSubnet {
                port_id: port.id.clone(),
                subnet_id: "s4".into(),
                ip: None,
            },
        );
        assert!(b4.ok);
        assert_eq!(b4.addr.as_deref(), Some("192.168.100.2")); // .1 gw reserved, .2 free again
        let b6 = apply(
            &mut t,
            &TopoRequest::BindPortSubnet {
                port_id: port.id.clone(),
                subnet_id: "s6".into(),
                ip: None,
            },
        );
        assert!(b6.ok);
        assert_eq!(b6.addr.as_deref(), Some("2001:db8::2"));

        // Unbinding the wrong address fails; the right one succeeds.
        assert!(
            !apply(
                &mut t,
                &TopoRequest::UnbindPortAddress {
                    port_id: port.id.clone(),
                    subnet_id: "s4".into(),
                    addr: "192.168.100.9".into()
                }
            )
            .ok
        );
        assert!(
            apply(
                &mut t,
                &TopoRequest::UnbindPortAddress {
                    port_id: port.id.clone(),
                    subnet_id: "s4".into(),
                    addr: "192.168.100.2".into()
                }
            )
            .ok
        );

        // Removing a subnet with a live binding fails; after unbinding s6, it removes.
        assert!(!apply(&mut t, &TopoRequest::RemoveSubnet { id: "s6".into() }).ok);
        assert!(
            apply(
                &mut t,
                &TopoRequest::UnbindPortAddress {
                    port_id: port.id,
                    subnet_id: "s6".into(),
                    addr: "2001:db8::2".into()
                }
            )
            .ok
        );
        assert!(apply(&mut t, &TopoRequest::RemoveSubnet { id: "s6".into() }).ok);

        // The whole thing survives a snapshot round-trip (cluster durability).
        let restored = Topology::from_snapshot(&t.to_snapshot());
        assert_eq!(restored.subnets().count(), t.subnets().count());
    }

    #[test]
    fn apply_floating_ip_allocate_associate_and_release_roundtrip() {
        let mut t = seeded();
        // A tenant subnet (for the port's fixed address) and an external/floating one.
        assert!(
            apply(
                &mut t,
                &TopoRequest::AddSubnet(subnet_spec("tenant", "192.168.100.0/24", None))
            )
            .ok
        );
        assert!(
            apply(
                &mut t,
                &TopoRequest::AddSubnet(SubnetSpec {
                    vni: 5000,
                    ..subnet_spec("ext", "203.0.113.0/29", None)
                })
            )
            .ok
        );

        let port = apply(
            &mut t,
            &TopoRequest::CreatePort {
                router: false,
                vni: 5000,
                host: "h1".into(),
                tap: "tapA".into(),
                ip: None,
                policy: None,
                mac: None,
            },
        )
        .port
        .expect("create returns a port");
        let fixed = apply(
            &mut t,
            &TopoRequest::BindPortSubnet {
                port_id: port.id.clone(),
                subnet_id: "tenant".into(),
                ip: None,
            },
        )
        .addr
        .expect("bind returns an address"); // .1

        // Allocate a floating IP (returns the fip record, unassociated).
        let alloc = apply(
            &mut t,
            &TopoRequest::AllocateFloatingIp {
                subnet_id: "ext".into(),
                ip: None,
            },
        );
        assert!(alloc.ok);
        let fip = alloc.floating.expect("allocate returns a floating ip");
        assert_eq!(fip.addr, "203.0.113.1");
        assert!(fip.assoc_port.is_none());

        // Associating to a fixed address the port does not hold fails.
        assert!(
            !apply(
                &mut t,
                &TopoRequest::AssociateFloatingIp {
                    id: fip.id.clone(),
                    port_id: port.id.clone(),
                    fixed_addr: "192.168.100.99".into()
                }
            )
            .ok
        );
        // Associate to the port's real fixed address.
        let assoc = apply(
            &mut t,
            &TopoRequest::AssociateFloatingIp {
                id: fip.id.clone(),
                port_id: port.id.clone(),
                fixed_addr: fixed.clone(),
            },
        );
        assert!(assoc.ok, "associate failed: {:?}", assoc.error);
        let af = assoc.floating.unwrap();
        assert_eq!(af.assoc_port.as_deref(), Some(port.id.as_str()));
        assert_eq!(af.assoc_fixed.as_deref(), Some(fixed.as_str()));

        // Release is blocked while associated; disassociate then release works.
        assert!(
            !apply(
                &mut t,
                &TopoRequest::ReleaseFloatingIp { id: fip.id.clone() }
            )
            .ok
        );
        let dis = apply(
            &mut t,
            &TopoRequest::DisassociateFloatingIp { id: fip.id.clone() },
        );
        assert!(dis.ok);
        assert!(dis.floating.unwrap().assoc_port.is_none());
        assert!(
            apply(
                &mut t,
                &TopoRequest::ReleaseFloatingIp { id: fip.id.clone() }
            )
            .ok
        );
        // Releasing again reports failure (no such floating ip).
        assert!(!apply(&mut t, &TopoRequest::ReleaseFloatingIp { id: fip.id }).ok);

        // Re-allocate + associate, then confirm it survives a snapshot round-trip.
        let f2 = apply(
            &mut t,
            &TopoRequest::AllocateFloatingIp {
                subnet_id: "ext".into(),
                ip: None,
            },
        )
        .floating
        .unwrap();
        assert!(
            apply(
                &mut t,
                &TopoRequest::AssociateFloatingIp {
                    id: f2.id.clone(),
                    port_id: port.id,
                    fixed_addr: fixed
                }
            )
            .ok
        );
        let restored = Topology::from_snapshot(&t.to_snapshot());
        let rf = restored
            .floating_ip(&f2.id)
            .expect("floating ip survives failover");
        assert!(rf.association.is_some());
    }

    #[tokio::test]
    async fn wal_recovers_committed_state_after_restart() {
        use openraft::CommittedLeaderId;

        // A unique per-run directory so parallel test runs don't collide.
        let dir =
            std::env::temp_dir().join(format!("velstra-wal-{}-{:p}", std::process::id(), &0u8));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let entry = Entry {
            log_id: LogId::new(CommittedLeaderId::new(3, 1), 7),
            payload: EntryPayload::Normal(TopoRequest::AddHost(host_spec("h1", "10.0.0.1"))),
        };
        let vote = Vote::new_committed(3, 1);

        // First "process": persist a vote, a log entry, and the committed marker —
        // then drop the store, simulating a full-cluster power loss.
        {
            let mut store = LogStore::new(Some(dir.clone()), None).unwrap();
            store.save_vote(&vote).await.unwrap();
            {
                // `append` needs an openraft-internal LogFlushed callback we cannot
                // build here, so drive the same insert+persist it performs.
                let mut inner = store.inner.lock().await;
                inner.log.insert(entry.log_id.index, entry.clone());
                store.persist(&inner).unwrap();
            }
            store.save_committed(Some(entry.log_id)).await.unwrap();
        }

        // Second "process": a fresh store over the same directory recovers the vote,
        // the committed marker and the log entry from the write-ahead log — none of
        // which a snapshot had captured yet.
        let mut store = LogStore::new(Some(dir.clone()), None).unwrap();
        assert_eq!(store.read_vote().await.unwrap(), Some(vote));
        assert_eq!(
            store.read_committed().await.unwrap().map(|l| l.index),
            Some(7)
        );
        let entries = store.try_get_log_entries(0..u64::MAX).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].log_id.index, 7);
        assert_eq!(
            store
                .get_log_state()
                .await
                .unwrap()
                .last_log_id
                .map(|l| l.index),
            Some(7)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn durable_snapshot_restores_topology_after_log_purge_and_restart() {
        use openraft::CommittedLeaderId;
        let dir =
            std::env::temp_dir().join(format!("velstra-snapshot-restart-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let entry = Entry {
            log_id: LogId::new(CommittedLeaderId::new(3, 1), 7),
            payload: EntryPayload::Normal(TopoRequest::AddHost(host_spec("h1", "10.0.0.1"))),
        };
        {
            let mut state = StateMachineStore::new(Some(dir.clone()), None).unwrap();
            assert!(state.apply([entry.clone()]).await.unwrap()[0].ok);
            let snapshot = state.build_snapshot().await.unwrap();
            assert_eq!(snapshot.meta.last_log_id, Some(entry.log_id));
            let mut log = LogStore::new(Some(dir.clone()), None).unwrap();
            {
                let mut inner = log.inner.lock().await;
                inner.log.insert(7, entry.clone());
                log.persist(&inner).unwrap();
            }
            log.purge(entry.log_id).await.unwrap();
        }
        let snapshot = load_snapshot(&dir).unwrap().unwrap();
        let mut state = StateMachineStore::new(Some(dir.clone()), Some(snapshot)).unwrap();
        assert_eq!(state.applied_state().await.unwrap().0, Some(entry.log_id));
        assert_eq!(state.topology().await.hosts().count(), 1);
        let mut log = LogStore::new(Some(dir.clone()), None).unwrap();
        assert!(
            log.try_get_log_entries(0..u64::MAX)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            log.get_log_state().await.unwrap().last_purged_log_id,
            Some(entry.log_id)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn failed_snapshot_persistence_is_not_published_or_acknowledged() {
        let missing = std::env::temp_dir()
            .join(format!(
                "velstra-missing-raft-parent-{}",
                std::process::id()
            ))
            .join("missing");
        let mut state = StateMachineStore::new(Some(missing.clone()), None).unwrap();
        assert!(state.build_snapshot().await.is_err());
        assert!(state.get_current_snapshot().await.unwrap().is_none());
        let mut log = LogStore::new(Some(missing), None).unwrap();
        assert!(log.save_vote(&Vote::new_committed(3, 1)).await.is_err());
    }

    #[tokio::test]
    async fn settings_survive_a_snapshot() {
        let entry = |index, request| Entry::<TypeConfig> {
            log_id: LogId::new(openraft::CommittedLeaderId::new(1, 1), index),
            payload: EntryPayload::Normal(request),
        };
        let mut store = StateMachineStore::default();
        assert_eq!(store.applied().await.mark, None);
        let host = TopoRequest::AddHost(host_spec("h1", "10.0.0.1"));
        store.apply([entry(5, host)]).await.unwrap();
        let mark = |cluster, epoch, index| {
            Some(Mark {
                cluster,
                epoch,
                index,
            })
        };
        assert_eq!(store.applied().await.mark, mark(0, 0, 5));

        let settings = Settings {
            cluster: 77,
            ..Settings::default()
        };
        let restate = ClusterRequest::Restate(settings).into();
        store.apply([entry(5, restate)]).await.unwrap();
        assert_eq!(store.applied().await.mark, mark(77, 0, 5));

        let (epoch, after) = (100, 0);
        let adopt = ClusterRequest::AdoptRestoredState { epoch, after }.into();
        store.apply([entry(6, adopt)]).await.unwrap();
        let set = |after| {
            let request = ClusterRequest::SetOverride {
                node: "h1".into(),
                config: Some("config".into()),
                after,
            };
            request.into()
        };
        let responses = store.apply([entry(7, set(6)), entry(8, set(6))]).await;
        let ok: Vec<_> = responses.unwrap().iter().map(|r| r.ok).collect();
        assert_eq!(ok, [true, false]);

        let snapshot = store.build_snapshot().await.unwrap();
        let mut other = StateMachineStore::default();
        other
            .install_snapshot(&snapshot.meta, snapshot.snapshot)
            .await
            .unwrap();
        let restored = other.applied().await;
        assert_eq!(restored.mark, mark(77, 100, 8));
        assert_eq!(restored.overrides["h1"], "config");
        assert_eq!(restored.topology.hosts().count(), 1);
    }

    #[test]
    fn a_snapshot_of_an_earlier_version_is_read() {
        let fabric = Topology::new().to_snapshot();
        let old = serde_json::json!({ "fabric": fabric }).to_string();
        let payload: SnapshotPayload = serde_json::from_str(&old).unwrap();
        assert_eq!(payload.settings, Settings::default());
    }

    /// A member that cannot read an entry of its log does not start.
    #[test]
    fn an_earlier_version_can_read_the_new_requests() {
        #[derive(Deserialize)]
        enum Earlier {
            RemoveHost { id: String },
        }
        let request: TopoRequest = ClusterRequest::Restate(Settings::default()).into();
        let written = serde_json::to_string(&request).unwrap();
        let Earlier::RemoveHost { id } = serde_json::from_str(&written).unwrap();
        assert!(!Topology::new().remove_host(&id).unwrap());

        let plain = TopoRequest::RemoveHost {
            id: "h1".into(),
            instead: None,
        };
        let written = serde_json::to_string(&plain).unwrap();
        assert_eq!(written, r#"{"RemoveHost":{"id":"h1"}}"#);
    }
}
