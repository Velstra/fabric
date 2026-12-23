# Architecture

Follow a workload port from topology to packet handling. In the [local fabric exercise](quickstart.md), `tap-blue-1` belongs to host 1. That host's agent would receive a local interface binding; a participating remote host would receive forwarding and neighbor entries for the port.

## Crate layout

| Component | Responsibility |
|---|---|
| `velstra-orchestrator` | Models hosts, networks and ports. Allocates addresses and derives per-host configurations. |
| `velstra-controller` and `velstra-raft` | Serve configs and the management API. In cluster mode, the leader commits topology changes and followers can serve agent reads. |
| `velstra-config` and `velstra-proto` | Parse typed node configuration and define the gRPC contract. |
| `velstra-app` (binary `velstra`) | Attaches programs and reconciles kernel maps with the current node configuration. |
| `velstra-common` and `velstra-ebpf` | Share packet/map layouts, implement forwarding decisions and run the XDP/TC programs. |
| `velstra-cni` | Connects a pod interface and requests a workload port in controller mode. |

## From topology to kernel maps

```mermaid
sequenceDiagram
  participant Op as Operator or CNI
  participant C as Controller
  participant A as Agent
  participant K as Kernel maps
  Op->>C: orch create-port (admin API)
  C->>C: derive per-host NodeConfig
  A->>C: WatchConfig(node id)
  C-->>A: NodeConfig, then one per change
  A->>K: reconcile maps
  A->>C: ReportStats
```

The agent watches the first reachable `--controller` and identifies itself with `--node-id` (default: the hostname). The gRPC contract is [`velstra.proto`](https://github.com/Velstra/fabric/blob/main/velstra-proto/proto/velstra.proto).

## The packet path

```mermaid
flowchart LR
  nic[(Ingress)] --> gate[velstra<br/>gate]
  gate --> rel[velstra_related]
  rel --> main[velstra_main<br/>policy]
  main -->|IPv4| s4[velstra_v4_state] --> v4[velstra_v4_verdict] --> fwd[velstra_forward]
  main -->|IPv6| v6[velstra_v6] --> s6[velstra_v6_state]
  fwd --> out[(Redirect or<br/>kernel stack)]
  eg[(Egress)] --> tc[velstra_egress<br/>TC stages]
```

Each box is an XDP program, chained by tail call through `VELSTRA_PROGS`; TC egress stages use `EGRESS_PROGS`. The gate drops a packet before parsing on HA ownership, configuration readiness, port identity or port rate limit.

1. The ingress interface selects a firewall policy and, for a tenant interface, a VNI. A security group can share a policy across several VNIs.
2. A tenant IP packet goes through policy and forwarding. A matching IPv4 service can translate a VIP to a backend and record the reverse mapping for replies; both directions must reach hooks sharing those maps.
3. A frame for a port of the same host is redirected into its tap by XDP, directly (`velstra_local`) or after decapsulation (`velstra_guest_delivery`, for IPv6 `velstra_guest_v6` and `velstra_guest_v6_state`). A redirect skips the tap's TC egress hook, so these stages apply that hook's policy themselves and refuse the frame when the port's policy is unknown. Everything the kernel delivers, bridged or routed, passes the TC hook. Connection state is shared by all ports of a policy, and its key holds neither the port nor the network. Each entry therefore also names the port the other side's packets entered at, after they passed that port's own checks. State admits a packet to a guest's port only if it names that port, that is, if the guest has sent on the connection. The name is a number the agent gives out once for each port and attachment (`PORT_NUMBERS`), not the interface index, which the kernel can use again. It is kept together with the state across agent restarts. A port that is removed and created again on the same interface, network and MAC address before the agent has seen it gone is the same port to the agent, and keeps its connections. State from an older agent, from a peer or from NAT names no port and admits nothing to a guest until the guest sends.
4. Overlay lookups can hand a frame to a remote host. Protocol-specific shortcuts include [local ARP and Neighbor Discovery](overlay.md#local-neighbor-discovery).
5. Traffic that requires a kernel route continues through the host networking stack. IPv4 fast-path forwarding, dual-stack packet filtering and SRv6 tenant transport have different coverage.

## The map ABI

A single set of Rust key/value types defines the binary interface between agent and kernel. A packet counter measures a decision at a hook; a successful application connection exercises the path beyond it.

| Map | Holds |
|---|---|
| `IFACE_POLICY`, `CONFIG` | Interface → policy, and each policy's settings |
| `SERVICES`, `BACKENDS` | Policy-scoped service keys and their backends |
| `CONNTRACK`, `FW_FLOWS` | Connection-tracking and firewall flow records |
| `ROUTES`, `TX_PORTS` | Longest-prefix routes and redirect targets |
| `ARP_TABLE`, `ND_TABLE`, `SRV6_FDB` | VNI-scoped neighbor and overlay lookups |
| `STATS` | Per-CPU counters |

## Availability

A file-backed controller stores single-node topology in the file supplied to `--topology`. Cluster deployments use Raft; configure `--raft-dir` to keep snapshots through a full restart. Agents can contact multiple controllers and keep the last-applied policy during a controller outage. [Replicating connection state](ha-state-replication.md) between dataplanes is separate.

[Topology reference](CONFIGURATION.md) · [Verify real traffic](TESTING.md) · [Shared ABI definitions](https://github.com/Velstra/fabric/tree/main/velstra-common/src)
