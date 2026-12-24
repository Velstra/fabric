# Manage topology and APIs

The controller takes the fabric's declarations through `--topology` or the management API. The agent takes per-node policy through `--config` or receives it from a controller. Use the [worked topology](https://github.com/Velstra/fabric/blob/main/examples/topology.toml) to try both hosts and inspect their ports without running an agent.

## Topology file

A network groups tenant ports by VNI. The example below is a complete single-host topology for inspection. It names a lab interface; no agents attach when only the controller is running.

```toml
[[host]]
id = "host-1"
vtep = "10.10.0.1"
underlay_iface = "eth0"
underlay_mac = "02:00:00:00:00:11"

[[network]]
vni = 5000
name = "blue"
subnet = "192.168.100.0/24"

[[port]]
network = 5000
host = "host-1"
tap = "tap-blue-1"
ip = "192.168.100.10"
```

Save this as `topology.toml`. Start the controller as in the [quickstart](quickstart.md#start-the-example), passing this file to `--topology`. Run `velstra-controller orch list-ports` and look for `port-5000-192.168.100.10`.

```mermaid
flowchart LR
  host["[[host]]"] --- port["[[port]]"]
  net["[[network]] VNI"] --- port
  net --- subnet["[[subnet]]"]
  sg["[[security_group]]"] -.->|by name| port
  vrf["[[ip_vrf]]"] -.->|member VNIs| net
  lb["[[load_balancer]]"] -.->|host + tap| port
```

| Block | What to set | Important relationship |
|---|---|---|
| `[[host]]` | Host ID, underlay interface, IPv4 VTEP and MAC | For a UDP overlay choose VXLAN or Geneve. An SRv6 locator drives service-SID derivation for a configured SRv6 host. |
| `[[network]]` | VNI, name, optional IPv4 allocation subnet, default action and `strict_link_local` | On a port without a separate policy, the VNI supplies the default policy ID. |
| `[[subnet]]` | ID, VNI, CIDR and optional gateway/pool bounds | Supports IPv4 and IPv6. Gateway and bounds must lie inside the prefix. |
| `[[port]]` | Network, host, tap, optional IP, security group, ESI and `router` | Omitting the IP requests allocation; migrating a port preserves its assigned identity. Ports of several hosts with the same `esi` form one [EVPN Ethernet Segment](overlay.md#evpn-multihoming). |
| `[[security_group]]` | Name, default action, optional statefulness and rules | Bind by name from the port. Rules can match a source prefix as well as protocol and port. See [which direction a default covers](#default-actions-of-a-tenant-port). |
| `[[ip_vrf]]` | L3 VNI, anycast gateway MAC and member network VNIs | A network belongs to at most one VRF. Learned EVPN routes feed its routed context. |
| `[[load_balancer]]` | VNI, VIP, TCP/UDP port and member ports | Refer to members by host/tap in TOML and port ID in the API. The VIP and members must belong to the intended network. |

### Default actions of a tenant port

A security group, or the network's own policy for a port without a group, decides traffic in both directions: what the guest sends and what is sent to it.

| `default_action` | `inbound_default` | Unmatched traffic from the guest | Unmatched traffic into the guest |
|---|---|---|---|
| `pass` | not set | passes | passes |
| `pass` | `drop` | passes | dropped |
| `drop` or `reject` | not set | refused | dropped |
| `drop` or `reject` | `allow` | refused | passes |

`inbound_default` is a setting of `[[security_group]]` and `[[network]]`, of the API and of `orch add-security-group` and `orch add-network`. The older `egress_default_drop = true` means the same as `inbound_default = "drop"`. `egress_default_drop = false` states nothing.

Where unmatched traffic into the guest is dropped, the port tracks connections even if `stateful` is not set. The guest then still gets:

- packets on connections it has sent on, and answers to its DHCP requests;
- ICMP errors about packets it sent, which path MTU discovery needs. `drop_icmp = true` refuses other ICMP in both directions and leaves these errors alone;
- neighbour discovery and ARP.

A rule without a `direction` applies both ways. A default drop also drops every fragment of a packet but the first, even if a rule or a connection admits the first: later fragments carry no port numbers. Keep the guests' MTU at or below that of the path.

The result does not depend on where the packet comes from: another port of the same host, a routed subnet, a load-balanced service or another host over VXLAN or Geneve. Two ports in one group that drops unmatched inbound traffic need a rule to reach each other, on one host as on two. A port whose policy is not programmed yet receives nothing over the redirect paths. When a port is bound to another group, its connections are judged again by the new one. Name the group when you create the port (`orch create-port --group`), and there is no moment without it.

Give networks that can use the same addresses, and above all those of different customers, groups of their own, even if the rules are equal. Ports in one group share connection state on a node, and an entry holds the addresses and ports of a connection but not the network. If the same connection exists in two networks of one group, only the guest that sent last on it gets what comes in. Packets never reach a guest in the other network this way.

On a port whose policy can refuse something, frames the policy cannot judge are dropped in both directions: IP behind a VLAN tag, other non-IP protocols, and IPv6 with an extension header chain that cannot be followed to its end. ARP, LLDP, 802.1X, LACP and the other slow protocols, spanning tree and IS-IS pass. ARP behind a tag does not.

A port may send only from its own addresses: the one it was created with, its floating addresses and those its subnets gave it. It may claim no others in ARP or neighbour discovery, and in ARP only with its own MAC. The link-layer address inside a neighbour discovery message is not compared: a guest can send its neighbours to another MAC for its own addresses, not for those of others. Frames in which that cannot be checked do not leave the guest, whatever its policy: IP or ARP behind a VLAN tag, VLAN 0 included, or behind an LLC header, more than two tags, and IPv6 with an extension header chain that cannot be followed.

IPv6 link-local addresses are chosen by the guest, and many systems choose one at random (RFC 7217). A guest may therefore use any, except

- one formed from a MAC other than its own (RFC 4291 appendix A), whoever has that MAC. One random address in 65536 has that form as well; a guest that picked it has to pick another;
- one the controller knows to belong to somebody else, such as a gateway's.

A random link-local address of a neighbour is not known to the controller. Guests of one network can claim it, and so can they the link-local address of a router outside the fabric. Where that matters, set `strict_link_local = true` on the network, in the API or with `orch add-network --strict-link-local`. Its guests are then held to the address formed from their MAC. In a guest that chooses one at random, IPv6 does not work until it is told to use that address (on Linux `addr_gen_mode` 0, in NetworkManager `ipv6.addr-gen-mode eui64`).

Router advertisements, ICMP and ICMPv6 redirects and everything sent to the port of a DHCP client (UDP 68, over IPv6 546) do not leave a guest, because its neighbours would act on them. If a guest is the router or the DHCP server of its network, create its port with `router = true` in the topology file or the API, or with `orch create-port --router`. On an existing port the same call sets it; to take it away, create the port again.

In a node's own `[[policy]]`, `default_action` covers only what an interface receives, because a firewall zone's default is about what the box accepts. There, `egress_default_drop` and `egress_drop_icmp` state the other direction. The rules of this section about guests hold for interfaces with `guest = true`, which the controller sets on every port, and not for a router's zones.

#### Before upgrading from 0.5.0 or 0.6.0

**Guests that are a router or DHCP server for their network stop serving it unless their ports are marked.** Set `router = true` on those ports once the controller is upgraded, and before the agents are.

**Guests that send tagged frames lose them.** IP and ARP behind a VLAN tag no longer leave a port, VLAN trunks into a guest included. There is no setting that allows them. Do not upgrade the agent of a host with such guests; give them a port per network instead.

**A VLAN trunk or QinQ over EVPN loses its IP frames at a port that can refuse something.** IP behind a VLAN tag that arrives in a tunnel is dropped there and counted as `egress_tagged_dropped`. This holds for ports that are not a guest's as well, such as a router's zone: there it applies where the node's `[[policy]]` can refuse what leaves the port, which is the case with `egress_default_drop` or `egress_drop_icmp`, a blocklist, or a rule other than `pass` that is not limited to `direction = "in"`. Such a policy with only `default_action = "drop"` or only `in` rules does not refuse what leaves the port, tagged or not. One block at run time, for any address, makes it apply to all ports of the host until it ends. To carry a trunk to a port that is not a guest's, give it a policy that refuses nothing that leaves the port. A guest's port needs a policy that refuses nothing at all, in either direction: with `default_action = "drop"`, `drop_icmp` or a single `in` rule that refuses something, it loses tagged IP as well. Neither works while a block at run time is in force on the host.

Those versions let unmatched traffic into guests of a group or network whose `default_action` is `drop`, unless `egress_default_drop` was set. The upgrade closes them. List them on the running controller, with its REST listener enabled and the credentials it asks for:

```sh
curl -fsS http://127.0.0.1:9500/v1/security-groups |
  jq -r '.[] | select(.default_action != "pass" and .egress_default_drop == false) | .name'
curl -fsS http://127.0.0.1:9500/v1/networks |
  jq -r '.[] | select(.default_action != "pass") | .name'
```

Add rules for what those guests serve before you upgrade. To leave a group open, set `inbound_default = "allow"` afterwards. The upgraded controller names each of them in its log once, at its start or when it is created.

Check these as well:

- Groups with `drop_icmp = true`: ICMP into their guests is refused now, pings from a monitoring system included. ICMP errors about a guest's own packets and neighbour discovery pass, unlike before 0.5.0.

  ```sh
  curl -fsS http://127.0.0.1:9500/v1/security-groups | jq -r '.[] | select(.drop_icmp) | .name'
  curl -fsS http://127.0.0.1:9500/v1/networks | jq -r '.[] | select(.drop_icmp) | .name'
  ```


Upgrade all controllers of a cluster before you set `inbound_default`, `strict_link_local` or `router`, because an older one drops the setting, and then the agents. In between:

| Controller | Agent | Effect |
|---|---|---|
| new | old | Default drops apply into the guest for traffic the agent judged before. The gaps in the agent stay: IPv6 from other hosts, ports of one group on one host, the inbound part of `drop_icmp`. |
| old | new | The gaps in the agent are closed for groups with `egress_default_drop`. Groups with `default_action = "drop"` alone stay open inbound. Ports of other groups are not known to be guests until the new controller says so: a blocklist or a deny rule without a direction may stay without effect on what enters the tap, and tagged frames and claimed addresses are not checked. |

Connections that exist when a group closes: if the group was stateful, those the guest opened continue. Those opened by others need a rule. If it was not stateful, no connection is known, and open TCP connections have to be made again.

Connections that exist when an agent is replaced, on a port that drops unmatched inbound traffic: without `[state] persist = true` every agent restart ends them, as before. With it, the new agent takes the state over, but state of an older agent does not say which port sent. Until the guest sends its next packet on a connection, what comes in on it is dropped, unless a rule allows it. For most connections that is not noticeable. **A connection on which the guest only receives, such as a running download, stalls** until the guest sends something, or its application gives up and connects again. If the application in the guest has turned TCP keepalive on, that ends the stall after its idle time, which is two hours on Linux unless set otherwise. Replace the agent when no such transfer is running, or repeat the transfer. Restarts of the new agent keep these connections. Replication to another node does not, see [HA state replication](ha-state-replication.md#connections-of-guests).

Going back to an older version opens what the upgrade closed: unmatched traffic into guests of groups with `default_action = "drop"`, and everything the older agent did not check. An older controller does not start with a topology file that has `inbound_default`, `strict_link_local` or `router` in it. Stop the upgraded controller first and then remove these keys, or it writes them again. The upgraded controller writes one only where it was set, so a file without them needs no change. From a Raft snapshot the older controller drops the settings instead.

## Northbound API

The `orch` CLI uses the gRPC management service, normally at `127.0.0.1:50052`. The installed build lists its own flags:

```sh
./target/debug/velstra-controller orch --help
./target/debug/velstra-controller orch add-load-balancer --help
```

In Raft mode send topology writes to the leader. With file-backed topology, mutations update the backing file. Use a disposable copy when experimenting.

### Read the REST API

To open a local HTTP interface, add `--rest-listen 127.0.0.1:9500` to the quickstart's controller command. With that controller running:

```sh
curl --fail --silent http://127.0.0.1:9500/healthz
curl --fail --silent http://127.0.0.1:9500/v1/ports
```

The health endpoint returns `{"status":"ok"}`. The ports response describes the model currently held by the controller. The REST listener is opt-in; a loopback lab with no tokens grants local clients access.

| Resource or operation | Endpoint |
|---|---|
| Read/change topology | `/v1/hosts`, `/v1/networks`, `/v1/ports`, `/v1/subnets`, `/v1/security-groups`, `/v1/ip-vrfs` |
| Inspect public addresses or service pools | `/v1/floating-ips`, `/v1/load-balancers` |
| Read retained operations | `GET /v1/audit` |
| Subscribe to new audit entries | `GET /v1/events` (SSE) |

A slow subscriber may receive a lag notification. A consumer needing continuity should reconcile against the audit endpoint and deduplicate by sequence number. Webhook delivery retries transient failures and is best-effort. For the full set of routes and message fields, see the [HTTP router](https://github.com/Velstra/fabric/blob/main/velstra-controller/src/rest.rs) and the [gRPC contract](https://github.com/Velstra/fabric/blob/main/velstra-proto/proto/velstra.proto).

## Derived node config

See [the node configuration examples](https://github.com/Velstra/fabric/tree/main/examples) for each dataplane path. Inspect `[[interface]]` to find a local tap's policy and VNI, `[[neighbor]]` and `[[nd_neighbor]]` for the tenant IP/MAC bindings, and `[[tunnel]]` or `[[srv6_route]]` for a remote destination. A load-balanced VIP becomes a `[[service]]` under each relevant ingress policy. Direct edits to generated state are replaced on reconciliation.

## Field and command reference

| I need the complete… | Reference |
|---|---|
| Topology TOML fields, defaults and relationships | [Topology parser](https://github.com/Velstra/fabric/blob/main/velstra-controller/src/topology.rs) and [full two-network topology](https://github.com/Velstra/fabric/blob/main/examples/topology.toml) |
| Node policy, service, NAT and overlay configuration | [Typed schema and validation](https://github.com/Velstra/fabric/blob/main/velstra-config/src/config.rs) and [sample node files](https://github.com/Velstra/fabric/tree/main/examples) |
| Current management verbs and option defaults | `velstra-controller orch --help`, followed by `velstra-controller orch <verb> --help` |
| REST methods, request limits and response types | [HTTP routes and handlers](https://github.com/Velstra/fabric/blob/main/velstra-controller/src/rest.rs) |
| Protobuf request and response messages | [velstra.proto](https://github.com/Velstra/fabric/blob/main/velstra-proto/proto/velstra.proto) |

### Service pools

The local exercise includes `web-vip` with two member ports:

```toml
[[load_balancer]]
id    = "web-vip"
vni   = 5000
vip   = "192.168.100.200"
port  = 80
proto = "tcp"

[[load_balancer.member]]
host = "host-1"
tap  = "tap-blue-1"
port = 8080

[[load_balancer.member]]
host = "host-2"
tap  = "tap-blue-2"
port = 8080
```

In the TOML file, each `[[load_balancer.member]]` references a host and tap. In the CLI, members use `port-id:backend-port`. For example, `port-5000-192.168.100.10:8080` selects port 8080 on the first example VM. A port must belong to the VIP's network. A duplicate VIP/port/protocol tuple or a VIP colliding with a workload port is rejected.

Set `draining = true` on a member to stop selecting it for new flows while its established flows finish. Client affinity (`client_affinity = true`) selects by source address and can concentrate load when many clients share a NAT address. An empty pool passes traffic through and increments `lb_no_backend`.
