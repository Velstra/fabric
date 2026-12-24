# Run the host agent

Choose a local node policy for one machine or a controller endpoint for a managed fabric. A controller topology file and an agent policy have different schemas.

## Local policy

After [building the agent](development.md#build), inspect a sample without changing packet handling:

```sh
./target/release/velstra validate examples/rules.toml
./target/release/velstra validate examples/overlay.toml
```

Each command prints the path and resolved rules. To exercise actual packets, use the [isolated namespace test](TESTING.md#run-a-focused-dataplane-check). To attach manually, substitute an isolated lab interface that you own for `lab0`:

```sh
sudo ./target/release/velstra run --iface lab0 --xdp-mode skb \
  --config examples/rules.toml --stats-interval 5
```

The agent reports its attachment and counters. Ctrl-C detaches it. Use `--iface` more than once when forward and return traffic enter different interfaces. Enable `--egress` only when outbound policy is intended for that host.

## Bonds and VLANs

Name the bond with `--iface`, not its members. In native mode the kernel runs the program on the members, and the agent assigns what a member receives to its bond. It follows members that join and leave. A frame from a device the agent has not assigned is dropped and counted as `dropped_default`.

- **Keep VLAN tags in the frame.** If an interface and a VLAN on it have different policies, turn off tag stripping with `ethtool -K DEVICE rxvlan off`, on a bond for each member. Otherwise the policy of the interface judges the VLAN's frames first. What it refuses does not reach the VLAN, and what it forwards itself, by a route, a load balancer or an overlay, leaves without the policy of the VLAN. The agent warns about it.
- **Set a member down before you remove it from the bond.**
- **Some bonds have no native mode**: `balance-tlb`, `balance-alb`, `broadcast`, `802.3ad` or `balance-xor` with `xmit_hash_policy vlan+srcmac`, and any bond with a member whose driver lacks native XDP. With `--xdp-mode auto` they fall back to generic mode, in which the program sees no VLAN tags, so the same holds for their VLANs. Give the bond and its VLANs the same policy there.

### An interface that gets its policy later

The kernel attaches no XDP program to an interface while one directly above it, such as a VLAN, a bridge or a bond, has one. The agent then takes the programs above off, attaches the new one and puts them back. Until that is done, a filter at the TC ingress hook drops what these interfaces receive. If it fails, the previous state is restored and the agent does not try again until the interfaces above change. An interface that cannot get its program back stays closed. If the agent ends in between, the filter stays, and the next start removes it.

A member of a natively hooked bond gets no program of its own. The `hooks` query on the agent's query socket says for each interface how the program is attached, or why it is not.

## Live updates

During a full policy replacement, the agent closes the packet gate and drains existing kernel readers before changing maps. Arriving packets are dropped, not buffered. If applying a replacement fails, it attempts to restore the previous state. A failed restoration keeps the gate closed. The update barrier requires Linux global membarrier support and a kernel without `nohz_full` isolation. This mechanism applies while the agent runs.

```mermaid
stateDiagram-v2
  [*] --> Open
  Open --> Closed: replacement starts
  Closed --> Drained: kernel readers drained
  Drained --> Open: maps applied
  Drained --> Restoring: apply failed
  Restoring --> Open: previous state restored
  Restoring --> HeldClosed: restore failed
```

### What a tracked connection admits

A stateful zone tracks a connection when a packet of it comes in and the rules admit it, or when one leaves through an interface of the zone. In the first case both directions pass from then on. In the second case only the answers do: a packet of the side that opened the connection, coming in through an interface of the zone, is judged by the rules like a new one. If they admit it, both directions pass.

So a running connection that already leaves through an interface of the zone, and that the rules admit, keeps running when the link of its initiator is put into the same zone. One that this host itself opened over that link is different: until then nothing tracked it. Its UDP is tracked with the next packet it sends. Its TCP has no opening packet any more, so the answers are refused under `default_action = "drop"` unless a rule admits them, and the connection has to be opened again.

Tracked connections that a high-availability peer sent, or that an older agent left behind, admit both directions.

### Connections a narrower policy refuses

A stateful zone admits a connection by its rules once, on the opening packet, and every later packet by the tracked connection. After a replacement is published, by a `reload` on the query socket, a controller update or a FlowSpec change, the agent re-judges each tracked IPv4 connection against the old and the new rules. It ends a connection whose opening packet the old policy admitted and the new one refuses, provided the route back to its initiator leaves through an interface of the zone that tracks it. Every other connection keeps running. `reload-reset` still ends all of them.

The agent logs how many state entries it judged and how many connections it ended. It also logs how many refused connections it kept because their initiator is this host, sits behind another zone or has no route. IPv6 connections, zones with MAC rules, and connections whose destination is still port-forwarded are not ended this way. They end when they go idle.

## Routing, NAT and overlays

| Example | Use it to inspect |
|---|---|
| [router.toml](https://github.com/Velstra/fabric/blob/main/examples/router.toml) | IPv4 longest-prefix forwarding and next-hop rewriting. |
| [loadbalancer.toml](https://github.com/Velstra/fabric/blob/main/examples/loadbalancer.toml) | Service VIP, backend selection and reply translation. Draining a backend leaves existing flows pinned. |
| [overlay.toml](https://github.com/Velstra/fabric/blob/main/examples/overlay.toml) | Tunnel endpoint, interface VNI and tenant neighbor entries. Size tenant MTUs for the encapsulation overhead. |

To import Wren routes, configure `--wren-socket PATH --wren-routes`. Static routes take precedence. Unresolved gateways are retried; on-link and IPv6 learned routes use the kernel.

A route forwards in XDP only when its out-interface has nothing to do on the way out. An XDP redirect hands the frame to the out-interface's driver, so that interface's TC egress hook never sees it. If the out-interface carries the hook, the route is left to the kernel's routing table instead, and the packet goes through the hook. That covers masquerade or SNAT, an MSS clamp, outbound rules, a stateful zone, `egress_default_drop`, NPTv6 and `--egress`. Such a route still takes its prefix from any less specific XDP route, so the kernel needs a route of its own for it. A connected subnet, or a route Wren installed with its kernel backend, is enough. The agent logs which out-interfaces it leaves to the kernel.

## Controller connection

Repeat `--controller` for failover. For a remote deployment, use HTTPS endpoints and configure `--tls-ca`, `--tls-cert` and `--tls-key`. The agent retains the last-applied config while reconnecting.

[Controller setup](quickstart.md) · [Mutual TLS in Kubernetes](kubernetes.md#mtls)
