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

The agent stays with the controller that answered until the connection fails. It probes a quiet connection every 5 seconds and gives it up if no answer comes within another 5, so a controller that lost its power or its network is left after about 10 seconds. It then asks the next controller in the list, and the failed one last. If none answers it retries with growing pauses of up to 10 seconds. Reconnecting does not touch the data plane unless the configuration has changed. Changes made after the loss of a controller reach the agent once it has moved, normally within 15 seconds.

A controller that still answers but is cut off from the other controllers is not left: it keeps serving the configuration it last saw.

[Controller setup](quickstart.md) · [Mutual TLS in Kubernetes](kubernetes.md#mtls)
