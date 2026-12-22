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

Agents ask the controllers in an order that depends on the node ID, so they spread over all of them. An agent stays with the controller that answered until the connection fails. It probes a quiet connection every 5 seconds and gives it up if no answer comes within another 5, so a controller that lost its power or its network is left after about 10 seconds. It then asks the next controller in its order, and the failed one last. If none answers it retries with growing pauses of up to 10 seconds. Reconnecting does not touch the data plane unless the configuration has changed. Changes made after the loss of a controller reach the agent once it has moved, normally within 15 seconds.

At its start the agent waits until a controller has a configuration for its node ID, and attaches nothing before that. A node that is not registered in the fabric waits until it is, and logs the node ID it asks for.

### While no agent runs

With `--controller` the agent leaves its hooks in the kernel when it stops, crashes or is updated. Guests that were filtered stay filtered with the last policy, and overlay traffic goes on. The next agent waits for its configuration, replaces the hooks one by one without a gap, and takes over the connections. An agent that fails to start detaches nothing.

This needs a bpffs at `/sys/fs/bpf`, and kernel 6.6 for the egress hooks. Without the bpffs the agent logs a warning and its hooks end with it. `--persist true` makes it refuse to start instead, `--persist false` switches the feature off. One agent on a host can use it. With a local `--config`, set `[state] persist` ([details](expiry-maintenance.md#persistence)).

To take the filters away for good, stop the agent and run `velstra release-datapath`.

Not covered:

- A guest interface created while no agent runs has no filter until the agent is back.
- The first start after an agent that kept nothing, for example one of an earlier version, finds nothing to take over.
- SPB ports (`[spb]`) are not kept.

### Start guests after the agent

After a boot nothing filters a guest until the agent is there. The agent tells systemd that it is ready (`Type=notify`) once every interface its configuration names and that exists has its hooks. Order whatever starts guests after it:

```ini
# velstra-agent.service
[Service]
Type=notify
ExecStart=/usr/bin/velstra run --iface eth0 --controller https://10.0.0.1:50051 ...
Restart=always
# The agent waits for a controller as long as it takes.
TimeoutStartSec=infinity

# the unit that starts guests
[Unit]
Requires=velstra-agent.service
After=velstra-agent.service
```

With `Requires=` guests do not start if the agent fails to. systemd then also stops or restarts that unit when someone stops or restarts the agent by hand, so it should be one that can restart without stopping its guests.

### When a controller does not answer

A controller gives out a configuration only if it knows it to be current:

- A node that no topology, file or override names gets the error `not found`, not an empty configuration.
- A member of a cluster needs a leader, contact with the majority, and everything committed so far. It confirms this every second. Without a confirmation for 10 seconds it ends its config streams, and its agents ask the others.
- A node file that cannot be used is not served. Its node keeps the last valid configuration, or gets an error if there never was one. The same holds for all nodes while the directory cannot be read. The controller logs an error, `velstra-controller admin list` shows the problem, and `GET /v1/nodes` counts them in `problems`.

In all these cases a running agent keeps the configuration it has. If the majority of a cluster is lost, nodes keep working and changes wait.

A node file that is empty or gone counts as one that cannot be used. To remove a node, write this into its file, and nothing else:

```toml
removed = true
```

Its agent then gets an empty configuration. Once `admin list` shows a new version for the node, the file may be deleted.

The controller uses a file that is new or has changed only after it has read it twice alike, half a second apart. It cannot see that a file was cut off for good at the end of a line, so write files next to the directory and move them into it.

During an upgrade, a controller of this version answers agents once the leader runs this version too.

### After restoring a cluster

Every configuration from a cluster carries its place in the cluster's history, and an agent refuses one that is older than its own. It also refuses one from another cluster: a cluster gets a random ID when it is formed. A cluster restored from a backup, or built anew after its state was lost, is therefore ignored at first. When its fabric is complete, run this once against the leader:

```sh
velstra-controller orch --endpoint <leader admin URL> adopt-restored-state
```

Do not leave this out for a cluster restored from a backup. It has the ID of the old one, and its history grows with every change, so an agent would follow it as soon as it is longer than the old one, whether or not the fabric is complete.

All controllers must run a version that knows the ID. A controller of an earlier version drops it, and the cluster gets a new one after the next upgrade. After going back to such a version and forward again, check the fabric and run the command.

An agent that has received such a configuration refuses one without this information, for example from a controller of an earlier version. If you go back to such a version, restart the agents.

[Controller setup](quickstart.md) · [Mutual TLS in Kubernetes](kubernetes.md#mtls)
