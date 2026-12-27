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

Name the bond with `--iface`, not its members. In native mode the kernel runs the program on the members, and the agent assigns what a member receives to its bond. It follows members that join and leave; what a member receives that joined while no agent ran is dropped until the agent runs again. A frame from a device the agent has not assigned is dropped and counted as `dropped_default`.

- **Keep VLAN tags in the frame.** If an interface and a VLAN on it have different policies, turn off tag stripping with `ethtool -K DEVICE rxvlan off`, on a bond for each member. Otherwise the policy of the interface judges the VLAN's frames first. What it refuses does not reach the VLAN, and what it forwards itself, by a route, a load balancer or an overlay, leaves without the policy of the VLAN. The agent warns about it. On a veth the peer decides: turn its `txvlan` off as well, which the agent cannot check.
- **A VLAN with a policy is judged by that one only**, also for what leaves, if the interface below sees the tags. If it does not, both policies apply in both directions, and so do the MSS and the masquerading of the interface below. The policy, the MSS and the masquerading of the interface below apply to what leaves over a VLAN that has none. The hook of the VLAN says so in `tc_index` of the packet. A `gred` queue on the VLAN overwrites that in part, and an interface number above 65535 does not fit: the interface below then judges the packet as well.
- **Set a member down before you remove it from the bond.**
- **Some bonds have no native mode**: `balance-tlb`, `balance-alb`, `broadcast`, `802.3ad` or `balance-xor` with `xmit_hash_policy vlan+srcmac`, and any bond with a member whose driver lacks native XDP. With `--xdp-mode auto` they fall back to generic mode, in which the program sees no VLAN tags, so the same holds for their VLANs. Give the bond and its VLANs the same policy there.

### Cards that get generic mode

With `--xdp-mode auto` the agent uses generic mode on these cards, and on a bond with such a member, because a program in native mode would not see every frame or could not take it. With `--xdp-mode driver` it refuses them. The log names the reason.

- **virtio without mergeable receive buffers.** The sixteenth character of `/sys/class/net/DEVICE/device/features` is `1` if the card has them. The host decides: with QEMU, `mrg_rxbuf=on` is the default.
- **`hv_netvsc`** (Hyper-V) and **`vmxnet3`** (VMware), going by the source of the drivers. This is not tested.

If such a card joins a bond whose program is in native mode, an agent with a configuration or a controller takes the bond to generic mode at its next look, within about two seconds. Until then the program may miss frames the card receives. An agent that has only `--iface` has to be restarted.

Generic mode is slower. On a bond the program sees no VLAN tags in it, see [Bonds and VLANs](#bonds-and-vlans). Merged TCP segments can slow connections down in it.

### An interface that gets its policy later

The kernel attaches no XDP program to an interface while one directly above it, such as a VLAN, a bridge or a bond, has one. The agent then takes the programs above off, attaches the new one and puts them back. Until that is done, a filter at the TC ingress hook drops what these interfaces receive. If it fails, the previous state is restored and the agent does not try again until the interfaces above change. An interface that cannot get its program back stays closed. If the agent ends in between, the filter stays, and the next agent removes it when the interface has its program.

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

## Routing, NAT and overlays

| Example | Use it to inspect |
|---|---|
| [router.toml](https://github.com/Velstra/fabric/blob/main/examples/router.toml) | IPv4 longest-prefix forwarding and next-hop rewriting. |
| [loadbalancer.toml](https://github.com/Velstra/fabric/blob/main/examples/loadbalancer.toml) | Service VIP, backend selection and reply translation. Draining a backend leaves existing flows pinned. |
| [overlay.toml](https://github.com/Velstra/fabric/blob/main/examples/overlay.toml) | Tunnel endpoint, interface VNI and tenant neighbor entries. Size tenant MTUs for the encapsulation overhead. |

To import Wren routes, configure `--wren-socket PATH --wren-routes`. Static routes take precedence. Unresolved gateways are retried; on-link and IPv6 learned routes use the kernel.

## Controller connection

Repeat `--controller` for failover. For a remote deployment, use HTTPS endpoints and configure `--tls-ca`, `--tls-cert` and `--tls-key`. The agent retains the last-applied config while reconnecting.

[Controller setup](quickstart.md) · [Mutual TLS in Kubernetes](kubernetes.md#mtls)
