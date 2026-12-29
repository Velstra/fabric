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

### Answers to refused packets

A rule with `action = "reject"` answers a TCP segment with a reset and a UDP datagram with an ICMP message (port unreachable). The answer has the size of the packet that it answers, and only for a very small one it is up to 48 bytes longer. What follows the length in its IP header is padding.

In generic XDP mode the agent can see several TCP segments or UDP datagrams that the kernel, or a sender on the same host, has merged into one. If the merged frame is larger than the MTU of the interface, the agent refuses it without an answer and counts it as `reject_unanswered` as well as `rejected`. TCP repeats its first segment alone, and that one gets the reset, so the connection ends a little later. A program that sends UDP only in such batches gets no ICMP message and waits for its own timeout. A merged frame that fits the MTU, for example on an interface with jumbo frames, gets one answer. For merged UDP datagrams that answer may not arrive.

In generic mode a packet can also arrive with a TCP or UDP checksum that is not filled in yet, for example from a virtual machine or a pod on the same host. The agent cannot see that, and the kernel or a card fills the checksum in later, on the answer. A TCP reset then arrives with a wrong checksum if it was forwarded on its way back and left by a card for which the kernel computes checksums. An ICMP message, also the one that a packet is [too big for the tunnel](overlay.md#path-mtu), can have two bytes changed. The sender ignores such an answer and waits for its timeout.

## Bonds and VLANs

Name the bond with `--iface`, not its members. In native mode the kernel runs the program on the members, and the agent assigns what a member receives to its bond. It follows members that join and leave; what a member receives that joined while no agent ran is dropped until the agent runs again. A frame from a device the agent has not assigned is dropped and counted as `dropped_default`.

- **Keep VLAN tags in the frame.** If an interface and a VLAN on it have different policies, turn off tag stripping with `ethtool -K DEVICE rxvlan off`, on a bond for each member. Otherwise the policy of the interface judges the VLAN's frames first. What it refuses does not reach the VLAN, and what it forwards itself, by a route, a load balancer or an overlay, leaves without the policy of the VLAN. The agent warns about it. On a veth the peer decides: turn its `txvlan` off as well. The agent notices within a few seconds if a VLAN receives packets whose tags the program did not see.
- **A VLAN with a policy is judged by that one only**, also for what leaves, if the interface below sees the tags. If it does not, both policies apply in both directions, and so do the MSS and the masquerading of the interface below. The policy, the MSS and the masquerading of the interface below apply to what leaves over a VLAN that has none. The hook of the VLAN says so in `tc_index` of the packet. A `gred` queue on the VLAN overwrites that in part, and an interface number above 65535 does not fit: the interface below then judges the packet as well.
- **A tag for VLAN 0 carries a priority and names no VLAN.** The kernel takes it off, whatever is behind it, and so does the agent before it judges a frame: the policy holds for it as for one without a tag. A frame with more than two of them is dropped and counted as `malformed`. What the host passes on without routing it, over a bridge or into a port, leaves without that tag and so without its priority. An interface for VLAN 0 above a filtered one gets no frames.
- **MPLS is not looked into.** With `fail_closed = true` such a frame is dropped, otherwise it goes to the kernel as it is. If you switch on `net.mpls.conf.DEVICE.input` for a filtered interface, set `fail_closed`: the policy of the interface does not judge the packet behind the label.
- **Set a member down before you remove it from the bond.**
- **Some bonds have no native mode**: `balance-tlb`, `balance-alb`, `broadcast`, `802.3ad` or `balance-xor` with `xmit_hash_policy vlan+srcmac`, and any bond with a member whose driver lacks native XDP. With `--xdp-mode auto` they fall back to generic mode, in which the program sees no VLAN tags, so the same holds for their VLANs. Give the bond and its VLANs the same policy there.

- **A bond without a member has generic mode** with `--xdp-mode auto`, because the kernel lets no card without native XDP join a bond that has a native program, and `systemd-networkd` gives up after a few tries. An agent with a configuration or a controller changes to native mode at its next look after the first member has joined, within about two seconds, if that member allows it, and drops what the bond receives for a moment. From then on the kernel refuses a card without native XDP. For a bond with cards of both kinds use `--xdp-mode skb`, or have all of them in the bond before the agent starts. An agent that has only `--iface` stays in generic mode until it is restarted. With `--xdp-mode driver`, give the bond its members before the agent starts.

### Cards that get generic mode

With `--xdp-mode auto` the agent uses generic mode on these cards, and on a bond with such a member, because a program in native mode would not see every frame or could not take it. With `--xdp-mode driver` it refuses them. The log names the reason.

- **virtio without mergeable receive buffers.** The sixteenth character of `/sys/class/net/DEVICE/device/features` is `1` if the card has them. The host decides: with QEMU, `mrg_rxbuf=on` is the default.
- **`hv_netvsc`** (Hyper-V) and **`vmxnet3`** (VMware), going by the source of the drivers. This is not tested.

If such a card joins a bond whose program is in native mode, an agent with a configuration or a controller takes the bond to generic mode at its next look, within about two seconds. Until then the program may miss frames the card receives. With `--xdp-mode driver` the bond gets no program and drops everything it receives until the card has left it. An agent that has only `--iface` has to be restarted.

The bond stays in generic mode when the card has left it, also after a restart of an agent whose hooks stay in the kernel. To get native mode back, stop the agent, run `velstra release-datapath` and start it again. Nothing filters the node in between.

Generic mode is slower. On a bond the program sees no VLAN tags in it, see [Bonds and VLANs](#bonds-and-vlans). Merged TCP segments can slow connections down in it.

### An interface that gets its policy later

The kernel attaches no XDP program to an interface while one directly above it, such as a VLAN, a bridge or a bond, has one. The agent then takes the programs above off, attaches the new one and puts them back. Until that is done, a filter at the TC ingress hook drops what these interfaces receive. If it fails, the previous state is restored and the agent does not try again until the interfaces above change. An interface that cannot get its program back stays closed. If the agent ends in between, the filter stays, and the next agent removes it when the interface has its program.

A member of a natively hooked bond gets no program of its own. The `hooks` query on the agent's query socket says for each interface how the program is attached, or why it is not.

### Links of sessions that share a policy

The sessions of a VPN or PPP server have a link each, and often all of them have the same policy, with the interfaces of a network or without. `source_validation` belongs to the policy. To check the links of sessions strictly and leave the other interfaces as they are, set it for each link:

```toml
[[interface]]
name = "ppp0"
policy = 7
strict_source = true
```

A packet from this interface then passes only if the route back to its source leaves by this very interface, so a client cannot send with the address of another one. It makes the check of the policy stricter, never weaker. What it drops counts as `dropped_spoofed`.

- This holds for IPv6 as well. If no IPv6 route leads to the link, IPv6 packets from it are dropped.
- As with `source_validation = "strict"`, packets without a source address yet (DHCP, duplicate address detection), IPv6 link-local sources and ARP are not checked. Nothing is checked either while IP forwarding is off for that interface and address family, because the kernel does not answer the question then.
- Tunnel packets are never unwrapped on such an interface, whatever its `vni` or policy is, so a client cannot get into a segment with the address of another node. It is refused on an underlay: an interface in `underlay_ifaces`, or without that list `underlay_iface` and every `out_iface`.
- A reload switches it on and off. A controller does not set it.

## Live updates

During a full policy replacement, the agent closes the packet gate and drains existing kernel readers before changing maps. Arriving packets are dropped, not buffered. If applying a replacement fails, it attempts to restore the previous state. A failed restoration keeps the gate closed. If the interfaces or addresses of the host change meanwhile, the agent writes the rules again, up to three times, and then leaves the gate closed until it looks at the host again, which it does every 2 seconds. An interface that only appears does not count, unless the configuration names it and it belongs to a filtered one (as a VLAN, a tunnel or a member): it gets its rules with the next update. The log says how long the gate was closed. The update barrier requires Linux global membarrier support and a kernel without `nohz_full` isolation. This mechanism applies while the agent runs.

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

### Links that come and go

The session of a VPN or PPP server has a link of its own. With a local `--config`, such a link appears and goes without closing the gate, so the traffic of the other interfaces goes on. This applies to a link that only one `[[interface]]` names, with nothing but `policy`, `mss`, `rate-limit-mbit`, `strict_source` and `activate`. A link that `--iface`, `--auto-attach`, a route, `in-interface`, an underlay, `[ha]` or another section names closes the gate, and so does one on top of or below another, as a VLAN or a member of a bond is. A bond, a bridge or a network card that appears closes it too.

The new link itself is closed as soon as it is there. It opens once its rules, its addresses and its hooks are in place, which takes up to 2 seconds, and longer if many come at once. If one of these steps fails, only this link stays closed, the log says why once, and the agent tries again every 2 seconds. When a link goes, its entries go with it, so the next link with the same number starts without them.

The agent loads what closes such links before it is ready, if its configuration names one. If a `reload` brings the first one, it loads that after the reload, in about a second. A link that appears in that time is not closed until it has its hooks.

The gate closes once, as for any other change of the host, if the link

- brings an address that the host does not have yet, and a rule has `dst-local`. Give all sessions the same server address, or list the address in `virtual_addresses`. An IPv6 link-local address counts too, and every link has its own unless you set it,
- changes the zone in which the answers of a port forward or a load balancer backend arrive,
- gets another name while it is filtered.

### What a tracked connection admits

A stateful zone tracks a connection when a packet of it comes in and the rules admit it, or when one leaves through an interface of the zone. In the first case both directions pass from then on. In the second case only the answers do: a packet of the side that opened the connection, coming in through an interface of the zone, is judged by the rules like a new one. If they admit it, both directions pass.

So a running connection that already leaves through an interface of the zone, and that the rules admit, keeps running when the link of its initiator is put into the same zone. One that this host itself opened over that link is different: until then nothing tracked it. Its UDP is tracked with the next packet it sends. Its TCP has no opening packet any more, so the answers are refused under `default_action = "drop"` unless a rule admits them, and the connection has to be opened again.

A session into the host itself that was open before keeps running only if a rule admits it, because every packet of it is judged as a new one. If that rule has a rate limit, each of those packets counts against it. Open the session again, then only its first packet does.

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

Agents ask the controllers in an order that depends on the node ID, so they spread over all of them. An agent stays with the controller that answered until the connection fails. It probes a quiet connection every 5 seconds and gives it up if no answer comes within another 5, so a controller that lost its power or its network is left after about 10 seconds. It then asks the next controller in its order, and the failed one last. If none answers it retries with growing pauses of up to 10 seconds. Reconnecting does not touch the data plane unless the configuration has changed. Changes made after the loss of a controller reach the agent once it has moved, normally within 15 seconds.

The agent writes every configuration that it has applied completely into `--state-dir` (`/var/lib/velstra`), readable by root only. At its next start it applies that one at once, then asks the controllers for a newer one. The agent does not use a file that is damaged, that is from another node ID, that others can write, or that a later version wrote with settings this one does not know. Its log and its status say why. Without a usable file it closes the guests' ports it knows, which it keeps in a second file, and waits until a controller has a configuration for its node ID. A node that is not registered in the fabric waits until it is, and logs the node ID it asks for.

If a newer configuration cannot be applied, the one before stays on disk. It also stays in force, unless the agent logs that the firewall remains closed: then nothing passes until a later try succeeds or the agent restarts with the older one. The agent logs the error and tries again.

If the agent cannot save a configuration, for example because the disk is full, it removes the older one, because that might open what is closed now. Its status says so, and it tries again every 10 seconds. If the node restarts before that works, it waits for a controller.

### Ports without a policy

With a controller, a guest's port that the configuration does not name is closed in both directions. That is what happens when a fabric is rebuilt and does not know all its ports yet, or when a node file loses an `[[interface]]`. The port opens with its policy as soon as a configuration names it. `systemctl status` and the log name closed ports.

An interface counts as a guest's port if one of these is true:

- It belongs to a network (`vni`), or is a tap or veth, and a configuration has named it before. The agent remembers the names, also across restarts.
- Its name starts with `--guest-prefix`.
- Its name starts with `--auto-attach`, and `--auto-policy` is not given or names a policy that does not exist.

The agent never closes an `--iface`, the `--underlay-iface`, the underlay of an overlay, or an interface that it was never asked to filter. A guest's port that no configuration has named yet is such an interface, so set `--guest-prefix` if all guests' ports share one. Without it the agent warns at its start. A network card, bond, bridge or VLAN that a configuration no longer names loses its filter, as before. A veth is not one of these: if the host is managed through a veth that a configuration named, make it an `--iface` before you take it out of the configuration, or it is closed. With a local `--config` nothing is closed: the file is the operator's own.

### The port of a new guest

With a controller, the agent closes a guest's port as soon as the kernel reports its device, also while it starts or applies an update. The port opens once its policy, its addresses and both hooks are in place, within about 2 seconds if the configuration names it already. This needs a name that the agent knows as a guest's, see above. Any other port is closed when a configuration names it, and opens with its rules.

The agent learns of a device only after it exists. If the link is up by then, the port is open until the agent has closed it. On an idle host that takes milliseconds, on a busy one we have seen almost 2 seconds, and if no agent runs, it stays open. Only whoever creates the device can prevent that:

1. Create the device and leave its link down.
2. Ask the agent for the port, about every 0.1 seconds, until the answer is `filtered`, or `closed` if the guest may start without a network. The agent does both while the link is down. Give up after a time of your choice: a port that cannot be filtered stays `waiting`.
3. Set the link up.
4. Start the guest. Not earlier: Cloud Hypervisor sets the link of its tap up when it opens it, and so may a network script of QEMU.

The agent answers on the socket that `--query-socket` names, one line for one request on each connection:

```sh
printf 'port tap-web\n' | socat - UNIX-CONNECT:/run/velstra/query.sock
```

| Answer | Meaning |
| --- | --- |
| `filtered` | The rules are in force in both directions. |
| `closed` | Nothing passes in either direction, because no configuration names the port. It opens with its rules. The link may go up, but the guest has no network yet. |
| `waiting: <reason>` | The port is not filtered yet, or not with its own policy. The reason is for people, so compare only the first word. Leave the link down. |
| `down` | The port was up and cannot be filtered, so the agent has taken it down. |
| `missing` | There is no such device. |

`filtered` means the rules that the agent has. It does not tell whether a change made a moment ago at a controller has arrived. Only root can use the socket, and it can change the firewall as well, so put it into a directory with mode 0700. If the agent does not answer, leave the link down.

On the target of a live migration the configuration names the port only once the guest has moved. Set `--guest-prefix` and wait for `closed` or `filtered` there, before the hypervisor that receives the guest starts.

The CNI plugin follows this order. It looks at the program on the interface instead of asking the agent.

If a guest's port cannot be filtered, for example because another program has the place of the hook, the agent takes the port down and logs an error. It brings the port up again once the hooks are on. The same happens to a port that has to be closed and cannot be. The other ports get their configuration meanwhile, and the status names the port. Only if taking it down fails as well, or if an interface of the host lacks its hook, the whole node stays closed until that works.

The next agent on the node knows which ports were taken down, and brings them up once it can filter them. It does not know that after a reboot, with `--persist false` or without a bpffs. An agent without a controller leaves them down as well, and its status does not name them. If a port stays down for that reason, or if you do not start an agent any more, run `ip link set <port> up`. The agent cannot tell whether somebody else wants the port down in the meantime: it brings it up all the same.

### XDP mode

With `--xdp-mode auto`, the default, a hook runs in the driver of its interface (native), or in generic mode if the driver has no support for XDP or the [card does not suit it](#cards-that-get-generic-mode). `driver` and `skb` ask for one of the two. Neither can send every frame to every interface, and the kernel drops what does not work. This matters where the datapath itself sends a frame on: between the ports of an overlay segment, between a port and the tunnel, and for a `[[route]]`. What the host routes is not affected.

**Native XDP on a veth, which is what a container has, can lose what the datapath sends out of it**: resets and other answers to refused packets, ARP and neighbour answers, and frames for another port of the segment. `auto` uses native mode there. The other end of the pair takes such frames only if it receives with GRO, which is off by default, and many kernels need a fix as well: "veth: schedule the peer's NAPI after XDP_TX when only GRO is enabled", in 6.12.119 and 6.18.65. Use `--xdp-mode skb` for such ports, as the manifests for Kubernetes do. What that changes for the offloads is below.

**Native XDP cannot send to a VLAN, a bridge or a macvlan.** They have no driver that takes the frame. If one is a port of a segment, the frames for it get lost, and if the underlay is one, those into the tunnel. The agent says so on kernel 6.3 and later, and looks again every 10 seconds:

- in its log and its systemd status: `Native XDP on uplink0 cannot deliver to trunk0.20`,
- on the query socket: `undelivered` answers `trunk0.20 uplink0`, or `none`. If the kernel does not tell, the answer is an error.

Give the segment a port, or the tunnel an interface, without a VLAN. If that is not possible, `--xdp-mode skb` delivers these frames, at the price below. Stop the agent and start it with the new mode. It replaces the hooks that the one before left, and drops what their interfaces receive meanwhile.

**`--xdp-mode skb` puts every hook into generic mode**, not only the one that needs it. With `auto`, a VLAN always runs in it. Besides being slower:

- A program on a VLAN, a bond or a bridge gets TCP segments that the kernel has merged on the device below, and the kernel refuses to send on a frame that is longer than the MTU of the other interface. TCP through such a hook is very slow or stalls. A device with a generic hook of its own merges nothing. The agent changes no setting of the host, but it warns: `Generic XDP on trunk0.20 cannot send on the TCP segments that the kernel merges on trunk0`. The `hooks` query has the devices as `merges_segments`. Turn merging off there: `ethtool -K trunk0 gro off rx-gro-hw off`. The agent looks at `gro` only.
- That does not help if the frames arrive large, because a sender on the same host, such as a container or a guest, leaves the cutting to its device. Turn it off at the sender: `ethtool -K eth0 tso off gso off`.
- The program sees no VLAN tags on a bond. See [Bonds and VLANs](#bonds-and-vlans).
- Tunnel traffic from a virtual link, such as a veth or a virtio card, can arrive without a finished checksum in the outer UDP header. Let a Linux peer send none (`ip link add ... type vxlan ... noudpcsum`). Traffic from a real wire has it. The agent cannot see what a peer does, so ports that are not a veth need [an option as well](#tunnels-over-virtual-network-cards).

The counter `redirect_too_big` has the frames that were longer than the MTU of the interface they were for, in both modes. There are two causes: the segments were merged, by the kernel in front of a generic hook or by a sender on the same host, or the two interfaces have different MTUs. It leaves out frames of up to 1280 bytes, so it misses some if that MTU is smaller. Frames that do not fit into the tunnel count as `overlay_too_big` instead.

### Tunnels over virtual network cards

A virtual network card can hand over a packet whose checksum is still to be filled in. That cannot be done any more once the outer headers are gone, so the agent unwraps a VXLAN, Geneve or SRv6 packet only if the interface it arrives on delivers finished checksums, or if it goes to a port that is a veth. All others are dropped and counted as `overlay_drop_checksum`.

| The tunnel arrives on | What is unwrapped |
|---|---|
| A hardware card, or a bond or VLAN on one | Everything |
| A virtio card with the agent's hook in native mode | Everything |
| A bond or VLAN on a virtio card | Everything, once the agent has put a small program on the card |
| A virtio card with the hook in generic mode, or one that takes no native program | What goes to a veth port |
| A vmxnet3 card | Everything while `rx-checksum` is off (`ethtool -K DEVICE rx off`), otherwise what goes to a veth port |
| A veth, a tap, a Xen or IBM virtual card, or another virtual device | What goes to a veth port |

Only virtio cards, veths and taps are tested. The rest, hardware cards, their virtual functions and representors included, is from reading the source of Linux.

- **The program on the card lets every packet through.** While it is there, the driver turns the receive offloads off that would leave checksums open, so receive offloads are partly off, which can cost throughput. It goes when the agent ends or the tunnel is no longer configured. With persistence it stays together with the hook above it, and `velstra release-datapath` removes both. The agent replaces no program of somebody else: a native one does the same service, and with one in generic mode the packets are dropped.
- **Leave `rx-udp-gro-forwarding` off** on the card (`ethtool -k DEVICE`), which is the default. It makes the kernel merge datagrams and leave their checksum open. The agent notices the setting and drops these packets as long as it is on.
- **If a driver refuses the program**, for example because the host offers no control of the offloads, the agent tries again only after a restart.

The log and the `hooks` query name each interface this limits, and the reason.

Multihoming, and ports that are a VLAN, belong to a virtual machine or sit behind a bridge of the host, need an interface that delivers finished checksums. If that is a virtual one and you control every sender on it, say so with `velstra run --underlay-checksums finished`. The agent then unwraps for every port and does not check. If a sender leaves a checksum open all the same, the port that gets the packet can fail. The agent logs a warning at each start, and the `hooks` query has it too. The option is about the interfaces of the tunnels only (`underlay_iface` and each `out_iface`). It does not hold for other interfaces, nor for one that has a `vni` or `guest = true` itself. It does not cover `rx-udp-gro-forwarding`, because that happens on this host, whatever the sender does.

With persistence, a hook that a previous agent left goes on by what that agent was told. If you take the option away, it ends for each hook when the new agent has taken it over, not while that agent cannot start or has no configuration.

### Tunnels and the ports of tenants

The agent unwraps VXLAN, Geneve and SRv6 packets from the underlay only. An interface with a `vni` or with `guest = true` is the port of a tenant, and nothing that arrives there is unwrapped, whatever its outer addresses are. An underlay therefore needs an interface without either. A VLAN on the same card is one. It may have a policy: `underlay_iface` and every `out_iface` are on no segment unless you give them a `vni`. Every other Ethernet interface with a policy and no `vni` is on the segment with the number of the policy. A link without an Ethernet header, such as a WireGuard, PPP or tun interface, is on no segment, so without `underlay_ifaces` it counts as an underlay unless it has `guest = true` or `strict_source = true`. If `underlay_iface` or an `out_iface` is the port of a tenant itself, the log and the `hooks` query say so.

If tunnel packets can arrive on more than one interface, because a host has two uplinks and the routes back differ, list all of them:

```toml
underlay_ifaces = ["wan0", "wan1"]    # at the top level, before the first table

[overlay]
local_vtep = "10.0.0.1"
underlay_iface = "wan0"               # the tunnels leave here
```

- With the list, tunnel packets are unwrapped on these interfaces and on no other. Their policies do not matter. An `out_iface` is not on the list by itself.
- `underlay_iface` has to be on it. An interface on it cannot have `guest = true`, an `esi` or a `vni` other than 0. An empty list is an error.
- Name the interface that has the policy: the VLAN and not the card below it, the bond and not its members.
- An interface that does not exist yet is unwrapped on once it appears. The list does not attach the agent to anything. That takes `--iface` or an `[[interface]]`.
- A reload takes a changed list.

If packets of a known peer are dropped because they arrive on an interface that counts as a tenant's, the log names the interface and the list, at most every ten minutes for each one.

What `--auto-attach` or `--guest-prefix` covers is the port of a guest, although the configuration need not say so. That includes the pods of the CNI plugin without a controller. Nothing is unwrapped there, unless the interface is an `--iface`, an `underlay_iface` or an `out_iface`, or is on the list.

Guests can run tunnels of their own inside their segment, as the nodes of a Kubernetes cluster do, on the UDP port of the host's tunnels as well. To the agent that is ordinary UDP: the rules of the port apply, and between hosts it travels in the host's tunnel. On that UDP port, a packet for the host's own `local_vtep` and one for nobody in the segment are dropped and counted as `overlay_drop_untrusted`. A packet for nobody is also what a guest without a `vni` sends, so it cannot use this UDP port on a host with an overlay. Give the guest's tunnel another one.

On a host with an `[srv6]` section the same holds for Ethernet in IPv6 (next header 143), also behind extension headers. It goes on only to the MAC address of a port of the same segment on this host, one with a `bind_mac` or from the controller. For a SID of the host, for another node or from a port without a `vni` it is dropped and counted as `srv6_drop_untrusted`, and so is every IPv6 packet with more than eight extension headers, because what is behind them is not read. Guests on different hosts cannot use SRv6 of their own between them.

This holds for every interface that counts as a tenant's port, not only for those of guests: with `underlay_ifaces`, for each one with a policy that is not on the list, and without it, for each one with a policy and no `vni`. So a router with an `[srv6]` section does not pass on the Ethernet in IPv6 of others that arrives on such an interface. If it has to, put that interface on the list, but only if you trust the network behind it: whoever can send there with the address of a known peer then reaches every segment of this host, because the agent unwraps such tunnel packets from any interface on the list.

### While no agent runs

With `--controller` the agent leaves its hooks in the kernel when it stops, crashes or is updated. Guests that were filtered stay filtered with the last policy, and overlay traffic goes on. The next agent replaces the hooks one by one without a gap, and takes over the connections. An agent that fails to start detaches nothing. A hook follows its device: if a port was renamed meanwhile, it gets the policy of its new name, or is closed.

An XDP hook that is taken over keeps its attach mode, unless `--xdp-mode` does not allow that mode or the [card does not suit it](#cards-that-get-generic-mode). The agent then takes the hook off and attaches its own. What the interface receives in between is dropped.

This needs a bpffs at `/sys/fs/bpf`, and kernel 6.6 for the egress hooks. Without the bpffs the agent logs a warning, its status says that nothing filters the node once it stops, and its hooks end with it. `--persist true` makes it refuse to start instead, `--persist false` switches the feature off. One agent on a host can use it, and a second one with `--controller` ends. With a local `--config`, set `[state] persist` ([details](https://github.com/Velstra/fabric/blob/main/docs/expiry-maintenance.md#persistence)).

To take the filters away for good, stop the agent and run `velstra release-datapath`.

Not covered:

- A guest interface created while no agent runs has no filter until the agent is back. See [The port of a new guest](#the-port-of-a-new-guest).
- The first start after an agent that kept nothing, for example one of an earlier version, finds nothing to take over. See [Upgrade from 0.6](#upgrade-from-06).
- SPB ports (`[spb]`) are not kept.
- Whether an interface [delivers finished checksums](#tunnels-over-virtual-network-cards) is not looked at again. Do not switch `rx-udp-gro-forwarding` on or add a virtio card to a bond meanwhile.

### An agent that was killed during an update

While it changes its configuration the agent refuses all packets, and if it is killed at that moment, its hooks go on doing so. If the uplink is an `--iface`, that cuts the host off as well. The next agent repairs this with the configuration on disk.

If that is missing or damaged, guests stay closed, and the uplink lets in only this until a controller has sent a configuration:

- ssh on TCP port 22, from anywhere
- answers from the controllers in `--controller` and `--orchestrator`, and from the name servers in `/etc/resolv.conf`
- ICMP, ARP and DHCP answers

The agent logs the list. Everything else needs `--recovery-allow`, with the network it comes from. The option replaces the default, so name ssh too:

```sh
--recovery-allow tcp/22@10.0.0.0/8,tcp/179@10.0.0.0/24,answers@10.0.0.0/24
```

| Value | Lets in |
| --- | --- |
| `tcp/PORT@NETWORK`, `udp/PORT@NETWORK` | what is sent to this port |
| `ospf@NETWORK` | OSPF |
| `answers@NETWORK` | answers to connections and requests of this host |

Set it on a node that

- reaches its controllers through a routing protocol: `tcp/179` and `answers` for BGP, `ospf`, and `udp/3784` for BFD. Without its routes the node finds no controller.
- runs a controller: its ports, 50051 for agents and 50053 for its peers, and `answers` from peers that `--controller` does not name. Add the ports of etcd if it runs there (2379 and 2380). Otherwise controllers that run on such nodes may not find each other after a power failure.
- asks a local name server that forwards to others, or reaches controllers through address translation: `answers` from the addresses that really answer.

### Start guests after the agent

After a boot nothing filters a guest until the agent is there. The agent tells systemd that it is ready (`Type=notify`) once every interface its configuration names and that exists has its hooks. If one cannot be filtered, it is ready after 30 seconds all the same, and its status names the interface. Order whatever starts guests after it:

```ini
# velstra-agent.service
[Service]
Type=notify
ExecStart=/usr/bin/velstra run --iface eth0 --controller https://10.0.0.1:50051 ...
StateDirectory=velstra
StateDirectoryMode=0700
# Stopping the agent leaves its filters in place. `velstra release-datapath`
# removes them, and opens the guests on this node.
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
- A controller with `--wren-socket` waits after its start until Wren's BGP sessions are up, it has routes, and these have not changed for 3 seconds. Otherwise its agents would lose learned routes until then. After 30 seconds it stops waiting, unless Wren has neither a route nor a session. Agents that have a configuration then keep it for up to two minutes after the controller's start and get no changes, while agents without one are served. That includes a configuration set with `admin set`: to close a guest in that time, run `ip link set <port> down` on its node. Without EVPN in Wren there is nothing to wait for.
- A node file that cannot be used is not served. Its node keeps the last valid configuration, or gets an error if there never was one. The same holds for all nodes while the directory cannot be read. The controller logs an error, `velstra-controller admin list` shows the problem, and `GET /v1/nodes` counts them in `problems`.

In all these cases a running agent keeps the configuration it has. If the majority of a cluster is lost, nodes keep working and changes wait.

A node file that is empty or gone counts as one that cannot be used. To remove a node, write this into its file, and nothing else:

```toml
removed = true
```

Its agent then gets an empty configuration. Once `admin list` shows a new version for the node, the file may be deleted.

A controller that has just started cannot know which files were there before. If an agent asks for a node that nothing names, the controller warns, and `admin list` shows the node.

Node files belong to one controller. In a cluster, copy them to every member: the leader compares them, and if the file of a node differs somewhere for more than 30 seconds, it warns and shows that in its `admin list`. A [configuration set by hand](#set-a-configuration-by-hand) needs no copy.

A controller without a cluster keeps these configurations in `overrides.toml` in its `--state-dir`, `/var/lib/velstra-controller` by default. It refuses `admin set` if it cannot write there, and does not start if it cannot use the file, because agents would then get the configuration that was replaced. That is so if the file is damaged, if a later version wrote it with settings this one does not know, or if everyone can write it. In a container, put the directory on a volume.

A cluster does not use this file. A controller that starts as a member (`--node-id`) renames it to `overrides.toml.old`, and what is still needed has to be set again. It also writes `cluster.toml` next to it. If the controller later runs alone again, it starts with the configurations that it knew in the cluster. If it cannot read them, because its `--raft-dir` is gone or the cluster had none, it does not start. Restore the directory, or remove `cluster.toml` to start without them.

Some of these configurations get lost on the way:

- A member that was behind the others when it left the cluster does not know what was set last. Before you separate it, compare the `entry` in its `admin list` with that of another member.
- What you set or delete while the controller runs alone is not in the cluster when it returns. Set it again there.
- There is one `overrides.toml.old`. The next change to a cluster replaces it, so copy it if you still need it.
- A cluster that ran only with controllers of 0.6 has left no `cluster.toml`. A controller that then runs alone starts without the configurations of the cluster, and does not say so.

The controller uses a file that is new or has changed only after it has read it twice alike, half a second apart. It cannot see that a file was cut off for good at the end of a line, so write files next to the directory and move them into it.

During an upgrade, a controller of this version answers agents once the leader runs this version too. See [Upgrade from 0.6](#upgrade-from-06).

### Set a configuration by hand

`velstra-controller admin set` puts a file in force on one node, whatever the fabric or its node file says, for example to close a guest at once. **It replaces the whole configuration of the node.** A guest's port that the file does not name is closed. One that it names without its `vni`, or without the overlay, is cut off from its network. So write down everything the node needs, not only what changes. `admin set` prints a warning with the ports that it cuts off, and `admin list` shows it.

If only one guest has to stop sending, a security group that drops by default is simpler. It replaces the group its port had, changes nothing for the others, and still holds after the guest has moved:

```sh
velstra-controller orch add-security-group --name quarantine --default-action drop --drop-icmp true
velstra-controller orch bind-port --port <port> --group quarantine
```

The group's `egress_default_drop` also refuses what others send to the guest. It can be set only through the API.

This closes `tap-a` in both directions and keeps `tap-b`, which reaches a guest on another node through a tunnel:

```toml
# node1.toml
[[policy]]                      # for the guest to close
id = 1
default_action = "drop"         # what it sends
egress_default_drop = true      # what others send to it
drop_icmp = true

[[policy]]                      # for all others
id = 2

[overlay]
local_vtep = "10.0.0.1"
underlay_iface = "eth0"

[[interface]]
name = "tap-a"
policy = 1
vni = 5000

[[interface]]
name = "tap-b"
policy = 2
vni = 5000
bind_mac = "02:00:00:00:00:0b"

[[neighbor]]                    # tap-b
vni = 5000
ip = "192.168.100.11"
mac = "02:00:00:00:00:0b"

[[neighbor]]                    # the guest on the other node
vni = 5000
ip = "192.168.100.12"
mac = "02:00:00:00:00:0c"

[[tunnel]]
vni = 5000
inner_dst = "192.168.100.12"
remote_vtep = "10.0.0.2"
via_mac = "02:00:00:00:01:02"   # the next hop
out_iface = "eth0"
```

```sh
velstra validate node1.toml
velstra-controller admin --endpoint <leader admin URL> set --node node1 --file node1.toml
velstra-controller admin --endpoint <leader admin URL> delete --node node1   # back to the fabric
```

Routes, services and rules of the node belong into the file as well. While it is in force, changes of the fabric do not reach the node. A cluster keeps it on every member until `admin delete`. Send both commands to the leader.

### After restoring a cluster

Every configuration from a cluster carries its place in the cluster's history, and an agent refuses one that is older than its own. It also refuses one from another cluster: a cluster gets a random ID when it is formed, or when the last of its members was upgraded. `admin list` shows the ID. A cluster restored from a backup, or built anew after its state was lost, is therefore ignored at first. To make agents follow it:

1. Restored from a backup only: once the cluster has a leader, and before you change anything, give it a new ID:

   ```sh
   velstra-controller orch --endpoint <leader admin URL> new-cluster-id
   ```

   Otherwise it has the ID of the old one, and its history grows with every change. An agent would follow it as soon as it is longer than the old one, whether or not the fabric is complete.

   To keep the agents of other nodes away until then, start every member with `--listen 127.0.0.1:50051`. Agents get their configuration only through this address, so leave the other options as they are. When `admin list` shows the new ID, start the members one by one with the usual `--listen`.
2. Bring the fabric up to date: hosts, networks, ports and security groups that were added or changed after the backup, and configurations set with `admin set`.
3. Make the agents accept it:

   ```sh
   velstra-controller orch --endpoint <leader admin URL> adopt-restored-state
   ```

   Guests' ports that the fabric does not name are closed from then on.

A controller of an earlier version forgets the ID and the configurations set with `admin set`. When it is upgraded again, the leader gives it both back, as long as one member still knows them.

An agent whose controller is outdated logs `ignoring the config from ... for N s now`, with the reason.

An agent that has received such a configuration refuses one without this information, for example from a controller of an earlier version. The information is on disk, so a restart does not change that. If you go back to such a version, stop each agent, run `velstra forget-configuration` and start it again. Guests' ports stay closed in between.

### Upgrade from 0.6

**Before the upgrade, look at what tunnels arrive on.** On a veth, a tap or a Xen card, on a vmxnet3 card, and on a virtio card with the hook in generic mode, tunnel traffic now reaches veth ports only. Ports of virtual machines, ports that are a VLAN, multihoming and ports behind a bridge of the host get none there until you

- let the hook of a virtio card run in native mode (`--xdp-mode auto`), if the card can,
- switch `rx-checksum` off on a vmxnet3 card, or
- set `--underlay-checksums finished`, if you control every sender. See [Tunnels over virtual network cards](#tunnels-over-virtual-network-cards).

Pods are not affected, because their ports are veths.

**An interface that is an underlay and the port of a tenant at once** (`underlay_iface` or `out_iface` names it, and it has a `vni` or `guest = true`) no longer unwraps tunnel packets. Put one of the two on a VLAN. 

**A host on which tunnel packets arrive over two interfaces** needs both in `underlay_ifaces`, if the second has a policy and neither of the two settings names it. Otherwise what arrives there is dropped, and the log says so. An older agent refuses this key, so add it with the upgrade. See [Tunnels and the ports of tenants](#tunnels-and-the-ports-of-tenants).

1. Replace the controllers one after the other, first those that do not lead. After each one, wait until its `admin list` shows the nodes and a leader.
2. When all of them are replaced, check that `admin list` shows an ID for the cluster.
3. Then replace the agents, one node at a time:
   1. Move the guests of the node away, or stop them.
   2. Stop the old agent.
   3. Install the new one, add `--guest-prefix` to its unit if all guests' ports share a prefix, and start it.
   4. Once it is ready, bring the guests back.

   The new agent has no configuration on disk yet, so it keeps the guests' ports closed until a controller answers. One that uses Wren and has just started may take 30 seconds for that. The same holds later if the file was damaged or removed.
4. Add new nodes only with the new agent.

Step 3 needs an empty node because an agent of 0.6 takes its filters with it when it stops. Until the new one has its own, a guest that keeps running can send and receive everything. In our tests, with the new agent started right after the old one ended, that took

| | Open for |
| --- | --- |
| the new agent with `--guest-prefix` | 0.2 to 0.6 seconds |
| the new agent without it | 2 to 4 seconds |
| back to the agent of 0.6 | 1.5 to 4.5 seconds |

A slower or busier machine takes longer, and so does installing the new agent between the two. This happens once: later agents take the filters over, except with `--persist false` or without a bpffs (see [While no agent runs](#while-no-agent-runs)).

While controllers of both versions run:

- A new controller answers agents only once the leader is new as well. Running agents keep their configuration meanwhile. An agent of 0.6 that starts needs a controller that answers, so name all of them in its `--controller` options, and do not restart it without need: its guests are open until it is back.
- The cluster has no ID until every controller was upgraded, so `admin list` says `without an ID`. Until then an agent compares only the length of the history, and could follow a cluster that was built anew. A controller that waits for the ID answers agents 10 seconds after its start. The warning `the cluster has no ID` names the controllers it waits for. If one of them is not coming back, for example controller 3, run `velstra-controller orch --endpoint <leader admin URL> new-cluster-id --without 3`. It gets the ID as well if it does return.
- A configuration set with `admin set` reaches only the upgraded controllers at first, and the others once they are upgraded.

An agent of 0.6 that is not registered yet cannot start against a new controller. It asks for its configuration before it registers its host, and the new controller has none for it. The new agent registers first.

To go back to the agent of 0.6, empty the node, stop the new agent, and remove the options that 0.6 does not know from its unit: `--guest-prefix`, `--state-dir`, `--recovery-allow` and `--persist`. With one of them the old agent does not start, and the filters of the new one stay. Set `Type=` back to `exec` as well: 0.6 does not tell systemd that it is ready, and with `Type=notify` everything ordered after it would wait for ever. Without these options it removes the filters at its start, before it has its own. `--state-dir` may stay on disk. The new agent uses it again after the next upgrade.

[Controller setup](quickstart.md) · [Mutual TLS in Kubernetes](kubernetes.md#mtls)
