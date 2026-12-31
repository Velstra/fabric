# Changelog

## [Unreleased]

### Fixed

- The agent starts on a member of a high-availability pair that has a bond. Before, it
  ended at every start there, also if nothing in the configuration named the bond. And
  if the filters of one link cannot be read at the start, the agent now warns about that
  link and goes on.

## [0.7.1] — 2026-12-29

**This is the first published release of 0.7. It closes ways past the policy of a port,
some of which every earlier release has. Upgrade soon**, the controllers before the
agents, and read [Upgrade from
0.6](https://github.com/Velstra/fabric/blob/v0.7.1/docs/agent.md#upgrade-from-06) first.

0.7.0 has a tag, but no release: one of its end-to-end tests failed because of a mistake
in the test. Apart from the version number, the programs are the same. What is new since
0.6 is listed under
[0.7.0](https://github.com/Velstra/fabric/blob/v0.7.1/CHANGELOG.md#070--2026-12-29).

### Fixed

- The end-to-end test of session links also works on a host with `rp_filter`, as Ubuntu
  has it.

## [0.7.0] — 2026-12-29

**0.7.0 closes ways past the policy of a port, some of which every earlier version has.
Upgrade soon**, the controllers before the agents, and read [Upgrade from
0.6](docs/agent.md#upgrade-from-06) first.

### Added

- **Shortest Path Bridging (IEEE 802.1aq, RFC 6329), SPBM and SPBV.** An
  `[spb]` section makes the agent the data plane of an SPB bridge whose
  control plane is Wren. The agent follows Wren's `monitor spb` feed into new
  maps. It acts on the snapshot only once it is complete, keeps what is
  programmed while Wren is away, and replaces it with the next snapshot. A TC
  classifier on the section's ports does the forwarding. It encapsulates
  customer frames in 802.1ah for their I-SID, forwards backbone frames by
  (B-VID, B-DA) after the §4.2 ingress check, replicates along the trees
  Wren computed and decapsulates where the bridge is a receiver. For SPBV it
  maps the Base VID to the bridge's SPVID and back. It learns customer MACs
  into a bounded LRU table and prints its counters in a new `SPB statistics`
  table. The forwarding and learning tables are sized in `[spb]`
  (`unicast_entries`, `multicast_entries`, `learned_macs`), and the agent
  logs the kernel memory they take. Customer frames
  are dropped, never handed to the host, until Wren has named the bridge.
  Decapsulation keeps checksum and segmentation offloads working. A bridge
  that only bridges needs no `--iface`. Without `[spb]` nothing of it is
  loaded, its maps take one entry each, and every existing program's
  instructions are unchanged. See [Bridge with Shortest Path Bridging](docs/spb.md); the
  end-to-end check is `tests/e2e/spb.sh`.

- **Filters stay in place while no agent runs, now with a controller too.** With
  `--controller` the agent keeps its hooks and the connection state in the
  kernel by default (`--persist false` switches it off; `velstra
  release-datapath` removes them). Until now only a local `--config` could ask
  for that. Broadcast replication and the EVPN multihoming hooks are kept as
  well. Kubernetes: run `velstra release-datapath` on each node after removing
  the agent.
- **The agent says which frames its XDP hooks cannot deliver.** Native XDP cannot
  send to a VLAN, a bridge or a macvlan, as a port of an overlay segment or below
  a tunnel. Generic XDP on a VLAN, a bond or a bridge cannot send on TCP segments
  that the kernel has merged on the device below.
  Both are in the log and the systemd status, on the query socket as `undelivered`
  and in `hooks`, and the new counter `redirect_too_big` has the frames that were
  too long. See [XDP mode](docs/agent.md#xdp-mode).
- **The agent reports its readiness to systemd** (`Type=notify`) once its hooks
  are in place, so that guests can be started after it. See
  [Start guests after the agent](docs/agent.md#start-guests-after-the-agent).

- **Whoever starts guests can ask whether a port is filtered.** `port <name>` on
  the agent's `--query-socket` says when the link of a new device may go up. See
  [The port of a new guest](docs/agent.md#the-port-of-a-new-guest).
- **The agent keeps its last configuration on disk** (`--state-dir`) and applies
  it at its start, before a controller answers. `velstra forget-configuration`
  removes it. If it cannot be saved, the older one is removed as well and the
  status says so. A configuration with settings that this version does not know
  is not used.
- **`inbound_default` for security groups and networks**: `allow` or `drop` for
  traffic into the guest that no rule matches, in the API, the topology file and
  the `orch` command line. Without it, that direction follows `default_action`.
- `orch create-port --group`, and `security_group` in `CreatePort` and
  `POST /v1/ports`, create a port in its security group. `orch add-network`
  takes `--default-action`.
- **`strict_source` for an `[[interface]]`**: a packet passes only if the route back
  to its source leaves by this very interface, whatever `source_validation` its policy
  has. For the links of VPN and PPP sessions that share a policy with others. See
  [Links of sessions that share a policy](docs/agent.md#links-of-sessions-that-share-a-policy).
  Tunnel packets are not unwrapped on such an interface, and an underlay cannot have it.
- **`underlay_ifaces` in the agent's configuration lists the interfaces on which
  tunnel packets are unwrapped**, for a host with two uplinks. Without it these are
  the interfaces that the tunnels leave by. A host whose second uplink has a policy
  needs the list. The log names an interface on which packets of a peer are dropped.
  See [Tunnels and the ports of tenants](docs/agent.md#tunnels-and-the-ports-of-tenants).
- `guest = true` on an agent's `[[interface]]`: a guest is behind it. The
  controller sets it on every port.
- `router` on a port lets its guest send router advertisements, redirects and
  DHCP answers. `strict_link_local` on a network holds its guests to the IPv6
  link-local address formed from their MAC. Both in the API, the topology file
  and the `orch` command line.
- `tests/e2e/port-policy.sh` checks a port's policy on the paths into it: from
  the same host (redirected, bridged, routed, load-balanced) and from another
  host over VXLAN and Geneve. It and `tests/e2e/srv6-controller.sh` now run in
  CI on every pull request, and so does `tests/e2e/port-state.sh`, which checks
  whose connection state counts at which port.

### Changed

- **The link of a VPN or PPP session comes and goes without a pause for the other
  interfaces.** With a local configuration, a link that only an `[[interface]]`
  names no longer closes the packet gate. It is closed itself until its rules are
  in force. It still closes the gate if it brings an address that the host does not
  have yet and a rule uses `dst-local`. See [Links that come and
  go](docs/agent.md#links-that-come-and-go).
- **With a controller, a guest's port without a policy is closed.** A port that a
  configuration no longer names used to lose its filter. `--auto-attach` without
  a valid `--auto-policy` closes ports the configuration does not name, and
  `--guest-prefix` closes ports from the agent's start on. See [Ports without a
  policy](docs/agent.md#ports-without-a-policy).
- **The CNI plugin waits until the rules of a pod are in force**, not only for a
  program on its interface, and sets that interface up only then. Update it
  together with the agent.
- **`admin set` and `admin delete` go to the leader of a cluster**, which keeps the
  configuration on every member. It used to live in the memory of one
  controller, and was gone when that one stopped. A controller without a cluster
  keeps it in its new `--state-dir`, and refuses `admin set` if it cannot.
- **A controller that leaves its cluster keeps what was set there with `admin
  set`**, and does not start if it cannot read it. It used to go back to its own
  file from before the cluster. Give controllers on the same machine a
  `--state-dir` each.
- **`admin set` warns about ports it cuts off.** It replaces all a node has, so a
  file for one guest takes the network of the others. `admin list` shows it too.
  In the API, `SetConfig` answers with a `SetConfigResponse`.
- **Upgrade the controllers before the agents**, and read [Upgrade from
  0.6](docs/agent.md#upgrade-from-06) first: guests on a node are not filtered
  while its agent is replaced this time.

### Fixed

- **Frames with a tag for VLAN 0 are judged like frames without a tag**, by the policy
  of the interface they arrive on. Such a tag only carries a priority, which a frame
  that is bridged or handed to a port now loses. See
  [Bonds and VLANs](docs/agent.md#bonds-and-vlans).
- **The source of a packet is checked before its address is translated back**, also for
  the later fragments of a datagram and for protocols without ports, such as GRE. This
  applies where `source_validation` or `strict_source` is on.
- **Answers to refused packets keep the size of the packet.** A `reject` rule used to
  cut its TCP reset and its ICMPv6 message short. In generic XDP mode the checksum
  of a packet can still be open, and a virtual network card then has to find its
  place inside the frame. The ICMP message over IPv4 no longer gets longer than the
  packet, so it fits the MTU as well. Frames that the kernel has merged and that are
  larger than the MTU are refused without an answer and counted as
  `reject_unanswered`. See
  [Answers to refused packets](docs/agent.md#answers-to-refused-packets). The same
  holds for the message that a packet is [too big for the
  tunnel](docs/overlay.md#path-mtu).
- **A host can have more than 64 ports on segments.** The table for the MSS limit that
  each of them gets had no room for more: the agent refused the whole configuration
  with `inserting mss clamp`, or did not start. This concerned hosts with an
  `[overlay]` or `[srv6]` section and more than 64 interfaces that have a `vni`, or a
  policy other than 0. The limit is 1024 now, as for all interfaces with a policy.
- **A refused IPv6 packet counts once.** `rejected` went up by two for each one that
  got an answer.
- **Guests can run VXLAN or Geneve tunnels of their own** inside their segment, on
  the UDP port that the host's tunnels use as well. The agent takes tunnel packets
  from the underlay only. An interface with a `vni` or `guest = true` is none, see
  [Tunnels and the ports of tenants](docs/agent.md#tunnels-and-the-ports-of-tenants).
- **An underlay with a policy is on no segment** unless the configuration gives it a
  `vni`. It used to be on the one with the number of the policy.
- **A port that only its name makes a guest's is no underlay.** Tunnel packets are not
  unwrapped on what `--auto-attach` or `--guest-prefix` covers, such as the pods of the
  CNI plugin without a controller.
- **An SRv6 packet of a tenant for a SID is dropped** and counted as
  `srv6_drop_untrusted`, on a host with an `[srv6]` section. It used to be judged by
  the rules of the port. Between two ports of a segment on one host it still passes.
  This holds behind extension headers too, and for every interface that counts as a
  tenant's port. A router with an `[srv6]` section passes on the Ethernet in IPv6 of
  others only if it arrives on an underlay. See
  [Tunnels and the ports of tenants](docs/agent.md#tunnels-and-the-ports-of-tenants).
- **SRv6 reaches the ports of this host without a bridge.** An unwrapped frame for
  a port that the agent knows was counted as `malformed` instead of delivered.
- **Tunnel packets are unwrapped only with a finished checksum**, or for a port
  that is a veth. A virtual network card can leave the checksum open, and it
  cannot be filled in once the outer headers are gone. For a tunnel over a bond
  or a VLAN on a virtio card, the agent puts a small program on the card, which
  makes its driver deliver finished ones. Where that is not possible, the packets
  are dropped and counted as `overlay_drop_checksum`, and the log and the `hooks`
  query say why. This concerns tunnels that arrive on a veth, a tap or a Xen or
  vmxnet3 card, and virtio cards with the hook in generic mode: **multihoming and
  ports of virtual machines, on a VLAN or behind a bridge get no tunnel traffic
  there** until the operator states with the new option
  `--underlay-checksums finished` that all senders finish their checksums. See
  [Tunnels over virtual network
  cards](docs/agent.md#tunnels-over-virtual-network-cards).
- **The agent no longer ends at its start because the kernel lists the interfaces
  late.** On a busy machine that can take longer than two seconds. The agent now
  asks again for up to 30 seconds. The hooks of an agent before stay in force
  meanwhile.

- **Configured interfaces that do not exist no longer slow each update down.** The
  kernel started `modprobe` whenever the agent asked for such a name, and the agent
  waited for it while no packet passed. With a hundred names that took seconds.
- **An interface that appears during an update no longer stops all traffic until
  the next poll.** The update stays valid if everything it was made for is the
  same, and the new interface gets its rules with the next one. After any other
  change of the host, such as a guest that stops, the agent writes the rules again
  at once, up to three times. The log says how long the packet gate was closed.
- **Addresses that arrive one after the other no longer stop all traffic for up to
  two seconds.** If another one came while the agent added the first, it closed
  the packet gate until the next poll. That can happen when a member of a
  high-availability pair takes over. The agent now adds the later ones as well,
  and stays open if the kernel cannot finish the list because it still changes.
- **A restarted controller waits for the routes from Wren** before it answers
  agents, until BGP has converged. They used to lose the learned routes
  meanwhile. If all sessions are up and there is no route, it waits 30 seconds,
  because a route reflector may send them later. Running agents keep their
  configuration in that time. See [When a controller does not
  answer](docs/agent.md#when-a-controller-does-not-answer).
- **Differences between controllers show up.** The leader warns if a node's file
  is not the same on every member, and a controller warns if an agent asks for a
  node that nothing names. `admin list` shows both, and the ID of the cluster.
- **An agent killed during an update no longer locks the host out.** The next one
  applies the configuration on disk. Without one the uplink lets in ssh, and
  answers from the controllers and the name servers. A node that runs a
  controller or needs a routing protocol to reach one names more in
  `--recovery-allow`, see [An agent that was killed during an
  update](docs/agent.md#an-agent-that-was-killed-during-an-update).
- **The port of a new guest is closed until its rules are in force.** The agent
  looked for new ports every 2 seconds, and put the hooks of the two directions
  on at different times. Now it reacts when the device appears, and a port opens
  with all its rules at once. A new port closes the packet gate once instead of
  twice. See [The port of a new guest](docs/agent.md#the-port-of-a-new-guest).
- **A guest's port that cannot be filtered or closed is taken down** until it
  can be. One that could not be filtered stayed open, with an error in the log.
  One that could not be closed, or lacked the hook for what others send to it,
  kept the whole node from its new configuration, and every further try stopped
  all its guests for seconds. The next agent brings such a port up again.
- **A start that fails no longer leaves guests open.** Without persistence, they
  stayed so until a controller answered.
- **`--auto-policy` applies to a port again after a configuration stops naming
  it.** The port was left with policy 0.
- **Hooks follow their devices.** A port that was created again or renamed while
  no agent ran could count as filtered without a filter.
- **A restart no longer opens interfaces or ends connections.** An agent with
  persistence that failed during its start detached the hooks it had already
  taken over. One with `--auto-attach` detached those of all guests at every
  start and attached them again within seconds. Connections ended at a restart
  if interfaces had changed since the start before. Taking over a guest's hook
  no longer closes the packet gate.
- **An agent leaves a controller that goes silent.** A controller that lost its
  power or its network resets no connection, and the agent only listens on its
  config stream, so it stayed there for good. A guest created after the loss
  had no network. The agent now probes the connection, gives it up after at
  most 10 seconds without a sign of life, and asks the other controllers
  before it asks that one again. Connection attempts and calls have deadlines,
  and agents move at slightly different times. Statistics move to another
  controller as well; before, they went only to the one that answered at start.
- **A controller gives out only a configuration it knows to be current.** For a
  node it does not know it returns an error instead of an empty configuration.
  A cluster member answers agents only while the leader and a majority confirm
  its state. Without `--raft-dir` the controller warns at its start.
- **A node file with an error no longer changes its node.** The node keeps its
  last valid configuration, also while `--config-dir` cannot be read. The
  controller logs an error, and `admin list` and the new `GET /v1/nodes` show
  which files are not in force. **A file that is empty or gone no longer removes
  its node either**; write `removed = true` into it. A changed file is used once
  it has been read twice alike.
- **An agent never goes back to an older configuration.** Configurations from a
  cluster carry its ID and their place in its history. After a cluster was
  restored from a backup or built anew, `velstra-controller orch adopt-restored-state` makes
  agents accept its state. `new-cluster-id` keeps agents from following a
  restored cluster before that, and gives a cluster its ID if one of its
  controllers is not coming back. See [the agent
  guide](docs/agent.md#after-restoring-a-cluster).
- **An agent waits at its start until a controller has a configuration for its
  node** instead of exiting, and registers its host (`--orchestrator`) before
  that.
- **Agents spread over all controllers.** Each asks them in its own order;
  before, all of them used the first one, and all moved to the same next one.
- **A controller stops at once.** It used to wait 10 seconds for its agents, which
  now move to another controller.
- **A controller drops nodes that went silent**, and a config stream's task ends
  with its connection instead of at the next change.
- **A controller whose network comes back rejoins its cluster at once.** The
  leader kept using the old connection to it, on which TCP retries ever more
  rarely: after an outage of a minute it took up to 48 seconds, now under 3.
- **`velstra-controller admin` and `orch` give up on a silent controller**
  instead of waiting for ever.
- **Source validation no longer slows down or stops TCP over IPv4 in generic XDP
  mode.** The kernel hands a generic hook TCP segments it has merged. The route
  lookup for the source was given their length and answered that they exceed the
  MTU, and the agent dropped them as forged (`dropped_spoofed`).
- **IPv6 Neighbor Discovery works with source validation.** Packets from a
  global address to a multicast or link-local one were dropped as forged, so a
  neighbour could not resolve the address of the box. Their source is now
  checked like that of any other packet.
- **TCP between Kubernetes pods.** Pods left the checksum of a packet to the
  network card, but on the way through the overlay nothing computes it, so
  transfers ran at a few Mbit/s. In controller mode `velstra-cni` now makes the
  pod compute its checksums. The DaemonSet in `deploy/k8s` runs the agent with
  `--xdp-mode skb`, because in native mode pods did not reach each other at all.
  This applies to the network card of the node as well, whose traffic gets
  slower. Pull the new image, since the manifest keeps one that a node already
  has, and create existing pods again.
- **Interfaces with an index of 256 or more work.** Redirect targets were kept
  in an array of 256 entries indexed by interface number. Interface numbers
  only grow, so on a host that had started enough guests the agent could no
  longer apply its configuration. It blocked all traffic, and did not start
  again after a restart.

- **A bond gets members without native XDP support.** If the agent had hooked the
  bond in native mode before its first member joined, the kernel refused a card
  whose driver lacks native XDP, and `systemd-networkd` left it out for good. With
  `--xdp-mode auto` a bond without a member now has generic mode.
- **The policy of a bond holds in native XDP mode.** The kernel runs the program
  on the members of a bond and names the member as the incoming interface. What
  is configured for the bond (policy, source validation, address translation,
  the fence of a high-availability standby) was looked up under the member and
  not found, and the global policy applied. The agent now assigns the members to
  their bond before it attaches and follows members that join and leave. A frame
  from a device that is not assigned is dropped. The agent warns if a device
  strips the VLAN tags its VLANs are told apart by. See
  [Bonds and VLANs](docs/agent.md#bonds-and-vlans).
- **Generic XDP mode on cards that do not run a native program for every frame.**
  With `--xdp-mode auto` the agent uses it on virtio cards without mergeable
  receive buffers, on `hv_netvsc` and `vmxnet3`, and on a bond with such a
  member. With `--xdp-mode driver` it refuses these cards. Generic mode is
  slower, and on a bond the program sees no VLAN tags in it. See
  [Cards that get generic mode](docs/agent.md#cards-that-get-generic-mode).
- **`--xdp-mode` also holds for hooks an earlier agent left.** They kept their
  mode. A hook in a mode that is not to be used is now replaced, and what the
  interface receives meanwhile is dropped.
- **An interface below one with a policy can get its own.** The kernel refuses an
  XDP program below another. A VLAN's parent that was configured after the VLAN
  stayed without its ingress hook, also after later attempts. The agent now
  attaches in the order of the interfaces and puts the programs above back
  afterwards. Meanwhile these interfaces drop what they receive. See
  [An interface that gets its policy later](docs/agent.md#an-interface-that-gets-its-policy-later).
- **TCP over a VLAN works if the interface below has a policy as well.** What
  leaves over a VLAN passes the egress hook of the VLAN and then that of the
  interface below. The second one judged and tracked it once more, dropped
  segments it knew no connection for, and masqueraded the packet if that was
  configured for the interface. It now leaves alone what the hook of the VLAN
  has judged. A VLAN without a policy of its own is judged below as before, and
  so is every VLAN above an interface that does not see the VLAN tags. The agent
  asks the driver whether it does, and learns it from the frames where the driver
  cannot say it, as on a veth.
- **Who opened a connection stays true when several CPUs handle it at once.** With
  traffic in both directions the agent could confuse the end that opened a
  connection with the one that answers. The same when the full table of
  connections has dropped one of the two entries of a UDP connection.
- **A reload that puts an address on a blocklist keeps the record of who opened
  its connections.** Under `blocklist_ingress_only` a listed address may answer,
  not go on with what it opened, also after the reload that lists it.
- **The state that a port forward or service stores for the zone of its target
  admits the answers only.** The rules of that zone decide about everything else.
- **The hooks of a VLAN persist across an agent restart.** With
  `[state] persist = true` the agent could not pin the hooks of an interface with
  a dot in its name, such as `eth0.20`, and only logged a warning. Its policy did
  not hold until the next agent had attached.

- **A tenant port's policy covers traffic into the guest again.**
  - A security group or network with `default_action = drop` refused only what
    the guest sent. The default for what the guest receives was a separate
    setting, `egress_default_drop`, which the command line could not set and
    networks never set. It now follows `default_action` unless
    `inbound_default` states it. `drop_icmp` covers both directions again.
  - IPv6 frames arriving from another host over VXLAN or Geneve were delivered
    without evaluating the port's IPv6 rules, blocklist or connection state. An
    explicit deny rule had no effect, and an inbound default drop refused all
    IPv6, including what a rule allowed.
  - Ports of one host in the same stateful group with an inbound default drop
    could reach each other on every port, because connection state is shared by
    the ports of a policy. State now admits a packet only to a guest that has
    sent on the connection.
  - A rule without a direction and the blocklist had no effect on traffic into
    the guest where nothing else attached the tap's egress hook.
  - Frames the policy cannot judge (IP behind a VLAN tag, other non-IP
    protocols, unresolvable IPv6 extension headers) are dropped on a port whose
    policy can refuse something, except link control.
  - A port is held to its IPv6 addresses like to its IPv4 address, and may not
    claim others in ARP or neighbour discovery. Frames in which that cannot be
    checked, such as ARP in VLAN 0, do not leave it. It may use any link-local
    address that is not known to be somebody else's.
  - Router advertisements, ICMP and ICMPv6 redirects and everything sent to the
    port of a DHCP client no longer leave a guest, unless its port is marked
    `router`.
  - A port whose policy is not programmed receives nothing over the redirect
    paths, instead of being treated as open.
  - The blocklist is asked about the source inside a VXLAN, Geneve or SRv6
    tunnel as well, when the data plane delivers the frame to a port itself.
    Under `blocklist_ingress_only` a listed source may still answer.
  - IP behind a VLAN tag that arrived in a tunnel is refused by every port whose
    policy, blocklist or run-time blocks can refuse something, not only by
    guests' ports, and counted as `egress_tagged_dropped`.
  - Under `blocklist_ingress_only`, answers of a listed source that arrive in a
    tunnel reach a guest over IPv6 as they do over IPv4.

  Affected: 0.5.0 and 0.6.0. **Before upgrading, read
  [the upgrade notes](docs/CONFIGURATION.md#before-upgrading-from-050-or-060)**:
  groups and networks with `default_action = drop` close to unmatched inbound
  traffic, those with `drop_icmp` to ICMP, members of such a group on one host
  need a rule to reach each other, and a guest that is a router or DHCP server
  has to be marked. A transfer on which a guest only receives while its agent is
  replaced can stall. A VLAN trunk or QinQ carried over the overlay loses its IP
  frames at a port that can refuse something. Controllers and agents both need
  the upgrade.

- ICMP errors about a guest's own packets, and answers to its DHCP requests,
  pass an inbound default drop, so path MTU discovery and address renewal work
  without a rule.

- A block at run time that the blocklist table has no room for leaves nothing
  behind. Policies written before the table was full kept the entry, and nothing
  lifted it.

- A stateful zone that tracks a connection because it left through one of the
  zone's interfaces admits its answers only. Packets of the side that opened it
  are judged by the rules when they come in through an interface of the zone.
  **Before upgrading:** if a device behind one interface of a zone sends packets
  of a connection back into the same zone, for example a proxy or an inspection
  device, the side that opened the connection now needs a rule that admits it.
- An interface that a configuration adds has its hooks when the configuration
  comes into force, not only at the next look at the host's interfaces, up to
  two seconds later.

### Known limits

- **`--xdp-mode auto` loses packets between containers.** On a veth it uses native
  mode, in which resets, ARP answers and frames for another port of the segment do not
  arrive, unless the container's end has GRO on and the kernel has a fix. Use
  `--xdp-mode skb`, as the Kubernetes manifests do, and turn TSO off in containers that
  the CNI plugin has not set up. See [XDP mode](docs/agent.md#xdp-mode).

## [0.6.0] — 2026-12-17

### Fixed

- **`velstra_forward` loads again when built with Velstra Sentinel's
  toolchain.** Since the ICMP Fragmentation Needed change (#31), the object
  that Sentinel compiles (its nightly-2025-06-15 frontend and LLVM 21
  bpf-linker) was refused by the kernel verifier on 6.12 and 6.18 with
  "R3 !read_ok". The SYN proxy's outcome carried the XDP action as the
  payload of `SynProxyStep::Done(u32)`. Only the paths that returned `Done`
  wrote that payload register, and LLVM copied it before testing the tag.
  The verifier refuses any read of a register no path has written. The
  outcome is now a bare tag (`Answered` and `Dropped` replace `Done`), so
  every path writes all of it. This repository's own toolchain allocated the
  registers differently, so its load check passed. A new CI job,
  `appliance-verifier` (`tests/appliance-verifier.sh`), runs Sentinel's
  verifier check on this tree in a 6.12 VM.

- **A routed IPv4 packet no longer skips its out-interface's egress hook.** A
  `[[route]]` or a route learned from Wren was forwarded by XDP redirect,
  which hands the frame straight to the out-interface's driver. That
  interface's TC egress hook never ran, so its outbound rules and blocklist,
  the stateful record a reply needs, masquerade and SNAT, and the MSS clamp
  were all skipped. On a router with a masquerading uplink, routed traffic
  left with its private source address. A route whose out-interface carries
  the egress hook is now marked `RouteEntry::KERNEL`. The XDP program passes a
  matching packet to the kernel, which routes it through the hook. The entry
  stays in the trie, so a less specific route cannot take the prefix over. The
  kernel needs a route of its own for such a prefix, which a connected subnet
  or a route Wren installed with its kernel backend already provides. Routes
  out interfaces without egress work keep the XDP fast path. The
  `routing_egress` end-to-end scenario covers masquerade and an egress
  blocklist behind a route.

- **A reload ends the established connections the new policy no longer admits
  (#79).** A stateful zone judges a connection by its rules only on the
  opening packet; later packets pass on the tracked state. A `reload` that took
  an address out of an allowed group therefore left that address's
  established connections running until they went idle, and only
  `reload-reset` ended them, together with every other connection. After a
  policy is published (a `reload`, a controller update or a FlowSpec change),
  the agent now walks `FW_FLOWS` in kernel batches. It re-judges each IPv4
  connection's opening packet against the old and the new rules with the
  datapath's own decision logic. A connection the old policy admitted and the
  new one refuses is ended by deleting both of its entries, as the expiry
  collector does, so HA state replication sends the deletion to the peer.
  Because an entry does not record which hook opened it, a refused connection
  is ended only when the route back to its initiator leaves through an
  interface of the zone tracking it. Connections the host opened, connections
  from behind another zone and connections the new policy still admits keep
  running. The agent logs the judged, ended and kept counts. IPv6 connections,
  zones with MAC rules and connections to a still-forwarded port are not
  judged.

- **The controller forgets EVPN routes withdrawn while it was disconnected from
  Wren (#77).** After a reconnect, the controller applied Wren's initial
  `monitor evpn` dump on top of what it had already learned. A MAC/IP route,
  flood VTEP or type-5 prefix withdrawn while it was not connected (Wren
  restarting, not up yet, or dropping a client that fell behind) never arrives
  as a withdraw line, so it stayed learned and in every derived node config
  indefinitely. Each connection's dump is now collected separately and becomes
  the learned state at `% end-of-dump`. An entry the controller held that the
  dump does not name stays in effect as stale for 120 s, the BGP
  graceful-restart window, because a restarted Wren dumps before BGP has
  reconverged. It is purged, with a re-derive, if Wren has not announced it
  again by then. That also happens if Wren stays down. A later dump does not
  extend the hold, and a live withdraw still removes an entry at once. A stream
  that ends before `% end-of-dump` changes nothing. An `error:` line from Wren
  is logged as a warning.

- **The overlay tells a sender when its packet is too big for the underlay
  (#31).** The VXLAN/Geneve and SRv6 encapsulation guards dropped an oversized
  inner frame with only the `overlay_too_big` counter, so a DF sender never
  learned the path MTU. TCP stalled on its first full-size segment and UDP
  timed out. An IPv4 packet with DF set is now answered with ICMP
  Fragmentation Needed carrying the tenant IP MTU (`underlay_mtu - 50` for
  VXLAN/Geneve, `- 54` for SRv6), from the inner destination back out the
  ingress port. The rules follow Linux's bridged-tunnel PMTU reply: no
  answer without exactly DF, to ICMP errors, to broadcast or multicast, or
  below 576. Answers are rate-limited host-wide to 1000/s with a burst of 50
  and counted in the new `overlay_pmtu_icmp` counter. Packets without DF are
  still dropped without an answer. Inner IPv6 and flooded frames get no error;
  see [Path MTU](docs/overlay.md#path-mtu).

### Added

- **EVPN multihoming: designated-forwarder filtering and split horizon (#81).**
  A topology port can name an Ethernet Segment (`esi`); ports of several hosts
  with the same ESI form one segment. The controller reads Wren's `es`, `df`,
  `ad`, `alias` and `mac-es` monitor lines, holds them across a reconnect like
  the other EVPN state, and derives one `[[ethernet_segment]]` per segment and
  host: the other PEs on it (fabric hosts and every PE the feed reports) and
  the VNIs another PE is the designated forwarder for. On VXLAN and Geneve
  hosts the datapath keeps overlay BUM traffic off a segment attachment when
  a PE on the same segment sent it (`es_split_horizon`) or another PE is the DF
  (`es_df_filtered`); the DF's deliveries count in `es_bum_delivered`. Local
  traffic and unicast are never filtered. Decapsulation hands the source VTEP
  to the filter through XDP metadata and the packet mark, so the underlay
  interface and the attachment must share a kernel bridge. SRv6 hosts are
  not supported yet; see [EVPN multihoming](docs/overlay.md#evpn-multihoming).
  Unicast load sharing follows in the aliasing entry below.

- **EVPN aliasing: unicast load sharing across an all-active segment (#81).**
  The controller combines Wren's `mac-es` and `alias` lines. A host outside
  the segment gets a `[[mac_alias]]` next to the MAC's `[[mac_route]]`: two to
  four PEs that reach the MAC. The datapath sends each inner flow to one of
  them by rendezvous hashing (`MAC_ALIAS`, counted in `overlay_aliased`), so a
  withdrawn PE moves only its own flows, and every fragment of a datagram
  takes the same PE. Each PE in the set pins the MAC to
  its own attachment (`[[ethernet_segment.mac]]`, programmed into
  `LOCAL_PORTS`). Otherwise its bridge, which learned the MAC on the underlay
  port from the CE's flooded traffic, would send the aliased frames back to
  the underlay. SRv6 hosts take no part; see
  [Aliasing](docs/overlay.md#aliasing).

### Changed

- Contributions now use the Developer Certificate of Origin (DCO) instead of
  a CLA: sign off each commit with `git commit -s`. A `DCO` check verifies
  sign-offs on pull requests.
- **The agent verifies its eBPF programs on several threads at start-up.**
  Loading a program is the kernel verifier walking it, and that walk is most
  of an agent start; on 6.18 the same object costs about 1.4x the verifier time
  of 6.12. Start-up now loads every program it will use on up to four threads
  (no more than the CPUs it may run on), the longest first, before anything is
  attached. The program arrays are still filled and the hooks attached in the
  same order, and a rejected program still fails the start, now before anything
  is attached, naming the first rejected program in start-up order.
  `velstra verify-ebpf` uses the same loader and prints the same lines in the
  same order. Warm starts measured in VMs (6.12 / 6.18): 4.1 / 4.5 s at 2 vCPUs
  became 2.0 / 2.8 s, and 5.5 / 7.2 s at 4 vCPUs became 1.7 / 2.0 s. On one CPU
  nothing changes. Verified-instruction counts are identical to serial loading
  on 6.12, 6.18 and 7.3.
- **The data plane is compiled with `nightly-2026-12-14` (LLVM 23), no longer
  with the LLVM-22 `nightly-2026-08-01`** (#8). LLVM 23 passes the sixth and
  later arguments of a BPF-to-BPF call on the stack through `r11`, which the
  kernel refuses ("R11 is invalid"); two calls in the XDP forward path did that.
  `plan_nat` is now always inlined, as LLVM 22 already did, and the
  fragment-NAT note takes four arguments instead of five (LLVM 23 splits its
  context argument in two), so no call needs more than five registers. Same
  tree, both toolchains: no `r11` in either object (twelve before, with LLVM
  23), and the deepest estimated call-chain stack is 496 of 512 bytes, as
  before. CI's build job now disassembles the object and fails on any `r11`
  (`tests/check-bpf-registers.sh`); bpf-linker follows the pin to LLVM 23.

## [0.5.0] — 2026-11-24

This is the state shipped in Sentinel 1.0.0: the tag `sentinel-v1.0.0` names
the same commit. It is a minor release rather than a patch because HA
behaviour changed — state replication is authenticated and fenced, a standby
judges its own state and policy differently, and a takeover now applies its
addresses before it forwards. It covers everything since
`release: fabric 0.4.1` (the `v0.4.1` tag names a commit outside main's history
whose tree is identical to that one).

### Breaking and behaviour changes

- **HA state replication requires authenticated peers.** Replication runs over
  authenticated TCP with explicit peers; missing or invalid secrets and
  listen-only configurations are refused, and the legacy unauthenticated UDP
  transport is disabled. Before upgrading both members, configure a valid
  shared secret and peer addresses, or remove `[conntrack_sync]` to disable
  replication. Obsolete policy generations are fenced.
- **The REST gateway serves HTTPS whenever `--tls-cert`/`--tls-key` are
  configured**, inheriting the agent channel's certificates, and requires a
  client certificate when `--client-ca` is set. `--rest-plaintext` opts back
  out for development or loopback use.
- **A `[[synproxy]]` entry must cover only stateful policies.** The agent now
  refuses a SYN proxy on a policy without `stateful = true`: a proxied
  connection lives as long as its connection state, and a stateless policy
  keeps none. An entry without `policy` covers every policy, the top-level one
  included, and the top-level `stateful` defaults to `false`: a hand-written
  config with an unscoped `[[synproxy]]` and no top-level `stateful = true` is
  now refused. Add `stateful = true` at the top level (and to every
  `[[policy]]` the port covers), or scope the entry with `policy = <id>`.
- **`SYN_FLOWS` is sized at two records per connection** (it was one per two),
  for every proxied connection plus the records the sweep has yet to end. On
  the same memory the default sizing therefore holds about 7 % fewer
  connections (an explicit `connections` count takes about 12 % more state
  memory), and because the table layout changed, the first agent restart
  after the upgrade does not adopt pinned state (`[state] persist`) but starts
  fresh.
- **`log` no longer logs every packet of admitted flows.** With a policy's
  `log = true` the data plane wrote a line for each reverse-NAT packet
  (`NAT(ct)`), each forwarded one (`FWD`), each encapsulated one (`ENCAP`,
  `SRV6 ENCAP`) and each new load-balanced flow (`DNAT`). On a busy WAN that
  flooded the journal until the box stalled (a NAT stress run lost 844 packets
  and held connections timed out), and it contradicted the documented meaning:
  the policy flag logs drops and rejects, a rule's own `log` additionally each
  new flow it accepts. Those fast-path lines are gone — the same events are
  counted (`lb_established`, `lb_reverse`, `forwarded`, `overlay_encap`,
  `srv6_encap`, `load_balanced`) — and nothing replaces them. Drop and reject
  lines are unchanged; their path is lossy end to end (a bounded ring buffer,
  then the agent's non-blocking writer), so a flood of logged drops loses lines
  instead of slowing the box.
- **IPv6 is judged by IPv6 rules only (DP-11).** The IPv6 path used to consult
  the IPv4 rule tries with address `0`, so any IPv4 prefix containing
  `0.0.0.0` matched IPv6 traffic too (a `0.0.0.0/8` bogon drop killed all
  IPv6). An address-less rule is now programmed into both source tries
  (`0.0.0.0/0` and `::/0`), honouring `family`.
- **`block-icmp` refuses new ICMP, not answers (DP-10).** An established echo
  reply and a RELATED error are admitted; ICMPv6 neighbour discovery and MLD
  in their RFC shape pass before the policy, and egress applies `block-icmp`
  only on a tenant tap.
- **A stateful policy refuses TCP and UDP carrying IPv4 options (DP-34)**, which
  were judged statelessly and bypassed the SYN proxy; ICMP and IGMP keep their
  options. With fail-closed set, frames of non-IP EtherTypes other than link
  control and re-classified encapsulations are dropped (DP-22).
- **A rule naming an interface that cannot be resolved is refused** instead of
  resolving to `0`, which the data plane reads as "any interface".
- **The agent starts when its uplink does not exist yet.** Sentinel names the
  first zoned link as the agent's uplink; when a commit creates that link (a
  GRE tunnel, a VLAN, a bridge), the agent could restart before networkd had
  made the device, and start-up failed with `interface "tun0" not found`, so
  the commit's readiness probe failed and the commit rolled back. The
  `--iface` contract is now: an interface that does not exist at start-up is
  skipped with a warning and attached when it appears — by the link
  reconciliation a commit runs once the network is applied, or by the 2 s
  interface poll; while it is still missing the agent warns again every
  minute and lists it in the new `missing-interfaces` query (one name per
  line, empty when every primary is attached). Any other failure to look an
  interface up still stops the agent.
- **`dst-local = true` on a port rule** names this member's own addresses,
  expanded at run time from the live host inventory (DP-16). An older agent
  refuses the key, so a mismatched pair fails closed.
- **`verify-ebpf` refuses a program above `--max-insns`** (default 700,000, 30 %
  of the kernel limit in reserve), and prints `verifier-insns <name> <count>`
  for every program it loads.

### HA

- **A takeover applies its addresses before it opens forwarding.** The VIPs a
  takeover adds change the local-destination set whenever a policy has
  `dst-local` rules, and the 2 s inventory poll used to rewrite the rule tries
  with the datapath gate closed up to 2 s after the new owner had opened
  forwarding, dropping what arrived meanwhile (a lost first WireGuard
  handshake in about 1 in 24 takeovers). The HA monitor now applies the
  inventory before it opens forwarding, reporting first so Wren's 100 ms
  freshness bound is not starved, and stamps that report when it is written.
- **`virtual_addresses`** (VRRP/HA VIPs) are counted as local destinations on
  every member whether or not it holds them, so a takeover changes no rule-trie
  entry and grows `LOCAL_EGRESS_ADDRS` through the additive path without
  closing the gate. The field is optional, member-local and not part of the
  policy fingerprint. Every full closed-gate transaction is now logged once at
  info with its cause.
- **The owner's wall clock is replicated to a WireGuard HA standby.** Both
  members present one WireGuard identity, so a member whose clock lagged (a
  resumed VM) had its promotion handshake dropped as a replay. The owner adds
  a clock record (VWC1) to its authenticated snapshot once a second; it is
  sent only to standbys that announce support in an authenticated FEATURES
  frame, so an older standby is not cut off during a rolling upgrade. The
  standby publishes the reading privately as `/run/velstra/ha-clock/peer.json`
  (0700 directory, 0600 file), outside the directory Wren can write.
- **The HA policy digest is member-independent (HA-02).** A rule to the
  appliance itself expanded into one rule per member-own address, so the two
  members of any real pair never agreed and the standby refused every snapshot
  and could not take over (HA-03, HA-04). Member-local destinations are hashed
  by family; a policy without them hashes as before. A refusal for a policy
  mismatch is now logged as a warning, at most once a minute.
- **A standby with unusable state becomes cold again (HA-04).** After five
  seconds of stale or mismatched replicated state with healthy links, it
  discards the replicated tables and rejoins as a cold member, so a double
  fault no longer leaves the pair dark until an operator restarts an agent.
- **HA forwarding is fenced in the kernel**, revoked before agent teardown, and
  readiness is withdrawn when kernel fence publication fails. The authoritative
  successor state, complete owner snapshots and the SYN-proxy handshake and
  TCP sequence splice state are replicated; node-local control connections are
  preserved; a cold owner publishes an empty complete VPN baseline before it
  acknowledges forwarding; HA control-policy identity and state sync are
  checkpointed; HA sender retirement is authenticated.
- `ha-status` reports standby readiness and `not_ready`, role freshness is
  checked, and stale HA WireGuard ports are pruned. Dataplane telemetry is
  bounded so it cannot delay HA.
- **The agent's logging no longer blocks it.** Log records went through
  `env_logger` to stderr and the periodic statistics table to stdout, both
  synchronously; under systemd both are streams to journald. When journald
  stopped reading, a write blocked the runtime worker it ran on — on a small
  box the whole agent, HA heartbeat included — and the routing daemon gave up
  ownership although nothing had failed. Both outputs now go through a bounded
  queue drained by a dedicated thread (4096 records, `VELSTRA_LOG_QUEUE_LINES`
  1–65536); while the output is blocked new records are dropped and counted
  instead of waited for, the count is served as `log_lines_dropped` in the
  `stats` query (and so in `sentinel show firewall statistics`), and the drop
  is announced on the log once it drains. An exit waits up to 500 ms for the
  queued records.
- The replicated NAPT allocator keeps its legacy eight candidates first and
  then searches a fixed 64-candidate window (DP-26), so an older peer still
  finds every binding it could have made.

### Data plane

- **Firewall rules grew.** A rule can name a protocol without ports (ICMP,
  ICMPv6, VRRP, ESP, AH, GRE, and OSPF and PIM), an ICMP message type, IPv6
  source and destination addresses (`PORT_RULES6`, `DST_RULES6`), one family
  and one direction (`direction out` brings the egress hook with it), an
  `interface-group` and a `source-mac-group`. Each is carried over gRPC and
  the REST API, not only in the TOML, and `validate` prints it.
- **TCP MSS clamping lives in the data plane** (`MSS_CLAMP` at TC egress,
  counted as `MssClamped`) instead of an nftables table; the clamp's checksum
  operands are passed in wire byte order (DP-09), and IPv6 SYNs are clamped to
  the ceiling less 20 bytes.
- **Deny-by-default no longer gags the box.** Egress applied the zone's ingress
  default action to leaving traffic, and the egress hook was not attached for
  stateful policies, so flows the box started were never recorded and their
  replies were dropped.
- **Connection state is sized, reclaimed, diffed and persisted** (DP-06, DP-07,
  DP-12, DP-17, DP-27, DP-28, DP-41). `[state] connections` (or a twelfth of
  RAM) sizes `FW_FLOWS`, `CONNTRACK` and `SYN_FLOWS`, the `capacity` query
  reports occupancy, a background collector reclaims expired state without
  closing the gate, the policy tries are written by difference and checked
  against capacity before the gate closes, and `[state] persist = true` pins
  links and state so a dead agent leaves the last policy enforcing
  (`velstra release-datapath` detaches everything). The tail-call program
  arrays are pinned too, and the gate opens before the swap into adopted links.
- **SYN-proxy records now end with their connections.** `SYN_FLOWS` records
  were never removed, so once as many proxied connections had come and gone as
  the map holds, its LRU evicted the least recently used record — an idle live
  connection, which then died silently — and a client reusing a source port ran
  into its old record. The agent's reclaim walk now ends every record no live
  `FW_FLOWS` or `CONNTRACK` entry claims (see
  [expiry-maintenance](docs/expiry-maintenance.md)). A proxied connection lives
  exactly as long as its connection state; a client reconnecting from the same
  port to a service whose server uses the same port within about 30 s of the old
  connection's state ending is not admitted until it retries.
- **A SYN flood no longer evicts protected connections.** A bare SYN the SYN
  proxy answers with a cookie no longer writes firewall state (its connection's
  state is written at cookie-ACK admission), so a flood of spoofed SYNs to a
  protected port leaves `FW_FLOWS` — and the idle connections in it — alone,
  and no longer reaches HA conntrack sync.
- **The SYN proxy works behind port-forwards and before servers that speak
  first.** The admitting ACK's rewritten IP header is re-read before DNAT, a
  remapping forward (8080 to 80) is keyed by the port the server uses, and the
  server-facing firewall state is advanced for the ACK the proxy sends itself,
  so SMTP, FTP, POP, IMAP and SSH servers no longer hang.
- **The SYN proxy is scoped per policy (DP-31).** `[[synproxy]]` takes an
  optional `policy`; the proxy then answers only SYNs arriving under it.
  Without one the port is protected on every policy, as before. The
  `SYNPROXY` key grows to 8 bytes; it is a configuration map, not pinned
  state, so an upgrade needs no migration.
- **Logged drops are rate-limited.** A SYN flood or a scan against a zone with
  `log = true` offers a log line for every dropped packet; on an appliance's
  small journal a few hundred a second rotate the security, audit and HA
  history out within the hour. The agent now passes the data plane's records
  through a budget — a burst of 100, then 10 a second
  (`VELSTRA_DATAPATH_LOG_BURST`, `VELSTRA_DATAPATH_LOG_RATE`) — and writes one
  `suppressed N data-plane log record(s)` warning per 10 s in which it held
  some back. The per-reason drop counters stay exact; the `stats` query
  reports the held-back total as `log_lines_suppressed`.
- **IS-IS and the spanning tree work on fail-closed interfaces.** DP-22 drops
  every frame whose EtherType is not link control, and an IEEE 802.3 length
  frame (a type/length value of at most 1500) has no EtherType at all, so IS-IS
  — which rides 802.2 LLC with the OSI SAP `FE` — was dropped at XDP ingress
  and shot at TC egress (the daemon saw `ENOBUFS` sending its hellos), and no
  adjacency ever formed on a zoned interface. A length frame is now judged by
  its LLC header: `FE FE 03` (IS-IS, ES-IS) and `42 42 03` (spanning-tree
  BPDUs) pass; SNAP, which can carry IP, and every other LLC frame stay
  dropped. Neither admitted protocol carries IP.
- **Masquerade new-connection rate no longer collapses (PERF-02).** The
  standalone port allocator claims only within a fixed window of 128 probes
  per flow, scattered over the source's port domain (its CGNAT block, or
  32768-65535), and finds a flow's binding by scanning that same window. It
  used to search up to a global "largest displacement ever" bound that any
  ICMP echo, port-forward or hairpin NAT write pinned at the whole domain:
  every new connection then made 32768 conntrack lookups in softirq, about
  400 connections per second per core, until a reboot. That bound was also
  not among the persisted state maps, so with `[state] persist` an agent
  restart adopted the NAT bindings but restarted the bound at zero, and
  discovery could miss a displaced binding. A full window drops the opener
  and counts `egress_nat_no_candidate`; measured refusal per new flow to
  one remote ip:port is 0 at 90 % of its 32768-port domain, 0.15 % at 95 %
  and 27 % at 99 %. Flows to different endpoints never compete. Replicated
  (HA) configurations keep their allocator unchanged. No pinned map changes.
- **A reused client port no longer shortens its masquerade binding's hold.**
  A binding's lifetime marks (half-open, closed, reset) only accumulated, so
  after one connection on a client tuple ended in a reset, a later clean
  close on the same tuple kept the 30 s reset lifetime instead of the 120 s
  clean-close hold. The public port could then go to another client while
  the server still held the old connection in TIME_WAIT (60 s), which left
  the new connection hanging with no SYN-ACK. A bare SYN from the inside
  client over a closed or reset binding now starts its lifetime afresh, as
  Linux conntrack does when a SYN reopens a closed entry. A SYN on a live
  binding, or one arriving from outside, changes nothing.
- **Source-only blocklists (DP-15).** `blocklist_ingress_only = true` on a
  `[[policy]]` (or at the top level) makes its blocklist name sources only:
  the egress hook no longer matches it against destinations, and a listed
  address may still answer a connection opened towards it. What a listed
  address starts is refused as before. Without the key nothing changes.
- **ICMPv6 errors are RELATED (DP-21)**, so Packet Too Big no longer
  black-holes IPv6 path-MTU discovery behind a default-drop zone; MAC-group
  rules and per-rule rate limits apply to IPv6 (DP-19, DP-20); a rejected IPv6
  UDP datagram is answered with a port-unreachable, and a reject that cannot be
  answered is dropped rather than passed (DP-33, DP-35).
- **ICMPv6 RELATED behind NPTv6 and through extension headers.** An error
  about an NPTv6 flow is recognised by its internal address, and its quote is
  translated with the envelope in both directions, so the host's stack acts
  on it; a quote whose packet carried extension headers is walked to its
  transport header (up to four).
- **TCP strictness (DP-25).** A retransmitted SYN-ACK after ESTABLISHED is
  accepted; a SYN reusing a silently dead tuple is forwarded and becomes a new
  connection when the responder answers SYN-ACK; half-closed connections idle
  for at least 120 s.
- **Fragments through NAT are translated (DP-05).** The first fragment is
  translated with its L4 header and records the address rewrite; later
  fragments get the same rewrite (`fragment_nat_translated`). A later fragment
  without a record is refused on a masquerade uplink, never leaked.
- **NAT bindings expire with their connection (DP-07).** Embryonic TCP
  bindings use `tcp_syn`, a FIN `max(tcp_closing, 120 s)`, a reset
  `tcp_closing`; previously every binding held its public port for
  `tcp_established`. A lost lifetime update can no longer resurrect an
  embryonic mark, and a reply tuple whose previous state expired is reseeded.
- **Hairpin flows claim a unique source port (DP-23, DP-24).** Two LAN clients
  using the same source port toward the same reflected service no longer share
  a server-side tuple; the reverse entry is published with `BPF_NOEXIST`.
  Port-forward and load-balancer reverse entries are claimed the same way and a
  live foreign entry is never overwritten (`nat_claim_collision`).
- **UDP NAT writes a zero checksum as 0xFFFF (DP-42).**
- Masquerade targets now follow DHCP acquisition, renewal and address withdrawal
  during normal interface reconciliation, without a configuration resend or
  conntrack reset. Explicit static SNAT and HA VIP targets retain precedence.
- Local control-plane sources are preserved across masquerade, ordinary ICMP
  forwarding is preserved through the NAT tail, live NAT tuples are preserved,
  explicitly declared DHCP clients are admitted, and orchestrator tenant taps
  stay outside local DHCP admission. A synthesized IPv4 reply's TOS checksum is
  correct.
- **A torn interface inventory is retried instead of blocking traffic (DP-32).**
  A netlink dump racing a DHCP renew, a VIP move or a SLAAC change keeps the
  last good inventory for up to three polls before failing closed; malformed
  dumps still block at once.
- Policy-scoped runtime state is reset under the live packet fence; dataplane
  updates are guarded and transient reconciliation failures recovered; packet
  events are a cursor log (`packet-events-since`, `packet-events-tail`); a
  zoned link is raised only once its hooks, the HA guard and a configuration
  are in place (`reconcile-links` names links still dark); traffic leaving an
  unaddressed masquerade uplink is dropped; NPTv6 conntrack keys on the
  internal destination; VTI and other non-Ethernet links get the right XDP
  framing. Persistence, IPAM ownership and IPFIX delivery are failure-safe.
- The IPv4 ingress state stage and the IPv4 egress path are split into
  separate tail-called programs (`velstra_v4_verdict`, `velstra_egress_v4_state`)
  and log labels are dispatched as constants, which keeps every program well
  inside the verifier's instruction limit on Linux 6.6, 6.12, 6.18 and 7.0.
- **Load balancing: draining and client affinity.** A member marked `draining`
  takes no new connections and keeps the ones it has; `client_affinity` sends
  every connection from one client address to the same backend. Both mirror
  fields have presence on the wire, so an older controller is not read as
  "off".

### Overlay, SRv6 and EVPN

- **SRv6 is a complete overlay, not a unicast-only one.** `End.DT2M` frames are
  decapsulated (they were refused outright, so every ARP, ND and DHCP frame on an
  SRv6 segment died), BUM traffic is head-end replicated over SRv6 at the TC layer
  (`SRV6_FLOOD_LIST`, mirroring the VXLAN `FLOOD_LIST` path), and symmetric IRB
  routes over SRv6 (`SRV6_IRB_ROUTES`).
- **SRv6 reaches the wire protocol.** `NodeConfig` carries five new messages —
  `Srv6`, `Srv6Route`, `Srv6LocalSid`, `Srv6Flood`, `Srv6IrbRoute` — and
  `HostSpec` carries an `srv6_locator`. `Encap` gains `ENCAP_SRV6`. Until now the
  agent's config conversion hardcoded `srv6: None` on the way back in, so a
  controller could not have served an SRv6 config even if one had been asked for.
- **The orchestrator derives the whole SRv6 table set** from the same topology
  that drives VXLAN: this host's endpoint, both service SIDs of every segment it
  serves, a unicast entry toward each remote workload, a flood target per remote
  host, and the trusted decap peers.

  Every SID is *derived* — `locator ++ discriminator(1) ++ vni(3)`, the layout
  wren already uses — so nothing is allocated, stored or replicated, and a
  controller failover cannot renumber a running tenant. A peer is addressable the
  moment it exists in the topology, before BGP has converged.
- `--encap srv6 --srv6-locator <prefix/len>` on `velstra-controller orch
  add-host`, `"encap": "srv6"` + `"srv6_locator"` over REST, and a new
  `srv6_bum_replicated` counter.
- **A learned type-5 `End.DT4`/`End.DT6` SID is now refused *visibly*, not
  silently.** The datapath terminates only the L2 SRv6 behaviours
  (`End.DT2U`/`End.DT2M`); an RFC 9252 §6 type-5 route advertises an L3 SID whose
  payload is a bare IP packet, which this single-shared-bridge host model has no way
  to route into the right tenant VRF. The controller therefore keeps deriving the
  L3-VNI `End.DT2U` SID for symmetric IRB (the path B9 shipped) and now surfaces the
  refused L3 SID: `srv6_irb_gated_sids` reports each learned `End.DT4`/`End.DT6` SID
  the datapath cannot honour and which derived DT2U SID was programmed in its place,
  exposed at `GET /v1/srv6/irb-gated` (monotonic `total` + live `current`, the
  sample-not-state contract the SID-divergence surface already uses) and logged once
  per SID. This is the honest half of the Stage-3 gate (EVPN-over-SRv6 convergence
  plan, gap G3): standing up L3 interop with a third-party PE no longer falls back to
  the derived SID with no indication the advertised one was dropped. True
  `End.DT4`/`End.DT6` decap + L3 encap in XDP — which needs a per-tenant L3
  delivery path this host model does not yet have — remains the named follow-up.
- **An external (non-topology) EVPN peer is trusted for decap from its learned
  SID alone.** A federated SRv6 speaker that is not a configured fabric host has
  no topology entry to borrow a next-hop MAC from, so this fabric still cannot
  *encapsulate toward* it — but it can now **accept** its frames: the new
  `locator_src_from_service_sid` recovers the peer's zero-filled locator (the
  `SRV6_PEERS` decap-auth key) from a learned `End.DT2U`/`End.DT2M` SID *without*
  its locator length, by locating the standard `disc ++ vni` function window. It
  is conservative — a foreign-layout SID (a PE allocating from its own pool with a
  different structure) recovers nothing and stays untrusted rather than guessed
  at, so the source-auth boundary is no looser than the topology-derived path.
  Until now such a peer's BUM and return traffic was dropped fail-closed. This is
  the decap half of external-peer support; encapsulating toward one still needs
  underlay next-hop resolution EVPN does not carry, and a truly foreign-layout
  peer needs the SID structure on the `monitor evpn` wire — both later chunks.
- **An SRv6 EVPN fabric learned nothing.** wren emits
  `+ evpn vni V mac M vtep VT srv6 SID` once an `srv6-locator` is configured —
  ten tokens, the same count as the `... ip IP vtep VT` form. The monitor parser
  matched on token *count* and required `t[6] == "ip"`, so every type-2 MAC route
  was discarded with no log line and no counter: the MAC-FDB simply never filled.
  The bridging lines now read their tail as keyword/value pairs, which is what the
  type-5 lines two functions below already did.
- **A type-5 route's SRv6 SID was parsed and thrown away**, on the grounds that
  the datapath was VXLAN-only. It no longer is.
- **`add_ip_vrf`-style validation for hosts.** A host whose encapsulation and SRv6
  locator disagree is refused in both directions, rather than silently coming up
  as VXLAN — an operator who believes they enabled SRv6 and did not is the failure
  this prevents.
- **The BUM classifier is attached on an SRv6 host.** `attach_bum_ingress` was
  gated on a VXLAN `[overlay]` being configured, so an SRv6 box had its flood set
  programmed, its counters present, and no classifier — nothing was ever
  replicated. Both halves of the flood path were dead independently, which is why
  neither looked half-working.
- **A VNI's 24-bit ceiling is checked for SRv6 hosts too.** It was gated on
  `[overlay]`, and on SRv6 the VNI goes into a service SID's 3-byte function
  field — the same width — so an over-wide VNI would have been silently truncated
  by `build_service_sid`, putting two segments on one SID.
- **ARP and IPv6 ND suppression no longer require an `[overlay]` section.** They
  are keyed by `(vni, ip)` and answered before any encapsulation, so an `[srv6]`
  host satisfies them too; requiring VXLAN specifically made an SRv6 host's
  derived config fail to resolve.
- SRv6 neighbour resolution is fixed and tenant frames survive restarts;
  decapsulated overlay traffic is delivered locally; colocated tenant traffic
  is forwarded with destination policy enforcement; guest ingress policy is
  enforced across overlay redirects; datapath hooks are reattached when tenant
  interfaces are replaced; routed subnet gateway and load-balancer VIP
  neighbour requests are answered; resolved gateway neighbours are refreshed
  while routing updates are idle.

### Routing and control plane

- **Wren's forwarding table into `ROUTES`, FPM-style.** `--wren-routes` (with
  `--wren-socket`) subscribes the agent to Wren's `monitor routes` feed and
  programs what it hears: each learned route's next hop is resolved to a MAC
  through the kernel's ARP table (an unresolved gateway is nudged and retried
  on the next pass), written under `--wren-routes-policy`, and removed on
  withdrawal; `--wren-routes-table` picks the VRF. A static route wins over a
  learned one for the same destination, on-link routes stay the kernel's,
  IPv6 prefixes are skipped and said so, and a Wren restart leaves the trie in
  force until the feed is back. Best-effort like the EVPN advertiser: nothing
  here can kill the agent. An empty snapshot now clears the trie, and a refused
  subscription backs off.
- **Every interface field reaches a controller-managed node.** The interface
  assignment carried only name, policy and VNI, so port security, the per-port
  send ceiling, MSS clamping, masquerading and CGNAT never reached an agent the
  controller configures, and `PortRule` dropped `src_mac`. Removing
  configuration now removes it from every map the agent writes.
- A port's send ceiling can be set over gRPC (`LimitPort`) and is replicated
  and reported in `PortInfo`; the counters nodes report are kept and served
  (`GetStats`, `/v1/stats`, `/v1/stats/:node`); `add_ip_vrf` and `add_subnet`
  accept restatements; controller port records are retained until CNI deletion
  succeeds; controller shutdown is bounded when agent streams stay open; fabric
  leadership is strengthened; the CLI's large argument groups are bounded
  parser frames with unchanged flags and help.

### Security fixes

- **TCP resets are validated before they end a connection (DP-03).** A reset
  tears down firewall state only when its sequence number equals the
  receiver's last ACK and, at XDP ingress, its TCP checksum is correct. An
  in-window but inexact reset is forwarded unchanged so the endpoint answers
  with a challenge ACK (RFC 5961); an out-of-window or bad-checksum reset is
  dropped (`tcp_invalid_reset`). `FW_FLOWS` values grow to 40 bytes; the HA
  wire format is unchanged and imported state starts "sequence unknown".
- **Masquerade never leaks an inside source (DP-04).** TCP/UDP with IPv4
  options are translated; GRE, ESP, SCTP, 6in4 and other portless protocols
  are translated address-only, with one inside host owning a (remote, protocol)
  pair while its binding is live; AH, ICMP other than echo request or a related
  error, and ICMP with options are refused from inside sources
  (`egress_nat_unsupported_dropped`).
- **Only openers allocate NAT state (DP-08, DP-37).** A TCP segment without SYN
  that finds no binding no longer allocates one, on masquerade and on port
  forwards (`nat_opener_required`); NULL/XMAS/SYN+FIN segments without state
  are refused on stateful hooks (`tcp_invalid_flags`).
- **GRE tunnels are classified as raw-IP links.** The agent decides from the
  kernel link type whether a frame starts at an Ethernet header, and its list
  lacked `gre` (ARPHRD 778) and `ip6gre` (823). A packet on a GRE tunnel was
  therefore parsed as Ethernet: its IPv4 source bytes were read as the
  EtherType. Under fail-closed (DP-22) every such packet was dropped, so a
  zoned GRE tunnel carried nothing; before DP-22 the same misreading let the
  tunnel's inner traffic past zone policy unfiltered (fail-open). The list is
  now named and audited against every link kind the datapath attaches to,
  with a test that fails when a raw-IP type is missing.
- **Raw-IP framing is judged self-consistently (DP-36)**, so a bare IPv4 packet
  that happens to look like an Ethernet frame is no longer misread, and
  malformed IPv4 headers are dropped when the firewall fails closed.
- **The captive-portal seen-table no longer aliases IPv4 and IPv6.** IPv4 keyed
  in the front bytes collided with an IPv6 source an unauthenticated client can
  send, letting it inherit a victim's login; IPv4 now keys in v4-mapped form
  and the data plane refuses to learn from a wire-IPv6 source in that range.
  Control-socket permissions are pinned to 0600, and a CNI subnet the
  allocator cannot size is refused.
- **Port security reaches the wire.** With the interface assignment carrying
  every field, the port security the orchestrator enables on every tenant tap
  is enforced on controller-managed nodes, where it had been switched off.
- Dependency updates for published advisories: TLS and HTTP crates, TLS, QUIC,
  serialization and Tokio crates, Rustix (zero-length xattr buffer
  accounting), and `url` 2.5.9 (RUSTSEC-2026-0592, a stack overflow in
  `Url::origin()`; reached only through `reqwest` in `velstra-controller`).
  The aya crates are pinned by `rev` to the revision the lockfile already
  used, and three yanked crates moved to their next patch release.

### Documentation

- A task-oriented operator handbook (mdBook, published to GitHub Pages) with
  Mermaid diagrams of the configuration flow, the packet path, the live-update
  gate, HA replication and the overlay; the README gained an overview diagram
  and a runnable quickstart and was shortened to link focused setup guides.
- Fabric branding; unsupported CLA-enforcement and relicensing claims removed;
  the README says routed IPv6 is kernel-delegated on purpose and follows the
  datapath on MSS clamping; `expiry-maintenance.md` describes the splice sweep.

### CI, supply chain and release tooling

- crates.io release workflow: opt-in single-operator approval mode
  (`RELEASE_SINGLE_OPERATOR`); the two-person rule stays the default.
- A `supply-chain` job runs cargo-deny (`deny.toml`) and cargo-audit on every
  change and nightly.
- The data plane is compiled with a pinned LLVM-22 nightly
  (`VELSTRA_EBPF_TOOLCHAIN`, read by `build.rs`), because LLVM 23 emits a
  register the kernel refuses; bpf-linker is built against the LLVM that
  toolchain uses, and the LLVM apt key is scoped to its own repository.
- Verified releases are separated from main-branch integration: only a `v*`
  tag publishes, after every verification lane. The verifier runner is pinned
  to the reviewed tool baseline, and the packet probes report exact mismatches
  on hosted kernels.
- `crates-release.yml` qualifies the standalone `velstra-proto` crate and
  publishes it only on an independently approved manual dispatch.

### Notes

The eBPF object changed (new maps, new programs and new datapath branches), so
an appliance pinning it needs an `ebpfHash` bump.

Verified by `checks.srv6` in the sentinel repository: two VMs, a real IPv6
underlay, a real eBPF load and real frames, asserting the End.DT2U round-trip,
head-end replication *and* acceptance of an End.DT2M flood copy, symmetric IRB
over SRv6, the gateway-MAC gate, and decap source authentication. Two new
scenarios (`srv6_flood`, `srv6_irb`) cover the same ground in `tests/e2e/run.sh`
for a root shell without Nix.

RFC 9252 §6 specifies `End.DT4`/`End.DT6` for type-5 routes and this deliberately
deviates: that payload is a bare IP packet, which has to be delivered into the
tenant's own L3 device to be routed in the right VRF, and this host model has a
single shared kernel bridge. Symmetric IRB therefore rides an `End.DT2U` SID on
the L3 VNI — exactly what the VXLAN path does — and the controller derives that
SID rather than using the advertised `End.DT4` one. Interop with a third-party PE
needs the L3 behaviours, and those need per-tenant L3 devices first.

## [0.4.1] — 2026-08-01

A build fix. 0.4.0 is sound, but its CI lane was red — and had been since
2026-07-30, which is the part worth saying out loud: three lints were failing
`-D warnings` and nobody was looking.

### Fixed

- **`velstra-controller`: the command enum is boxed.** `clippy::large_enum_variant`
  on a 464-byte `Command`. It is parsed once at start-up, so the size costs
  nothing in practice — but a lint that fails the build is a lint that has to be
  answered, and `Box<ServeArgs>` is what clippy itself suggests. `clap`'s derive
  takes it without complaint and `--help` is unchanged.
- **`velstra-app`: the run-time port-mapping table has named types.**
  `BTreeMap<(PolicyId, u8, u16), ([u8; 4], u16, Instant)>` says nothing about
  what is a key and what is a deadline; `MappingKey` and `MappingValue` do.
- **`velstra-app`: a test no longer assigns a flow state it immediately
  discards.** The value from `flow()` was overwritten before it was read.

Nothing about the data plane, the API or the wire format changes — the eBPF
object is untouched, so an appliance pinning it needs no `ebpfHash` bump.

## [0.4.0] — 2026-08-01

### Added

- **A port opened on request, with a deadline (C18).** A host on the inside asks
  for an inbound port and gets it for a while; nothing is opened permanently and
  nothing is opened by a third party for somebody else.
- **Captive-portal admission (C20).** A zone holds every device until it is
  admitted, keyed by MAC so both address families are covered by one decision.
- **IPFIX export (C12).** The flow table is exported as RFC 7011 records —
  **deltas, not totals**, because a collector sums what it receives; the template
  is re-sent with every message so a collector that starts late still parses.
- **SYN proxy (C15).** The datapath completes the handshake with a SYN cookie and
  splices the sequence numbers, so a flood never reaches the server behind it.
- **Per-flow accounting.** Every flow carries packet and byte counters, which is
  what lets "top talkers" rank by volume rather than by connection count. The
  counters are deliberately **not** synced to an HA peer: they are local
  observations, not shared state.
- **Source validation (uRPF, BCP 38)** per zone, in XDP, via a reversed
  `bpf_fib_lookup`, with the exemptions a real link needs (DHCP, link-local).
- **A run-time blocklist with a deadline**, and one operation to lift every
  block. Sized for whole-country blocking (8192 → 262144 entries) so GeoIP
  expands to ordinary CIDRs rather than needing a datapath of its own.
- **Deterministic CGNAT port blocks.** A fixed block of WAN ports per internal
  address gives attribution without keeping a translation log.
- **Per-rule rate limiting** (token bucket in XDP) and **destination-address
  matching**, which is what unblocks GeoIP and FlowSpec rules that name a
  destination.
- **A read-only agent query socket** for flows and counters, so diagnostics do
  not have to be re-implemented anywhere else. The conntrack handle became a
  shared `Arc` for it — single ownership had quietly broken diagnostics under HA.
- **Change events**, two ways: a `/v1/events` stream and webhook delivery.
- **Tenant IP-VRFs and EVPN inter-subnet routing (B7).** Type-5 IP Prefix routes
  are parsed and held, symmetric-IRB routes are derived from them, and the XDP
  anycast gateway routes between subnets of a tenant — L3 tenant routing with no
  MPLS anywhere.
- **IP-VRFs and load balancers driven through the API**, with a configuration
  and API reference to go with it.
- **A host-wide fail-closed switch** for packets the datapath cannot parse.
- **IPv6 extension-header classification and sizing** in `velstra-common`.
- **SRv6 `End.DT2U` decap authenticated against a trusted-peer set** — the C2
  analogue of `VTEP_PEERS`, and the follow-on the SRv6 decap entry below called
  for.
- **The Raft peer transport is restricted to an allowlist of controller CNs**, so
  a certificate from the same CA is not by itself a licence to join the cluster.
- **SRv6 L2 decap data plane (B9, part 3) — endpoint `End.DT2U`.** The symmetric
  counterpart of the headend encap: the XDP datapath now *terminates* SRv6, so two
  fabric hosts bridge an L2 tenant over SRv6 end to end. `[[srv6_local_sid]]`
  declares the service SIDs this node instantiates (`sid`, `vni`, `behavior`);
  `try_srv6_decap` — first thing on the IPv6 path, before the firewall — strips
  the outer Ethernet + IPv6 of a packet whose destination is one of our SIDs and
  hands the inner Ethernet frame to the kernel bridge (delivered by inner MAC). It
  is gated to non-tenant (underlay) ingress so a tenant tap can't forge an
  encapsulated frame and inject its inner frame past isolation (full `SRV6_PEERS`
  trusted-source auth — the C2 analogue of `VTEP_PEERS` — is a follow-on, as is
  `End.DT2M` BUM flood). New map `SRV6_LOCAL_SIDS`, agent programming in
  `program_srv6`, `srv6_decap` counter. Unit-tested (config resolve incl. the
  behaviour keyword, `velstra validate`); a two-agent netns e2e scenario
  (`srv6_roundtrip`: A encaps → B decaps, both counters) exercises the full loaded
  datapath. **eBPF object changed → sentinel `ebpfHash` bump on repin.**
- **SRv6 L2 encap data plane (B9, part 2) — headend `End.DT2U`.** The XDP
  datapath now speaks SRv6 as an alternative overlay wire format to VXLAN/Geneve.
  `[srv6]` sets this host's tunnel-source identity (a 128-bit source address out
  of its locator) and `[[srv6_route]]` maps a tenant `(vni, dst-MAC)` to a remote
  `End.DT2U` service SID. On egress, `try_srv6_encap` wraps the tenant frame in
  outer Ethernet + IPv6 (reduced encap — the single SID rides in the IPv6
  destination, no SRH) and redirects it onto the underlay, mirroring the VXLAN
  MAC-FDB path but with no UDP/shim/checksum (IPv6 has no header checksum). New
  BPF maps `SRV6_CONFIG` + `SRV6_FDB`, agent `program_srv6`, `srv6_encap` counter.
  SRv6 and VXLAN are mutually exclusive per host (validated). Unit-tested end to
  end (codec bytes, config resolve, `velstra validate`); a netns e2e scenario
  (`srv6_encap`) exercises the loaded datapath. **eBPF object changed → sentinel
  `ebpfHash` bump on repin.** Decap (`End.DT2U`/`DT2M`, part 3) follows.
- **SRv6 L2 codec (B9, part 1) — `velstra-common::srv6`.** The pure, `no_std`,
  unit-tested contract for an SRv6 (RFC 8986) overlay data plane, ahead of wiring
  it into the XDP datapath. `build_srv6_encap` produces the outer Ethernet + IPv6
  stack for reduced encapsulation (H.Encaps.Red — a single service SID in the IPv6
  destination, no Segment Routing Header), the `End.DT2*` L2 case; `build_service_sid`
  / `decode_service_sid` compose and read wren's locator-derived SID layout
  (`[locator][disc][vni]`, RFC 9252) so both sides agree on a SID's tenant and
  behaviour. New `#[repr(C)]` map types `Srv6Endpoint`, `Srv6SidKey`, `Srv6LocalSid`
  (padding-free, `aya::Pod` under the `user` feature) and the `behavior` /
  `sid_disc` code-point modules. Pure contract only — no eBPF object change, so no
  `ebpfHash` bump; the encap/decap datapath (parts 2–3) follows.
- **Stateful-HA conntrack sync (C9)** — a *pfsync*-analog for the eBPF `CONNTRACK`
  map. When `[conntrack_sync]` is set, the agent binds a UDP socket, pushes its live
  conntrack entries to each `peer` every interval, and applies the entries a peer
  pushes — so established NAT'd flows survive a VRRP failover onto the backup. The
  `peer` list is repeatable, so a three-or-more-node cluster forms a full mesh. The
  wire framing is explicit little-endian records and untrusted input is bounded and
  dropped on any malformation; the stream is unauthenticated, so it belongs on a
  trusted/dedicated sync link. File-config-only (an HA-appliance concern) and no
  eBPF change — the `CONNTRACK` map already existed, so no `ebpfHash` bump.

### Fixed

- **Masquerade uses a per-flow WAN source port (NAPT).** Without it two inside
  hosts using the same source port collide on the way out, and the reply goes to
  whichever of them the table happened to hold.
- **The Raft log is persisted**, so writes that were acknowledged survive a
  full-cluster crash instead of being acknowledged and then forgotten.
- **Overlay decap enforces the inner VNI** and no longer admits a frame into a
  segment that has been removed — both are tenant isolation, and both were
  places where a tenant could reach a neighbour's segment.
- **A learned tenant MAC is bound to the port that claimed it**, so one tenant
  cannot steal another's MAC by announcing it.
- **IPv6 extension headers are walked before a packet is classified**, so a rule
  cannot be bypassed by putting the transport header behind one.
- **`FW_FLOWS` is replicated in conntrack sync**, not only `CONNTRACK` — a
  failover was restoring half the state it needs.
- **A load-balanced reply that returns through another zone is un-NAT'd**, and a
  NAT'd reply is admitted through a deny-by-default zone. Both were policy-scoped
  conntrack misses: the reply crossed a zone boundary the forward path never did.
- **A protocol port saturates rather than truncating to `u16`.**
- **SRv6 decap validates the outer next-header** and stops double-counting
  transmitted packets.
- **Agent config reads are scoped to the reading CN**, IPAM allocations are
  deduplicated, `derive` is guarded, and the conntrack token is checked.

### Documentation

- A configuration and API reference.

## [0.3.0] — 2026-07-11

NAT completeness in the eBPF/XDP data plane, plus two datapath correctness fixes.

### Added
- **Hairpin NAT (NAT reflection).** A dual-translation datapath so an internal
  client can reach a port-forwarded service via its public IP: the packet is
  DNAT'd to the internal host and source-NAT'd to the box's address on the
  client's segment, so the reply routes back through the firewall.
- **NPTv6 / NAT66 (RFC 6296).** Stateless, checksum-neutral IPv6 prefix
  translation between an internal ULA prefix and a delegated external prefix, on
  both the TC-egress and XDP-ingress datapaths.

### Fixed
- **Port-forward DNAT reply crossing zones.** The reply to a router-DNAT
  (port-forward) connection is now keyed in conntrack policy-independently, so it
  is matched even though the forward and reply packets enter through different
  zones.
- **eBPF verifier: `Option<PortFwd>` across the forward path.** The main program
  no longer keeps a map-value-pointer niche live across the tail-call split
  (which the verifier rejected as an uninitialised read); it carries a plain
  bool and re-looks-up the target downstream.

## [0.2.0] — 2026-07-07

Extends the fabric orchestration model and adds an HTTP northbound.

### Added
- **Subnets + IPAM (D2)** — first-class subnets with deterministic address
  management in the orchestrator model.
- **Floating IPs / secondary addresses (B6)** — first-class floating IPs and
  additional addresses on ports.
- **REST/JSON northbound gateway (D1)** — a versioned HTTP gateway on the
  controller that exposes the fabric API alongside gRPC (axum, sharing the
  existing tonic hyper/http stack — no duplicate HTTP runtime).
- **gRPC + Raft CRUD** for subnets/IPAM, floating IPs, and security-group
  topology (B5/D2/B6) — mutations replicate through the controller's Raft
  state machine.

## [0.1.0] — 2026-07-05

First tagged release of the fabric eBPF/XDP network core.

### Included
- L2/L3 overlay (VXLAN/Geneve) with per-MAC learning FDB, BUM head-end
  replication, ARP/IPv6-ND suppression, and EVPN↔fabric bridge (B1–B4).
- Firewall (v4+v6, per-policy posture, reject, per-rule log, source-CIDR),
  NAT (masquerade + DNAT), XDP L4 load balancer, tenant scoping.
- gRPC controller with mTLS + per-CN authz, Raft-HA (TLS peer transport,
  on-disk snapshots), orchestrator model (hosts/networks/ports, IPAM,
  live migration), CNI with fail-closed XDP attach.
- **Security groups (B5)** — named rule sets → deterministic per-port
  policy_id, gRPC + Raft CRUD.

### Not yet included
- SRv6 eBPF data plane (B9), inter-network IRB, per-port stats/QoS/mirroring,
  overlay MTU, event streaming.

[0.2.0]: https://github.com/Velstra/fabric/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Velstra/fabric/releases/tag/v0.1.0
