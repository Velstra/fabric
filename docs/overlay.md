# Local neighbors and SRv6

Run these exercises from the repository root on a disposable Linux host after [building the agent](development.md#build). The test harness creates network namespaces and veth pairs, starts the agents and removes its fixtures on exit. The tests require root, XDP/TC support and iproute2.

## Local neighbor discovery

When a VM asks for the MAC of a known peer on its tenant segment, the ingress XDP program answers directly on the tenant interface. A VNI scopes the lookup, so two tenants can reuse the same IP. Unknown neighbors follow the usual discovery path.

```mermaid
sequenceDiagram
  participant VM as Tenant VM
  participant X as Ingress XDP
  participant T as ARP_TABLE / ND_TABLE
  VM->>X: Who has 192.168.100.2?
  X->>T: lookup (VNI 5000, IP)
  alt known
    T-->>X: 02:00:00:00:0b:02
    X-->>VM: reply on the tenant interface
  else unknown
    X->>X: usual discovery path
  end
```

For a node with a compatible overlay and a tenant interface bound to VNI 5000, these two records describe the remote endpoint:

```toml
[[neighbor]]
vni = 5000
ip = "192.168.100.2"
mac = "02:00:00:00:0b:02"

[[nd_neighbor]]
vni = 5000
ip = "fd00:100::2"
mac = "02:00:00:00:0b:02"
```

Install `arping` and `ndisc6` for both cases. On Debian these are supplied by `iputils-arping` and `ndisc6`. Then run:

```sh
sudo ./tests/e2e/run.sh overlay_arp overlay_nd
```

The IPv4 scenario checks both `arp_suppressed` and a reply received by the tenant. The IPv6 scenario checks `nd_suppressed` after a Neighbor Solicitation. A skipped scenario means its probe tool is missing.

## Ethernet over SRv6

Fabric can bridge tenant Ethernet frames across an IPv6 underlay. The sending host maps the tenant VNI and destination MAC to a remote service SID. With one SID, the outer IPv6 destination carries it directly. On the receiving host, an `end.dt2u` local SID identifies the tenant segment.

```mermaid
flowchart LR
  vmA[VM on host A] -->|frame, VNI 10000| encA[XDP encap<br/>srv6_route]
  encA -->|IPv6 dst = SID fd00::100| decB[XDP decap<br/>end.dt2u]
  decB --> vmB[VM on host B]
```

In the receiving host's node configuration, a local SID binding has this shape:

```toml
[[srv6_local_sid]]
sid = "fd00::100"
vni = 10000
behavior = "end.dt2u"
```

On the sending host, the corresponding `[[srv6_route]]` needs that same `remote_sid`, a tenant MAC, an underlay next-hop MAC and an output interface. Both hosts need their own `[srv6]` endpoint. The two-host fixture constructs both complete configs with the veth MACs it discovers at runtime:

```sh
sudo ./tests/e2e/run.sh srv6_roundtrip
```

Expect `srv6_encap` on host A and `srv6_decap` on host B. These assertions establish that an Ethernet frame crossed the tunnel. Check an application connection separately when evaluating workload reachability.

[Two-host fixture](https://github.com/Velstra/fabric/blob/main/tests/e2e/run.sh) · [Topology and derived state](CONFIGURATION.md#derived-node-config)

## Path MTU

Encapsulation adds headers, so a tenant packet that fits the tenant link may not fit the underlay. Each overlay leaves this much for the tenant's IP packet:

| Overlay | Added in front of the inner IP packet | Tenant IP MTU |
|---|---|---|
| VXLAN, Geneve | outer IPv4 20 + UDP 8 + shim 8 + inner Ethernet 14 | `underlay_mtu - 50` (1450 at 1500) |
| SRv6 (reduced encap) | outer IPv6 40 + inner Ethernet 14 | `underlay_mtu - 54` (1446 at 1500) |

Give tenant interfaces this MTU, or raise the underlay MTU. A frame that is still too big is never encapsulated; the XDP encapsulation guard counts it in `overlay_too_big` and then:

| Inner packet | What the sender gets |
|---|---|
| IPv4 with DF set, not a fragment | ICMP Fragmentation Needed (type 3, code 4) with the tenant IP MTU, from the inner destination address to the inner source, out of the port the frame arrived on. A frame routed through the anycast gateway gets the same error, from the remote destination's address. The frame is dropped. Counted in `overlay_pmtu_icmp`. |
| IPv4 without DF, or a fragment | Nothing. The frame is dropped: XDP cannot fragment, and RFC 1191 sends this error only for DF. |
| IPv4 that must not be answered | Nothing. These are ICMP errors, packets to a broadcast or multicast address (IP or Ethernet), sources in `0/8`, `127/8`, multicast or `255.255.255.255`, packets with IP options, and any case where the tenant IP MTU is below 576. |

The rules follow Linux's PMTU reply for a bridged tunnel. Two are additions: packets with IP options get no error because the error quotes a fixed 28 bytes, and frames sent to an Ethernet group address get no error. The guard reads `underlay_mtu` for every packet, so a lowered underlay MTU takes effect on the next oversized packet. A TCP sender lowers its segment size on the first error, including on an established connection. A UDP sender's kernel records the MTU for that destination. All PMTU errors on a host share one token bucket of 1000 messages per second with a burst of 50, the defaults of Linux's `icmp_msgs_per_sec` and `icmp_msgs_burst`. `overlay_too_big` minus `overlay_pmtu_icmp` is the number of refused frames that got no error.

The error has the size of the packet that it answers. What follows the length in its IP header is padding.

Three cases get no error:

- **Merged segments.** In generic XDP mode the guard sees several TCP segments or UDP datagrams that the kernel, or a sender on the same host, has merged into one frame. If that is too big, it is dropped. TCP repeats the first segment alone, and that one gets the error.
- **Inner IPv6.** XDP encapsulates only inner IPv4 frames. An inner IPv6 frame crosses the overlay only as a flooded frame, so no guard can send ICMPv6 Packet Too Big for it. Size the tenant MTU for IPv6 traffic.
- **Flooded frames.** A broadcast, multicast or unknown-unicast frame is replicated at TC ingress. When it is too big for the underlay, it is not replicated and reaches only the local segment, with no counter and no error.

```sh
sudo ./tests/e2e/run.sh overlay_pmtu
```

The scenario sends DF ICMP echo and DF UDP that are 18 bytes too big. It expects `overlay_pmtu_icmp` to rise and the tenant to have learned `mtu 1450` for each destination (`ip route get`). It then sends the same size without DF and expects `overlay_too_big` to rise and `overlay_pmtu_icmp` to stay unchanged. The scenario `answers` checks the error itself, and that merged segments get none.

## EVPN multihoming

A host, switch or appliance can attach to several fabric hosts at once, for example over a LACP bond, as one EVPN Ethernet Segment (RFC 7432 §8). Without help, every attached host would deliver the overlay's broadcast, unknown-unicast and multicast (BUM) traffic onto the segment, and each would hand the segment's own BUM back to it through the overlay. The agent prevents both on VXLAN and Geneve hosts:

| Overlay BUM frame leaving on a segment attachment | What happens | Counter |
|---|---|---|
| Sent by another PE on the same segment | Dropped: that PE delivered it to the segment already (split horizon, RFC 8365 §8.3.1) | `es_split_horizon` |
| Sent by any other VTEP, and another PE is the designated forwarder (DF) for the attachment's VNI | Dropped | `es_df_filtered` |
| Sent by any other VTEP, and this host is the DF | Delivered | `es_bum_delivered` |

`es_split_horizon` rises in normal operation. Every broadcast or multicast frame the attached device sends into one PE, including the link-local chatter of each of its links (ARP, IPv6 duplicate address detection, MLD, router solicitations), comes back to the other PEs through the overlay, and each of them counts it there. A rising `es_split_horizon` is a loop prevented, not a fault.

Traffic from local ports is never filtered, and neither is unicast traffic: on the attachment, a flooded unknown unicast frame looks the same as one the bridge knew the port for, and dropping the second would lose traffic. An unknown unicast frame may therefore reach the segment twice. A non-DF host still delivers BUM traffic from its own single-homed ports onto the segment (local bias): that traffic never crossed the overlay, and the other PEs refuse their overlay copy of it.

In a topology, give each attached port the segment's ESI. Ports of several hosts with the same ESI form the segment:

```toml
[[port]]
network = 5000
host = "host-1"
tap = "bond0"
esi = "03:02:00:5e:00:00:01:00:00:01"
```

The controller derives one `[[ethernet_segment]]` per segment for each host, naming the other PEs on it and the VNIs another PE is the DF for. A node configuration can also state it directly:

```toml
[[interface]]
name = "bond0"
policy = 0
vni = 5000
esi = "03:02:00:5e:00:00:01:00:00:01"

[[ethernet_segment]]
esi = "03:02:00:5e:00:00:01:00:00:01"
peers = ["10.10.0.2"]     # the other VTEPs on the segment, at most 8
non_df_vnis = [5000]      # VNIs another VTEP is the designated forwarder for
```

An ESI is ten hex octets of type 0 to 5, as in Wren's `[[bgp.evpn.segment]]`; all-zero and all-ones are reserved. A segment needs an `[overlay]`, every declared segment needs an attached interface, and an attached interface needs a VNI.

The peers are the other fabric hosts with a port on the segment, plus every PE Wren's `monitor evpn` feed places there (`es … peer`, `ad`, `alias` lines), so a Sentinel or another vendor's leaf on the segment is covered. The DF comes from the feed only: Wren's own `df` result when its router is on the segment, otherwise the RFC 7432 §8.5 modulus over the PEs the feed reports. Without a feed every host is the DF, which duplicates BUM traffic on the segment rather than losing it.

The filter needs each frame's outer source VTEP, which decapsulation removes. On a host with segments, XDP leaves it in front of the decapsulated frame as metadata, a TC ingress hook on the underlay interface (`velstra_es_mark`) copies it into the packet mark, and a TC egress hook on each attachment (`velstra_es_egress`) reads the mark and the attachment's entry in `ES_PORTS`. Decapsulated frames reach the attachment through the kernel bridge, so the underlay interface and the attachment must be ports of the same bridge. Both hooks run before the firewall's own classifiers on their interface. A frame without the mark is delivered, so anything that loses it duplicates traffic and never drops it.

Limits:

- **SRv6** hosts are refused: the source of an SRv6 frame is a 128-bit locator, which the mark cannot carry.
- The packet mark of decapsulated frames is set on hosts with segments, which matters only to other mark users on such a host. A non-DF drop also requires the mark to be a configured VTEP, so a mark set by something else cannot drop local traffic.
- A driver without XDP metadata support leaves frames untagged; they are delivered.
- The hooks are not pinned. While the agent is down, the segment receives duplicates.
- Unicast is shared across the PEs of a segment only as [aliasing](#aliasing) describes; elsewhere it goes to the PE the MAC was learned behind.

```sh
sudo ./tests/e2e/run.sh evpn_multihoming
```

The scenario connects two PEs to one CE, a single-homed host to the non-DF, and a kernel VXLAN device as a remote VTEP. It switches off IPv6 in its namespaces so that only the frames each phase sends move the counters, and asserts each phase as a delta:

| Phase | Must hold |
|---|---|
| The remote floods | `es_bum_delivered` rises on the DF, `es_df_filtered` on the non-DF; neither PE counts anything else |
| The CE floods into the non-DF | the non-DF replicates every frame (`bum_replicated`), the remote receives them, the DF counts them in `es_split_horizon` and delivers none |
| The CE floods into the DF | the DF replicates every frame, the non-DF counts them in `es_split_horizon`, not `es_df_filtered` |
| The single-homed host floods | the CE receives the frames through the non-DF, which filters none of them; the DF refuses the overlay copy |

### Aliasing

A MAC behind an all-active segment can be reached through any of the segment's PEs. Aliasing (RFC 7432 §8.4) shares the unicast traffic to it across them, one PE per inner flow, instead of sending all of it to the PE the MAC was learned behind.

The controller derives it from Wren's `monitor evpn` feed: `mac-es` places a MAC behind a segment, `alias` names the PEs that reach the segment in the MAC's VNI. For such a MAC:

- A PE in the set with exactly one port on the segment in that VNI gets no route for the MAC. It pins the MAC to that port with an `[[ethernet_segment.mac]]` instead, so traffic aliased to it is delivered to its own attachment.
- Any other host keeps its `[[mac_route]]` to the advertising PE and gets a `[[mac_alias]]` next to it, listing up to four PEs: the advertising one and the pinning PEs with the lowest addresses. Only IPv4 VXLAN or Geneve fabric hosts qualify, since a next hop needs a known underlay MAC. Fewer than two leave nothing to share, and no alias is derived. A single-active set is never shared.

The pin matters because each PE bridges its underlay port with its attachment. The CE's flooded traffic arrives at every other PE through the overlay, so their bridges learn the CE's MAC on the underlay port. A frame aliased to such a PE and left to its bridge would go back out the port it arrived on and be lost. The pin puts the MAC in `LOCAL_PORTS`, where decapsulation delivers it straight to the attachment. A controller-bound port with the same MAC and VNI takes precedence over a pin.

A node configuration can state both directly:

```toml
# On a host that sends to the CE:
[[mac_route]]
vni = 5000
mac = "02:00:00:00:00:c1"
remote_vtep = "10.10.0.1"
via_mac = "02:00:00:00:01:01"
out_iface = "uplink0"

[[mac_alias]]
vni = 5000
mac = "02:00:00:00:00:c1"   # needs a [[mac_route]] for the same VNI and MAC
out_iface = "uplink0"        # the [[mac_route]]'s out_iface
peers = [                   # 2 to 4 PEs; one of them is the route's remote_vtep, with its via_mac
  { remote_vtep = "10.10.0.1", via_mac = "02:00:00:00:01:01" },
  { remote_vtep = "10.10.0.2", via_mac = "02:00:00:00:01:02" },
]

# On each PE of the segment:
[[ethernet_segment]]
esi = "03:02:00:5e:00:00:01:00:00:01"
peers = ["10.10.0.2"]

[[ethernet_segment.mac]]
vni = 5000                  # exactly one interface on this segment carries the VNI
mac = "02:00:00:00:00:c1"
```

The agent writes each alias as one `MAC_ALIAS` entry, keyed like `MAC_FDB` and only after the `MAC_FDB` entry it falls back to. On encapsulation, a `MAC_FDB` hit whose key is also in `MAC_ALIAS` picks one of the set's PEs by rendezvous hashing over the inner flow (addresses, protocol and ports), weighted per PE, highest weight wins. Every packet of a flow goes to the same PE. Only the first fragment of a datagram carries the ports, so a fragment is hashed by its addresses and protocol alone: every fragment of a datagram takes the same PE. Removing a PE moves only that PE's flows; the others keep theirs. Each aliased packet counts in `overlay_aliased`. A set of fewer than two or more than four entries, or a missing alias, uses the `MAC_FDB` entry. The aliasing bit in `OVERLAY_CONFIG` is set only when the configuration has aliases, so a host without any never looks the map up.

Limits:

- SRv6 hosts take no part. Aliasing works only between IPv4 VTEPs.
- Only inner IPv4 traffic, which XDP encapsulates per flow, is shared. Other frames to the MAC are not.
- Wren withdraws a failed PE from `alias`, and the next derive drops it from the set. Until that update arrives, flows hashed to that PE are lost, as unicast to a failed advertising PE is without aliasing.
- A PE that attaches to a segment through more than one port in the same VNI, or is not a fabric host, cannot pin the MAC. Traffic is shared to it only when it is the advertising PE.
- A pin waits for its interface. While the attachment is absent, the agent logs a warning, and traffic aliased to that PE for the MAC is lost. The interface reconcile, every 2 s, picks the attachment up when it appears, at its new ifindex. The CE is not reachable through that PE during the gap anyway.

```sh
sudo ./tests/e2e/run.sh evpn_aliasing
```

The scenario connects an ingress VTEP with one client, two PEs and one CE whose two links share a MAC, as a bond's do. The PEs bridge their underlay port with their attachment. Before the phases, the CE floods through PE1, so PE2's bridge learns the CE's MAC on its underlay port:

| Phase | Must hold |
|---|---|
| 32 UDP flows, one packet each | `overlay_aliased` rises by exactly 32 on the ingress, both PEs decapsulate some, and the CE receives all 32, including PE2's share |
| One flow, 10 packets | all 10 are decapsulated by one PE, none by the other |
| 8 datagrams of 3000 bytes, each in 3 fragments | each datagram's 3 frames reach the CE on one link and none on the other |
| PE2's attachment is deleted and recreated | PE2 warns that its pin waits; afterwards PE2's share reaches the CE on the new attachment |
| PE2 reloads without its pin | PE2 still receives its share, and none of it reaches the CE |
| The ingress reloads without the alias | `overlay_aliased` stays unchanged, PE2 gets nothing, PE1 gets all 32 and the CE receives them |
