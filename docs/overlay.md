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

Two paths get no error:

- **Inner IPv6.** XDP encapsulates only inner IPv4 frames. An inner IPv6 frame crosses the overlay only as a flooded frame, so no guard can send ICMPv6 Packet Too Big for it. Size the tenant MTU for IPv6 traffic.
- **Flooded frames.** A broadcast, multicast or unknown-unicast frame is replicated at TC ingress. When it is too big for the underlay, it is not replicated and reaches only the local segment, with no counter and no error.

```sh
sudo ./tests/e2e/run.sh overlay_pmtu
```

The scenario sends DF ICMP echo and DF UDP that are 18 bytes too big. It expects `overlay_pmtu_icmp` to rise and the tenant to have learned `mtu 1450` for each destination (`ip route get`). It then sends the same size without DF and expects `overlay_too_big` to rise and `overlay_pmtu_icmp` to stay unchanged.
