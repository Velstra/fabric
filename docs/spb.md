# Bridge with Shortest Path Bridging

The agent can be the data plane of an IEEE 802.1aq (Shortest Path Bridging, RFC 6329) bridge. Wren runs the SPB IS-IS instance and computes the forwarding database. The agent follows that database and forwards frames in eBPF. Both variants are supported:

- **SPBM** (MAC-in-MAC): customer frames are carried in 802.1ah. The B-DA is the remote bridge's B-MAC or the I-SID's group address. The B-SA is this bridge. A B-TAG (`0x88a8`) carries the B-VID and an I-TAG (`0x88e7`) carries the I-SID.
- **SPBV** (Q-in-Q): customer frames of a Base VID carry the SPVID of the bridge where they entered, in an S-tag (`0x88a8`), and get the Base VID back where they leave.

Without an `[spb]` section, none of this is loaded or attached. The SPB maps are still part of the object; the agent creates each of them with one entry, so they take next to no memory.

## Configure the agent

```toml
[spb]
nni = ["eth1", "eth2"]               # backbone ports
wren_socket = "/run/wren/wren.sock"  # where `monitor spb` is read

[[spb.service]]                      # SPBM: a customer port in an I-SID
isid = 10000
bvid = 4051
interface = "eth3"

[[spb.service]]                      # ... or one VLAN of a port
isid = 20000
bvid = 4051
interface = "eth4"
vid = 30

[[spb.spbv]]                         # SPBV: a customer port in a Base VID
base_vid = 100
interface = "eth5"
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | `false` switches the section off without deleting it. |
| `nni` | required | Backbone ports. They are the ports of wren's `[[spb.interface]]`. |
| `wren_socket` | `--wren-socket` | Wren's control socket. With neither set, the agent refuses to start. |
| `service.isid` | required | I-SID, `1`–`0xffffff`, not `0xff`. |
| `service.bvid` | required | The B-VID the I-SID rides on, `1`–`4094`. One I-SID has one B-VID. |
| `service.interface` | required | Customer port. |
| `service.vid` | `0` | `0` takes every frame of the port that no VLAN attachment claims, tags included. A VLAN takes the frames tagged with it, and the tag is removed on the way in and restored on the way out. |
| `spbv.base_vid` | required | Base VID, `1`–`4094`. It may not also be an SPBM B-VID. |
| `spbv.interface` | required | Customer port. |
| `spbv.vid` | `0` | `0` means untagged frames. A VLAN works as for `service.vid`. |
| `unicast_entries` | `16384` | Size of each unicast table: SPBM B-MACs per B-VID, and SPBV customer MACs per Base VID. `1`–`1048576`. |
| `multicast_entries` | `16384` | Size of each multicast table: SPBM trees (one per source bridge and I-SID) and SPBV group trees. `1`–`1048576`. |
| `learned_macs` | `8192` | Customer MACs learned at this bridge (an LRU table, allocated in full). `1`–`262144`. |

An I-SID or a Base VID takes at most 8 attachments on one bridge, a bridge at most 4096 attachments and 512 ports. A port and VID belong to one attachment. An SPB port is not a firewall port: it may not be an `[[interface]]`, an `--iface`, or match `--auto-attach`. A change to `[spb]`, the table sizes included, takes effect when the agent restarts. A `reload` reports `restart-required`.

`[spb]` is read from the agent's configuration file (`--config`). A configuration a controller pushes never carries it, so an agent that takes its configuration from a controller runs no SPB.

Size the tables for the region. An SPBM bridge holds a unicast entry for every bridge of each B-VID and a multicast tree for every bridge and I-SID it is on the path of: 100 bridges with 200 I-SIDs each can need 20000 trees. What does not fit is not programmed, keeping the entries already in place, and the log names the table and the key to raise (`SPBM_MCAST is full (16384 entries): 3616 more not programmed; raise spb.multicast_entries`). The agent logs at start roughly how much kernel memory the configured sizes take, both when created and when full. With the defaults that is about 3 MiB and 11 MiB. At the ceilings it is about 90 MiB and 500 MiB.

The learned-MAC table is one LRU shared by every I-SID and Base VID of the bridge, with no quota per service. A service whose customers send from many source MACs can therefore push the other services' entries out. Their frames are then flooded along the service's tree until the MAC is learned again, so nothing is lost but bandwidth. Size `learned_macs` for all the services together. A quota per I-SID is not implemented.

Wren's configuration says the rest: the bridge's system ID, which B-VIDs are SPBM or SPBV and with which ECT algorithm, and which I-SIDs this bridge transmits and receives (`[[spb.service]]` there, without an interface).

## Run it

```sh
sudo velstra run --config bridge.toml --stats-interval 5
```

A bridge that only bridges needs no `--iface`. The agent loads five TC programs (`velstra_spb` and its stages `velstra_spbm_uni`, `velstra_spbm_nni`, `velstra_spbv_uni` and `velstra_spbv_nni`) and fills the entry program's jump table; if it cannot, the agent does not start. It writes the bridge's ports and attachments, then attaches `velstra_spb` to `clsact` ingress on every port of the section. A port that appears later, or is recreated, is hooked within 5 s. Its entries are written under the new ifindex before the classifier is attached, so no frame of it passes unclassified. The hooks are owned by the agent, not pinned, so they detach when it exits. The agent warns at start when a backbone port's MTU is less than a customer port's plus 22 (SPBM) or plus 4 (SPBV).

The agent subscribes to `monitor spb`. Nothing from wren is programmed until its snapshot is complete (`% end-of-dump`). The maps are then brought to the snapshot in one pass: every new or changed entry is written first, then what the snapshot no longer has is removed. Later changes are collected for 20 ms and applied the same way. Each entry is on record once the kernel took it, so a write the kernel refuses (a full table) leaves nothing behind that a later withdrawal would miss; the refused entries are retried with the next change and every 5 s. If wren goes away, the programmed state stays in force and the agent resubscribes with backoff, from 0.5 s up to 10 s. The new snapshot replaces the old state. An unreadable line inside a snapshot ends the subscription, since the snapshot would otherwise replace the programmed state without that entry. After the snapshot, an unreadable line is skipped and logged. An unreadable withdrawal, 16 unreadable lines, or a line over 16 KiB end the subscription. In every case the next subscription starts from a fresh snapshot. An entry the agent cannot program names its reason in the log, for example a port outside `nni`, an interface that does not exist, a tree with more than 16 ports, or a full table. The rest of the database still applies.

From the moment the classifier is attached until wren has named the bridge, SPB data frames are dropped (`not_ready`): customer frames on an attachment, and every S-tagged (`0x88a8`) frame on a backbone port. They never reach the host stack, whether wren is still starting or not running at all. Frames that are not SPB data pass to the host untouched. These include IS-IS PDUs, untagged frames on a backbone port, customer VLANs without an attachment and, once the bridge is named, S-tagged frames on a backbone port that are neither of an SPVID nor 802.1ah. A backbone port is meant for SPB: S-tagged traffic of other services does not belong on it.

## What the datapath does

- **SPBM, customer port.** It learns the C-SA. A C-DA it has learned on this bridge is switched locally. A C-DA learned behind a remote bridge is encapsulated toward that bridge's B-MAC. Anything else goes to the I-SID's other local attachments and is encapsulated with the I-SID's group address (RFC 6329 §5). It is then replicated along the tree this bridge roots.
- **SPBM, backbone port.** The RFC 6329 §4.2 ingress check comes first. A unicast frame must arrive on the port toward its B-SA. A group frame must come from its tree's source bridge, on the tree's ingress port. That check reads only the tree's own entry, so it holds whatever order Wren sent the entries in, and when a unicast entry is not programmed. A group frame whose I-TAG names another I-SID than its B-DA is dropped. Then the frame is forwarded by (B-VID, B-DA), or replicated along the tree. It is decapsulated where this bridge is the B-DA or a receiver of the tree, if this bridge has attachments of the I-SID; only then is C-SA → B-SA learned.
- **SPBV.** A customer frame gets this bridge's SPVID for its Base VID. It is sent to a known port, along a configured group's tree, or along the SPVID's tree. A backbone frame passes the same ingress check per SPVID. It is forwarded, and leaves at a customer port with the SPVID removed, so it is back in the Base VID. An S-tagged frame of an SPVID is SPBV whatever it carries, a customer's own 802.1ah frames included.

Customer MACs are learned into an LRU table (`learned_macs`). The I-TAG is sent with priority 0.

A backbone link needs 22 bytes more MTU than the customer frames for SPBM (18 for untagged customer frames), and 4 bytes more for SPBV. A frame this bridge encapsulates or tags that does not fit the backbone port is dropped and counted (`too_big`); a GSO frame is left to the kernel to segment. Decapsulation removes the 802.1ah header by moving the head of the frame, never the payload, so frames keep their checksum and segmentation offload state: TCP from a host with checksum offload, and GSO frames of any size, are delivered intact, and the kernel completes their checksums or segments them where it would have without SPB.

Two limits apply here:

- **Receive checksums from the NIC.** A NIC that hands the kernel a full checksum of each received frame (`CHECKSUM_COMPLETE`, for example mlx5 or ixgbe) needs that sum corrected for the bytes decapsulation removes. The agent writes the new head so that the kernel does this correction. That is reasoned from the kernel's helpers and checked with veth, but it has not been tested on such a NIC. If the sum came out wrong, the receiving stack would see a checksum it cannot trust and check the frame in software. The frame would still be delivered, at the cost of that software check.
- **Transit frames are not MTU-checked.** A frame that this bridge only forwards or replicates is not checked against the outgoing port's MTU; only frames that it encapsulates or tags are. Every backbone link on the path therefore needs the larger MTU, not just the links at the edge. The agent's start-up warning covers this bridge's own ports only.

SPB needs Linux 5.12 or newer, which added the MTU check (`bpf_check_mtu`). It is verified on 6.12 and 6.18.

## Counters

The agent prints an `SPB statistics` table with the others:

| Counter | Counts |
|---|---|
| `uni_frames` | Frames from customer ports. |
| `encapsulated` | Unicast frames sent into the backbone (802.1ah, or tagged with this bridge's SPVID). |
| `encap_flooded` | Copies sent along this bridge's own trees. |
| `local_switched` | Customer frames switched between this bridge's attachments. |
| `transit_unicast` / `transit_flooded` | Backbone frames forwarded or replicated. |
| `decapsulated` / `delivered` | Backbone frames that leave here, and the copies delivered. |
| `ingress_check_drop` | Frames that arrived on the wrong port for their source (§4.2). |
| `no_path` | SPB frames with nowhere to go. |
| `not_ready` | SPB frames before the bridge's identity was known. |
| `malformed` | SPB frames the datapath could not parse or rewrite, or whose I-TAG contradicts their group address. |
| `learned` | Customer MAC locations learned or moved. |
| `too_big` | Frames this bridge encapsulated or tagged that exceed a backbone port's MTU. |

## Verify it

`tests/e2e/spb.sh` builds three bridges in a line, each with wren and the agent, and customer hosts on the two ends. It starts the agents before wren and checks that customer frames are dropped as not ready. It pings through the middle bridge in an SPBM I-SID and in an SPBV Base VID. It reads the backbone frames with tshark (`ieee8021ah.isid`, `ieee8021ad.id`) and checks the counters. It sends 8 MiB of TCP through the I-SID with the hosts' checksum and segmentation offloads on, and again with them off on the decapsulating bridge's customer port and on the encapsulating bridge's backbone port, and compares the SHA-256 on both ends. It restarts the middle bridge's agent and one bridge's wren and checks that forwarding comes back. Last, it restarts the middle bridge with room for one unicast entry and checks that a broadcast from the bridge whose entry is missing still crosses it along that bridge's tree. It needs root, python3, ethtool and a wren with SPB:

```sh
sudo WREN_BIN=/path/to/wren ./tests/e2e/spb.sh
```

`cargo test -p velstra-common --test spb_tshark` compares the 802.1ah and SPVID encodings with tshark's dissector without root.
