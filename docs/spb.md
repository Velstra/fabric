# Bridge with Shortest Path Bridging

The agent can be the data plane of an IEEE 802.1aq (Shortest Path Bridging, RFC 6329) bridge. Wren runs the SPB IS-IS instance and computes the forwarding database. The agent follows that database and forwards frames in eBPF. Both variants are supported:

- **SPBM** (MAC-in-MAC): customer frames are carried in 802.1ah. The B-DA is the remote bridge's B-MAC or the I-SID's group address. The B-SA is this bridge. A B-TAG (`0x88a8`) carries the B-VID and an I-TAG (`0x88e7`) carries the I-SID.
- **SPBV** (Q-in-Q): customer frames of a Base VID carry the SPVID of the bridge where they entered, in an S-tag (`0x88a8`), and get the Base VID back where they leave.

Without an `[spb]` section, none of this is loaded or attached.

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

An I-SID or a Base VID takes at most 8 attachments on one bridge. A port and VID belong to one attachment. An SPB port is not a firewall port: it may not be an `[[interface]]`, an `--iface`, or match `--auto-attach`. A change to `[spb]` takes effect when the agent restarts. A `reload` reports `restart-required`.

Wren's configuration says the rest: the bridge's system ID, which B-VIDs are SPBM or SPBV and with which ECT algorithm, and which I-SIDs this bridge transmits and receives (`[[spb.service]]` there, without an interface).

## Run it

```sh
sudo velstra run --config bridge.toml --stats-interval 5
```

A bridge that only bridges needs no `--iface`. The agent loads five TC programs (`velstra_spb` and its stages `velstra_spbm_uni`, `velstra_spbm_nni`, `velstra_spbv_uni` and `velstra_spbv_nni`). It attaches `velstra_spb` to `clsact` ingress on every port of the section. A port that appears later, or is recreated, is hooked within 5 s. The hooks are owned by the agent, not pinned, so they detach when it exits.

The agent subscribes to `monitor spb`. Nothing is programmed until wren's snapshot is complete (`% end-of-dump`). The maps are then brought to the snapshot in one pass that writes before it removes. Later changes are applied as they come. If wren goes away, the programmed state stays in force and the agent resubscribes with backoff, from 0.5 s up to 10 s. The new snapshot replaces the old state. An entry the agent cannot program names its reason in the log, for example a port outside `nni`, an interface that does not exist, or a tree with more than 16 ports. The rest of the database still applies.

Until wren has named the bridge, SPB data frames are dropped (`not_ready`). Frames that are not SPB data pass to the host untouched. These include IS-IS PDUs, untagged frames on a backbone port, S-tagged frames of an unknown SPVID, and customer VLANs without an attachment.

## What the datapath does

- **SPBM, customer port.** It learns the C-SA. A C-DA it has learned on this bridge is switched locally. A C-DA learned behind a remote bridge is encapsulated toward that bridge's B-MAC. Anything else goes to the I-SID's other local attachments and is encapsulated with the I-SID's group address (RFC 6329 §5). It is then replicated along the tree this bridge roots.
- **SPBM, backbone port.** The RFC 6329 §4.2 ingress check comes first. A unicast frame must arrive on the port toward its B-SA. A group frame must arrive on its tree's ingress port. Then the frame is forwarded by (B-VID, B-DA), or replicated along the tree. It is decapsulated where this bridge is the B-DA or a receiver of the tree. Decapsulation learns C-SA → B-SA.
- **SPBV.** A customer frame gets this bridge's SPVID for its Base VID. It is sent to a known port, along a configured group's tree, or along the SPVID's tree. A backbone frame passes the same ingress check per SPVID. It is forwarded, and leaves at a customer port with the SPVID removed, so it is back in the Base VID.

Customer MACs are learned into an LRU table of 8192 entries. The I-TAG is sent with priority 0. A backbone link needs 22 bytes more MTU than the customer frames for SPBM, and 4 bytes more for SPBV. A frame larger than 16 KiB is not decapsulated. A decapsulated frame whose L4 payload is shorter than 18 bytes can leave 18 bytes longer, zero-padded. This happens when the kernel refuses the trim because of a stale transport header from a local sender.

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
| `malformed` | SPB frames the datapath could not parse or rewrite. |
| `learned` | Customer MAC locations learned or moved. |

## Verify it

`tests/e2e/spb.sh` builds three bridges in a line, each with wren and the agent, and customer hosts on the two ends. It pings through the middle bridge in an SPBM I-SID and in an SPBV Base VID. It reads the backbone frames with tshark (`ieee8021ah.isid`, `ieee8021ad.id`) and checks the counters. It needs root and a wren with SPB:

```sh
sudo WREN_BIN=/path/to/wren ./tests/e2e/spb.sh
```

`cargo test -p velstra-common --test spb_tshark` compares the 802.1ah and SPVID encodings with tshark's dissector without root.
