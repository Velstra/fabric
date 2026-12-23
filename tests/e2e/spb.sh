#!/usr/bin/env bash
# Shortest Path Bridging (IEEE 802.1aq) end to end: three bridges in a line,
# each running wren's SPB instance and this agent's SPB datapath.
#
#   h1 ── a ──────── b ──────── c ── h3     SPBM: I-SID 10000 on B-VID 4051
#   v1 ──┘  ab    ba   bc    cb  └── v3     SPBV: Base VID 100, SPVIDs 101-103
#
# a and c are backbone edge bridges with one SPBM customer port (a1, c3) and one
# SPBV edge (av, cv) each; b is a core bridge with no customers. What it proves:
#
#  1. wren's adjacencies come up and each agent programs the snapshot of
#     `monitor spb` (the agent logs "snapshot complete").
#  2. h1 and h3, in I-SID 10000, ping each other through b.
#  3. The frames on b's backbone port are 802.1ah: tshark reads I-SID 10000
#     and B-VID 4051 (skipped, not passed, without tshark).
#  4. The datapath counts it where it happens: a and c encapsulate and
#     decapsulate, b forwards in transit, nobody fails the ingress check.
#  5. v1 and v3 in SPBV Base VID 100 ping each other; on b's backbone port
#     their frames carry the SPVID of the bridge they entered at (101 or 103),
#     never the Base VID.
#  6. Before wren has spoken, a customer frame is dropped as not ready by the
#     agent (which starts first), not handed to the host.
#  7. TCP through the I-SID arrives intact (8 MiB, sha256 on both ends) with
#     the hosts' checksum and segmentation offloads on: the frames cross the
#     backbone as GSO frames whose checksum is still to be filled in. Then
#     again with the offloads off on c's customer port, where the kernel fills
#     in the checksum and segments after decapsulation, and on a's backbone
#     port, where it does so for the encapsulated frame.
#  8. The core bridge's agent restarts and wren on c restarts; the bridges
#     take the new snapshots and forward again.
#
# Needs root, iproute2, ping, tcpdump, ethtool, python3; tshark for (3) and
# (5).
#
#   sudo WREN_BIN=/path/to/wren ./tests/e2e/spb.sh
#
# WREN_BIN is a wren with SPB (`monitor spb`); VELSTRA_BIN the agent as in
# lib.sh.

cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=lib.sh
source ./lib.sh

WREN="${WREN_BIN:-wren}"
require_root
require_bin
if ! command -v "$WREN" >/dev/null 2>&1; then
  echo "error: no wren at '$WREN'; set WREN_BIN to a wren with SPB" >&2
  exit 1
fi

# Bridge a, b, c: system-id 0200.5e00.000N, SPVID 10N.
wren_config() { # n ports...
  local n=$1 port
  shift
  printf '[spb]\nenabled = true\nsystem-id = "0200.5e00.000%s"\nhello-interval = 1\n' "$n"
  for port in "$@"; do printf '\n[[spb.interface]]\nname = "%s"\n' "$port"; done
  printf '\n[[spb.bvid]]\nvid = 4051\nmode = "spbm"\nect = 1\n'
  printf '\n[[spb.bvid]]\nvid = 100\nmode = "spbv"\nect = 1\nspvid = 10%s\n' "$n"
}

declare -A WREN_PID
start_wren() { # ns config socket
  local log="$WORKDIR/wren-$1.log"
  ip netns exec "$1" "$WREN" --config "$2" --socket "$3" >>"$log" 2>&1 &
  _AGENTS+=("$!")
  WREN_PID[$1]=$!
}

ping_until() { # ns address seconds
  local i
  for i in $(seq 1 "$3"); do
    nse "$1" ping -c1 -W1 "$2" >/dev/null 2>&1 && return 0
  done
  return 1
}

# A TCP transfer of 8 MiB from h1 to h3 whose sha256 is compared end to end.
cat >"$WORKDIR/xfer.py" <<'EOF'
import hashlib, socket, sys

DATA = hashlib.shake_256(b"spb").digest(8 << 20)
mode = sys.argv[1]
if mode == "digest":
    print(len(DATA), hashlib.sha256(DATA).hexdigest())
elif mode == "recv":
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((sys.argv[2], int(sys.argv[3])))
    s.listen(1)
    s.settimeout(30)
    c, _ = s.accept()
    c.settimeout(30)
    h, n = hashlib.sha256(), 0
    while True:
        b = c.recv(1 << 16)
        if not b:
            break
        h.update(b)
        n += len(b)
    print(n, h.hexdigest())
else:
    s = socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=30)
    s.sendall(DATA)
    s.close()
EOF
transfer() { # msg
  local want got rx
  want=$(python3 "$WORKDIR/xfer.py" digest)
  nse sh3 timeout 45 python3 "$WORKDIR/xfer.py" recv 192.0.2.3 5001 >"$WORKDIR/xfer.out" 2>&1 &
  rx=$!
  sleep 0.5
  nse sh1 timeout 45 python3 "$WORKDIR/xfer.py" send 192.0.2.3 5001 >/dev/null 2>&1
  wait "$rx"
  got=$(cat "$WORKDIR/xfer.out")
  if [ "$got" = "$want" ]; then
    ok "$1 [8 MiB, sha256 equal]"
  else
    bad "$1 [received: $got; sent: $want]"
  fi
}

offload() { # ns dev on|off
  nse "$1" ethtool -K "$2" sg "$3" tx "$3" tso "$3" gso "$3" >/dev/null 2>&1
}

wait_log() { # log pattern seconds
  local i
  for i in $(seq 1 $(($3 * 10))); do
    grep -q "$2" "$1" 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

# Fields tshark reads from a capture, one line per frame.
fields() { # pcap filter fields...
  local pcap=$1 filter=$2
  shift 2
  local args=()
  for f in "$@"; do args+=(-e "$f"); done
  # First occurrence: the customer frame inside an 802.1ah one may be read as
  # Ethernet too, which would add its MACs to eth.*. (After an 802.1ad tag
  # Wireshark dissects the I-TAG inside ieee8021ad: filter on
  # ieee8021ah.isid, never on the bare protocol name.)
  # Through a pipe: some systems let tshark read only files in certain places.
  # shellcheck disable=SC2002
  cat "$pcap" | tshark -n -r - -Y "$filter" -T fields -E separator=, -E occurrence=f "${args[@]}" \
    2>"$WORKDIR/tshark.txt" | sort -u
  grep '^tshark: ' "$WORKDIR/tshark.txt" >&2
}

section "SPB — topology"
for ns in spa spb spc sh1 sh3 sv1 sv3; do ns_add "$ns"; done
veth_pair spa ab - spb ba -
veth_pair spb bc - spc cb -
veth_pair sh1 eth0 192.0.2.1/24 spa a1 -
veth_pair sh3 eth0 192.0.2.3/24 spc c3 -
veth_pair sv1 eth0 198.51.100.1/24 spa av -
veth_pair sv3 eth0 198.51.100.3/24 spc cv -
# Room for the 22-byte backbone header on the backbone links.
for link in "spa ab" "spb ba" "spb bc" "spc cb"; do
  read -r ns dev <<<"$link"
  nse "$ns" ip link set "$dev" mtu 1600
done

wren_config 1 ab >"$WORKDIR/wren-a.toml"
wren_config 2 ba bc >"$WORKDIR/wren-b.toml"
wren_config 3 cb >"$WORKDIR/wren-c.toml"
printf '\n[[spb.service]]\nisid = 10000\nbvid = 4051\n' >>"$WORKDIR/wren-a.toml"
printf '\n[[spb.service]]\nisid = 10000\nbvid = 4051\n' >>"$WORKDIR/wren-c.toml"
# The agents: a and c with customers, b with backbone ports only. No --iface:
# an SPB bridge needs no firewall interface.
cat >"$WORKDIR/agent-a.toml" <<EOF
[spb]
nni = ["ab"]
wren_socket = "$WORKDIR/wren-a.sock"
[[spb.service]]
isid = 10000
bvid = 4051
interface = "a1"
[[spb.spbv]]
base_vid = 100
interface = "av"
EOF
cat >"$WORKDIR/agent-b.toml" <<EOF
[spb]
nni = ["ba", "bc"]
wren_socket = "$WORKDIR/wren-b.sock"
EOF
cat >"$WORKDIR/agent-c.toml" <<EOF
[spb]
nni = ["cb"]
wren_socket = "$WORKDIR/wren-c.sock"
[[spb.service]]
isid = 10000
bvid = 4051
interface = "c3"
[[spb.spbv]]
base_vid = 100
interface = "cv"
EOF
declare -A LOG PID
for n in a b c; do
  agent_start "sp$n" -- --config "$WORKDIR/agent-$n.toml" || {
    bad "agent $n start"
    summary
    exit 1
  }
  LOG[$n]=$LAST_LOG
  PID[$n]=$LAST_PID
done

section "SPB — before wren has spoken"
# The agents are up and wren is not: the ports are SPB ports already, and
# the customer frames die in the datapath instead of reaching a's host.
for n in a b c; do
  wait_log "${LOG[$n]}" "spb: classifier on" 10 || bad "agent $n never attached its classifier"
done
a_before=$(snapshot "${LOG[a]}")
assert_fail "h1 reaches nobody before wren runs" -- nse sh1 ping -c2 -i0.2 -W1 192.0.2.3
settle 2
assert_rose "${LOG[a]}" "$a_before" not_ready 1 "a drops h1's frames as not ready"
for n in a b c; do start_wren "sp$n" "$WORKDIR/wren-$n.toml" "$WORKDIR/wren-$n.sock"; done

section "SPB — control plane"
for n in a b c; do
  if wait_log "${LOG[$n]}" "spb: snapshot complete" 30; then
    ok "agent $n programmed wren's snapshot"
  else
    bad "agent $n never saw end-of-dump"
    sed 's/^/    /' "${LOG[$n]}" | tail -20 >&2
  fi
done
# The FDB is complete once a and c each know the other's B-MAC.
for n in a c; do
  if wait_log "${LOG[$n]}" "spb: programmed [1-9][0-9]* forwarding entries" 60; then
    ok "agent $n has forwarding entries"
  else
    bad "agent $n programmed no forwarding entries"
    sed 's/^/    /' "$WORKDIR/wren-$n.log" | tail -20 >&2
  fi
done
# SPF runs on a timer; give the last change a moment to reach every agent.
settle 3

section "SPB — SPBM: customers in one I-SID through a core bridge"
cap="$WORKDIR/ba-spbm.pcap"
nse spb tcpdump -i ba -U -w "$cap" >/dev/null 2>&1 &
TCPDUMP=$!
_AGENTS+=("$TCPDUMP")
sleep 1
a_before=$(snapshot "${LOG[a]}")
b_before=$(snapshot "${LOG[b]}")
c_before=$(snapshot "${LOG[c]}")
assert_cmd "h1 pings h3 across the backbone" -- nse sh1 ping -c3 -i0.2 -W2 192.0.2.3
assert_cmd "h3 pings h1 back" -- nse sh3 ping -c3 -i0.2 -W2 192.0.2.1
settle 2
kill -TERM "$TCPDUMP" 2>/dev/null
wait "$TCPDUMP" 2>/dev/null
assert_rose "${LOG[a]}" "$a_before" encapsulated 1 "a encapsulates toward c"
assert_rose "${LOG[a]}" "$a_before" decapsulated 1 "a decapsulates c's replies"
assert_rose "${LOG[c]}" "$c_before" decapsulated 1 "c decapsulates"
assert_rose "${LOG[b]}" "$b_before" transit_unicast 1 "b forwards by (B-VID, B-DA)"
for n in a b c; do assert_zero "${LOG[$n]}" ingress_check_drop "bridge $n: no ingress-check drop"; done
assert_rose "${LOG[a]}" "$a_before" malformed 0 "a: no frame of the traffic is malformed" exact
assert_rose "${LOG[b]}" "$b_before" malformed 0 "b: no frame of the traffic is malformed" exact
assert_rose "${LOG[c]}" "$c_before" malformed 0 "c: no frame of the traffic is malformed" exact
if have tshark; then
  got=$(fields "$cap" "ieee8021ah.isid" ieee8021ad.id ieee8021ah.isid)
  if [ "$got" = "4051,10000" ]; then
    ok "backbone frames are 802.1ah, B-VID 4051, I-SID 10000"
  else
    bad "backbone frames read as [$got], expected [4051,10000]"
  fi
  macs=$(fields "$cap" "ieee8021ah.isid" eth.src | tr '\n' ' ')
  if [ "$macs" = "02:00:5e:00:00:01 02:00:5e:00:00:03 " ]; then
    ok "B-SAs are the bridges' system ids"
  else
    bad "B-SAs [$macs]"
  fi
else
  skip "802.1ah dissection (no tshark)"
fi

section "SPB — SPBV: Base VID 100 over per-bridge SPVIDs"
cap="$WORKDIR/ba-spbv.pcap"
nse spb tcpdump -i ba -U -w "$cap" >/dev/null 2>&1 &
TCPDUMP=$!
_AGENTS+=("$TCPDUMP")
sleep 1
assert_cmd "v1 pings v3 across the backbone" -- nse sv1 ping -c3 -i0.2 -W2 198.51.100.3
assert_cmd "v3 pings v1 back" -- nse sv3 ping -c3 -i0.2 -W2 198.51.100.1
settle 2
kill -TERM "$TCPDUMP" 2>/dev/null
wait "$TCPDUMP" 2>/dev/null
for n in a b c; do assert_zero "${LOG[$n]}" ingress_check_drop "bridge $n: no ingress-check drop"; done
if have tshark; then
  got=$(fields "$cap" "icmp" ieee8021ad.id | tr '\n' ' ')
  if [ "$got" = "101 103 " ]; then
    ok "SPBV frames carry the SPVID of their ingress bridge (101, 103)"
  else
    bad "SPBV frames carry [$got], expected [101 103]"
  fi
else
  skip "SPVID dissection (no tshark)"
fi

section "SPB — TCP with checksum and segmentation offloads"
if have python3 && have ethtool; then
  for link in "sh1 eth0" "spa a1" "spa ab" "spb ba" "spb bc" "spc cb" "spc c3" "sh3 eth0"; do
    read -r ns dev <<<"$link"
    offload "$ns" "$dev" on
  done
  a_before=$(snapshot "${LOG[a]}")
  c_before=$(snapshot "${LOG[c]}")
  transfer "TCP h1 -> h3 with every offload on"
  settle 2
  note "a encapsulated $(($(counter "${LOG[a]}" encapsulated) - $(counter "$a_before" encapsulated))) frames for 8 MiB (GSO frames count once)"
  for n in a c; do
    snap=a_before
    [ "$n" = c ] && snap=c_before
    assert_rose "${LOG[$n]}" "${!snap}" malformed 0 "$n: none of it malformed" exact
    assert_rose "${LOG[$n]}" "${!snap}" too_big 0 "$n: none of it too big" exact
  done
  offload spc c3 off
  transfer "TCP h1 -> h3, checksum and segmentation done after decapsulation"
  offload spc c3 on
  offload spa ab off
  transfer "TCP h1 -> h3, checksum and segmentation done after encapsulation"
  offload spa ab on
else
  skip "TCP transfers (no python3 or ethtool)"
fi

section "SPB — restarts"
# The core bridge's agent: its hooks go with it, and the new one programs a
# fresh snapshot.
LAST_PID=${PID[b]}
agent_stop
agent_start spb -- --config "$WORKDIR/agent-b.toml" || bad "agent b restart"
LOG[b]=$LAST_LOG
PID[b]=$LAST_PID
if wait_log "${LOG[b]}" "spb: snapshot complete" 30; then
  ok "restarted agent b programmed wren's snapshot"
else
  bad "restarted agent b never saw end-of-dump"
fi
if ping_until sh1 192.0.2.3 20; then
  ok "h1 reaches h3 after b's agent restarted"
else
  bad "h1 cannot reach h3 after b's agent restarted"
fi
# Wren on c: the agent keeps what it programmed, resubscribes, and takes the
# snapshot of the new wren.
kill -TERM "${WREN_PID[spc]}" 2>/dev/null
wait "${WREN_PID[spc]}" 2>/dev/null
start_wren spc "$WORKDIR/wren-c.toml" "$WORKDIR/wren-c.sock"
for _ in $(seq 1 300); do
  [ "$(grep -c 'spb: snapshot complete' "${LOG[c]}")" -ge 2 ] && break
  sleep 0.1
done
if [ "$(grep -c 'spb: snapshot complete' "${LOG[c]}")" -ge 2 ]; then
  ok "agent c took the restarted wren's snapshot"
else
  bad "agent c never resubscribed to the restarted wren"
  sed 's/^/    /' "${LOG[c]}" | grep spb: | tail -10 >&2
fi
if ping_until sh1 192.0.2.3 30; then
  ok "h1 reaches h3 after wren on c restarted"
else
  bad "h1 cannot reach h3 after wren on c restarted"
fi

section "SPB — a tree without the unicast entry of its source"
# A group frame is checked against its tree's own source and ingress port,
# not against the unicast table. Restart b with room for one unicast entry:
# it keeps a's B-MAC and goes without c's, and c's broadcasts must still
# cross it along c's tree.
sed 's/^\[spb\]$/[spb]\nunicast_entries = 1/' "$WORKDIR/agent-b.toml" >"$WORKDIR/agent-b-small.toml"
LAST_PID=${PID[b]}
agent_stop
agent_start spb -- --config "$WORKDIR/agent-b-small.toml" || bad "agent b restart with one unicast entry"
LOG[b]=$LAST_LOG
PID[b]=$LAST_PID
if wait_log "${LOG[b]}" "SPBM_UCAST is full" 30; then
  ok "b went without a unicast entry"
else
  bad "b never ran short of unicast entries"
fi
settle 2
b_before=$(snapshot "${LOG[b]}")
nse sh1 ip neigh flush dev eth0
nse sh3 ip neigh flush dev eth0
# h3 asks for h1 by broadcast; the reply is unicast toward c and has no path.
nse sh3 ping -c2 -i0.5 -W1 192.0.2.1 >/dev/null 2>&1
settle 2
assert_rose "${LOG[b]}" "$b_before" transit_flooded 1 "b floods c's broadcast along c's tree"
assert_rose "${LOG[b]}" "$b_before" ingress_check_drop 0 "b drops none of it at the ingress check" exact
if nse sh1 ip neigh show 192.0.2.3 | grep -q lladdr; then
  ok "h1 heard h3's broadcast"
else
  bad "h3's broadcast never reached h1"
fi

section "SPB — counters"
for n in a b c; do
  echo "       --- bridge $n ---" >&2
  grep -A14 'SPB statistics' "${LOG[$n]}" | tail -15 | sed 's/^/       /' >&2
done

summary
