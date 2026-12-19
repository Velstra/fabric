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
#
# Needs root, iproute2, ping, tcpdump; tshark for (3) and (5).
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

start_wren() { # ns config socket
  local log="$WORKDIR/wren-$1.log"
  ip netns exec "$1" "$WREN" --config "$2" --socket "$3" >"$log" 2>&1 &
  _AGENTS+=("$!")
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
  tshark -n -r "$pcap" -Y "$filter" -T fields -E separator=, -E occurrence=f "${args[@]}" 2>/dev/null \
    | sort -u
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
for n in a b c; do start_wren "sp$n" "$WORKDIR/wren-$n.toml" "$WORKDIR/wren-$n.sock"; done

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
declare -A LOG
for n in a b c; do
  agent_start "sp$n" -- --config "$WORKDIR/agent-$n.toml" || {
    bad "agent $n start"
    summary
    exit 1
  }
  LOG[$n]=$LAST_LOG
done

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

section "SPB — counters"
for n in a b c; do
  echo "       --- bridge $n ---" >&2
  grep -A13 'SPB statistics' "${LOG[$n]}" | tail -14 | sed 's/^/       /' >&2
done

summary
