#!/usr/bin/env bash
# Connection state admits a packet to the guest it belongs to and to nobody else.
#
# Every guest here is in one group, which closes the way in and tracks
# connections. State is kept per policy and addresses, so all of them share it
# where their addresses are the same. Asked is what the state of one port is
# worth at another: a port with the same addresses in another network, one that
# got the interface index of a deleted port, one whose index is large. And what
# is left of it after the agent was replaced.
#
#   sudo ./tests/e2e/port-state.sh
#   sudo OLD_BIN=/path/to/an/older/velstra ./tests/e2e/port-state.sh
#   sudo ./tests/e2e/upgrade-from.sh v0.6.0    # builds that agent first
#
# With OLD_BIN it also replaces that agent with this one while a guest has TCP
# connections open to a service on the same host. State written before ports had
# numbers does not say who takes part, so the guest has to send first.

cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1
# shellcheck source=lib.sh
source ./lib.sh

CTL="${VELSTRA_CTL:-$(cd ../.. && pwd)/target/release/velstra-controller}"
PROBE="$PWD/port-policy-probe.py"
# Two networks with the same two guests in each.
A4=192.168.100.10 B4=192.168.100.12 A6=fd00:100::10 B6=fd00:100::12
AM=02:00:00:00:0a:01 BM=02:00:00:00:0a:02
REPLIES="reply4 reply6 peer4 peer6"
OPENS=open4,open6,peer4,peer6
# Larger than every number of bits connection state could spare for an index.
FAR=$((1 << 27)) NEAR=$((1 << 26)) INDEX=201

port() { # namespace tap index mac bridge
  ip link add "$2" netns psh index "$3" type veth peer name eth0 netns "$1"
  nse "$1" ip link set eth0 address "$4"
  nse psh ip link set "$2" up
  nse "$1" ip link set eth0 up
  _no_offload psh "$2"
  _no_offload "$1" eth0
  nse "$1" ethtool -K eth0 gro on
  nse psh ip link set "$2" master "$5"
  nse psh bridge link set dev "$2" learning off
  nse psh bridge fdb replace "$4" dev "$2" master static
}

topology() {
  local ns
  for ns in psh psa psb psc psd psu; do ns_add "$ns"; done
  for ns in br1 br2; do
    nse psh ip link add $ns type bridge mcast_snooping 0
    nse psh ip link set $ns up
  done
  veth_pair psh up0 10.20.0.1/24 psu under0 10.20.0.2/24
  port psa tapa $((INDEX + 1)) $AM br1
  port psb tapb $INDEX $BM br1
  port psc tapc $((INDEX + 2)) $AM br2
  port psd tapd $((INDEX + 3)) $BM br2
}

config() { # bound|mac [state line]
  local tap vni mac a4 a6
  cat <<-T
	default_action = "pass"
	[state]
	connections = 16384
	${2:-}
	[overlay]
	local_vtep = "10.20.0.1"
	encap = "vxlan"
	underlay_iface = "up0"
	underlay_mtu = 1500
	[[policy]]
	id = 2
	name = "group"
	default_action = "${OUTBOUND:-pass}"
	egress_default_drop = true
	stateful = true
	[[policy.port_rule]]
	proto = "tcp"
	port = 9400
	action = "pass"
	T
  while read -r tap vni mac a4 a6; do
    printf '[[interface]]\nname = "%s"\npolicy = 2\nvni = %s\nbind_mac = "%s"\n' "$tap" "$vni" "$mac"
    [ -n "${OLD:-}" ] || echo 'guest = true'
    [ "$1" = mac ] || printf 'bind_addresses = ["%s", "%s"]\n' "$a4" "$a6"
  done <<-T
	tapa 5000 $AM $A4 $A6
	tapb 5000 $BM $B4 $B6
	tapc 6000 $AM $A4 $A6
	tapd 6000 $BM $B4 $B6
	T
}

start() { # config arguments
  config "$@" >"$WORKDIR/ps.toml"
  agent_start psh -- --iface tapa --iface tapb --iface tapc --iface tapd --iface up0 \
    --config "$WORKDIR/ps.toml" || { bad "the agent starts"; return 1; }
}

# `ip netns exec` gives its command a /sys without a bpffs: put this run's there.
pinning_agent() { # binary
  cat >"$WORKDIR/agent" <<-T
	#!/bin/sh
	mount --bind "$WORKDIR/bpf" /sys/fs/bpf && exec "$1" "\$@"
	T
  chmod +x "$WORKDIR/agent"
  BIN="$WORKDIR/agent"
}

# The first guest of a network sends to the second, or the other way round.
from_first() { # namespace probes
  nse "$1" python3 -B "$PROBE" send eth0 --smac $AM --dmac $BM \
    --src4 $A4 --dst4 $B4 --src6 $A6 --dst6 $B6 --only "$2"
}
from_second() { # namespace probes
  nse "$1" python3 -B "$PROBE" send eth0 --smac $BM --dmac $AM \
    --src4 $B4 --dst4 $A4 --src6 $B6 --dst6 $A6 --only "$2"
}

# What of REPLIES gets from the first guest of a network to the second.
SEEN=""
answer() { # from-namespace to-namespace
  local pid
  rm -f "$WORKDIR/stop"
  : >"$WORKDIR/ready" # not what the listener before said
  nse "$2" python3 -B "$PROBE" listen eth0 "$WORKDIR/stop" >"$WORKDIR/seen" 2>"$WORKDIR/ready" &
  pid=$!
  for _ in $(seq 200); do grep -q ready "$WORKDIR/ready" && break; sleep 0.05; done
  from_first "$1" "${REPLIES// /,}"
  touch "$WORKDIR/stop"
  wait $pid
  SEEN="$(tr '\n' ' ' <"$WORKDIR/seen" | sed 's/ *$//')"
}

refused() { # from to message
  answer "$1" "$2"
  if [ -z "$SEEN" ]; then ok "$3"; else bad "$3: arrived: $SEEN"; fi
}

# Twice, with the guest's own packet before each if there is one: a change of
# the host's links makes the agent rewrite its maps, and it drops everything
# while it does.
arrives() { # from to message [guest-sends]
  local _
  for _ in 1 2; do
    [ -z "${4:-}" ] || from_second "$2" $OPENS
    answer "$1" "$2"
    [ "$SEEN" = "peer4 peer6 reply4 reply6" ] && { ok "$3"; return; }
    sleep 1
  done
  bad "$3: only arrived: $SEEN"
}

logged() { # message count
  local _
  for _ in $(seq 100); do
    [ "$(grep -c "$1" "$LAST_LOG")" -ge "$2" ] && return 0
    sleep 0.1
  done
  return 1
}

networks() {
  section "the same addresses in two networks"
  start bound || return
  refused psa psb "nobody has sent: nothing arrives"
  from_second psd $OPENS
  refused psa psb "a guest of the other network has sent: nothing arrives here"
  arrives psc psd "what it asked for arrives there"
  arrives psa psb "the guest here has sent: what it asked for arrives" sends
  agent_stop
}

# Only what a port let through says that its guest takes part.
dropped_packets() {
  section "packets the sender's own port drops"
  OUTBOUND=drop start bound || return
  from_second psb $OPENS
  refused psa psb "the guest was not allowed to send: nothing arrives"
  agent_stop
  start bound || return
  arrives psa psb "the guest gets what it asked for" sends
  from_second psa $OPENS
  arrives psa psb "a neighbour that sends in its name, and is dropped, changes nothing"
  agent_stop
}

large_indexes() {
  local offset
  section "interface indexes that differ in high bits only"
  for offset in $NEAR $FAR $((NEAR + FAR)); do
    nse psh ip link del tapa
    port psa tapa $((INDEX + offset)) $AM br1
    # Without bound addresses, so that the neighbour can write the guest's.
    start mac || return
    from_second psa $OPENS
    refused psa psb "index $((INDEX + offset)) is not index $INDEX"
    arrives psa psb "index $INDEX still gets what it asked for" sends
    agent_stop
  done
}

reused_index() {
  section "an interface index used again"
  start bound || return
  arrives psa psb "the guest gets what it asked for" sends
  nse psh ip link del tapb
  logged "tapb disappeared" 1 || bad "the agent noticed that the port is gone"
  port psb tapb $INDEX $BM br1
  logged "attached config interface tapb" 1 || bad "the agent noticed the new port"
  sleep 1
  refused psa psb "the next guest at that index gets nothing of it"
  arrives psa psb "until it sends itself" sends
  agent_stop
}

# The interface is replaced while no agent runs.
restart() {
  local velstra=$BIN
  section "the agent is replaced"
  mkdir -p "$WORKDIR/bpf"
  mount -t bpf bpf "$WORKDIR/bpf" ||
    { bad "a bpffs to pin state in: nothing about a restart was checked"; return; }
  pinning_agent "$velstra"
  start bound 'persist = true' || return
  arrives psa psb "the guest gets what it asked for" sends
  agent_stop
  start bound 'persist = true' || return
  arrives psa psb "a restart keeps the connection, whoever sends next"
  agent_stop
  nse psh ip link del tapb
  port psb tapb $INDEX $BM br1
  start bound 'persist = true' || return
  refused psa psb "a port replaced in between gets nothing of it"
  arrives psa psb "until it sends itself" sends
  agent_stop
  if [ -n "${OLD_BIN:-}" ]; then
    upgrade "$velstra"
    # With an address of its own, a guest would reset the connections of later probes.
    nse psa ip addr del $A4/24 dev eth0
    nse psb ip addr del $B4/24 dev eth0
  fi
  BIN=$velstra
  umount "$WORKDIR/bpf"
}

# With a controller a port is closed first, and its hook is switched over later.
follow() {
  agent_start psh -- --iface up0 --controller http://127.0.0.1:50051 --node-id n1 &&
    logged "attached.* tapb\|adopted the pinned XDP attachment on tapb" 1 && return
  bad "the agent starts and attaches the ports"
  return 1
}
controlled() {
  local velstra=$BIN controller
  section "ports that a controller configures"
  mkdir -p "$WORKDIR/bpf" "$WORKDIR/nodes"
  mount -t bpf bpf "$WORKDIR/bpf" ||
    { bad "a bpffs to pin state in: nothing about a controller was checked"; return; }
  pinning_agent "$velstra"
  config bound >"$WORKDIR/nodes/n1.toml"
  ip netns exec psh "$CTL" serve --listen 127.0.0.1:50051 --admin-listen 127.0.0.1:50052 \
    --config-dir "$WORKDIR/nodes" --state-dir "$WORKDIR/controller" >"$WORKDIR/ctl.log" 2>&1 &
  controller=$!
  _AGENTS+=("$controller")
  follow || return
  refused psa psb "nobody has sent: nothing arrives"
  arrives psa psb "the guest gets what it asked for" sends
  agent_stop
  follow || return
  arrives psa psb "a restart keeps the connection, whoever sends next"
  nse psh ip link del tapb
  logged "tapb disappeared" 1 || bad "the agent noticed that the port is gone"
  port psb tapb $INDEX $BM br1
  logged "attached config interface tapb" 1 || bad "the agent noticed the new port"
  sleep 1
  refused psa psb "the next guest at that index gets nothing of it"
  arrives psa psb "until it sends itself" sends
  agent_stop
  nse psh ip link del tapb
  port psb tapb $INDEX $BM br1
  follow || return
  refused psa psb "nor does one that came while no agent ran"
  arrives psa psb "until it sends itself" sends
  agent_stop
  # Its mount namespace has the bpffs as well, and with it the hooks.
  kill "$controller"
  wait "$controller" 2>/dev/null
  BIN=$velstra
  umount "$WORKDIR/bpf"
}

upgrade() { # the new agent
  section "an older agent is replaced"
  rm -rf "$WORKDIR/bpf/velstra"
  nse psa ip addr add $A4/24 dev eth0
  nse psb ip addr add $B4/24 dev eth0
  nse psa ip neigh replace $B4 lladdr $BM dev eth0
  nse psb ip neigh replace $A4 lladdr $AM dev eth0
  pinning_agent "$OLD_BIN"
  OLD=1 start bound 'persist = true' || return
  python3 -B port-state-tcp.py psa psb $A4 "$WORKDIR" &
  local tcp=$! verdict message
  for _ in $(seq 100); do [ -e "$WORKDIR/open" ] && break; sleep 0.1; done
  agent_stop
  pinning_agent "$1"
  start bound 'persist = true' || { kill $tcp; return; }
  grep -q "adopting the connection state" "$LAST_LOG" && ok "its state is taken over" ||
    bad "its state is taken over"
  touch "$WORKDIR/replaced"
  wait $tcp || bad "the connections were judged"
  while read -r verdict message; do
    case $verdict in ok) ok "$message" ;; bad) bad "$message" ;; *) note "$verdict $message" ;; esac
  done <"$WORKDIR/tcp"
  agent_stop
}

main() {
  require_root
  require_bin
  [ -x "$CTL" ] || { echo "error: missing $CTL — build first" >&2; exit 1; }
  have ethtool || { echo "ethtool is required to prepare the links" >&2; exit 1; }
  have python3 || { echo "python3 is required to build the probes" >&2; exit 1; }
  topology
  networks
  dropped_packets
  reused_index
  restart
  controlled
  large_indexes
  summary
}

main "$@"
