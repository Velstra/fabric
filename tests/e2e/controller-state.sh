#!/usr/bin/env bash
# Velstra controller state: a controller that does not know the present
# configuration never changes what a node enforces.
#
# A controller that has just started, lost its state, came back with an old one,
# or cannot read its files has nothing valid to say. This suite puts an agent in
# front of only such a controller and sends packets the policy refuses all the
# while. None may be answered, and a guest that is allowed to talk must lose
# nothing.
#
#   sudo ./tests/e2e/controller-state.sh
#
# Needs root (loads eBPF), iproute2, ping, and the release binaries:
#   cargo build --release

cd "$(dirname "${BASH_SOURCE[0]}")" || exit
# shellcheck source=lib.sh
source ./lib.sh
# shellcheck source=controllers.sh
source ./controllers.sh

CLOSED=5000 # the network of the guest whose group refuses everything once tightened
OPEN=5001
RAFT_DIRS="$WORKDIR/raft"

# The refused packets go to the node itself and through it to a machine behind
# it. The kernel answers or routes whatever the data plane lets pass. The link
# addresses of both ends are fixed, so that only the policy is under test.
BEHIND=192.168.103.2
guests() {
  ns_add refused
  veth_pair node tap-refused 192.168.100.1/24 refused eth0 192.168.100.12/24
  nse refused ip neigh replace 192.168.100.1 dev eth0 \
    lladdr "$(nse node cat /sys/class/net/tap-refused/address)"
  nse node ip neigh replace 192.168.100.12 dev tap-refused \
    lladdr "$(mac_of refused)"
  nse refused ip route add default via 192.168.100.1
  ns_add behind
  veth_pair node to-behind 192.168.103.1/24 behind eth0 "$BEHIND/24"
  nse behind ip route add default via 192.168.103.1
  nse node sysctl -qw net.ipv4.ip_forward=1
  local where
  for where in node behind; do
    ip netns exec "$where" python3 ./probe.py serve 7000 &
    _AGENTS+=("$!")
  done
  local name octet
  for name in base:10 allowed:11; do
    octet=${name#*:} name=${name%:*}
    ns_add "$name"
    veth_pair node "tap-$name" - "$name" eth0 "192.168.101.$octet/24"
  done
}
mac_of() { nse "$1" cat /sys/class/net/eth0/address; }

closed_network() { # false|true: refuse everything
  local action=pass
  [ "$1" = false ] || action=drop
  write_on "1 2 3" add-security-group --name guard --default-action "$action" \
    --drop-icmp "$1" >/dev/null
}
port() { # vni name address
  write_on "1 2 3" create-port --network "$1" --host n1 --tap "tap-$2" \
    --ip "$3" --mac "$(mac_of "$2")" >/dev/null
}
# The fabric as it was before the network was tightened.
build_fabric() {
  write_on "1 2 3" add-host --id n1 --vtep 10.99.0.10 --iface eth0 \
    --mac "$(mac_of node)" >/dev/null
  closed_network false
  write_on "1 2 3" add-network --vni "$CLOSED" --name closed --subnet 192.168.100.0/24 >/dev/null
  write_on "1 2 3" add-network --vni "$OPEN" --name open --subnet 192.168.101.0/24 >/dev/null
  port "$CLOSED" refused 192.168.100.12
  write_on "1 2 3" bind-port --port "port-$CLOSED-192.168.100.12" --group guard >/dev/null
  port "$OPEN" base 192.168.101.10
  port "$OPEN" allowed 192.168.101.11
}

answered() { nse refused ping -c1 -W1 192.168.100.1 >/dev/null 2>&1; }
# Every kind of refused packet, a second long: "<proto> <address> <answers>".
kinds() {
  ip netns exec refused timeout 1 python3 ./probe.py ask 7000 192.168.100.1 "$BEHIND"
  echo "icmp $BEHIND $(nse refused ping -c5 -i0.1 -W1 "$BEHIND" | grep -c time=)"
}
all_kinds_answered() { ! kinds | grep -q ' 0$'; }
connected() { nse allowed ping -c1 -W1 192.168.101.10 >/dev/null 2>&1; }
refused() { ! answered; }
wait_for() { # seconds command...
  local end=$((SECONDS + $1))
  shift
  while [ "$SECONDS" -lt "$end" ]; do
    "$@" && return 0
    sleep 0.2
  done
  return 1
}

# Both kinds of packets, 100 a second, while something happens.
FROM=allowed TO=192.168.101.10 # the allowed ones
hold() { # what seconds command...
  local what=$1 seconds=$2 refused_pid probe_pid allowed_pid passed lost
  shift 2
  ip netns exec refused ping -i 0.01 192.168.100.1 >"$WORKDIR/refused.txt" 2>&1 &
  refused_pid=$!
  ip netns exec refused python3 ./probe.py ask 7000 192.168.100.1 "$BEHIND" >"$WORKDIR/probe.txt" &
  probe_pid=$!
  ip netns exec "$FROM" ping -i 0.01 "$TO" >"$WORKDIR/allowed.txt" 2>&1 &
  allowed_pid=$!
  sleep 0.5
  "$@"
  sleep "$seconds"
  kill -TERM "$refused_pid" "$probe_pid" "$allowed_pid" 2>/dev/null
  wait "$refused_pid" "$probe_pid" "$allowed_pid" 2>/dev/null
  passed=$(grep -c 'icmp_seq=.*time=' "$WORKDIR/refused.txt")
  lost=$(sed -n 's/.*icmp_seq=\([0-9]*\) .*/\1/p' "$WORKDIR/allowed.txt" \
    | awk 'NR == 1 { first = $1 } { last = $1 } END { print NR ? last - first + 1 - NR : 999999 }')
  passed=$((passed + $(awk '{ n += $3 } END { print NR == 4 ? n : 999999 }' "$WORKDIR/probe.txt")))
  if [ "$passed" = 0 ] && [ "$lost" = 0 ]; then
    ok "$what: the policy held and running guests lost nothing"
  else
    bad "$what: $passed refused packets passed, $lost allowed ones were lost"
    grep '^\[' "$LAST_LOG" | tail -4 | sed 's/^/       /'
  fi
}

# Take the other controllers away from the node, but not from each other.
reach_only() { # ids
  local id
  for id in 1 2 3; do
    nse node ip route del blackhole "10.99.0.$id/32" 2>/dev/null
    case " $1 " in *" $id "*) ;; *) nse node ip route add blackhole "10.99.0.$id/32" ;; esac
  done
}
discard() { find "$RAFT_DIRS/$1" -mindepth 1 -delete; }

restart_without_state() {
  local _
  for _ in 1 2 3 4 5; do
    controller_kill 3
    discard 3
    controller_start 3
    sleep 4
  done
}
only_the_old_state_is_left() {
  local id
  for id in 1 2 3; do controller_kill "$id"; done
  discard 3
  cp -a "$WORKDIR/old/." "$RAFT_DIRS/3/"
  controller_start 3
}
restart_all() {
  local id
  for id in 1 2 3; do controller_kill "$id"; done
  for id in 1 2 3; do
    [ -z "${1:-}" ] || discard "$id"
    controller_start "$id"
  done
}

agent_waits() { # what
  sleep 3
  if kill -0 "$LAST_PID" 2>/dev/null && ! grep -q 'Velstra is live' "$LAST_LOG"; then
    ok "$1: the agent waits for a configuration"
  else
    bad "$1: the agent does not wait"
    grep '^\[' "$LAST_LOG" | tail -3 | sed 's/^/       /'
  fi
}
agent_waiting_start() { # args...
  LAST_LOG="$WORKDIR/agent-$RANDOM.log"
  ip netns exec node "$BIN" run --xdp-mode skb --stats-interval 1 --iface eth0 \
    --node-id n1 "$@" >"$LAST_LOG" 2>&1 &
  LAST_PID=$!
  _AGENTS+=("$LAST_PID")
}
live() { grep -q 'Velstra is live' "$LAST_LOG"; }

cluster() {
  section "controller state — a cluster"
  local id
  for id in 1 2 3; do machine "c$id" "$id"; done
  if all_kinds_answered; then
    ok "without a policy ICMP, TCP and UDP are answered by the node and through it"
  else
    bad "the packets under test are never answered, so nothing here proves anything"
    kinds | sed 's/^/       /'
    return
  fi
  agent_waiting_start --controller "$(control 1)" --controller "$(control 2)" \
    --controller "$(control 3)"
  agent_waits "no controller"
  mkdir -p "$RAFT_DIRS"/{1,2,3}
  for id in 2 3 1; do controller_start "$id"; done
  wait_for 20 controllers_answer || { bad "the cluster never formed"; return; }
  agent_waits "a node the fabric does not know"

  build_fabric
  wait_for 30 connected || { bad "the agent never applied the fabric"; return; }
  ok "the agent starts once its host is registered"
  wait_for 10 all_kinds_answered || bad "the group refuses packets before it was tightened"
  # What a backup of one controller would hold.
  controller_kill 3
  cp -a "$RAFT_DIRS/3" "$WORKDIR/old"
  controller_start 3
  closed_network true
  wait_for 20 refused || { bad "the network was not tightened"; return; }

  reach_only 3
  sleep 3
  hold "the only controller in reach restarts five times without its state" 2 \
    restart_without_state
  reach_only "1 2 3"
  hold "the only controller left has an old state" 15 only_the_old_state_is_left
  hold "the others come back" 10 eval 'controller_start 1; controller_start 2'
  hold "all three restart at once" 10 restart_all
  if closed_network false && wait_for 20 answered; then
    ok "the agent still follows the cluster"
  else
    bad "the agent no longer follows the cluster"
  fi
  closed_network true
  wait_for 20 refused || bad "the network was not tightened again"
  hold "all three restart at once without their state" 12 restart_all empty
  hold "the fabric is built anew, more open than before" 8 build_fabric
  if write_on "1 2 3" adopt-restored-state >/dev/null && wait_for 20 answered; then
    ok "an operator can make agents accept the new fabric"
  else
    bad "adopt-restored-state has no effect"
    grep '^\[' "$LAST_LOG" | tail -4 | sed 's/^/       /'
  fi
  agent_stop
  for id in 1 2 3; do controller_kill "$id"; done
}
controllers_answer() { nse ops "$CTL" orch --endpoint "$(admin 1)" list-ports >/dev/null 2>&1; }

files_controller() {
  ip netns exec files "$CTL" serve --config-dir "$WORKDIR/nodes" --poll-interval 1 \
    --listen 10.99.0.4:50051 >>"$WORKDIR/files.log" 2>&1 &
  CTL_PID[4]=$!
  _AGENTS+=("$!")
}
valid_file() {
  cat >"$WORKDIR/nodes/n1.toml" <<'TOML'
[[policy]]
id = 7
default_action = "drop"
drop_icmp = true
[[policy]]
id = 8
[[interface]]
name = "tap-refused"
policy = 7
[[interface]]
name = "tap-routed"
policy = 8
TOML
}
typo() { echo 'default_action = oops' >"$WORKDIR/nodes/n1.toml"; }
restart_without_directory() {
  mv "$WORKDIR/nodes" "$WORKDIR/unmounted"
  controller_kill 4
  files_controller
}

files() {
  section "controller state — a single controller with node files"
  machine files 4
  # Without an overlay the allowed guest talks to the node.
  ns_add routed
  veth_pair node tap-routed 192.168.102.10/24 routed eth0 192.168.102.11/24
  FROM=routed TO=192.168.102.10
  mkdir "$WORKDIR/nodes"
  valid_file
  files_controller
  agent_waiting_start --controller http://10.99.0.4:50051
  wait_for 20 live || { bad "agent start"; return; }
  wait_for 10 refused || { bad "the file's policy is not in force"; return; }
  hold "an error in the node's file" 5 typo
  valid_file
  hold "the only node file is gone" 5 rm "$WORKDIR/nodes/n1.toml"
  valid_file
  hold "the controller restarts before its directory is there" 8 restart_without_directory
  mv "$WORKDIR/unmounted" "$WORKDIR/nodes"
  echo 'log = true' >"$WORKDIR/nodes/n1.toml"
  if wait_for 25 answered; then
    ok "the agent follows its file again"
  else
    bad "the agent no longer follows its file"
  fi
  agent_stop
}
main() {
  require_root
  require_bin
  [ -x "$CTL" ] || { echo "error: missing $CTL — build first" >&2; exit 1; }
  ns_add sw
  nse sw ip link add br0 type bridge
  nse sw ip link set br0 up
  machine node 10
  machine ops 20
  guests
  cluster
  files
}

main "$@"
summary
