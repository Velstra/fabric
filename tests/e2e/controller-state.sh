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
# shellcheck source=enforcement.sh
source ./enforcement.sh

RAFT_DIRS="$WORKDIR/raft"

# Take the other controllers away from the node, but not from each other.
reach_only() { # ids
  local id
  for id in 1 2 3; do
    nse node ip route del blackhole "10.99.0.$id/32" 2>/dev/null
    case " $1 " in *" $id "*) ;; *) nse node ip route add blackhole "10.99.0.$id/32" ;; esac
  done
}
discard() { find "$RAFT_DIRS/$1" -mindepth 1 -delete; }

times_ready() { grep -c 'answering agents' "$WORKDIR/c3.log"; }
ready_more_than() { [ "$(times_ready)" -gt "$1" ]; }
restart_without_state() {
  local _ before
  for _ in 1 2 3 4 5; do
    before=$(times_ready)
    controller_kill 3
    discard 3
    controller_start 3
    wait_for 20 ready_more_than "$before" || bad "the controller did not catch up"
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
    --state-dir "$WORKDIR/state-$RANDOM" --node-id n1 "$@" >"$LAST_LOG" 2>&1 &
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
  agent_of_the_cluster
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
  # Without its file the agent cannot tell, so all depends on the controller.
  agent_stop
  only_the_old_state_is_left
  agent_of_the_cluster
  agent_waits "a new agent, and only a controller with an old state"
  controller_start 1
  controller_start 2
  wait_for 20 live && wait_for 5 refused || bad "the agent does not follow the cluster"
  hold "all three restart at once" 10 restart_all
  if closed_network false && wait_for 20 answered; then
    ok "the agent still follows the cluster"
  else
    bad "the agent no longer follows the cluster"
  fi
  closed_network true
  wait_for 20 refused || bad "the network was not tightened again"
  overrides
  local before after
  before=$(last_entry 1)
  hold "all three restart at once without their state" 12 restart_all empty
  hold "a new fabric knows only the host, and has the longer history" 5 grow_the_log
  after=$(last_entry 1)
  [ "$after" -gt "$before" ] || bad "it has not: $after entries after $before"
  hold_closed "an operator makes agents accept it before it is complete" 8 adopt
  # An agent without a controller asks again only every few seconds.
  if wait_for 10 disconnected; then
    ok "ports that the fabric does not know yet are closed"
  else
    bad "a guest's port is open although the fabric does not know it"
  fi
  build_networks
  if wait_for 20 answered && wait_for 10 connected; then
    ok "the agent follows the new fabric, and opens the ports it knows"
  else
    bad "the ports of the new fabric stay closed"
    grep '^\[' "$LAST_LOG" | tail -4 | sed 's/^/       /'
  fi
  agent_stop
  for id in 1 2 3; do controller_kill "$id"; done
}
agent_of_the_cluster() {
  agent_waiting_start --controller "$(control 1)" --controller "$(control 2)" \
    --controller "$(control 3)"
}
# More entries than the lost fabric had.
grow_the_log() {
  build_host
  local _
  for _ in $(seq 100); do
    write_on "1 2 3" add-security-group --name spare --default-action drop >/dev/null
  done
}
last_entry() {
  nse ops "$CTL" admin --endpoint "$(admin "$1")" list | sed -n 's/^cluster .*entry \([0-9]*\),.*/\1/p'
}

# An operator closes a guest on one node, whatever the fabric says.
overrides() {
  local id leader="" warning
  closed_network false
  wait_for 20 answered || { bad "the group stays closed"; return; }
  printf '[[interface]]\nname = "tap-refused"\npolicy = 0\n' >"$WORKDIR/short.toml"
  warning=$(on_leader admin "1 2 3" set --node n1 --file "$WORKDIR/short.toml" 2>&1)
  if [[ $warning == *tap-allowed*tap-base*tap-refused* ]]; then
    ok "an override that cuts guests off says so"
  else
    bad "an override cuts guests off without a word: $warning"
  fi
  quarantine "1 2 3"
  wait_for 10 refused && connected || { bad "the override is not in force"; return; }
  for id in 1 2 3; do
    nse ops "$CTL" admin --endpoint "$(admin "$id")" list | grep -q "leader $id," && leader=$id
  done
  wait_for 10 connected || bad "an override with the networks cuts a guest off"
  hold "the controller that took an override dies" 15 controller_kill "$leader"
  controller_start "$leader"
  hold "all three restart with an override" 12 restart_all
  on_leader admin "1 2 3" delete --node n1 >/dev/null
  if wait_for 20 answered; then
    ok "without the override the fabric's policy is back"
  else
    bad "the override stays after it was deleted"
  fi
  closed_network true
  wait_for 20 refused || bad "the network was not tightened again"
}
disconnected() { ! connected; }
adopt() { write_on "1 2 3" adopt-restored-state >/dev/null; }
controllers_answer() { nse ops "$CTL" orch --endpoint "$(admin 1)" list-ports >/dev/null 2>&1; }

files_controller() {
  ip netns exec files "$CTL" serve --config-dir "$WORKDIR/nodes" --poll-interval 1 \
    --state-dir "$WORKDIR/files-state" \
    --listen 10.99.0.4:50051 >>"$WORKDIR/files.log" 2>&1 &
  # shellcheck disable=SC2034 # read by controllers.sh
  CTL_PID[4]=$!
  _AGENTS+=("$!")
}
valid_file() { # [default action of the refused guest]
  cat >"$WORKDIR/nodes/n1.toml" <<TOML
[[policy]]
id = 7
default_action = "${1:-drop}"
drop_icmp = $([ $# = 0 ] && echo true || echo false)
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
unnamed_is_closed() { ! nse routed ping -c1 -W1 192.168.102.10 >/dev/null; }
without_interfaces() { echo 'log = true' >"$WORKDIR/nodes/n1.toml"; }
cut_off() { truncate -s 60 "$WORKDIR/nodes/n1.toml"; }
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
  # shellcheck disable=SC2034 # read by enforcement.sh
  FROM=routed TO=192.168.102.10
  mkdir "$WORKDIR/nodes"
  valid_file
  files_controller
  agent_waiting_start --controller http://10.99.0.4:50051
  if ! wait_for 20 live; then
    bad "agent start"
    grep '^\[\|^Error' "$LAST_LOG" | tail -6 | sed 's/^/       /'
    tail -6 "$WORKDIR/files.log" | sed 's/^/       /'
    return
  fi
  wait_for 10 refused || { bad "the file's policy is not in force"; return; }
  hold "an error in the node's file" 5 typo
  valid_file
  hold "the node's file is cut off" 5 cut_off
  valid_file
  hold "the only node file is gone" 5 rm "$WORKDIR/nodes/n1.toml"
  valid_file
  hold "the controller restarts before its directory is there" 8 restart_without_directory
  mv "$WORKDIR/unmounted" "$WORKDIR/nodes"
  hold_closed "the file names no interface" 8 without_interfaces
  if wait_for 10 unnamed_is_closed; then
    ok "a port that the file no longer names is closed"
  else
    bad "a port that the file no longer names is open"
  fi
  valid_file pass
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
