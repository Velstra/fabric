#!/usr/bin/env bash
# Velstra agent restarts: guests that were filtered stay filtered.
#
# An agent that crashes, is stopped, is updated or cannot start must not open
# the node. Its hooks stay in the kernel with the last policy, and the next agent
# replaces them one by one. This suite sends packets the policy refuses while
# that happens. None may be answered, and a guest that is allowed to talk must
# lose nothing.
#
#   sudo ./tests/e2e/agent-restart.sh
#
# Needs root (loads eBPF), iproute2, ping, python3, a kernel with TCX (6.6), and
# the release binaries:
#   cargo build --release

cd "$(dirname "${BASH_SOURCE[0]}")" || exit
# shellcheck source=lib.sh
source ./lib.sh
# shellcheck source=controllers.sh
source ./controllers.sh
# shellcheck source=enforcement.sh
source ./enforcement.sh
# shellcheck source=agents.sh
source ./agents.sh
# shellcheck disable=SC2034 # read by enforcement.sh
WRITERS=1

fails_to_start() {
  agent_end KILL
  # The other agent already has a program on this interface.
  agent_begin --iface eth0 --iface taken
  wait "$LAST_PID" && bad "the agent started on an interface that is taken"
}
without_controller() {
  agent_end TERM
  controller_kill 1
  agent_begin --iface eth0
}

overlay() {
  section "agent restart — an overlay"
  if ! all_kinds_answered; then
    bad "the packets under test are never answered, so nothing here proves anything"
    return
  fi
  local ready="$WORKDIR/ready.txt"
  python3 ./probe.py notified "$WORKDIR/notify" ip netns exec node ip link show tap-refused \
    >"$ready" &
  _AGENTS+=("$!")
  wait_for 5 test -S "$WORKDIR/notify"
  # The fabric is complete, but the node cannot reach the controller yet.
  nse node ip route add blackhole 10.99.0.1/32
  single_controller --node-id 1 --bootstrap --peer 1=10.99.0.1:50053 --raft-listen 10.99.0.1:50053
  sleep 1
  build_fabric 2>/dev/null
  closed_network true
  NOTIFY="$WORKDIR/notify"
  agent_begin --iface eth0
  sleep 3
  if grep -q READY "$ready"; then
    bad "the agent says it is ready without a configuration"
  else
    ok "without a configuration the agent is not ready"
  fi
  nse node ip route del blackhole 10.99.0.1/32
  wait_for 30 live || { start_failed; return; }
  if wait_for 10 grep -q READY "$ready" && grep -q xdp "$ready"; then
    ok "it is ready once its hooks are in place"
  else
    bad "ready before the hooks are in place"
    sed 's/^/       /' "$ready"
  fi
  NOTIFY=
  wait_for 10 connected || { bad "the agent never applied the fabric"; return; }
  wait_for 10 refused || { bad "the network was not tightened"; return; }

  hold "the agent is killed and starts again after 5 s" 5 agent_again KILL 5 --iface eth0
  hold "the agent is stopped and starts again after 5 s" 5 agent_again TERM 5 --iface eth0
  if [ "$(tc_hooks bum)" = 3 ]; then
    ok "the hooks that replicate broadcasts are kept as well"
  else
    bad "$(tc_hooks bum) of 3 broadcast hooks are kept"
  fi

  # Another agent on the same host, for one interface of its own.
  local first_log=$LAST_LOG first=$LAST_PID
  nsenter -t "$KEEPER" -m -n "$BIN" run --iface taken --xdp-mode skb >"$WORKDIR/other.log" 2>&1 &
  _AGENTS+=("$!")
  sleep 3
  if on_node "$BIN" release-datapath 2>/dev/null; then
    bad "release-datapath opens the node of a running agent"
  else
    ok "release-datapath is refused while an agent runs"
  fi
  LAST_LOG=$first_log LAST_PID=$first
  hold "the next agent cannot start" 3 fails_to_start
  agent_begin --iface eth0
  wait_for 20 live || bad "no agent starts after a failed one"

  hold "the agent starts again and no controller answers" 8 without_controller
  # A busy machine can take much longer to load the programs. No controller is
  # there to help meanwhile.
  if wait_for 20 live; then
    ok "it has its last configuration in force"
  else
    bad "the agent waits for a controller although it has a configuration"
    start_failed
  fi
  agent_end TERM
  if on_node "$BIN" release-datapath >/dev/null && wait_for 5 answered; then
    ok "release-datapath removes the hooks"
  else
    bad "release-datapath leaves hooks behind"
  fi
}

node_file() { # [line of the first policy]
  cat >"$WORKDIR/nodes/.n1" <<TOML
[[policy]]
id = 7
default_action = "drop"
drop_icmp = true
[[policy]]
id = 8
[[policy]]
id = 9
default_action = "drop"
stateful = true
${1:-}
[[interface]]
name = "tap-routed"
policy = 8
[[interface]]
name = "tap-stateful"
policy = 9
${2:-}
TOML
  mv "$WORKDIR/nodes/.n1" "$WORKDIR/nodes/n1.toml"
}
size() { stat -c %s "$1"; }
killed_during_updates() {
  local round
  for round in 1 2 3 4 5 6; do
    node_file "blocklist = [\"203.0.113.$round\"]"
    # The controller looks every second; the moment differs in each round.
    sleep "0.$((round * 15 + 5))"
    agent_again KILL 1 "${AUTO[@]}"
  done
}

updates() { grep -c 'applied controller update' "$LAST_LOG"; }
has_updated() { [ "$(updates)" -gt "$1" ]; }
files() {
  section "agent restart — connections and automatic attachment"
  local guest octet
  for guest in routed:102 stateful:104; do
    octet=${guest#*:} guest=${guest%:*}
    ns_add "$guest"
    veth_pair node "tap-$guest" "192.168.$octet.10/24" "$guest" eth0 "192.168.$octet.11/24"
  done
  # shellcheck disable=SC2034 # read by enforcement.sh
  FROM=routed TO=192.168.102.10
  mkdir "$WORKDIR/nodes"
  node_file
  # Another controller than the member of the cluster before.
  rm "$WORKDIR/c1-state/cluster.toml"
  single_controller --config-dir "$WORKDIR/nodes"
  # The refused guest is not named in the file.
  AUTO=(--auto-attach 'tap-ref*' --auto-policy 7)
  STATE="$WORKDIR/state-files"
  agent_begin "${AUTO[@]}"
  wait_for 20 live || { start_failed; return; }
  wait_for 10 refused || { bad "the file's policy is not in force"; return; }

  # The guest may only answer. Without the state of this connection its packets
  # are refused, and the node sends none that would create it again.
  ip netns exec stateful python3 ./probe.py tick 7001 &
  _AGENTS+=("$!")
  wait_for 10 listens stateful 7001
  ip netns exec node python3 ./probe.py follow 7001 192.168.104.11 >"$WORKDIR/stream" &
  _AGENTS+=("$!")
  sleep 1
  # The interfaces change while the agent runs.
  ns_add late
  veth_pair node tap-late 192.168.105.10/24 late eth0 192.168.105.11/24
  local updated
  updated=$(updates)
  node_file "" $'[[interface]]\nname = "tap-late"\npolicy = 8'
  # An agent that is killed during an update leaves its hooks closed.
  wait_for 10 has_updated "$updated" || { bad "the agent gets the new file"; return; }
  sleep 1
  hold "an automatically attached guest" 5 agent_again KILL 3 "${AUTO[@]}"
  local before
  before=$(size "$WORKDIR/stream")
  sleep 2
  if [ "$before" -gt 0 ] && [ "$(size "$WORKDIR/stream")" -gt "$before" ]; then
    ok "a connection from before the restart goes on"
  else
    bad "a connection from before the restart is dead"
    grep -i 'state' "$LAST_LOG" | head -4 | sed 's/^/       /'
  fi
  hold_policy "the agent is killed during updates" 3 killed_during_updates
}

pins() { on_node find /sys/fs/bpf/velstra/links -name "xdp-$1-*" | wc -l; }
late_is_closed() { ! nse late ping -c1 -W1 192.168.105.10 >/dev/null 2>&1; }
# The kernel takes no generic program beside a native one, so the next agent has
# to take the hooks off before it attaches its own.
other_mode() {
  section "agent restart — the next agent uses another XDP mode"
  local late answers
  agent_end TERM
  on_node "$BIN" release-datapath >/dev/null
  STATE="$WORKDIR/state-mode"
  node_file "" $'[[interface]]\nname = "tap-late"\npolicy = 8'
  XDP_MODE=driver agent_begin "${AUTO[@]}"
  wait_for 20 live || { start_failed; return; }
  wait_for 10 refused || { bad "the file's policy is not in force"; return; }
  if late_is_closed; then bad "a guest with a policy that passes everything is closed"; fi
  node_file # a port that nothing names any more
  wait_for 10 late_is_closed || { bad "a port without a policy is open"; return; }
  if [ "$(pins drv)" -ge 4 ] && [ "$(pins skb)" = 0 ]; then ok "the hooks are native"; else
    bad "the hooks are native [$(pins drv) native, $(pins skb) generic]"
  fi
  ip netns exec late ping -i 0.01 192.168.105.10 >"$WORKDIR/late.txt" 2>&1 &
  late=$!
  _AGENTS+=("$late")
  # As after an upgrade from an agent for which `auto` was native on a veth.
  XDP_MODE=auto hold_policy "the next agent uses generic mode" 3 agent_again TERM 1 "${AUTO[@]}"
  kill -INT "$late"
  wait "$late"
  answers=$(grep -c 'time=' "$WORKDIR/late.txt")
  if [ "$answers" = 0 ]; then ok "the closed port stays closed"; else
    bad "the closed port stays closed [$answers answers]"
  fi
  if [ "$(pins skb)" -ge 4 ] && [ "$(pins drv)" = 0 ]; then ok "the hooks are generic"; else
    bad "the hooks are generic [$(pins drv) native, $(pins skb) generic]"
  fi
  node_file "" $'[[interface]]\nname = "tap-late"\npolicy = 8'
  if wait_for 10 nse late ping -c1 -W1 192.168.105.10 >/dev/null; then
    ok "the closed port opens once it has a policy"
  else
    bad "the closed port opens once it has a policy"
  fi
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
  machine c1 1
  guests
  nse node ip link add taken type dummy
  nse node ip link set taken up
  node_keeper || { echo "error: cannot mount a bpffs" >&2; exit 1; }
  overlay
  files
  other_mode
}

main "$@"
summary
