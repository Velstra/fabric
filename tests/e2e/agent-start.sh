#!/usr/bin/env bash
# Velstra agent starts under bad conditions: the host stays reachable, and no
# guest is ever without a filter.
#
# The agent before was killed during an update, the node was rebooted, no
# controller answers, devices have other names than before, or a start fails.
#
#   sudo ./tests/e2e/agent-start.sh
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

UPLINK=10.99.0.10 # of the node; its controller is only reachable through it
# shellcheck disable=SC2034 # read by enforcement.sh
FROM=routed TO=192.168.102.10

node_file() { # [more lines]
  cat >"$WORKDIR/nodes/.n1" <<TOML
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
${1:-}
TOML
  mv "$WORKDIR/nodes/.n1" "$WORKDIR/nodes/n1.toml"
}
controller() { single_controller --config-dir "$WORKDIR/nodes"; }

host_answers() { nse ops ping -c1 -W1 "$UPLINK" >/dev/null 2>&1; }
opens() { # port
  nse ops timeout 5 python3 -c "import socket; socket.create_connection(('$UPLINK', $1), 1)" 2>/dev/null
}
# As the answer of a name server would come.
udp_reaches() { # port
  nse ops timeout 5 python3 -c "import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('', 53)); s.settimeout(1); s.sendto(b'x', ('$UPLINK', $1)); s.recv(9)" 2>/dev/null
}
routed() { nse routed ping -c1 -W1 192.168.102.10 >/dev/null 2>&1; }
routed_refused() { ! routed; }
young_refused() { ! nse young ping -c1 -W1 192.168.106.10 >/dev/null; }
generations() { on_node find /sys/fs/bpf/velstra -maxdepth 1 -name 'progs-*' | wc -l; }
state_lost() { find "$STATE" -type f -delete; }

# The agent dies between closing its gate and opening it again.
killed_during_an_update() {
  agent_end KILL
  local gate
  for gate in $(on_node find /sys/fs/bpf/velstra -name APPLY_STATE); do
    on_node python3 "$PWD/probe.py" gate "$gate" 1
  done
}
reboot() {
  agent_end KILL
  on_node umount /sys/fs/bpf
  on_node mount -t bpf bpf /sys/fs/bpf
}
rename_link() { # from to
  nse node ip link set "$1" down
  nse node ip link set "$1" name "$2"
  nse node ip link set "$2" up
}
# Addresses and neighbours go with the device; only routes are lost, and they
# come back with the link.
swap_names() {
  rename_link tap-refused swap
  rename_link tap-routed tap-refused
  rename_link swap tap-routed
  nse node ip neigh replace 192.168.100.12 dev tap-routed lladdr "$(mac_of refused)"
}

interrupted() {
  section "agent start — after a kill during an update"
  controller
  agent_begin --iface eth0
  wait_for 20 live || { start_failed; return; }
  if ! wait_for 10 refused || ! routed || ! host_answers; then
    bad "the policy is not in force"
    return
  fi
  killed_during_an_update
  if host_answers; then
    bad "the interrupted update does not cut the host off, so nothing here proves anything"
    return
  fi
  controller_kill 1
  hold_policy "a start without a controller" 6 agent_begin --iface eth0
  if wait_for 10 live && host_answers && routed; then
    ok "the last configuration is in force and the host is reachable"
  else
    bad "the host stays cut off"
  fi

  killed_during_an_update
  state_lost
  # By name, which takes an answer from the name server as well.
  CONTROLLER=http://controller.test:50051
  hold_closed "a start without a controller and without a configuration" 5 agent_begin --iface eth0
  CONTROLLER=
  if live; then bad "the agent runs without a configuration"; fi
  if wait_for 10 host_answers && opens 22; then
    ok "the host answers, and accepts a login"
  else
    bad "nobody reaches the host"
    grep '^\[' "$LAST_LOG" | tail -4 | sed 's/^/       /'
  fi
  if opens 8080 || udp_reaches 8080; then
    bad "the host is open meanwhile"
  else
    ok "its other services stay closed"
  fi
  if routed; then bad "a guest is open meanwhile"; else ok "guests stay closed"; fi
  controller
  if wait_for 20 live && wait_for 10 routed && refused && opens 8080 && udp_reaches 8080; then
    ok "the controller is reached through the uplink, and its configuration applies"
  else
    bad "the agent does not get its configuration"
    grep '^\[' "$LAST_LOG" | tail -4 | sed 's/^/       /'
  fi
}

rebooted() {
  section "agent start — after a reboot"
  controller_kill 1
  reboot
  # The kernel detaches them a moment later.
  wait_for 5 answered || bad "the reboot leaves filters behind, so nothing here proves anything"
  agent_begin --iface eth0
  if wait_for 20 live && refused && routed; then
    ok "the last configuration is in force before a controller answers"
  else
    bad "the node waits for a controller"
  fi
  if grep -B99 'Velstra is live' "$LAST_LOG" | found 'tap-refused: closed until'; then
    ok "guests are closed while the data plane loads"
  else
    bad "guests are open while the data plane loads"
  fi

  reboot
  local digest
  digest=$(find "$STATE" -type f -name applied)
  truncate -s -1 "$digest"
  python3 ./probe.py notified "$WORKDIR/status" true >"$WORKDIR/status.txt" &
  local listener=$!
  _AGENTS+=("$listener")
  wait_for 5 test -S "$WORKDIR/status"
  NOTIFY="$WORKDIR/status" agent_begin --iface eth0 --guest-prefix 'tap-*'
  if wait_for 10 refused && wait_for 5 routed_refused && ! live; then
    ok "without a usable one guests are closed until a controller answers"
  else
    bad "guests are open while the agent waits"
    grep '^\[' "$LAST_LOG" | tail -4 | sed 's/^/       /'
  fi
  if host_answers && opens 8080; then ok "the host is not touched"; else bad "the host is cut off"; fi
  ns_add young
  veth_pair node tap-young 192.168.106.10/24 young eth0 192.168.106.11/24
  if wait_for 3 young_refused; then
    ok "a guest that starts meanwhile is closed"
  else
    bad "a guest that starts meanwhile is open"
  fi
  if grep -q 'cannot use .*applied' "$WORKDIR/status.txt"; then
    ok "its status says why it waits"
  else
    bad "its status does not say why it waits: $(tail -1 "$WORKDIR/status.txt")"
  fi
  kill "$listener"
  controller
  if wait_for 20 live && wait_for 10 routed && refused; then
    ok "the configuration opens the ports it names"
  else
    bad "the configuration does not apply"
  fi
  agent_end TERM
}

devices() {
  section "agent start — devices with other names"
  agent_begin --iface eth0
  wait_for 20 live || { start_failed; return; }
  rename_link tap-routed tap-moved
  if wait_for 6 routed_refused; then
    ok "a guest's port that gets a name nobody knows is closed"
  else
    bad "a renamed port is open"
  fi
  rename_link tap-moved tap-routed
  if wait_for 6 routed; then ok "with its name it gets its policy back"; else bad "it stays closed"; fi

  agent_end KILL
  swap_names
  agent_begin --iface eth0
  if wait_for 20 live && wait_for 6 answered && routed_refused; then
    ok "two ports that swapped names while no agent ran swapped policies"
  else
    bad "a hook went to the wrong port"
  fi
  swap_names
  wait_for 8 refused || bad "the names were swapped back, the policies were not"

  agent_end KILL
  nse node ip link del tap-refused
  refused_link
  wait_for 5 answered || bad "a new device has a filter, so nothing here proves anything"
  agent_begin --iface eth0
  if wait_for 20 live && wait_for 6 refused; then
    ok "a device that was created again while no agent ran is filtered"
  else
    bad "a new device with an old name is open"
  fi
  local index
  index=$(nse node cat /sys/class/net/tap-refused/ifindex)
  nse node ip link del tap-refused
  refused_link index "$index"
  if wait_for 6 refused; then
    ok "so is one with the same index while it runs"
  else
    bad "a new device with an old index is open"
  fi
}

# The start takes the uplink over and then fails, with the gate closed.
stuck() {
  section "agent start — a start that fails halfway"
  agent_end TERM
  agent_begin --iface eth0
  wait_for 20 live && wait_for 10 refused || { start_failed; return; }
  controller_kill 1
  agent_end KILL
  # Not through a function: the PID must be the one of the writer.
  nsenter -t "$KEEPER" -m -n python3 "$PWD/probe.py" gates /sys/fs/bpf/velstra 1 &
  local writer=$!
  _AGENTS+=("$writer")
  # Its gate stays closed for guests until a controller answers.
  hold_closed "a start fails after it took the hooks over" 8 agent_begin --iface eth0
  # The writer has to hit a short moment of the start, and can miss it.
  for _ in 1 2 3; do
    grep -q 'cannot apply the last configuration' "$LAST_LOG" && break
    agent_end KILL
    agent_begin --iface eth0
    sleep 8
  done
  kill "$writer"
  if ! grep -q 'cannot apply the last configuration' "$LAST_LOG"; then
    bad "the start did not fail, so nothing here proves anything"
  elif wait_for 10 host_answers && opens 22; then
    ok "the host answers, and accepts a login"
  else
    bad "the host stays cut off"
    grep '^\[' "$LAST_LOG" | tail -4 | sed 's/^/       /'
  fi
  controller
  if wait_for 20 live && wait_for 10 routed && refused; then
    ok "a controller's configuration ends it"
  else
    bad "the agent does not get its configuration"
  fi
}

# A directory in the place of the file that the agent writes. The agent saves what the
# controller sent before it reports it. Until then that file can be there itself.
saving_blocked() {
  wait_for 10 grep -q 'applied controller update' "$LAST_LOG" \
    && wait_for 5 mkdir "$STATE/applied.new" 2>/dev/null
}
# The configuration on disk is older than the one in force, and opens a port
# that is closed now.
unsaved() {
  section "agent start — a configuration that could not be saved"
  agent_end TERM
  agent_begin --iface eth0
  wait_for 20 live && wait_for 10 routed || { start_failed; return; }
  if ! saving_blocked; then
    bad "the agent can still save, so nothing here proves anything"
    return
  fi
  node_file $'[[policy]]\nid = 9\ndefault_action = "drop"\ndrop_icmp = true'
  sed 's/^policy = 8/policy = 9/' "$WORKDIR/nodes/n1.toml" >"$WORKDIR/nodes/.n1"
  mv "$WORKDIR/nodes/.n1" "$WORKDIR/nodes/n1.toml"
  if ! wait_for 10 routed_refused; then
    bad "the update does not apply, so nothing here proves anything"
    rmdir "$STATE/applied.new"
    node_file
    return
  fi
  if wait_for 5 grep -q 'not on disk' "$LAST_LOG"; then ok "the agent says so"; else bad "nobody hears about it"; fi
  controller_kill 1
  reboot
  agent_begin --iface eth0
  sleep 4
  if ! wait_for 5 routed_refused || ! refused; then
    bad "an outdated configuration opens a port"
  elif live; then
    bad "a start applies a configuration that is not the last one"
  else
    ok "a start does not apply the older one"
  fi
  controller
  wait_for 20 live || bad "the agent does not get its configuration"
  wait_for 5 grep -q 'not on disk' "$LAST_LOG" || bad "nobody hears about it after the start"
  rmdir "$STATE/applied.new"
  if wait_for 20 test -f "$STATE/applied"; then
    ok "it is saved once that works"
  else
    bad "nobody tries again"
  fi
  node_file
  wait_for 10 routed || bad "the policy stays"
}

# A member of the cluster on the node itself, which its peers reach through the
# uplink of the agent.
member() { # ns id address
  mkdir -p "$WORKDIR/raft/$2"
  local extra=()
  [ "$2" = 1 ] && extra=(--bootstrap --peer "1=$UPLINK:50053" --peer "2=10.99.0.2:50053" \
    --peer "3=10.99.0.3:50053")
  ip netns exec "$1" "$CTL" serve --node-id "$2" --raft-dir "$WORKDIR/raft/$2" --state-dir "$WORKDIR/m$2-state" \
    --listen "$3:50051" --admin-listen "$3:50052" --raft-listen "$3:50053" \
    --config-dir "$WORKDIR/nodes" --poll-interval 1 "${extra[@]}" >>"$WORKDIR/m$2.log" 2>&1 &
  CTL_PID[$2]=$!
  _AGENTS+=("$!")
}
PEERS=10.99.0.2/31
the_others_return() {
  agent_begin --iface eth0 --controller "http://$UPLINK:50051" \
    --recovery-allow "tcp/22,tcp/50053@$PEERS,answers@$PEERS"
  wait_for 10 grep -qs 'the agent before was interrupted' "$LAST_LOG"
  opens 50053 && bad "others than the peers reach the controller"
  member c2 2 10.99.0.2
}
colocated() {
  section "agent start — a controller on the same node"
  agent_end TERM
  controller_kill 1
  STATE="$WORKDIR/state-colocated"
  machine c2 2
  machine c3 3
  member c3 3 10.99.0.3
  member c2 2 10.99.0.2
  member node 1 "$UPLINK"
  agent_begin --iface eth0 --controller "http://$UPLINK:50051"
  if ! wait_for 40 live || ! wait_for 10 refused; then
    start_failed
    return
  fi
  # A power failure during an update, which the file of the last configuration
  # and one of the controllers do not survive.
  killed_during_an_update
  controller_kill 1
  controller_kill 2
  controller_kill 3
  state_lost
  member node 1 "$UPLINK"
  agent_begin --iface eth0 --controller "http://$UPLINK:50051"
  wait_for 10 grep -qs 'the agent before was interrupted' "$LAST_LOG"
  if opens 22 && ! opens 50053; then
    ok "nobody reaches the controller without being asked for"
  else
    bad "the controller is open to everyone"
  fi
  agent_end TERM
  hold_policy "the cluster forms again through the closed uplink" 12 the_others_return
  if grep -q "tcp/22 from anywhere, tcp/50053 from $PEERS" "$LAST_LOG"; then
    ok "the log names what is let in"
  else
    bad "nobody hears what is let in"
  fi
  if wait_for 40 live && wait_for 10 routed && refused; then
    ok "and the node gets its configuration from it"
  else
    bad "the controllers do not find each other"
    grep '^\[' "$LAST_LOG" | tail -4 | sed 's/^/       /'
  fi
}

# Takes every place at the egress of tap-refused but that of the agent's own hook.
# A port that has just opened has a second hook of the agent for a moment, and its
# place would be free again after that.
crowd_out() { # sets crowd
  local _
  for _ in $(seq 20); do
    : >"$WORKDIR/crowd.txt"
    ip netns exec node python3 ./probe.py crowd tap-refused >"$WORKDIR/crowd.txt" &
    crowd=$!
    _AGENTS+=("$crowd")
    wait_for 5 test -s "$WORKDIR/crowd.txt" || return 1
    [ "$(cat "$WORKDIR/crowd.txt")" != 63 ] || return 0
    kill "$crowd"
    wait "$crowd" 2>/dev/null
    sleep 0.5
  done
  return 1
}

# Closing takes a hook in each direction. Here the one at the egress fails:
# all places are taken, and a foreign filter has the priority of the fallback.
crowded() {
  section "agent start — a port that cannot be closed"
  local ordinary
  hold_policy "an update that closes one port" 5 without_refused
  ordinary=$lost
  node_file
  wait_for 10 grep -q 'applied controller update v3' "$LAST_LOG" || bad "the port stays closed"
  nse node tc qdisc add dev tap-refused clsact 2>/dev/null
  nse node tc filter add dev tap-refused egress prio 1 protocol ip matchall action pass \
    || { bad "cannot take the fallback"; return; }
  local crowd
  crowd_out || { bad "cannot take the places"; return; }
  hold_policy "a port that cannot be closed" 8 without_refused
  if ! grep -q 'closing the egress of tap-refused' "$LAST_LOG"; then
    bad "closing did not fail, so nothing here proves anything"
  elif grep -q 'failed to apply' "$LAST_LOG"; then
    bad "it keeps the whole node from its configuration"
  elif nse node ip -br link show tap-refused | found 'UP'; then
    bad "it is up"
  elif [ "$lost" -gt $((ordinary + 10)) ]; then
    bad "the other guest lost $lost packets, and $ordinary if closing works"
  else
    ok "it is down, and the rest of the configuration is in force"
  fi
  hold "the agent keeps trying to close it" 6 true
  kill "$crowd"
  nse node tc filter del dev tap-refused egress prio 1
  if wait_for 15 grep -q 'tap-refused is filtered and up again' "$LAST_LOG" && refused; then
    ok "it is closed once there is a place"
  else
    bad "nobody tries again"
  fi
  node_file
  wait_for 10 grep -q 'applied controller update v5' "$LAST_LOG" || bad "it stays closed"
  nse node ip -br link show tap-refused | found 'UP' || bad "it stays down"
}

# `ip` fails as well, so the node may not go on without this port. Not at the
# second try either, when its hook is gone already. That one follows at once only
# if the closed gate does not keep the agent from its controller, so this one runs
# on the node.
crowded_and_up() {
  section "agent start — a port that can neither be closed nor taken down"
  local crowd before=$STATE
  node_file
  agent_end TERM
  ip netns exec node "$CTL" serve --listen 127.0.0.1:50051 --admin-listen 127.0.0.1:50052 \
    --state-dir "$WORKDIR/local-state" --config-dir "$WORKDIR/nodes" --poll-interval 1 \
    >"$WORKDIR/local.log" 2>&1 &
  local controller=$!
  _AGENTS+=("$controller")
  STATE="$WORKDIR/state-local"
  CONTROLLER=http://127.0.0.1:50051
  export VELSTRA_IP_BIN=/bin/false
  agent_begin --iface eth0
  wait_for 20 live && wait_for 10 routed && wait_for 10 refused || bad "start"
  nse node tc qdisc add dev tap-refused clsact 2>/dev/null
  nse node tc filter add dev tap-refused egress prio 1 protocol ip matchall action pass
  crowd_out || { bad "cannot take the places"; return; }
  local lines
  lines=$(wc -l <"$LAST_LOG")
  hold_closed "a port that can neither be closed nor taken down" 1 many_without_refused
  if [ "$(grep -c 'taking it down failed' "$LAST_LOG")" -lt 3 ]; then
    bad "there were no further tries, so nothing here proves anything"
  elif tail -n "+$lines" "$LAST_LOG" | found 'applied controller update'; then
    bad "a later try puts the configuration in force although the port is open"
    grep '^\[' "$LAST_LOG" | grep -v ha_timing | tail -30 | cut -c1-200 | sed 's/^/       /'
  else
    ok "the node stays closed at every try"
  fi
  kill "$crowd"
  nse node tc filter del dev tap-refused egress prio 1
  if wait_for 20 routed && refused; then
    ok "it goes on once the port can be closed"
  else
    bad "it does not go on"
  fi
  unset VELSTRA_IP_BIN
  agent_end TERM
  kill "$controller"
  STATE=$before
  CONTROLLER=
  node_file
  agent_begin --iface eth0
  wait_for 20 live && wait_for 10 routed || bad "start"
}
# Each one is new, so that the agent tries before it has put its hooks back.
many_without_refused() {
  local id
  for id in 21 22 23 24 25 26 27; do
    without_refused "$id"
    sleep 1.3
  done
}
without_refused() { # [another policy]
  cat >"$WORKDIR/nodes/.n1" <<TOML
[[policy]]
id = 8
[[policy]]
id = ${1:-9}
[[interface]]
name = "tap-routed"
policy = 8
TOML
  mv "$WORKDIR/nodes/.n1" "$WORKDIR/nodes/n1.toml"
}

fails() { # args...
  agent_begin "$@"
  wait "$LAST_PID" && bad "the agent started on an interface that is taken"
}
failed() {
  section "agent start — a start that fails"
  nsenter -t "$KEEPER" -m -n "$BIN" run --iface taken --xdp-mode skb >"$WORKDIR/other.log" 2>&1 &
  _AGENTS+=("$!")
  sleep 3
  local running=$LAST_PID
  agent_begin --iface eth0
  sleep 3
  if kill -0 "$LAST_PID" 2>/dev/null; then
    bad "a second agent runs beside the first one"
    agent_end KILL
  else
    ok "a second agent ends"
  fi
  LAST_PID=$running
  agent_end KILL
  hold "a start with --persist false fails" 1 fails --persist false --iface eth0 --iface taken
  local before
  fails --iface eth0 --iface taken
  fails --iface eth0 --iface taken
  before=$(generations)
  for _ in 1 2 3; do fails --iface eth0 --iface taken; done
  if [ "$(generations)" -le "$before" ]; then
    ok "failed starts do not pile up programs"
  else
    bad "three failed starts left $(($(generations) - before)) sets of programs"
  fi

  agent_begin --iface eth0
  sleep 0.3
  kill -TERM "$LAST_PID"
  if wait_for 15 eval '! kill -0 "$LAST_PID" 2>/dev/null'; then
    ok "an agent that is told to stop while it starts stops"
  else
    bad "the signal is lost"
    agent_end KILL
  fi

  # Named by the configuration, and another program holds it.
  agent_begin --iface eth0
  wait_for 20 live || start_failed
  node_file $'[[interface]]\nname = "taken"\npolicy = 8'
  wait_for 10 grep -q 'cannot be filtered: taken' "$LAST_LOG" || bad "nobody hears about it"
  agent_end KILL
  python3 ./probe.py notified "$WORKDIR/notify" true >"$WORKDIR/ready.txt" &
  _AGENTS+=("$!")
  wait_for 5 test -S "$WORKDIR/notify"
  NOTIFY="$WORKDIR/notify"
  agent_begin --iface eth0
  NOTIFY=
  wait_for 20 grep -q 'cannot be filtered: taken' "$WORKDIR/ready.txt" \
    || bad "the status does not name the interface"
  if grep -q READY "$WORKDIR/ready.txt"; then
    bad "the agent is ready at once"
  elif wait_for 40 grep -q READY "$WORKDIR/ready.txt"; then
    ok "an interface that cannot be filtered delays the others only for a time"
  else
    bad "the agent is never ready"
  fi
  node_file
  sleep 3

  hold "a start with --persist false" 4 agent_again KILL 1 --persist false --iface eth0
  if on_node test -e /sys/fs/bpf/velstra; then bad "its pins are left"; else ok "it removes the pins"; fi
  agent_end TERM
  if wait_for 5 answered; then ok "and its hooks go with it"; else bad "hooks are left"; fi

  state_lost
  echo "nameserver 10.99.0.99" >"$WORKDIR/resolv.conf"
  CONTROLLER=http://nobody.test:50051
  agent_begin --iface eth0
  CONTROLLER=
  sleep 3
  local before_ms=${EPOCHREALTIME/[.,]/}
  agent_end TERM
  local took=$(((${EPOCHREALTIME/[.,]/} - before_ms) / 1000))
  if [ "$took" -lt 2000 ]; then
    ok "an agent that waits for a name server stops when it is told to"
  else
    bad "it takes $took ms to stop"
  fi
  echo "nameserver 10.99.0.30" >"$WORKDIR/resolv.conf"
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
  machine names 30
  ip netns exec names python3 ./probe.py names 10.99.0.1 &
  _AGENTS+=("$!")
  guests
  ns_add routed
  veth_pair node tap-routed 192.168.102.10/24 routed eth0 192.168.102.11/24
  nse node ip link add taken type dummy
  nse node ip link set taken up
  local port
  for port in 22 8080; do
    ip netns exec node python3 ./probe.py serve "$port" &
    _AGENTS+=("$!")
  done
  node_keeper || { echo "error: cannot mount a bpffs" >&2; exit 1; }
  echo "nameserver 10.99.0.30" >"$WORKDIR/resolv.conf"
  on_node mount --bind "$WORKDIR/resolv.conf" /etc/resolv.conf
  mkdir "$WORKDIR/nodes"
  node_file
  interrupted
  rebooted
  devices
  crowded
  crowded_and_up
  stuck
  unsaved
  failed
  colocated
}

main "$@"
summary
