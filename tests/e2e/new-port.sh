#!/usr/bin/env bash
# The port of a new guest: what the guest sends before its rules are in force.
#
# Every guest here sends all the time, from the moment its device is there, and
# is refused everything. What it still gets through was sent too early.
#
#   sudo ./tests/e2e/new-port.sh
#
# Needs root (loads eBPF), iproute2, python3, a kernel with TCX (6.6), and the
# release binaries:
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

PORT=7001
# Milliseconds from the first packet of a guest that arrives to the last one. The
# poll that used to find a new port takes up to 2000.
SOON=250
RULES=3000 # replaced by as many others, they keep the agent busy

declare -A NUMBER=()
declare -A FLOOD=()

# Its device exists only once the guest is sending already.
guest() { # name
  local name=$1 n=$((${#NUMBER[@]} + 1))
  NUMBER[$name]=$n
  ns_add "$name"
  ip netns exec "$name" python3 ./probe.py flood "$PORT" "10.7.$n.1" &
  FLOOD[$name]=$!
  _AGENTS+=("$!")
  nse node ip link add "tap-$name" address "02:00:00:07:$(printf '%02x' "$n"):01" type veth \
    peer name eth0 address "02:00:00:07:$(printf '%02x' "$n"):02" netns "$name"
  nse node ip addr add "10.7.$n.1/24" dev "tap-$name"
  nse "$name" ip addr add "10.7.$n.2/24" dev eth0
  nse "$name" ip neigh replace "10.7.$n.1" dev eth0 lladdr "02:00:00:07:$(printf '%02x' "$n"):01"
  nse node ip link set "tap-$name" up
  nse "$name" ip link set eth0 up
}
quiet() { # name...
  local name
  for name in "$@"; do kill "${FLOOD[$name]}" 2>/dev/null; done
}

listen() {
  ip netns exec node python3 ./probe.py heard "$PORT" >"$WORKDIR/heard.txt" &
  LISTENER=$!
  _AGENTS+=("$LISTENER")
}
listened() {
  kill -TERM "$LISTENER"
  wait "$LISTENER" 2>/dev/null
}
now() { python3 ./probe.py now; }
# The packets of a guest: from the first one, or from SINCE, to the last one.
open_for() { # name [since]
  awk -v of="10.7.${NUMBER[$1]}.2" -v since="${2:-0}" '
    $1 == of { from = $2 > since ? $2 : since; ms = ($3 - from) * 1000 }
    END { print int(ms > 0 ? ms : 0) }' "$WORKDIR/heard.txt"
}
last_of() { awk -v of="10.7.${NUMBER[$1]}.2" '$1 == of { print $3 }' "$WORKDIR/heard.txt"; }
longest() { printf '%s\n' "$@" | sort -n | tail -1; }

# interfaces: "name:policy ..."
configure() { # interfaces [rules second-octet]
  local entry i
  {
    printf '[[policy]]\nid = 7\ndefault_action = "drop"\ndrop_icmp = true\nstateful = true\n'
    printf '[[policy]]\nid = 8\nblocklist = [\n'
    for i in $(seq 1 "${2:-0}"); do printf '"10.%d.%d.0/24",\n' $((${3:-0} + i / 250)) $((i % 250)); done
    printf ']\n'
    for entry in $1; do
      printf '[[interface]]\nname = "tap-%s"\npolicy = %s\n' "${entry%:*}" "${entry#*:}"
    done
  } >"$WORKDIR/nodes/.n1"
  mv "$WORKDIR/nodes/.n1" "$WORKDIR/nodes/n1.toml"
}
report() { # what ms
  if [ "$2" -le "$SOON" ]; then
    ok "$1: closed after $2 ms"
  else
    bad "$1: open for $2 ms"
    grep '^\[' "$LAST_LOG" | tail -4 | sed 's/^/       /'
  fi
}

# The device is there first. In the same update a port that is filtered already
# is refused too, and shows when the update is in force.
configured_later() {
  section "new port — its configuration comes after its device"
  local round late=() names="m1:8 m2:8 m3:8"
  guest m1; guest m2; guest m3
  configure "$names"
  agent_begin --iface eth0
  wait_for 20 live || { start_failed; return; }
  sleep 3
  listen
  for round in 1 2 3; do
    guest "n$round"
    sleep "1.$((round * 3))"
    names="${names/m$round:8/m$round:7} n$round:7"
    configure "$names"
    sleep 5
  done
  listened
  for round in 1 2 3; do
    if [ -z "$(last_of "n$round")" ] || [ -z "$(last_of "m$round")" ]; then
      bad "the guests were never heard, so nothing here proves anything"
      return
    fi
    late+=("$(open_for "n$round" "$(last_of "m$round")")")
  done
  if [ "$(longest "${late[@]}")" -le 20 ]; then
    ok "its rules apply together with those of the other ports"
  else
    bad "its rules apply later than those of the other ports, by ${late[*]} ms"
  fi
  quiet m1 m2 m3 n1 n2 n3
}

# A guest that starts again. The configuration has named its port before.
configured_before() {
  section "new port — its device comes after its configuration"
  local name open=()
  configure "a1:7 a2:7 a3:7 let:8"
  sleep 5
  listen
  for name in a1 a2 a3 let; do guest "$name"; sleep 0.7; done
  sleep 4
  local since
  since=$(now)
  sleep 1
  listened
  for name in a1 a2 a3; do open+=("$(open_for "$name")"); done
  report "a port that the configuration names" "$(longest "${open[@]}")"
  if [ "$(open_for let "$since")" -gt 500 ]; then
    ok "one with a policy that lets it send gets it"
  else
    bad "a guest that may send stays closed"
  fi
  quiet a1 a2 a3 let
}

reserved() {
  section "new port — nobody has configured it"
  local name open=()
  agent_again TERM 0 --iface eth0 --guest-prefix 'tap-*'
  sleep 2
  listen
  for name in b1 b2 b3 b4; do guest "$name"; sleep 0.6; done
  sleep 3
  listened
  for name in b1 b2 b3 b4; do open+=("$(open_for "$name")"); done
  report "a port with the prefix of guests" "$(longest "${open[@]}")"
  quiet b1 b2 b3 b4
}

busy() {
  section "new port — while the agent is busy"
  local name names=() open=() writer rules
  for rules in 100 200; do
    configure "let:8" "$RULES" "$rules"
    cp "$WORKDIR/nodes/n1.toml" "$WORKDIR/rules-$rules"
  done
  listen
  (while :; do
    for rules in 100 200; do
      cp "$WORKDIR/rules-$rules" "$WORKDIR/nodes/.n1"
      mv "$WORKDIR/nodes/.n1" "$WORKDIR/nodes/n1.toml"
      sleep 2
    done
  done) &
  writer=$!
  _AGENTS+=("$writer")
  sleep 2
  for name in {1..24}; do
    guest "u$name"
    names+=("u$name")
    sleep 0.3
  done
  sleep 3
  kill "$writer"
  wait "$writer" 2>/dev/null
  listened
  if [ "$(grep -c "$RULES written, .* removed" "$LAST_LOG")" -lt 3 ]; then
    bad "there were no updates, so nothing here proves anything"
  fi
  for name in "${names[@]}"; do open+=("$(open_for "$name")"); done
  report "ports that appear during updates" "$(longest "${open[@]}")"
  quiet "${names[@]}"
}

restarted() {
  section "new port — while the agent starts"
  local name open=() since
  listen
  agent_end KILL
  guest d1
  sleep 0.5
  since=$(now)
  agent_begin --iface eth0 --guest-prefix 'tap-*'
  for name in d2 d3 d4 d5 d6 d7 d8 d9; do guest "$name"; sleep 0.2; done
  wait_for 20 live || start_failed
  sleep 3
  listened
  if [ "$(open_for d1)" -lt 400 ]; then
    bad "a guest without an agent was not heard, so nothing here proves anything"
  fi
  report "the port of a guest that started without an agent" "$(open_for d1 "$since")"
  for name in d2 d3 d4 d5 d6 d7 d8 d9; do open+=("$(open_for "$name" "$since")"); done
  report "ports that appear during the start" "$(longest "${open[@]}")"
}

# `--auto-policy` is for every port with the prefix that has no policy of its own,
# also for one that had.
automatic() {
  section "new port — all ports with the prefix have a policy"
  local since
  guest e1
  configure "e1:8 let:8"
  agent_again TERM 0 --iface eth0 --auto-attach 'tap-*' --auto-policy 7
  sleep 3
  listen
  guest e2
  sleep 3
  configure "let:8"
  sleep 4
  since=$(now)
  sleep 1
  listened
  if [ "$(open_for e1)" -lt 1000 ]; then
    bad "a guest that may send was not heard, so nothing here proves anything"
  fi
  report "a port that only the prefix names" "$(open_for e2)"
  report "a port that the configuration no longer names" "$(open_for e1 "$since")"
  quiet e1 e2
}

# Another program has the place of the hook, so the port cannot be closed.
occupied() {
  section "new port — it cannot be filtered"
  local other since
  guest g1
  ip netns exec node "$BIN" run --iface tap-g1 --xdp-mode skb >"$WORKDIR/other.log" 2>&1 &
  other=$!
  _AGENTS+=("$other")
  wait_for 20 grep -q 'Velstra is live' "$WORKDIR/other.log" || { bad "cannot take the place"; return; }
  listen
  sleep 1
  configure "g1:7"
  wait_for 10 grep -q 'tap-g1.*taken down' "$LAST_LOG" || bad "the agent does not say so"
  since=$(now)
  sleep 3
  listened
  if [ "$(open_for g1)" -lt 500 ]; then
    bad "the guest was not heard before, so nothing here proves anything"
  fi
  report "a port that cannot be filtered" "$(open_for g1 "$since")"
  kill "$other"
  configure "g1:8"
  wait_for 10 grep -q 'tap-g1 is filtered and up again' "$LAST_LOG" || {
    bad "it stays down"
    grep '^\[' "$LAST_LOG" | tail -12 | sed 's/^/       /'
  }
  listen
  sleep 4
  listened
  if [ "$(open_for g1)" -gt 500 ]; then
    ok "it works once it can be"
  else
    bad "the guest is not heard after that: $(cat "$WORKDIR/heard.txt")"
    nse node ip -br addr show "tap-g1"
  fi
  quiet g1
}

# The last configuration was applied, and then the start fails: the pins of the
# agent before cannot be removed. No hook is left, and no controller answers.
failed() {
  section "new port — the start with the saved configuration fails"
  local since
  guest f1
  configure "f1:8"
  agent_again TERM 0 --iface eth0
  sleep 3
  controller_kill 1
  agent_end TERM
  on_node mount --bind /sys/fs/bpf/velstra /sys/fs/bpf/velstra
  listen
  agent_begin --iface eth0 --persist false --guest-prefix 'tap-*'
  wait_for 20 grep -q 'cannot apply the last configuration' "$LAST_LOG" \
    || bad "the start did not fail, so nothing here proves anything"
  since=$(now)
  sleep 3
  listened
  if [ "$(open_for f1)" -lt 500 ]; then
    bad "a guest that may send was not heard, so nothing here proves anything"
  fi
  report "a guest's port after that" "$(open_for f1 "$since")"
  on_node umount /sys/fs/bpf/velstra
  quiet f1
}

main() {
  require_root
  require_bin
  [ -x "$CTL" ] || { echo "error: missing $CTL — build first" >&2; exit 1; }
  ns_add sw
  nse sw ip link add br0 type bridge
  nse sw ip link set br0 up
  machine node 10
  machine c1 1
  node_keeper || { echo "error: cannot mount a bpffs" >&2; exit 1; }
  mkdir "$WORKDIR/nodes"
  configure ""
  single_controller --config-dir "$WORKDIR/nodes"
  configured_later
  configured_before
  occupied
  reserved
  busy
  automatic
  restarted
  failed
}

main "$@"
summary
