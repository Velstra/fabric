#!/usr/bin/env bash
# The port of a new guest: what the guest sends before its rules are in force.
#
# Every guest here sends all the time, from the moment its device is there, and
# is refused everything. What it still gets through was sent too early.
#
#   sudo ./tests/e2e/new-port.sh
#
# Needs root (loads eBPF), iproute2, bpftool, python3, a kernel with TCX (6.6), and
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

PORT=7001
# Milliseconds from the first packet of a guest that arrives to the last one. The
# poll that used to find a new port takes up to 2000.
SOON=250
# The first thing an agent does at its start is to close the guests' ports. On an
# idle machine that takes less than SOON as well, on one that is busy with a dozen
# of these tests about 500. An agent that closes them only with its configuration
# needs its programs first, and more than this.
STARTED=1000
RULES=3000 # replaced by as many others, they keep the agent busy
STATEFUL=true # one stateful policy is enough to give every port an egress hook

declare -A NUMBER=()
declare -A FLOOD=()
declare -A CROWD=()
declare -A HEARS=()
declare -A SENDS=()

# Its device exists only once the guest is sending already.
guest() { # name [held: the link stays down on the side of the node]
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
  [ "${2:-}" = held ] || nse node ip link set "tap-$name" up
  nse "$name" ip link set eth0 up
}
quiet() { # name...
  local name
  for name in "$@"; do kill "${FLOOD[$name]}" 2>/dev/null; done
}
# Somebody on the node sends to the guest as well, all the time.
answered() { # name
  local net="10.7.${NUMBER[$1]}"
  ip netns exec "$1" python3 ./probe.py heard "$PORT" >"$WORKDIR/to-$1.txt" &
  HEARS[$1]=$!
  ip netns exec node python3 ./probe.py flood "$PORT" "$net.2" &
  SENDS[$1]=$!
  _AGENTS+=("${HEARS[$1]}" "${SENDS[$1]}")
}
release() { # name
  local n=${NUMBER[$1]}
  nse node ip link set "tap-$1" up
  nse node ip neigh replace "10.7.$n.2" dev "tap-$1" \
    lladdr "02:00:00:07:$(printf '%02x' "$n"):02"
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
silence_of() { # name: ms
  silence_from "10.7.${NUMBER[$1]}.2"
}
silence_from() { awk -v of="$1" '$1 == of { print int($4 * 1000) }' "$WORKDIR/heard.txt"; }
# Sends like a guest, all the time, over a link that the agent has no hook on. If it is
# silent too, the machine has stopped the programs of this test and not the agent a guest.
FREE=10.8.0
unfiltered() {
  ns_add free
  nse node ip link add free0 type veth peer name eth0 netns free
  nse node ip addr add "$FREE.1/24" dev free0
  nse free ip addr add "$FREE.2/24" dev eth0
  nse node ip link set free0 up
  nse free ip link set eth0 up
  ip netns exec free python3 ./probe.py flood "$PORT" "$FREE.1" &
  _AGENTS+=("$!")
}
# Whether a guest that runs was stopped for too long. Says so.
is_stopped() { # ms
  local free
  [ "${1:-99999}" -gt 1000 ] || return 1
  free=$(silence_from "$FREE.2")
  if [ "${free:-99999}" -gt 1000 ]; then
    bad "a guest that runs is silent for ${1:-ever} ms, and a link without a filter for ${free:-ever} ms: this machine is too busy for the test"
  else
    bad "a guest that runs is stopped for ${1:-ever} ms, a link without a filter is silent for $free ms at most"
  fi
  updates
}
updates() {
  grep 'configuration gate\|starts again\|refreshing\|slow phase' "$LAST_LOG" | tail -60 | sed 's/^/       /'
}
last_of() { awk -v of="10.7.${NUMBER[$1]}.2" '$1 == of { print $3 }' "$WORKDIR/heard.txt"; }
longest() { printf '%s\n' "$@" | sort -n | tail -1; }

# interfaces: "name:policy ..."
configure() { # interfaces [rules second-octet]
  local entry i
  {
    printf '[[policy]]\nid = 7\ndefault_action = "drop"\ndrop_icmp = true\nstateful = %s\n' "$STATEFUL"
    printf '[[policy]]\nid = 8\nblocklist = [\n'
    for i in $(seq 1 "${2:-0}"); do printf '"10.%d.%d.0/24",\n' $((${3:-0} + i / 250)) $((i % 250)); done
    printf ']\n'
    printf '[[policy]]\nid = 9\negress_default_drop = true\n' # needs both hooks
    printf '[[policy]]\nid = 10\ndefault_action = "drop"\negress_default_drop = true\n'
    for entry in $1; do
      printf '[[interface]]\nname = "tap-%s"\npolicy = %s\n' "${entry%:*}" "${entry#*:}"
    done
  } >"$WORKDIR/nodes/.n1"
  mv "$WORKDIR/nodes/.n1" "$WORKDIR/nodes/n1.toml"
}
report() { # what ms [limit]
  if [ "$2" -le "${3:-$SOON}" ]; then
    ok "$1: closed after $2 ms"
    [ "$2" -le "$SOON" ] || echo "       more than $SOON ms, which an idle machine needs at most"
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

# However quick the agent is, it learns of a device only after it exists. So who
# creates one leaves the link down until the agent says that it may go up.
held_down() {
  section "new port — its link stays down until the agent has it"
  local name wrong=() passed=()
  agent_again TERM 0 --iface eth0 --guest-prefix 'tap-*' --query-socket "$WORKDIR/query.sock"
  configure "let:8"
  listen
  nse node ip link add other type dummy
  if port_is other waiting && port_is nothing missing; then
    ok "the agent does not vouch for an interface that it does not filter"
  else
    bad "it says $(query port other) of one that it does not filter, $(query port nothing) of none"
  fi
  for name in k1 k2 k3 k4 k5 k6; do guest "$name" held; answered "$name"; done
  for name in k1 k2 k3 k4 k5 k6; do wait_for 5 port_is "tap-$name" closed || wrong+=("$name"); done
  # Nobody has configured these two when their links go up.
  release k5
  release k6
  sleep 2
  configure "let:8 k1:10 k2:10 k3:10 k4:8 k5:8"
  for name in k1 k2 k3 k4; do
    wait_for 10 port_is "tap-$name" filtered && is_down "$name" || wrong+=("$name")
  done
  if [ "${#wrong[@]}" = 0 ]; then
    ok "the agent closes and filters a port while its link is down, and says so"
  else
    bad "not closed or not filtered while the link is down: ${wrong[*]}"
  fi
  local map index
  map=$(agent_map IFACE_POLICY)
  index=$(nse node cat /sys/class/net/tap-k1/ifindex)
  index="$((index & 255)) $((index >> 8 & 255)) $((index >> 16 & 255)) 0"
  # shellcheck disable=SC2086 # four bytes
  bpftool map delete id "$map" key $index
  if [ "$(query port tap-k1)" = "waiting: its policy is not in force" ]; then
    ok "the agent does not vouch for a port that lost its policy"
  else
    bad "it says $(query port tap-k1) of a port without its policy"
  fi
  # shellcheck disable=SC2086
  bpftool map update id "$map" key $index value 10 0 0 0
  port_is tap-k1 filtered || bad "it says $(query port tap-k1) of a port with its policy"
  for name in k1 k2 k3 k4; do release "$name"; done
  wait_for 10 port_is tap-k5 filtered || bad "a port that was closed never gets its rules"
  sleep 3
  listened
  for name in k1 k2 k3 k4 k5 k6; do
    kill -TERM "${HEARS[$name]}"
    wait "${HEARS[$name]}" 2>/dev/null
    kill "${SENDS[$name]}"
  done
  for name in k1 k2 k3 k6; do
    [ -z "$(last_of "$name")" ] || passed+=("from $name")
    [ ! -s "$WORKDIR/to-$name.txt" ] || passed+=("to $name")
  done
  wrong=()
  for name in k4 k5; do
    [ "$(open_for "$name")" -gt 500 ] || wrong+=("from $name")
    [ -s "$WORKDIR/to-$name.txt" ] || wrong+=("to $name")
  done
  if [ "${#wrong[@]}" -gt 0 ]; then
    bad "nothing arrives where the policy lets it, so nothing here proves anything: ${wrong[*]}"
  elif [ "${#passed[@]}" -gt 0 ]; then
    bad "packets pass before the rules are there: ${passed[*]}"
  else
    ok "not one packet passes in either direction before the rules are there"
  fi
  # A new device with an old name.
  nse node ip link del tap-k4
  ns_add k7
  nse node ip link add tap-k4 type veth peer name eth0 netns k7
  if port_is tap-k4 filtered && ! rules_for k4; then
    bad "the agent vouches for a device that it has not seen yet"
  elif wait_for 10 port_is tap-k4 filtered && rules_for k4; then
    ok "a new device with the name of an old one waits for its own filter"
  else
    bad "a new device with the name of an old one never gets its rules"
  fi
  nse node ip link del tap-k4
  nse node ip link del other
  quiet k1 k2 k3 k4 k5 k6
}
port_is() { # name, answer without its reason
  local answer
  answer=$(query port "$1")
  [ "${answer%%:*}" = "$2" ]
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
    guest "w$name"
    names+=("w$name")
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
  report "the port of a guest that started without an agent" "$(open_for d1 "$since")" "$STARTED"
  for name in d2 d3 d4 d5 d6 d7 d8 d9; do open+=("$(open_for "$name" "$since")"); done
  report "ports that appear during the start" "$(longest "${open[@]}")" "$STARTED"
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

# The configuration also names ports that have no device. The agent asks the kernel
# for each of them, several times and with the packet gate closed.
many_missing() {
  section "new port — a hundred others have no device"
  local n names="x0:8" since
  for n in $(seq 1 100); do names+=" absent$n:8"; done
  configure "$names"
  # An agent that takes long is busy with these names first.
  sleep 25
  since=${EPOCHREALTIME/[.,]/}
  guest x0
  wait_for 20 rules_for x0 || { bad "the port never gets its rules"; quiet x0; return; }
  since=$(((${EPOCHREALTIME/[.,]/} - since) / 1000))
  quiet x0
  # Until the next look at the interfaces 2000 ms can pass.
  if [ "$since" -le 4000 ]; then
    ok "it has its rules after $since ms"
  else
    bad "it has its rules only after $since ms"
  fi
}

# While its maps are written the agent stops the whole node. A port that appears
# meanwhile is no reason to keep it stopped until the next poll.
in_a_row() {
  section "new port — many of them, one after the other"
  local n names="r0:8" arriving=() open=() rewrites silence
  for n in $(seq 1 24); do names+=" s$n:7"; done
  guest r0
  configure "$names"
  wait_for 20 rules_for r0 || { bad "the port never gets its rules"; quiet r0; return; }
  sleep 3
  rewrites=$(grep -c 'gate closed for a full rewrite' "$LAST_LOG")
  listen
  sleep 1
  for n in $(seq 1 24); do
    guest "s$n"
    arriving+=("s$n")
    sleep 0.3
  done
  sleep 3
  listened
  rewrites=$(($(grep -c 'gate closed for a full rewrite' "$LAST_LOG") - rewrites))
  silence=$(silence_of r0)
  [ "$rewrites" -ge 3 ] || bad "only $rewrites updates, so nothing here proves anything"
  is_stopped "$silence" ||
    ok "a guest that runs is never stopped for more than $silence ms, in $rewrites updates"
  for n in "${arriving[@]}"; do open+=("$(open_for "$n")"); done
  report "the ports that appear" "$(longest "${open[@]}")"
  if grep -q 'configuration gate open again after [0-9]* ms' "$LAST_LOG"; then
    ok "the log says how long"
  else
    bad "the log does not say how long"
  fi
  quiet r0 "${arriving[@]}"
}

# An address that changes while the maps are written makes them wrong. They are
# written again at once, and not only when the agent looks at the host again.
address_meanwhile() {
  section "new port — an address changes during an update"
  local round again silence
  guest q0
  configure "q0:8"
  wait_for 20 rules_for q0 || { bad "the port never gets its rules"; quiet q0; return; }
  sleep 3
  again=$(grep -c 'starts again' "$LAST_LOG")
  at_each_update another_address
  listen
  sleep 1
  for round in 1 2 3 4 5; do
    configure "q0:8" "$RULES" $((round * 20))
    sleep 5
  done
  listened
  updates_go_on
  again=$(($(grep -c 'starts again' "$LAST_LOG") - again))
  silence=$(silence_of q0)
  if is_stopped "$silence"; then
    :
  elif [ "$again" -lt 2 ]; then
    bad "only $again updates were hit, so nothing here proves anything"
  else
    ok "a guest that runs is never stopped for more than $silence ms, $again updates were hit"
  fi
  quiet q0
}
# The same for addresses that a network of the interface covers. The agent adds
# them without stopping the node, and that must hold if more of them come while it
# does so, as when a pair of routers changes roles.
more_addresses() {
  section "new port — more addresses while the agent adds some"
  local round n seen hit silence
  guest j0
  configure "j0:8"
  wait_for 20 rules_for j0 || { bad "the port never gets its rules"; quiet j0; return; }
  nse node ip addr add 10.50.0.1/16 dev tap-j0
  sleep 5
  hit=$(grep -c 'while its addresses were added' "$LAST_LOG")
  listen
  sleep 1
  for round in $(seq 1 8); do
    [ "$(grep -c 'while its addresses were added' "$LAST_LOG")" -lt $((hit + 2)) ] || break
    # This one it writes its maps for, which tells when it looks at the host.
    seen=$(grep -c 'full rewrite (host addresses' "$LAST_LOG")
    nse node ip addr add "10.51.0.$round/32" dev tap-j0
    until [ "$(grep -c 'full rewrite (host addresses' "$LAST_LOG")" -gt "$seen" ]; do sleep 0.01; done
    sleep 1.92
    python3 -c '
import sys, time
for n in range(1, 101):
    print(f"addr add 10.50.{sys.argv[1]}.{n}/16 dev tap-j0", flush=True)
    time.sleep(0.001)
' "$round" | nse node ip -batch -
    sleep 3
  done
  listened
  hit=$(($(grep -c 'while its addresses were added' "$LAST_LOG") - hit))
  silence=$(silence_of j0)
  if is_stopped "$silence"; then
    :
  elif [ "$hit" -lt 1 ]; then
    bad "the agent was never hit, so nothing here proves anything"
  else
    ok "a guest that runs is never stopped for more than $silence ms, the agent was hit $hit times"
  fi
  quiet j0
}
another_address() { echo "addr add 10.7.${NUMBER[q0]}.$((99 + $1))/32 dev tap-q0"; }

# A guest that stops during an update takes its device along. The update goes on
# without it.
removed_meanwhile() {
  section "new port — another one goes away during an update"
  local round names="v0:8" failed again silence
  for round in 1 2 3 4 5; do guest "v$round"; names+=" v$round:8"; done
  guest v0
  configure "$names"
  for round in 0 1 2 3 4 5; do
    wait_for 20 rules_for "v$round" || {
      bad "the ports never get their rules"
      quiet v0 v1 v2 v3 v4 v5
      return
    }
  done
  sleep 3
  failed=$(grep -c 'failed to apply' "$LAST_LOG")
  again=$(grep -c 'starts again' "$LAST_LOG")
  at_each_update one_less
  listen
  sleep 1
  for round in 1 2 3 4 5; do
    configure "$names" "$RULES" $((round * 20))
    sleep 5
  done
  listened
  updates_go_on
  failed=$(($(grep -c 'failed to apply' "$LAST_LOG") - failed))
  again=$(($(grep -c 'starts again' "$LAST_LOG") - again))
  silence=$(silence_of v0)
  if is_stopped "$silence"; then
    :
  elif [ "$failed" -gt 0 ]; then
    bad "$failed updates fail"
    grep 'failed to apply' "$LAST_LOG" | tail -2 | cut -c1-600 | sed 's/^/       /'
    updates
  elif [ "$again" -lt 2 ]; then
    bad "only $again updates were hit, so nothing here proves anything"
  else
    ok "a guest that runs is never stopped for more than $silence ms, $again updates were hit"
  fi
  quiet v0 v1 v2 v3 v4 v5
}
one_less() { echo "link del tap-v$1"; }

# Runs a function with 1, 2, ... whenever the agent begins to write its maps for
# another configuration, and gives what it prints to `ip` in the node. An update is
# over soon: `ip` runs already and waits for a line, and `tail` would look only once
# a second on some file systems.
at_each_update() { # function
  (
    tail -n 0 -f -s 0.002 "$LAST_LOG" | {
      n=0
      while read -r line; do
        [[ $line == *"gate closed for a full rewrite (configuration changed)"* ]] || continue
        n=$((n + 1))
        "$1" "$n"
      done
    } | nse node ip -force -batch -
  ) &
  FOLLOWER=$!
  _AGENTS+=("$FOLLOWER")
}
updates_go_on() {
  pkill -P "$FOLLOWER"
  kill "$FOLLOWER" 2>/dev/null
}

# The agent gives a port its egress hook and then finds that the host has changed.
# Until it tries again, the port is closed. No packet shows whether its egress
# hook enforces the rules after that: some never meet it.
during_an_update() {
  section "new port — its device comes while the agent writes its maps"
  local n names="u0:9" closed=()
  for n in $(seq 1 40); do names+=" u$n:9"; ns_add "u$n"; done
  guest u0
  configure "$names"
  wait_for 20 rules_for u0 || { bad "the port never gets its rules"; quiet u0; return; }
  sleep 3
  at_each_update more_ports
  for n in $(seq 1 $((40 / AT_ONCE))); do
    configure "$names" "$RULES" $((n % 2 * 20))
    sleep 3
    [ "$(updates_hit)" -lt 2 ] || break
  done
  sleep 2
  updates_go_on
  for n in $(seq 1 40); do
    nse node test -e "/sys/class/net/tap-u$n" || continue
    # What one port got as time, the others had as well.
    if ! filters_egress "u$n" && { [ "${#closed[@]}" -gt 0 ] || ! wait_for 5 filters_egress "u$n"; }; then
      closed+=("u$n")
      hooks_of "u$n" | sed "s/^/       /"
    fi
    nse node ip link del "tap-u$n"
  done
  if [ "${#closed[@]}" -gt 0 ]; then
    bad "the egress of ${closed[*]} does not run the rules"
  elif [ "$(updates_hit)" -lt 1 ]; then
    bad "no update was hit, so nothing here proves anything"
  else
    ok "the ports run the rules at their egress, $(updates_hit) updates were hit"
  fi
  quiet u0
}
# The agent closes new ports one by one, and lets the update go on after each. One that
# comes alone is nearly always closed before the update gets to the hooks, or comes too
# late. Of several at once some are still open then, however fast the machine is.
AT_ONCE=5
more_ports() { # update
  local n
  for ((n = ($1 - 1) * AT_ONCE + 1; n <= $1 * AT_ONCE; n++)); do
    echo "link add tap-u$n type veth peer name eth0 netns u$n"
    echo "link set tap-u$n up"
  done
}
updates_hit() {
  awk '/gate closed for a full rewrite/ { update++ }
    /attached egress firewall to tap-u/ { hooked[$NF] = 1 }
    /tap-u[0-9]*: closed until/ { sub(/.* tap-/, "tap-"); sub(/:.*/, ""); if (hooked[$0]) hit[update] = 1 }
    END { for (update in hit) n++; print n + 0 }' "$LAST_LOG"
}
hooks_of() { nse node bpftool net show dev "tap-$1" | grep "tap-$1("; }
filters_egress() { [[ $(hooks_of "$1") == *"egress velstra_egress "* ]]; }
rules_for() { nse node ip -details link show "tap-$1" | found 'name velstra '; }

# No program can be attached to the egress of its port any more.
crowd() { # name
  nse node tc qdisc add dev "tap-$1" clsact 2>/dev/null
  nse node tc filter add dev "tap-$1" egress prio 1 protocol ip matchall action pass
  ip netns exec node python3 ./probe.py crowd "tap-$1" >"$WORKDIR/crowd-$1.txt" &
  CROWD[$1]=$!
  _AGENTS+=("$!")
  wait_for 5 test -s "$WORKDIR/crowd-$1.txt" || bad "cannot take the places at tap-$1"
}
uncrowd() { # name
  kill "${CROWD[$1]}"
  wait "${CROWD[$1]}" 2>/dev/null
  nse node tc filter del dev "tap-$1" egress prio 1
}
# Whoever starts a guest waits for another program than this one.
runs_closed() { nse node ip -details link show "tap-$1" | found 'name velstra_closed'; }
is_up() { nse node ip -br link show "tap-$1" | found '[<,]UP[,>]'; }
is_down() { ! is_up "$1"; }
sends() { # name: whether it is heard now
  local since
  listen
  sleep 1
  since=$(now)
  sleep 1
  listened
  [ "$(open_for "$1" "$since")" -gt 500 ]
}

# Each port gets what it can get, whatever the others lack. First in an update,
# then when the agent looks again, then under another agent.
one_by_one() {
  section "new port — another one lacks a hook"
  local before
  agent_again TERM 0 --iface eth0
  wait_for 20 live || { start_failed; return; }
  guest h1; guest h2; guest h3
  crowd h1; crowd h2
  configure "h1:9 h2:9 h3:9"
  if wait_for 10 grep -q 'attached config interface tap-h3' "$LAST_LOG" && sends h3; then
    ok "an update reaches the others"
  else
    bad "an update does not reach the others"
  fi
  if is_down h1 && is_down h2 && runs_closed h1 && ! runs_closed h3 \
    && ! grep -q 'failed to apply' "$LAST_LOG"; then
    ok "the ports without a hook are down, and do not look ready"
  else
    bad "the ports without a hook are up or look ready, or nothing was applied"
    nse node ip -details link show tap-h1 | sed 's/^/       /'
  fi
  sleep 3
  before=$(grep 'tap-h1' "$LAST_LOG" | grep 'velstra\] ' | tail -1)
  if [[ $before == *"Taken down"*tap-h1*tap-h2* && $before != *"Nothing filters"* && $before != *Closed*tap-h* ]]; then
    ok "the status says so once"
  else
    bad "the status says: $before"
  fi
  uncrowd h2
  if wait_for 10 is_up h2 && sends h2 && is_down h1; then
    ok "one that gets its hook works, while another one still waits"
  else
    bad "one that could get its hook waits for the other"
  fi

  # It has worked so far, and only now needs the hook.
  STATEFUL=false
  guest h4
  configure "h1:9 h2:9 h3:9 h4:8"
  wait_for 10 grep -q 'attached config interface tap-h4' "$LAST_LOG" && sends h4 || bad "h4 gets no rules"
  nse node bpftool net show dev tap-h4 | found velstra_egress \
    && bad "h4 has the hook already, so nothing here proves anything"
  crowd h4
  configure "h1:9 h2:9 h3:9 h4:9"
  if wait_for 10 is_down h4 && sleep 3 && is_down h4 && sends h3; then
    ok "one that worked without the hook goes down once it needs it, and stays down"
  else
    bad "one that worked without the hook stays up although it needs it"
  fi
  uncrowd h4
  if wait_for 10 is_up h4 && sends h4; then
    ok "it works again with the hook"
  else
    bad "it stays down although it can get its hook"
  fi

  agent_end KILL
  uncrowd h1
  # An earlier device with this name was taken down. This one is down for another
  # reason.
  nse node ip link set tap-h2 down
  on_node mkdir "/sys/fs/bpf/velstra/down/99999-$(printf tap-h2 | od -An -tx1 | tr -d ' \n')" \
    || bad "cannot leave a note about an earlier device"
  agent_begin --iface eth0
  wait_for 20 live || { start_failed; return; }
  if wait_for 10 is_up h1 && sends h1; then
    ok "the next agent brings up what this one took down"
  else
    bad "a port that an agent took down stays down under the next one"
  fi
  if is_down h2 && [ -z "$(on_node ls /sys/fs/bpf/velstra/down)" ]; then
    ok "it leaves a new device with an old name as it is"
  else
    bad "it brings up a device that nobody took down, or keeps the note"
  fi
  quiet h1 h2 h3 h4
  STATEFUL=true
}

# A port that only its prefix names does not wait for another one either.
one_by_one_automatic() {
  section "new port — another one with the prefix lacks a hook"
  agent_end TERM
  guest i1
  crowd i1
  guest i2
  configure "let:8"
  agent_begin --iface eth0 --auto-attach 'tap-*' --auto-policy 9
  wait_for 20 live || { start_failed; return; }
  if wait_for 10 grep -q 'auto-attached tap-i2' "$LAST_LOG" && sends i2; then
    ok "the others get theirs"
  else
    bad "the others get none"
  fi
  if is_down i1; then ok "it is down"; else bad "it is up"; fi
  uncrowd i1
  if wait_for 10 is_up i1 && sends i1; then ok "it works once it can be filtered"; else bad "it stays down"; fi
  quiet i1 i2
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
  command -v bpftool >/dev/null 2>&1 || { echo "error: bpftool not found" >&2; exit 1; }
  ns_add sw
  nse sw ip link add br0 type bridge
  nse sw ip link set br0 up
  machine node 10
  machine c1 1
  node_keeper || { echo "error: cannot mount a bpffs" >&2; exit 1; }
  unfiltered
  mkdir "$WORKDIR/nodes"
  configure ""
  single_controller --config-dir "$WORKDIR/nodes"
  configured_later
  configured_before
  many_missing
  in_a_row
  address_meanwhile
  more_addresses
  removed_meanwhile
  during_an_update
  occupied
  one_by_one
  one_by_one_automatic
  reserved
  held_down
  busy
  automatic
  restarted
  failed
}

main "$@"
summary
