#!/usr/bin/env bash
# An interface that gets its zone after one above it, sourced by run.sh. The
# kernel lets no XDP program onto it then, and the agent has to take the ones
# above off and put them back, without a packet getting past their zones.
#
#   oup (the peer) ---- ow0, ow0.20, ow0.20.30 (or a bond on ow0)  ofw
#
# Each interface is a zone of its own that accepts one port of its own.

scenario_hook_order() {
  local mode
  if ! have python3 || ! have ethtool; then
    section "An interface gets its zone after one above it"
    skip "python3 or ethtool missing; skipping"
    return
  fi
  for mode in auto skb; do
    section "A zone below a VLAN with one ($mode)"
    order_case "$mode" ow0.20 -- ow0
    section "A zone below two VLANs with one ($mode)"
    order_case "$mode" ow0.20.30 ow0.20 -- ow0
    section "A zone between two interfaces with one ($mode)"
    order_case "$mode" ow0.20.30 ow0 -- ow0.20
  done
  order_restart --iface ow0.20.30 --iface ow0.20 --iface ow0
  order_restart --iface ow0
  order_held
  order_other_mode
  order_sorted
  order_vanished
  order_occupied
  order_left_closed
  order_bridge
  ip link add velstrabond0 type bond 2>/dev/null && ip link del velstrabond0 || {
    skip "no bonding driver; skipping the bond"
    return
  }
  order_bond
  order_member
  order_release
  order_empty
}

order_topology() {
  ns_add ofw; ns_add oup
  ip link add ow0 netns ofw type veth peer name os0 netns oup
  nse ofw ethtool -K ow0 rxvlan off txvlan off >/dev/null
  nse oup ethtool -K os0 rxvlan off txvlan off >/dev/null
  order_link ofw ow0 1 1; order_link oup os0 1 2
  nse ofw ip link add link ow0 name ow0.20 type vlan id 20
  nse oup ip link add link os0 name os0.20 type vlan id 20
  order_link ofw ow0.20 2 1; order_link oup os0.20 2 2
  nse ofw ip link add link ow0.20 name ow0.20.30 type vlan id 30
  nse oup ip link add link os0.20 name os0.20.30 type vlan id 30
  order_link ofw ow0.20.30 3 1; order_link oup os0.20.30 3 2
}

order_link() { # namespace interface network host
  nse "$1" ip addr add "10.72.$3.$4/24" dev "$2"; nse "$1" ip link set "$2" up
}

order_gone() { ip netns del ofw; ip netns del oup; }

# The zone of every interface accepts its port and drops the rest.
order_config() { # interface...
  local name
  printf 'default_action = "drop"\nstateful = true\n' >"$WORKDIR/order.toml"
  for name in "$@"; do
    printf '[[interface]]\nname = "%s"\npolicy = %d\n' "$name" "$(order_id "$name")" \
      >>"$WORKDIR/order.toml"
    # A bond and what is to be its member are one zone.
    grep -q "^id = $(order_id "$name")$" "$WORKDIR/order.toml" && continue
    cat >>"$WORKDIR/order.toml" <<-EOF
	[[policy]]
	id = $(order_id "$name")
	default_action = "drop"
	stateful = true
	[[policy.port_rule]]
	proto = "udp"
	port = $((9000 + $(order_id "$name")))
	action = "pass"
	EOF
  done
}

order_id() { # interface: its policy, its network and, from 9000, its port
  case $1 in ow0.20.30) echo 3 ;; ow0.20) echo 2 ;; *) echo 1 ;; esac
}

order_agent() { # mode, then arguments for the agent
  # shellcheck disable=SC2034
  local VELSTRA_E2E_XDP_MODE=$1
  shift
  agent_start ofw -- "$@" --config "$WORKDIR/order.toml" --query-socket "$WORKDIR/order.sock"
}

order_hook() { python3 -B bond-probe.py hook "$WORKDIR/order.sock" "$1" 2>/dev/null; }

order_is_generic() { case "$(order_hook "$1")" in generic*) ;; *) return 1 ;; esac; }

order_reload() { # interface that has to get its hook
  local i
  python3 -B bond-probe.py query "$WORKDIR/order.sock" reload >"$WORKDIR/order-reload"
  for i in $(seq 60); do
    case "$(order_hook "$1")" in native* | generic*) return 0 ;; esac
    sleep 0.1
  done
  return 1
}

# The agent looks at the addresses of the host every two seconds. After a change it
# stops all traffic for a moment, which must not fall into a probe.
order_settled() {
  local seen now still=0
  seen=$(grep -c 'configuration gate closed' "$LAST_LOG")
  for _ in $(seq 60); do
    sleep 0.5
    now=$(grep -c 'configuration gate closed' "$LAST_LOG")
    if [ "$now" = "$seen" ]; then still=$((still + 1)); else still=0; fi
    [ "$still" -lt 6 ] || return 0
    seen=$now
  done
  bad "the agent goes on writing its rules"
}

order_udp() { # label expected address port
  local got
  got="$(python3 -B bond-probe.py udp oup ofw "$3" "$4")"
  if [ "$got" = "$2" ]; then ok "$1"; else bad "$1 [arrived and answered: $got, expected $2]"; fi
}

order_zones() { # interface...
  local name id
  for name in "$@"; do
    id=$(order_id "$name")
    order_udp "$name accepts what its rule names" "10 10" "10.72.$id.1" $((9000 + id))
    order_udp "$name drops the rest" "0 0" "10.72.$id.1" 9009
  done
}

# Nothing may arrive at a port no zone accepts while the hooks move.
order_stream() { # interface that had its zone before
  local id
  id=$(order_id "$1")
  python3 -B bond-probe.py stream oup ofw "10.72.$id.1" 7 $((9000 + id)) 9009 \
    >"$WORKDIR/order-stream" &
  ORDER_STREAM=$!
  sleep 1
}

order_stream_end() {
  local open shut gap
  wait "$ORDER_STREAM"
  read -r _ open gap < <(head -1 "$WORKDIR/order-stream")
  read -r _ shut _ < <(tail -1 "$WORKDIR/order-stream")
  if [ "${open:-0}" -gt 1000 ] && [ "$shut" = 0 ]; then
    ok "nothing gets past the zone above while the hooks move (interrupted for $gap ms)"
  else
    bad "nothing gets past the zone above while the hooks move [accepted: $open, dropped port: $shut]"
  fi
}

order_case() { # mode, interfaces that have a zone, --, the one that gets one
  local mode=$1 last=${*: -1} before=() args=()
  shift
  while [ "$1" != -- ]; do before+=("$1"); args+=(--iface "$1"); shift; done
  order_topology
  order_config "${before[@]}"
  if order_agent "$mode" "${args[@]}"; then
    order_zones "${before[@]}"
    order_stream "${before[0]}"
    order_config "${before[@]}" "$last"
    assert_cmd "$last gets its hook" -- order_reload "$last"
    order_stream_end
    order_zones "${before[@]}" "$last"
    order_open
    agent_stop
  else
    bad "agent start"
  fi
  order_gone
}

order_open() {
  local name
  for name in $(nse ofw ls /sys/class/net); do
    if order_is_closed "$name"; then
      bad "$name is no longer closed"
      return
    fi
  done
  ok "no interface is left closed"
}

# The agent before had hooks on the VLANs only, and pinned them.
order_restart() { # arguments for the next one, which has all in its configuration
  # shellcheck disable=SC2206
  local first=(${ORDER_FIRST:-ow0.20.30 ow0.20}) next=${ORDER_NEXT:-auto} args=() name
  for name in "${first[@]}"; do args+=(--iface "$name"); done
  section "The agent before had hooks on ${first[*]}, the next one is given $* ($next)"
  order_topology
  mkdir -p "$WORKDIR/order-bpf"
  mount -t bpf bpf "$WORKDIR/order-bpf" || { bad "a bpffs to pin state in"; return; }
  cat >"$WORKDIR/order-agent" <<-T
	#!/bin/sh
	mount --bind "$WORKDIR/order-bpf" /sys/fs/bpf && exec "$BIN" "\$@"
	T
  chmod +x "$WORKDIR/order-agent"
  local BIN="$WORKDIR/order-agent" pinned='
[state]
persist = true'
  order_config "${first[@]}"
  echo "$pinned" >>"$WORKDIR/order.toml"
  if order_agent auto "${args[@]}"; then
    agent_stop
    [ -z "${held:-}" ] || order_hold
    order_stream "${first[0]}"
    order_config ow0.20.30 ow0.20 ow0
    echo "$pinned" >>"$WORKDIR/order.toml"
    if order_agent "$next" "$@"; then
      order_stream_end
      order_zones ow0.20.30 ow0.20 ow0
      order_open
      [ "$next" = auto ] || assert_cmd "ow0 has the mode the next agent asks for" -- order_is_generic ow0
      agent_stop
    else
      bad "the agent starts below the hooks of the one before"
      wait "$ORDER_STREAM"
    fi
  else
    bad "agent start"
  fi
  umount "$WORKDIR/order-bpf"
  order_gone
}

# The hook of the agent before is native, and the next one has to be generic.
# The kernel takes no such hook beside it, and here it does not go by itself.
order_other_mode() {
  local held=yes ORDER_HOLD ORDER_NEXT=skb ORDER_FIRST
  for ORDER_FIRST in ow0 "ow0.20 ow0"; do
    ORDER_HOLD=""
    order_restart --iface ow0
    [ -z "$ORDER_HOLD" ] || { kill "$ORDER_HOLD"; wait "$ORDER_HOLD" 2>/dev/null; }
  done
}

# A pinned hook does not go at once when its pin goes. Here it never would,
# because someone else has it open.
order_held() {
  local held=yes ORDER_HOLD=""
  order_restart --iface ow0
  [ -z "$ORDER_HOLD" ] || { kill "$ORDER_HOLD"; wait "$ORDER_HOLD" 2>/dev/null; }
}

order_hold() {
  python3 -B bond-probe.py hold "$WORKDIR"/order-bpf/velstra/links/* >"$WORKDIR/order-hold" &
  ORDER_HOLD=$!
  for _ in $(seq 50); do
    grep -q open "$WORKDIR/order-hold" && return
    sleep 0.1
  done
  bad "the hooks of the agent before are open"
}

order_vlans() { # more VLANs, so that moving their hooks takes a while
  local id
  for id in $(seq 21 28); do
    nse ofw ip link add link ow0 name "ow0.$id" type vlan id "$id"
    nse ofw ip link set "ow0.$id" up
    echo "ow0.$id"
  done
}

order_moves() { # wait until the agent begins to move hooks
  for _ in $(seq 2000); do
    grep -q "attaching below" "$LAST_LOG" && return
    sleep 0.002
  done
}

# The configuration names what is above first, and nothing has a hook yet.
order_sorted() {
  section "Zones named from the top down"
  order_topology
  nse ofw ip link add odummy type dummy
  order_config ow0.20.30 ow0.20 ow0
  if order_agent auto --iface odummy; then
    order_zones ow0.20.30 ow0.20 ow0
    assert_fail "no hook has to come off again" -- grep "attaching below" "$LAST_LOG"
    agent_stop
  else
    bad "agent start"
  fi
  order_gone
}

order_vanished() {
  local vlans i
  section "A VLAN goes away while the zone below it is attached"
  order_topology
  mapfile -t vlans < <(order_vlans)
  order_config ow0.20 "${vlans[@]}"
  nse ofw ip link add odummy type dummy
  if order_agent auto --iface odummy; then
    order_config ow0.20 "${vlans[@]}" ow0
    python3 -B bond-probe.py query "$WORKDIR/order.sock" reload >/dev/null &
    order_moves
    # The hook of ow0.20 comes back last.
    kill -STOP "$LAST_PID"
    nse ofw ip link del ow0.20
    kill -CONT "$LAST_PID"
    assert_cmd "the interface below gets its hook" -- order_reload ow0
    if [ "$(grep -c "attaching below" "$LAST_LOG")" = 1 ]; then ok "at the first try"; else
      bad "at the first try [$(grep -c "attaching below" "$LAST_LOG")]"
    fi
    for i in "${vlans[@]}"; do
      case "$(order_hook "$i")" in generic* | native*) ;; *) bad "$i has its hook again" ;; esac
    done
    order_settled
    order_zones ow0
    order_open
    agent_stop
  else
    bad "agent start"
  fi
  order_gone
}

# The agent before died while the interface was closed, and the next one cannot
# hook it at first.
order_left_closed() {
  local other vlans i closed=""
  section "An interface that was left closed gets its hook later"
  order_topology
  mapfile -t vlans < <(order_vlans)
  nse ofw ip link add odummy type dummy
  printf 'default_action = "pass"\n' >"$WORKDIR/other.toml"
  agent_start ofw -- --iface ow0 --config "$WORKDIR/other.toml" || { bad "agent start"; order_gone; return; }
  other=$LAST_PID
  for _ in $(seq 40); do
    order_config "${vlans[@]}"
    order_agent skb --iface odummy || break
    order_config "${vlans[@]}" ow0
    python3 -B bond-probe.py query "$WORKDIR/order.sock" reload >/dev/null 2>&1 &
    # Let it go on in small steps, not to miss the moment.
    for i in $(seq 400); do
      kill -STOP "$LAST_PID"
      order_is_closed ow0 && { closed=yes; break; }
      kill -CONT "$LAST_PID"
      sleep 0.001
    done
    kill -KILL "$LAST_PID"; wait "$LAST_PID" 2>/dev/null
    [ -z "$closed" ] || break
  done
  order_config ow0
  if [ -n "$closed" ] && order_agent skb --iface odummy; then
    if order_is_closed ow0; then ok "it stays closed without a hook"; else
      bad "it stays closed without a hook"
    fi
    kill -TERM "$other"
    assert_cmd "it gets its hook" -- order_reload ow0
    order_zones ow0
    order_open
    agent_stop
  else
    bad "an interface that is left closed"
  fi
  LAST_PID=$other
  agent_stop
  order_gone
}

order_is_closed() { nse ofw tc filter show dev "$1" ingress 2>/dev/null | found velstra_hold; }

# Someone else's program is on the interface that gets a zone.
order_occupied() {
  local other
  section "An interface that cannot be hooked, below a VLAN with a zone"
  order_topology
  printf 'default_action = "pass"\n' >"$WORKDIR/other.toml"
  agent_start ofw -- --iface ow0 --config "$WORKDIR/other.toml" || { bad "agent start"; order_gone; return; }
  other=$LAST_PID
  order_config ow0.20
  if order_agent skb --iface ow0.20; then
    order_stream ow0.20
    order_config ow0.20 ow0
    if order_reload ow0; then bad "ow0 cannot get a hook"; else ok "ow0 cannot get a hook"; fi
    order_stream_end
    if [ "$(order_hook ow0)" = "none error" ]; then ok "the agent says why"; else
      bad "the agent says why [$(order_hook ow0)]"
    fi
    if [ "$(grep -c "attaching below" "$LAST_LOG")" = 1 ]; then ok "it tries once"; else
      bad "it tries once [$(grep -c "attaching below" "$LAST_LOG")]"
    fi
    order_zones ow0.20
    order_open
    agent_stop
  else
    bad "agent start"
  fi
  LAST_PID=$other
  agent_stop
  order_gone
}

# A port that joins a bridge with a zone, and gets one itself.
order_bridge() {
  section "A new port with a zone, below a bridge with one"
  order_topology
  nse ofw ip addr flush dev ow0.20
  nse ofw ip link add obr type bridge
  nse ofw ip addr add 10.72.2.1/24 dev obr; nse ofw ip link set obr up
  order_config obr
  sed -i 's/port = 9001/port = 9002/' "$WORKDIR/order.toml"
  if order_agent auto --iface obr; then
    nse ofw ip link set ow0.20 master obr
    order_udp "the bridge accepts what its rule names" "10 10" 10.72.2.1 9002
    order_udp "the bridge drops the rest of what comes over a new port" "0 0" 10.72.2.1 9009
    order_stream ow0.20
    order_config obr ow0.20
    # The port accepts one more than the bridge.
    sed -i 's/port = 9001/port = 9002/' "$WORKDIR/order.toml"
    assert_cmd "the port gets its hook" -- order_reload ow0.20
    order_stream_end
    order_udp "the bridge and its port accept what their rules name" "10 10" 10.72.2.1 9002
    order_udp "and drop the rest" "0 0" 10.72.2.1 9009
    order_open
    agent_stop
  else
    bad "agent start"
  fi
  order_gone
}

order_bond_link() {
  nse ofw ip addr flush dev ow0
  nse ofw ip link set ow0 down
  # It gets its name last: a running agent would hook it while it is empty, and
  # then the kernel takes no member that has a program.
  nse ofw ip link add obnew type bond mode active-backup miimon 50
  nse ofw ip link set ow0 master obnew || bad "ow0 becomes a member"
  nse ofw ip link set obnew name obond; nse ofw ip link set ow0 up
  order_link ofw obond 1 1
}

order_bond() {
  section "A zone on a bond below a VLAN with one"
  order_topology
  nse ofw ip link del ow0.20
  order_bond_link
  nse ofw ip link add link obond name ow0.20 type vlan id 20
  order_link ofw ow0.20 2 1
  order_config ow0.20
  if order_agent auto --iface ow0.20; then
    order_zones ow0.20
    order_stream ow0.20
    order_config ow0.20 obond
    assert_cmd "the bond gets its hook" -- order_reload obond
    order_stream_end
    if [ "$(order_hook obond)" = native ]; then ok "natively"; else
      bad "natively [$(order_hook obond)]"
    fi
    order_zones ow0.20 obond
    order_open
    agent_stop
  else
    bad "agent start"
  fi
  order_gone
}

order_is_native() { [ "$(order_hook "$1")" = native ]; }
order_within() { # seconds command...
  local i tries=$(($1 * 5))
  shift
  for i in $(seq "$tries"); do "$@" && return; sleep 0.2; done
  return 1
}
# The kernel lets no card without native mode join a bond with a native program.
order_empty() {
  section "A bond with a zone gets its first member, and loses it"
  order_topology
  nse ofw ip link del ow0.20
  nse ofw ip addr flush dev ow0; nse ofw ip link set ow0 down
  nse ofw ip link add odummy type dummy
  nse ofw ip link add ocard type dummy
  nse ofw ip link add obond type bond mode active-backup miimon 50
  order_link ofw obond 1 1
  order_config obond
  if order_agent auto --iface odummy; then
    assert_cmd "without a member it is filtered" -- order_within 6 order_is_generic obond
    order_stream obond
    assert_cmd "a card joins it" -- nse ofw ip link set ow0 master obond
    nse ofw ip link set ow0 up
    assert_cmd "then it has native mode" -- order_within 6 order_is_native obond
    order_stream_end
    order_zones obond
    nse ofw ip link set ow0 down
    nse ofw ip link set ow0 nomaster
    assert_cmd "without a member it has generic mode again" -- order_within 6 order_is_generic obond
    assert_cmd "a card without native mode joins it" -- nse ofw ip link set ocard master obond
    sleep 2.5
    if order_is_generic obond; then ok "it is filtered in generic mode"; else
      bad "it is filtered in generic mode [$(order_hook obond)]"
    fi
    order_open
    agent_stop
  else
    bad "agent start"
  fi
  order_gone
}

# An interface with a hook becomes a member of a bond.
order_member() {
  section "An interface with a zone becomes a member of a bond with one"
  order_topology
  nse ofw ip link del ow0.20
  order_config ow0
  # Another --iface: the agent takes ow0 from the configuration.
  nse ofw ip link add odummy type dummy
  if order_agent auto --iface odummy; then
    order_zones ow0
    order_config obond
    python3 -B bond-probe.py query "$WORKDIR/order.sock" reload >/dev/null
    order_bond_link
    assert_cmd "the bond gets its hook" -- order_reload obond
    if [ "$(order_hook obond)" = native ]; then ok "natively"; else
      bad "natively [$(order_hook obond)]"
    fi
    order_settled
    order_zones obond
    order_config obond ow0
    if order_reload ow0; then bad "its member gets none"; else ok "its member gets none"; fi
    if [ "$(order_hook ow0)" = "none error" ]; then ok "the agent says why"; else
      bad "the agent says why [$(order_hook ow0)]"
    fi
    order_zones obond
    order_open
    agent_stop
  else
    bad "agent start"
  fi
  order_gone
}

# A bond that is hooked natively takes no member with a program. Without its
# zone and after a restart the interface has none.
order_release() {
  section "An interface leaves its zone for a bond that has a hook"
  order_topology
  nse ofw ip link del ow0.20
  ip link add ow1 netns ofw type veth peer name os1 netns oup
  nse oup ip link set os1 up
  nse ofw ip link add obond type bond mode active-backup miimon 50
  nse ofw ip link set ow1 master obond; nse ofw ip link set ow1 up
  nse ofw ip link set obond up
  order_config ow0 obond
  if order_agent auto --iface obond --iface ow0; then
    order_config obond
    python3 -B bond-probe.py query "$WORKDIR/order.sock" reload >/dev/null
    nse ofw ip link set ow0 down
    assert_fail "the bond does not take it" -- nse ofw ip link set ow0 master obond
    agent_stop
    if order_agent auto --iface obond; then
      assert_cmd "the bond takes it after a restart" -- nse ofw ip link set ow0 master obond
      nse ofw ip link set ow1 down
      nse ofw ip addr flush dev ow0; nse ofw ip link set ow0 up
      order_link ofw obond 1 1
      if [ "$(order_hook obond)" = native ]; then ok "natively"; else
        bad "natively [$(order_hook obond)]"
      fi
      order_settled
      order_zones obond
      agent_stop
    else
      bad "agent start"
    fi
  else
    bad "agent start"
  fi
  order_gone
}
