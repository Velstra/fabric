#!/usr/bin/env bash
# A zone on a bond, sourced by run.sh. Native XDP on a bond runs on its members,
# and what is configured for the bond has to hold there.
#
#   bup (the peer) ==== members ==== bond0, bond0.20  bfw  bi0 ---- bin (inside)
#
# The bond and its VLAN are zones of their own that accept different ports, and
# the policy of everything else is the opposite of what they do with the rest.

scenario_bond() {
  local mode action
  if ! have python3 || ! have bpftool || ! have ethtool; then
    section "A zone on a bond"
    skip "python3, bpftool or ethtool missing; skipping"
    return
  fi
  ip link add velstrabond0 type bond 2>/dev/null && ip link del velstrabond0 || {
    section "A zone on a bond"
    skip "no bonding driver; skipping"
    return
  }
  for mode in active-backup 802.3ad; do
    for action in pass drop; do
      section "A zone on a bond: $mode, everything else is \"$action\""
      bond_topology "$mode"
      bond_config "$action"
      if bond_agent; then
        bond_settle
        bond_zones
        bond_inside
        bond_tags
        bond_fence
        bond_member "$mode"
        agent_stop
      else
        bad "agent start"
      fi
      bond_gone
    done
  done
  bond_forward
  bond_vlan_only
  bond_generic
  bond_restart
}

bond_topology() { # mode of the bond
  local i
  ns_add bfw; ns_add bup; ns_add bin
  # Strict source validation asks the kernel's routing, which answers a router.
  nse bfw sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  if [ "$1" = 802.3ad ]; then
    nse bfw ip link add bond0 type bond mode "$1" miimon 50 lacp_rate fast
    nse bup ip link add sw0 type bond mode "$1" miimon 50 lacp_rate fast
  else
    nse bfw ip link add bond0 type bond mode "$1" miimon 50
    nse bup ip link add sw0 type bridge
  fi
  for i in 0 1 2; do
    ip link add bm$i netns bfw type veth peer name bs$i netns bup
    # The tag of a VLAN belongs into the frame, as on a wire.
    nse bfw ethtool -K bm$i rxvlan off txvlan off >/dev/null
    nse bup ethtool -K bs$i rxvlan off txvlan off >/dev/null
  done
  bond_enslave 0; bond_enslave 1
  nse bup ethtool -K sw0 txvlan off >/dev/null 2>&1
  nse bfw ip link set bond0 up; nse bup ip link set sw0 up
  nse bfw ip link add link bond0 name bond0.20 type vlan id 20
  nse bup ip link add link sw0 name sw0.20 type vlan id 20
  nse bfw ip link set bond0.20 up; nse bup ip link set sw0.20 up
  nse bfw ip addr add 10.71.1.1/24 dev bond0; nse bup ip addr add 10.71.1.2/24 dev sw0
  # One source that is blocked, and one of the network behind the host.
  nse bup ip addr add 10.71.1.66/24 dev sw0; nse bup ip addr add 10.71.3.77/32 dev sw0
  nse bfw ip addr add 10.71.2.1/24 dev bond0.20; nse bup ip addr add 10.71.2.2/24 dev sw0.20
  add6 bfw bond0 fd71:1::1/64; add6 bup sw0 fd71:1::2/64
  # With its offloads on: large segments whose checksum is left to the hardware.
  ip link add bi0 netns bfw type veth peer name bh0 netns bin
  nse bfw ip addr add 10.71.3.1/24 dev bi0; nse bin ip addr add 10.71.3.2/24 dev bh0
  nse bfw ip link set bi0 up; nse bin ip link set bh0 up
  nse bin ip route add default via 10.71.3.1
  # The peer reaches one address inside over the bond and the other over the VLAN.
  nse bin ip addr add 10.71.3.3/24 dev bh0
  nse bup ip route add 10.71.3.2/32 via 10.71.1.1; nse bup ip route add 10.71.3.3/32 via 10.71.2.1
  # The zone validates sources; finding the neighbour is not what is tested here.
  nse bfw ip neigh replace fd71:1::2 dev bond0 lladdr "$(nse bup cat /sys/class/net/sw0/address)"
  nse bup ip neigh replace fd71:1::1 dev sw0 lladdr "$(nse bfw cat /sys/class/net/bond0/address)"
  for i in $(seq 100); do
    [ "$1" != 802.3ad ] || nse bfw grep -q "Number of ports: 2" /proc/net/bonding/bond0 &&
      nse bup ping -c1 -W1 10.71.2.1 >/dev/null 2>&1 && return
    sleep 0.1
  done
  bad "the bond carries traffic before the agent starts"
}

bond_enslave() { # number of the member
  nse bfw ip link set "bm$1" down; nse bup ip link set "bs$1" down
  nse bfw ip link set "bm$1" master bond0; nse bup ip link set "bs$1" master sw0
  nse bfw ip link set "bm$1" up; nse bup ip link set "bs$1" up
}

bond_gone() { local n; for n in bfw bup bin; do ip netns del "$n"; done; }

bond_config() { # pass|drop, for what is in no zone
  cat >"$WORKDIR/bond.toml" <<-EOF
	default_action = "$1"
	stateful = true
	[[policy]]
	id = 1
	default_action = "drop"
	stateful = true
	source_validation = "strict"
	blocklist = ["10.71.1.66/32"]
	[[policy.port_rule]]
	proto = "udp"
	port = 9001
	action = "pass"
	[[policy.port_rule]]
	proto = "tcp"
	port = 9003
	action = "pass"
	[[policy.port_rule]]
	proto = "udp"
	port = 9004
	action = "pass"
	[[policy]]
	id = 2
	default_action = "drop"
	stateful = true
	[[policy.port_rule]]
	proto = "udp"
	port = 9002
	action = "pass"
	[[policy]]
	id = 3
	default_action = "pass"
	stateful = true
	[[interface]]
	name = "bond0"
	policy = 1
	masquerade = true
	[[interface]]
	name = "bond0.20"
	policy = 2
	[[interface]]
	name = "bi0"
	policy = 3
	[[port_forward]]
	policy = 1
	proto = "tcp"
	port = 9003
	dst_ip = "10.71.3.2"
	[[port_forward]]
	policy = 1
	proto = "udp"
	port = 9004
	dst_ip = "10.71.3.2"
	EOF
}

# The bond natively, the VLAN as it can.
bond_agent() {
  # shellcheck disable=SC2034
  local VELSTRA_E2E_XDP_MODE=auto
  bond_start || return 1
  assert_cmd "the program runs natively on the bond" -- \
    grep -q "attached to bond0 in Driver mode" "$LAST_LOG"
}

bond_start() {
  agent_start bfw -- --iface bond0 --iface bond0.20 --iface bi0 --config "$WORKDIR/bond.toml" \
    --query-socket "$WORKDIR/bond.sock"
}

# Attaching to the members can interrupt them, and LACP then negotiates again,
# which it notices only after its timeout of three seconds.
bond_settle() {
  local good=0
  for _ in $(seq 40); do
    if [ "$(python3 -B bond-probe.py udp bup bfw 10.71.1.1 9001)" = "10 10" ]; then
      good=$((good + 1))
    else
      good=0
    fi
    [ "$good" -lt 8 ] || return
  done
}

bond_udp() { # label expected(arrived answered) client server address port [source]
  local label=$1 want=$2 got
  shift 2
  got="$(python3 -B bond-probe.py udp "$@")"
  if [ "$got" = "$want" ]; then ok "$label"; else
    bad "$label [arrived and answered: $got, expected $want]"
  fi
}

bond_tcp() { # label expected-peer client server address port
  local label=$1 want=$2 got
  shift 2
  got="$(python3 -B bond-probe.py tcp "$@")"
  if [ "$got" = "ok $want" ]; then ok "$label"; else bad "$label [$got, expected ok $want]"; fi
}

bond_zones() {
  bond_udp "the zone of the bond accepts what its rule names" "10 10" bup bfw 10.71.1.1 9001
  bond_udp "it drops the rest" "0 0" bup bfw 10.71.1.1 9002
  bond_udp "IPv6: it accepts what its rule names" "10 10" bup bfw fd71:1::1 9001
  bond_udp "IPv6: it drops the rest" "0 0" bup bfw fd71:1::1 9002
  bond_udp "its blocklist holds" "0 0" bup bfw 10.71.1.1 9001 10.71.1.66
  bond_udp "a source that belongs elsewhere is dropped" "0 0" bup bfw 10.71.1.1 9001 10.71.3.77
  bond_udp "a VLAN on the bond has its own zone" "10 10" bup bfw 10.71.2.1 9002
  bond_udp "which does not accept what that of the bond does" "0 0" bup bfw 10.71.2.1 9001
  bond_udp "routed traffic is judged by the zone of the bond" "10 10" bup bin 10.71.3.2 9001
  bond_udp "which drops the rest of it" "0 0" bup bin 10.71.3.2 9002
  bond_udp "and by that of the VLAN it came over" "0 0" bup bin 10.71.3.3 9001
  bond_udp "which accepts what its own rule names" "10 10" bup bin 10.71.3.3 9002
  bond_udp "the host gets answers over the bond" "10 10" bfw bup 10.71.1.2 9100
}

bond_inside() {
  bond_udp "a masqueraded sender gets answers" "10 10" bin bup 10.71.1.2 9100
  bond_tcp "masqueraded TCP in large segments" 10.71.1.1 bin bup 10.71.1.2 9101
  bond_tcp "a port forward on the bond" 10.71.1.2 bup bin 10.71.1.1 9003
}

bond_hook() { # mode of the bond, and "warning" with one
  local got
  got="$(python3 -B bond-probe.py hook "$WORKDIR/bond.sock" bond0)"
  if [ "$got" = "$1" ]; then ok "the agent names the hook of the bond: $1"; else
    bad "the agent names the hook of the bond: $1 [$got]"
  fi
}

# Without the tag in the frame a VLAN cannot be told from the bond.
bond_tags() {
  bond_hook native
  nse bfw ethtool -K bm0 rxvlan on >/dev/null
  for _ in $(seq 30); do
    grep -q "bm0 below bond0 takes VLAN tags out" "$LAST_LOG" && break
    sleep 0.1
  done
  bond_hook "native warning"
  nse bfw ethtool -K bm0 rxvlan off >/dev/null
}

# What an HA standby does: the bond is fenced and there is no lease.
bond_fence() {
  local program map id=
  program="$(nse bfw ip -d link show dev bond0 | sed -n 's/.*prog\/xdp id \([0-9]*\).*/\1/p')"
  for map in $(bpftool prog show id "$program" -j | python3 -c \
    'import json, sys; print(*json.load(sys.stdin)["map_ids"])'); do
    bpftool map show id "$map" | found "name HA_IFACES " && id=$map
  done
  [ -n "$id" ] || { bad "the map of the fenced interfaces"; return; }
  map="$(nse bfw cat /sys/class/net/bond0/ifindex)"
  map="$(printf '%d %d %d %d' $((map & 255)) $((map >> 8 & 255)) $((map >> 16 & 255)) 0)"
  # shellcheck disable=SC2086
  bpftool map update id "$id" key $map value 1
  bond_udp "a fenced bond lets nothing in" "0 0" bup bfw 10.71.1.1 9001
  # shellcheck disable=SC2086
  bpftool map delete id "$id" key $map >/dev/null
  bond_udp "until it is no longer fenced" "10 10" bup bfw 10.71.1.1 9001
}

# The kernel puts the program on a new member at once, before the agent sees it.
# It takes the program off a leaving one before that is out of the bond, so a
# member has to be down first, or a packet can come in without having been judged.
bond_member() { # mode
  local pid open shut
  python3 -B bond-probe.py stream bup bfw 10.71.1.1 6 9001 9002 >"$WORKDIR/bond-stream" &
  pid=$!
  sleep 1
  bond_enslave 2
  sleep 2
  nse bfw ip link set bm0 down; nse bfw ip link set bm1 down
  nse bfw ip link set bm0 nomaster; nse bfw ip link set bm1 nomaster
  nse bup ip link set bs0 nomaster; nse bup ip link set bs1 nomaster
  wait "$pid"
  read -r _ open _ < <(grep ^9001 "$WORKDIR/bond-stream")
  read -r _ shut _ < <(grep ^9002 "$WORKDIR/bond-stream")
  note "while the members change: $(tr '\n' ';' <"$WORKDIR/bond-stream") (port, arrived, longest gap in ms)"
  if [ "${open:-0}" -gt 1000 ] && [ "$shut" = 0 ]; then
    ok "nothing slips past the zone while the members change"
  else
    bad "nothing slips past the zone while the members change [accepted: $open, dropped port: $shut]"
  fi
  bond_udp "the zone holds on a member that joined later" "10 10" bup bfw 10.71.1.1 9001
  bond_udp "and drops the rest there" "0 0" bup bfw 10.71.1.1 9002
  bond_udp "as does that of the VLAN" "0 0" bup bfw 10.71.2.1 9001
}

# The network behind the host is in the zone of the VLAN, and the zone of the
# bond forwards a port to it.
bond_forward() {
  section "A zone on a bond: a port forward into the zone of its VLAN"
  bond_topology "${1:-active-backup}"
  bond_config pass
  # Without source validation, which refuses the VLAN's senders on the bond.
  sed -i '/^name = "bi0"$/{n;s/3/2/};/^source_validation/d' "$WORKDIR/bond.toml"
  if bond_agent; then
    bond_settle
    bond_udp "the port is forwarded for the bond" "10 10" bup bin 10.71.1.1 9004
    bond_udp "and not for the VLAN" "0 0" bup bin 10.71.2.1 9004
    agent_stop
  else
    bad "agent start"
  fi
  bond_gone
}

# A VLAN with a zone on a bond without one.
bond_vlan_only() {
  # shellcheck disable=SC2034
  local VELSTRA_E2E_XDP_MODE=auto
  section "A zone on a VLAN whose bond has none"
  bond_topology active-backup
  bond_config pass
  python3 -c 'import sys
text = open(sys.argv[1]).read()
bond = text.index("[[interface]]\nname = \"bond0\"")
open(sys.argv[1], "w").write(text[:bond] + text[text.index("[[interface]]", bond + 1):])' \
    "$WORKDIR/bond.toml"
  if agent_start bfw -- --iface bond0.20 --iface bi0 --config "$WORKDIR/bond.toml"; then
    bond_udp "the zone of the VLAN accepts what its rule names" "10 10" bup bfw 10.71.2.1 9002
    bond_udp "it drops the rest" "0 0" bup bfw 10.71.2.1 9001
    bond_udp "routed traffic too" "0 0" bup bin 10.71.3.3 9001
    bond_udp "the bond is not filtered" "10 10" bup bfw 10.71.1.1 9002
    agent_stop
  else
    bad "agent start"
  fi
  bond_gone
}

# A bond in a mode for which the kernel has no native XDP.
bond_generic() {
  section "A zone on a bond without native XDP"
  bond_topology balance-tlb
  bond_config pass
  if VELSTRA_E2E_XDP_MODE=auto bond_start; then
    bond_generic_zone
    bond_inside
    agent_stop
  else
    bad "agent start"
  fi
  bond_gone
}

# The zone of the bond in generic mode, and the warning about its VLAN.
bond_generic_zone() {
  bond_udp "the zone of the bond accepts what its rule names" "10 10" bup bfw 10.71.1.1 9001
  bond_udp "it drops the rest" "0 0" bup bfw 10.71.1.1 9002
  bond_udp "routed traffic too" "0 0" bup bin 10.71.3.2 9002
  for _ in $(seq 30); do
    grep -q "bond0 runs in generic XDP mode" "$LAST_LOG" && break
    sleep 0.1
  done
  bond_hook "generic warning"
}

# With pinned hooks, and with OLD_BIN from an older agent. A pin of an agent that
# ran in generic mode keeps that mode: the kernel cannot change it in place.
bond_restart() {
  local old
  for old in "$BIN" ${OLD_BIN:+"$OLD_BIN"}; do
    bond_replace "$old" auto
    bond_replace "$old" skb
  done
}

bond_replace() { # the agent before, its mode
  local new=$BIN pid old=
  [ "$1" = "$new" ] || old=1
  section "A zone on a bond: the agent is replaced ($(basename "$1"), $2)"
  bond_topology active-backup
  bond_config pass
  printf '[state]\npersist = true\n' >>"$WORKDIR/bond.toml"
  mkdir -p "$WORKDIR/bond-bpf"
  mount -t bpf bpf "$WORKDIR/bond-bpf" || { bad "a bpffs to pin state in"; bond_gone; return; }
  BIN="$WORKDIR/bond-agent"
  bond_binary "$1"
  if OLD=$old VELSTRA_E2E_XDP_MODE=$2 bond_start; then
    agent_stop
    python3 -B bond-probe.py stream bup bfw 10.71.1.1 8 9001 9002 >"$WORKDIR/bond-stream" &
    pid=$!
    sleep 1
    bond_binary "$new"
    VELSTRA_E2E_XDP_MODE=auto bond_start || bad "agent start"
    assert_cmd "the hook on the bond is taken over" -- \
      grep -q "adopted the pinned XDP attachment on bond0" "$LAST_LOG"
    wait "$pid"
    note "during the start: $(tr '\n' ';' <"$WORKDIR/bond-stream") (port, arrived, longest gap in ms)"
    # The hook of an older agent judges in its own way until it is taken over.
    if [ "$1" = "$new" ]; then
      assert_cmd "nothing slips past the zone during the start" -- \
        grep -q "^9002 0 " "$WORKDIR/bond-stream"
    fi
    if [ "$2" = auto ]; then
      bond_hook native
      bond_zones
    else
      bond_generic_zone
    fi
    bond_inside
    agent_stop
  else
    bad "agent start"
  fi
  umount "$WORKDIR/bond-bpf"
  BIN=$new
  bond_gone
}

bond_binary() { # the agent to start from now on, with pins of its own
  cat >"$WORKDIR/bond-agent" <<-T
	#!/bin/sh
	mount --bind "$WORKDIR/bond-bpf" /sys/fs/bpf && exec "$1" "\$@"
	T
  chmod +x "$WORKDIR/bond-agent"
}

# A member of a high-availability pair that has a bond, which nothing in its
# configuration names. With the bonding driver a file stands among the interfaces in
# /sys/class/net.
scenario_ha_bond() {
  local agent=$BIN side
  section "A bond on a member of a high-availability pair"
  ns_add hfw
  nse hfw ip link add habond0 type bond 2>/dev/null || {
    skip "no bonding driver; skipping"
    ip netns del hfw
    return
  }
  nse hfw ip link add ha0 type veth peer name ha1
  for side in ha0 ha1 habond0; do nse hfw ip link set "$side" up; done
  # What the agent pins and what it tells the coordinator stay in this test.
  mkdir -p "$WORKDIR/ha-bpf"
  mount -t bpf bpf "$WORKDIR/ha-bpf" || { bad "a bpffs for the guards"; ip netns del hfw; return; }
  cat >"$WORKDIR/ha-agent" <<-T
	#!/bin/sh
	mkdir -p /run/velstra && mount -t tmpfs run /run/velstra &&
	  mount --bind "$WORKDIR/ha-bpf" /sys/fs/bpf && exec "$agent" "\$@"
	T
  # Here the bond is the one link whose filters cannot be read.
  cat >"$WORKDIR/ha-tc" <<-'T'
	#!/bin/sh
	case "$*" in *"show dev habond0"*) echo "no answer" >&2; exit 1 ;; esac
	exec tc "$@"
	T
  chmod +x "$WORKDIR/ha-agent" "$WORKDIR/ha-tc"
  BIN="$WORKDIR/ha-agent"

  ha_bond_config '"ha0", "ha1"'
  if agent_start hfw -- --iface ha0 --config "$WORKDIR/ha.toml" 2>"$WORKDIR/ha-start"; then
    ok "the agent starts"
    agent_stop
    for side in ingress egress; do
      assert_cmd "a link of the pair has its guard ($side)" -- ha_bond_guard ha1 "$side"
    done
  else
    bad "the agent starts [$(grep -m1 Error "$WORKDIR/ha-start")]"
  fi

  ha_bond_config '"ha0"'
  if VELSTRA_TC_BIN="$WORKDIR/ha-tc" agent_start hfw -- --iface ha0 --auto-attach habond \
    --config "$WORKDIR/ha.toml" 2>"$WORKDIR/ha-start"; then
    ok "the agent starts if the filters of a link cannot be read"
    assert_cmd "and says which link that is" -- grep -q "habond0: could not make sure" "$LAST_LOG"
    for side in ingress egress; do
      assert_fail "a link that left the pair has no guard any more ($side)" -- \
        ha_bond_guard ha1 "$side"
      assert_cmd "one that is still in it keeps its own ($side)" -- ha_bond_guard ha0 "$side"
    done
    agent_stop
  else
    bad "the agent starts if the filters of a link cannot be read [$(grep -m1 Error "$WORKDIR/ha-start")]"
  fi

  ha_bond_auto
  BIN=$agent
  umount "$WORKDIR/ha-bpf"
  ip netns del hfw
}

# The file of the bonding driver has the prefix as well.
ha_bond_auto() {
  printf 'default_action = "pass"\n' >"$WORKDIR/ha-auto.toml"
  if agent_start hfw -- --iface ha0 --auto-attach bond --config "$WORKDIR/ha-auto.toml"; then
    settle 5
    assert_fail "the agent takes no file for an interface" -- grep bonding_masters "$LAST_LOG"
    agent_stop
  else
    bad "the agent starts with a prefix"
  fi
}

ha_bond_config() { # the links of the pair
  cat >"$WORKDIR/ha.toml" <<-EOF
	default_action = "drop"
	stateful = true
	[ha]
	enabled = true
	cluster = "e2e-cluster-0123456789"
	node = 1
	interfaces = [$1]
	[conntrack_sync]
	listen = "127.0.0.1:5429"
	peer = ["127.0.0.2:5429"]
	secret = "0123456789abcdef0123456789abcdef"
	EOF
}

ha_bond_guard() { # link, ingress or egress: whether the guard is there
  nse hfw tc filter show dev "$1" "$2" | found "pref 1 bpf.*velstra_ha_guar"
}
