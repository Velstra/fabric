#!/usr/bin/env bash
# What leaves over a VLAN, sourced by run.sh. It passes the egress hook of the
# VLAN and then, with a tag, that of the interface below. Only the zone of the
# VLAN is to judge it, and only if it has one.
#
#   vin (inside) ---- vi0  vfw  vp0, vp0.20 (or a bond on vp0) ---- vs0  vup

scenario_vlan_egress() {
  local link masquerade tag
  if ! have python3 || ! have ethtool; then
    section "Zones of a VLAN and of what is below it"
    skip "python3 or ethtool missing; skipping"
    return
  fi
  for link in vp0 vbond; do
    if [ "$link" = vbond ]; then
      vlan_bonds || { skip "no bonding driver; skipping the bond"; continue; }
    fi
    for masquerade in true false; do
      # The tag is in the frame, or beside it for the hardware to insert.
      for tag in off on; do
        section "A VLAN with a zone above $link: masquerade $masquerade, tag offload $tag"
        vlan_case "$link" "$masquerade" "$tag"
      done
    done
  done
  vlan_in_vlan
  vlan_without_zone
  vlan_unseen
  vlan_peer
  vlan_forward
  vlan_beside
  vlan_new
  vlan_remade
  vlan_dead
  vlan_bridged
  vlan_forged
}

# Two CPUs that handle a connection at once, one for each direction, must not
# confuse who opened it: the answers to what left the zone would be refused.
scenario_both_ways() {
  local arrived refused
  section "Both ends of a connection send at once"
  if ! have python3 || ! have ethtool; then skip "python3 or ethtool missing; skipping"; return; fi
  vlan_topology vp0 off
  vlan_config false vp0
  if vlan_agent --xdp-mode=native vp0 vi0; then
    arrived="$(python3 -B bond-probe.py both vfw vup 10.73.1.2 9100 30 4)"
    settle 7
    refused="$(counter "$LAST_LOG" dropped_default)"
    # Not none: a packet can meet an entry that is just being replaced.
    if [ "${arrived:-0}" -gt 10000 ] && [ "$refused" -lt 1000 ]; then
      ok "the answers are let in"
    else
      bad "the answers are let in [$arrived arrived, $refused refused]"
    fi
    agent_stop
  else
    bad "agent start"
  fi
  vlan_gone
}

vlan_bonds() { ip link add velstrabond0 type bond 2>/dev/null && ip link del velstrabond0; }

# A listed address may answer, not go on with what it opened. So who opened a
# connection must stay true, however many CPUs handle it at once.
listed_config() { # the blocklist of the zone
  local port proto
  cat >"$WORKDIR/vlan.toml" <<-EOF
	default_action = "pass"
	stateful = true
	[[interface]]
	name = "vp0"
	policy = 1
	[[interface]]
	name = "vi0"
	policy = 3
	[[policy]]
	id = 3
	default_action = "pass"
	stateful = true
	[[policy]]
	id = 1
	default_action = "drop"
	stateful = true
	blocklist = [$1]
	blocklist_ingress_only = true
	EOF
  for port in 9300 9301 9302 9303; do
    for proto in udp tcp; do
      printf '[[policy.port_rule]]\nproto = "%s"\nport = %d\naction = "pass"\n' "$proto" "$port"
    done
  done >>"$WORKDIR/vlan.toml"
}

scenario_listed_peer() {
  local kind how probe before after answer
  section "An address is listed while its connections are busy"
  if ! have python3 || ! have ethtool; then skip "python3 or ethtool missing; skipping"; return; fi
  vlan_topology vp0 off
  for kind in udp tcp; do
    for how in reload block; do
      listed_config ""
      if ! vlan_agent --xdp-mode=native vp0 vi0; then bad "agent start"; continue; fi
      listed_config '"10.73.1.2/32", "fd73:1::2/128"'
      [ "$how" = reload ] && probe=reload || probe="block 10.73.1.2/32 60;block fd73:1::2/128 60"
      read -r before after answer < <(python3 -B bond-probe.py listed vup vfw "$kind" \
        "$WORKDIR/vlan.sock" "$probe" 10.73.1.1 fd73:1::1)
      if [ "${before:-0}" -gt 1000 ] && [ "$after" = 0 ] && [[ "$answer" == ok || "$answer" == blocked* ]]; then
        ok "$kind, $how: nothing more arrives"
      else
        bad "$kind, $how: nothing more arrives [$before before, $after after: $answer]"
      fi
      agent_stop
    done
  done
  if have bpftool; then
    # Removed, works, arrived after the listing.
    for how in 10.73.1.1 fd73:1::1; do
      listed_config ""
      if ! vlan_agent --xdp-mode=native vp0 vi0; then bad "agent start"; continue; fi
      listed_config '"10.73.1.2/32", "fd73:1::2/128"'
      answer=$(python3 -B bond-probe.py half vup vfw "$how" "$WORKDIR/vlan.sock" "$(agent_map FW_FLOWS)")
      if [ "$answer" = "1 ok 0" ]; then
        ok "$how, the state of the answers was lost: nothing more arrives"
      else
        bad "$how, the state of the answers was lost: nothing more arrives [$answer]"
      fi
      agent_stop
    done
  else
    skip "bpftool missing; not removing state"
  fi
  vlan_gone
}

vlan_topology() { # vp0, vbond, or card for a vp0 that has native mode; tag offload
  local i link=${1/card/vp0}
  ns_add vfw; ns_add vup; ns_add vin
  nse vfw sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  ip link add vp0 netns vfw type veth peer name vs0 netns vup
  nse vfw ethtool -K vp0 rxvlan off txvlan "$2" >/dev/null
  nse vup ethtool -K vs0 rxvlan off txvlan off >/dev/null
  if [ "$1" = vbond ]; then
    nse vfw ip link add vbond type bond mode active-backup miimon 50
    nse vfw ip link set vp0 master vbond
    nse vfw ip link set vp0 up
    nse vfw ethtool -K vbond txvlan "$2" >/dev/null
  fi
  if [ "$1" = card ]; then
    as_card vfw vp0
    nse vfw ethtool -K vp0 txvlan "$2" >/dev/null
  fi
  vlan_link vfw "$link" 1 1; vlan_link vup vs0 1 2
  vlan_add "$link" vs0 20 2
  ip link add vi0 netns vfw type veth peer name vh0 netns vin
  vlan_link vfw vi0 3 1; vlan_link vin vh0 3 2
  # The peer reaches one address inside directly and the other over the VLAN.
  nse vin ip addr add 10.73.3.3/24 dev vh0
  nse vin ip route add default via 10.73.3.1
  nse vin ip route add 10.73.2.0/24 via 10.73.3.1 src 10.73.3.3
  nse vin ip -6 route add default via fd73:3::1
  nse vup ip route add 10.73.3.2/32 via 10.73.1.1
  nse vup ip route add 10.73.3.3/32 via 10.73.2.1
  nse vup ip -6 route add fd73:3::/64 via fd73:2::1
  for i in $(seq 50); do
    nse vup ping -c1 -W1 10.73.2.1 >/dev/null 2>&1 && return
    sleep 0.1
  done
  bad "the VLAN carries traffic before the agent starts"
}

vlan_link() { # namespace interface network host
  nse "$1" ip addr add "10.73.$3.$4/24" dev "$2"
  nse "$1" ip addr add "fd73:$3::$4/64" dev "$2" nodad
  nse "$1" ip link set "$2" up
}

vlan_add() { # interface, that of the peer, tag, network
  nse vfw ip link add link "$1" name "$1.$3" type vlan id "$3"
  nse vup ip link add link "$2" name "$2.$3" type vlan id "$3"
  vlan_link vfw "$1.$3" "$4" 1; vlan_link vup "$2.$3" "$4" 2
}

vlan_gone() { local n; for n in vfw vup vin; do ip netns del "$n"; done; }

vlan_config() { # masquerade, interface, those above it that have a zone
  local masquerade=$1 link=$2 name
  shift 2
  cat >"$WORKDIR/vlan.toml" <<-EOF
	default_action = "pass"
	stateful = true
	[[policy]]
	id = 1
	default_action = "drop"
	stateful = true
	[[policy.port_rule]]
	proto = "udp"
	port = 9200
	direction = "out"
	action = "drop"
	[[policy]]
	id = 2
	default_action = "drop"
	stateful = true
	[[policy.port_rule]]
	proto = "udp"
	port = 9002
	action = "pass"
	[[policy.port_rule]]
	proto = "tcp"
	port = 9002
	action = "pass"
	[[policy]]
	id = 3
	default_action = "pass"
	stateful = true
	[[interface]]
	name = "vi0"
	policy = 3
	[[interface]]
	name = "$link"
	policy = 1
	masquerade = $masquerade
	EOF
  for name in "$@"; do
    printf '[[interface]]\nname = "%s"\npolicy = 2\n' "$name" >>"$WORKDIR/vlan.toml"
  done
}

vlan_agent() { # [--xdp-mode=native|generic] interfaces
  local name args=()
  # shellcheck disable=SC2034
  local VELSTRA_E2E_XDP_MODE=auto
  case "$1" in
    --xdp-mode=generic) VELSTRA_E2E_XDP_MODE=skb; shift ;;
    # No VLAN takes that mode, and `auto` gives it to a bond.
    --xdp-mode=native) shift; case "$*" in *.*) ;; *) VELSTRA_E2E_XDP_MODE=driver ;; esac ;;
  esac
  for name in "$@"; do args+=(--iface "$name"); done
  agent_start vfw -- "${args[@]}" --config "$WORKDIR/vlan.toml" --query-socket "$WORKDIR/vlan.sock"
}

vlan_case() { # link, masquerade, tag offload
  vlan_topology "$1" "$3"
  vlan_config "$2" "$1" "$1.20"
  if vlan_agent "$1" "$1.20" vi0; then
    vlan_traffic 2
    if [ "$2" = true ]; then
      bond_tcp "what leaves below it is still masqueraded" 10.73.1.1 vin vup 10.73.1.2 9100
    else
      bond_tcp "what leaves below it" 10.73.3.2 vin vup 10.73.1.2 9100
    fi
    agent_stop
  else
    bad "agent start"
  fi
  vlan_gone
}

vlan_traffic() { # network of the VLAN
  local n=$1
  bond_udp "UDP from the host" "10 10" vfw vup "10.73.$n.2" 9100
  bond_tcp "TCP from the host" "10.73.$n.1" vfw vup "10.73.$n.2" 9100
  bond_udp "UDP to the host" "10 10" vup vfw "10.73.$n.1" 9002
  bond_tcp "TCP to the host" "10.73.$n.2" vup vfw "10.73.$n.1" 9002
  bond_udp "the zone of the VLAN drops the rest" "0 0" vup vfw "10.73.$n.1" 9001
  bond_tcp "IPv6: TCP from the host" "fd73:$n::1" vfw vup "fd73:$n::2" 9100
  bond_tcp "IPv6: TCP to the host" "fd73:$n::2" vup vfw "fd73:$n::1" 9002
  [ "$n" = 2 ] || return 0
  bond_udp "UDP from inside" "10 10" vin vup 10.73.2.2 9100
  bond_tcp "TCP from inside" 10.73.3.3 vin vup 10.73.2.2 9100
  bond_udp "UDP to the inside" "10 10" vup vin 10.73.3.3 9002
  bond_tcp "TCP to the inside" 10.73.2.2 vup vin 10.73.3.3 9002
  bond_tcp "IPv6: TCP from inside" fd73:3::2 vin vup fd73:2::2 9100
}

vlan_in_vlan() {
  local zones
  for zones in "vp0.20 vp0.20.30" vp0.20.30; do
    section "A VLAN in a VLAN, with a zone on $zones"
    vlan_topology card off
    vlan_add vp0.20 vs0.20 30 4
    # A veth makes room for one tag only.
    nse vfw ip link set vp0.20.30 mtu 1400; nse vup ip link set vs0.20.30 mtu 1400
    # shellcheck disable=SC2086
    vlan_config true vp0 $zones
    # shellcheck disable=SC2086
    if vlan_agent vp0 $zones vi0; then
      vlan_traffic 4
      agent_stop
    else
      bad "agent start"
    fi
    vlan_gone
  done
}

# Nothing else judges it, so the zone below the VLAN does.
vlan_without_zone() {
  section "A VLAN without a zone, above an interface with one"
  vlan_topology card on
  vlan_config false vp0
  vlan_blocked
  if vlan_agent vp0 vi0; then
    bond_udp "from the host" "0 0" vfw vup 10.73.2.2 9100
    bond_udp "from inside" "0 0" vin vup 10.73.2.2 9100
    agent_stop
  else
    bad "agent start"
  fi
  vlan_gone
}

vlan_blocked() { # by the zone below the VLAN: address
  sed -i "/^id = 1$/a blocklist = [\"${1:-10.73.2.2}/32\"]" "$WORKDIR/vlan.toml"
}

# If the tag is not in the frame, the program below the VLAN judges what comes in
# over it. It has to know the connections then.
vlan_unseen() {
  local mode link
  for mode in native generic; do
    for link in vp0 vbr0 vbond; do
      # Only the bond has it with a VLAN above.
      [ "$mode $link" = "native vbond" ] || [ "$mode" = generic ] || continue
      if [ "$link" = vbond ] && ! vlan_bonds; then
        skip "no bonding driver; skipping the bond"
        continue
      fi
      section "A VLAN with a zone above $link, which does not see the tags ($mode)"
      if [ "$link" = vbond ]; then vlan_topology vbond off; else vlan_topology vp0 off; fi
      vlan_tags_beside on
      [ "$link" != vbr0 ] || vlan_onto_bridge
      vlan_config false "$link" "$link.20"
      if vlan_agent "--xdp-mode=$mode" "$link" "$link.20" vi0; then
        vlan_out_only
        # On a bridge, and on a bond in generic mode, it never sees them.
        if [ "$link" = vp0 ] || [ "$link $mode" = "vbond native" ]; then
          vlan_tags_beside off
          sleep 6
          vlan_traffic 2
          vlan_tags_beside on
          sleep 6
          vlan_out_only
        fi
        agent_stop
      else
        bad "agent start"
      fi
      vlan_gone
    done
  done
}

# The peer of a veth decides where the tag is, and only the frames tell.
vlan_peer() {
  local mode link=vp0
  for mode in generic native; do
    if [ "$mode" = native ]; then
      vlan_bonds || { skip "no bonding driver; skipping the bond"; return; }
      link=vbond
    fi
    section "A VLAN with a zone above $link while the peer of the veth leaves the tag beside the frame ($mode)"
    vlan_topology "$link" off
    nse vup ethtool -K vs0 txvlan on >/dev/null
    vlan_config false "$link" "$link.20"
    if vlan_agent "--xdp-mode=$mode" "$link" "$link.20" vi0; then
      vlan_heard
      vlan_out_only
      assert_cmd "the agent says so" -- grep -q "$link receives VLAN tags beside the frames" "$LAST_LOG"
      nse vup ethtool -K vs0 txvlan off >/dev/null
      vlan_heard
      vlan_traffic 2
      nse vup ethtool -K vs0 txvlan on >/dev/null
      vlan_heard
      vlan_out_only
      agent_stop
    else
      bad "agent start"
    fi
    vlan_gone
  done
}

# Long enough for the agent to look three times. ARP gets through in any case.
vlan_heard() {
  for _ in $(seq 8); do
    nse vup ip neigh flush dev vs0.20
    nse vup ping -c1 -W1 10.73.2.1 >/dev/null 2>&1
    sleep 0.2
  done
}

# A port forward of the zone below the VLAN to a host in the VLAN. Where the program
# below does not see the tags it also translates what the VLAN's hosts send. That
# must not get them past the zone of the VLAN.
vlan_forward() {
  local link tag
  for link in vbond vbr0; do
    for tag in off on; do
      [ "$link $tag" != "vbr0 off" ] || continue
      [ "$link" = vbr0 ] || vlan_bonds || { skip "no bonding driver; skipping the bond"; continue; }
      section "A port forward from $link into its VLAN, tags beside the frame: $tag"
      if [ "$link" = vbond ]; then vlan_topology vbond off; else vlan_topology vp0 off; fi
      vlan_tags_beside "$tag"
      [ "$link" != vbr0 ] || vlan_onto_bridge
      vlan_hosts
      vlan_config false "$link" "$link.20"
      vlan_forwards
      if vlan_agent --xdp-mode=native "$link" "$link.20" vi0; then
        bond_udp "UDP to the host in the VLAN" "10 10" vup vone 10.73.1.1 9004
        bond_tcp "TCP to the host in the VLAN" 10.73.1.2 vup vone 10.73.1.1 9004
        bond_udp "UDP to the inside" "10 10" vup vin 10.73.1.1 9005
        bond_udp "the VLAN's zone refuses UDP of its hosts to that address" "0 0" vtwo vone 10.73.1.1 9004
        bond_udp "to the one that leads inside as well" "0 0" vtwo vin 10.73.1.1 9005
        agent_stop
      else
        bad "agent start"
      fi
      ip netns del vone; ip netns del vtwo
      vlan_gone
    done
  done
}

vlan_hosts() { # two in VLAN 20, apart from the peer below it
  local host number=2
  nse vup ip addr flush dev vs0.20
  nse vup ip link add vsw type bridge
  nse vup ip link set vsw up
  nse vup ip link set vs0.20 master vsw
  for host in vone vtwo; do
    ns_add "$host"
    ip link add "$host" netns vup type veth peer name eth0 netns "$host"
    nse vup ip link set "$host" master vsw up
    nse "$host" ip addr add "10.73.2.$number/24" dev eth0
    nse "$host" ip link set eth0 up
    nse "$host" ip route add default via 10.73.2.1
    number=$((number + 1))
  done
  # The address was that of the peer until now.
  nse vfw ip neigh flush all
  for number in $(seq 50); do
    nse vtwo ping -c1 -W1 10.73.2.1 >/dev/null 2>&1 && return
    sleep 0.1
  done
  bad "the VLAN carries traffic to its hosts before the agent starts"
}

vlan_forwards() { # the zone below the VLAN accepts and forwards two ports
  local proto port target
  while read -r proto port target; do
    python3 - "$WORKDIR/vlan.toml" "$proto" "$port" "$target" <<-'EOF'
	import sys
	path, proto, port, target = sys.argv[1:]
	text = open(path).read()
	rule = f'[[policy.port_rule]]\nproto = "{proto}"\nport = {port}\naction = "pass"\n'
	text = text.replace("[[policy]]\nid = 2\n", rule + "[[policy]]\nid = 2\n")
	text += f'[[port_forward]]\npolicy = 1\nproto = "{proto}"\nport = {port}\ndst_ip = "{target}"\n'
	open(path, "w").write(text)
	EOF
  done <<-EOF
	udp 9004 10.73.2.2
	tcp 9004 10.73.2.2
	udp 9005 10.73.3.2
	EOF
}

vlan_tags_beside() { # on or off
  nse vfw ethtool -K vp0 rxvlan "$1" >/dev/null
  nse vup ethtool -K vs0 txvlan "$1" >/dev/null
}

vlan_onto_bridge() { # move the addresses and the VLAN of vp0 to a bridge
  nse vfw ip link del vp0.20
  nse vfw ip addr flush dev vp0
  nse vfw ip link add vbr0 type bridge
  nse vfw ip link set vp0 master vbr0
  vlan_link vfw vbr0 1 1
  nse vfw ip link add link vbr0 name vbr0.20 type vlan id 20
  vlan_link vfw vbr0.20 2 1
  sleep 1
}

vlan_out_only() {
  bond_udp "UDP from the host" "10 10" vfw vup 10.73.2.2 9100
  bond_tcp "TCP from the host" 10.73.2.1 vfw vup 10.73.2.2 9100
  bond_udp "UDP from inside" "10 10" vin vup 10.73.2.2 9100
  bond_tcp "TCP from inside" 10.73.3.3 vin vup 10.73.2.2 9100
  bond_tcp "IPv6: TCP from inside" fd73:3::2 vin vup fd73:2::2 9100
  bond_udp "the zone below refuses what the VLAN accepts" "0 0" vup vfw 10.73.2.1 9002
}

# The kernel keeps the mark of a hook when a packet is received and routed, so a
# neighbour can bring along that of the VLAN with a zone.
vlan_beside() {
  local mark
  section "A VLAN without a zone beside one with a zone"
  vlan_topology card off
  vlan_add vp0 vs0 30 4
  nse vup ip addr add 10.73.4.3/24 dev vs0.30
  vlan_config true vp0 vp0.20
  vlan_blocked 10.73.4.3
  if vlan_agent vp0 vp0.20 vi0; then
    for mark in "" ", with the mark of the other VLAN's hook"; do
      [ -z "$mark" ] || vlan_mark vh0
      bond_tcp "the zone below masquerades it$mark" 10.73.1.1 vin vup 10.73.4.2 9100
      bond_udp "its blocklist holds$mark" "0 0" vin vup 10.73.4.3 9100
      bond_udp "its rule for what leaves holds$mark" "0 0" vin vup 10.73.4.2 9200
      bond_tcp "the VLAN with a zone is not affected$mark" 10.73.3.3 vin vup 10.73.2.2 9100
    done
    agent_stop
  else
    bad "agent start"
  fi
  vlan_gone
}

vlan_mark() { # interface inside whose packets get the mark of the hook of vp0.20
  local index
  index=$(nse vfw cat /sys/class/net/vp0.20/ifindex)
  nse vin tc qdisc add dev "$1" clsact
  nse vin tc filter add dev "$1" egress matchall classid "1:$(printf %x "$index")" action ok
}

# The same VLAN made anew has another index, and gets its hook a little later.
vlan_new() {
  section "A VLAN with a zone is made anew"
  vlan_topology card off
  vlan_config true vp0 vp0.20
  if vlan_agent vp0 vi0; then
    nse vfw ip link del vp0.20
    nse vfw ip link add link vp0 name vp0.20 type vlan id 20
    vlan_link vfw vp0.20 2 1
    sleep 5
    vlan_traffic 2
    agent_stop
  else
    bad "agent start"
  fi
  vlan_gone
}

# What the agent knows about a VLAN must not outlive it: another one can have its
# name. The agent is told at once.
vlan_remade() {
  local below
  section "A VLAN with a zone is replaced by another one of the same name"
  vlan_topology card off
  ip link add vq0 netns vfw type veth peer name vt0 netns vup
  nse vfw ethtool -K vq0 rxvlan off txvlan off >/dev/null
  nse vup ethtool -K vt0 rxvlan off txvlan off >/dev/null
  nse vfw ip link set vq0 up; nse vup ip link set vt0 up
  vlan_config true vp0 vp0.20
  printf '[[interface]]\nname = "vq0"\npolicy = 1\nmasquerade = true\n' >>"$WORKDIR/vlan.toml"
  if vlan_agent vp0 vq0 vi0; then
    # Another tag, and then another interface below.
    for below in "vp0 vs0 40" "vq0 vt0 40"; do
      # shellcheck disable=SC2086
      vlan_replace $below
      python3 -B bond-probe.py query "$WORKDIR/vlan.sock" reload >/dev/null
      vlan_known "$below"
      sleep 4 # the agent closes its gate when it sees that an address is new
      vlan_traffic 2
    done
    agent_stop
  else
    bad "agent start"
  fi
  vlan_gone
}

vlan_replace() { # interface, that of the peer, tag
  nse vfw ip link del vp0.20; nse vup ip link del vs0.20
  nse vfw ip link add link "$1" name vp0.20 type vlan id "$3"
  nse vup ip link add link "$2" name vs0.20 type vlan id "$3"
  vlan_link vfw vp0.20 2 1; vlan_link vup vs0.20 2 2
  nse vup ip route add 10.73.3.3/32 via 10.73.2.1
  nse vup ip -6 route add fd73:3::/64 via fd73:2::1
}

vlan_known() { # interface, that of the peer, tag
  local index below want got
  have bpftool || { skip "bpftool missing; not looking into the map"; return; }
  # shellcheck disable=SC2086
  set -- $1
  index=$(nse vfw cat /sys/class/net/vp0.20/ifindex)
  below=$(nse vfw cat "/sys/class/net/$1/ifindex")
  want="$index 0 $3 $below $index $3"
  got=$(bpftool -j map dump name EGRESS_VLANS | python3 -c '
import json, sys
word = lambda bytes: int.from_bytes((int(b, 16) for b in bytes), "little")
rows = [(word(e["key"][:4]), word(e["key"][4:]), word(e["value"])) for e in json.load(sys.stdin)]
rows.sort(key=lambda row: row[1])
print(*(n for a, b, tag in rows for n in (a, b, tag & 0xfff)))')
  if [ "$got" = "$want" ]; then ok "a reload right after it: the agent knows tag $3 above $1, and no other"; else
    bad "a reload right after it: the agent knows tag $3 above $1, and no other [$got, expected $want]"
  fi
}

# Pinned hooks go on without the agent.
vlan_dead() {
  local BIN=$BIN
  section "A VLAN with a zone whose agent has died"
  vlan_topology card off
  vlan_config true vp0 vp0.20
  printf '[state]\npersist = true\n' >>"$WORKDIR/vlan.toml"
  mkdir -p "$WORKDIR/vlan-bpf"
  mount -t bpf bpf "$WORKDIR/vlan-bpf" || { bad "a bpffs to pin state in"; return; }
  printf '#!/bin/sh\nmount --bind "%s" /sys/fs/bpf && exec "%s" "$@"\n' \
    "$WORKDIR/vlan-bpf" "$BIN" >"$WORKDIR/vlan-agent"
  chmod +x "$WORKDIR/vlan-agent"
  BIN="$WORKDIR/vlan-agent"
  if vlan_agent vp0 vp0.20 vi0; then
    kill -KILL "$LAST_PID"; wait "$LAST_PID" 2>/dev/null
    vlan_traffic 2
    if vlan_agent vp0 vp0.20 vi0; then
      vlan_traffic 2
      agent_stop
    else
      bad "the next agent starts"
    fi
  else
    bad "agent start"
  fi
  umount "$WORKDIR/vlan-bpf"
  vlan_gone
}

# A guest on a bridge with the VLAN.
vlan_bridged() {
  section "What a bridge passes on over a VLAN with a zone"
  vlan_topology card off
  nse vfw ip addr flush dev vp0.20
  vlan_guest vp0.20
  nse vin ip addr add 10.73.2.9/24 dev vg1
  nse vin ip route del 10.73.2.0/24 via 10.73.3.1
  vlan_config true vp0 vp0.20
  if vlan_agent vp0 vp0.20 vi0; then
    bond_udp "UDP from the guest" "10 10" vin vup 10.73.2.2 9100
    bond_tcp "TCP from the guest" 10.73.2.9 vin vup 10.73.2.2 9100
    bond_tcp "TCP to the guest" 10.73.2.2 vup vin 10.73.2.9 9002
    bond_udp "the zone of the VLAN drops the rest" "0 0" vup vin 10.73.2.9 9001
    agent_stop
  else
    bad "agent start"
  fi
  vlan_gone
}

vlan_guest() { # interface it shares a bridge with
  nse vfw ip link add vbr type bridge
  ip link add vg0 netns vfw type veth peer name vg1 netns vin
  nse vfw ethtool -K vg0 rxvlan off txvlan off >/dev/null
  nse vfw ip link set "$1" master vbr; nse vfw ip link set vg0 master vbr
  nse vfw ip link set vbr up; nse vfw ip link set vg0 up; nse vin ip link set vg1 up
}

# A neighbour on a bridge names the VLAN and claims that its hook has run.
vlan_forged() {
  section "A tagged frame that does not come from the VLAN with that tag"
  vlan_topology card off
  vlan_guest vp0
  nse vin ip link add link vg1 name vg1.20 type vlan id 20
  nse vin ip addr add 10.73.2.9/24 dev vg1.20; nse vin ip link set vg1.20 up
  nse vin ip route del 10.73.2.0/24 via 10.73.3.1
  nse vin ip neigh replace 10.73.2.2 dev vg1.20 lladdr "$(nse vup cat /sys/class/net/vs0.20/address)"
  nse vup ip neigh replace 10.73.2.9 dev vs0.20 lladdr "$(nse vin cat /sys/class/net/vg1.20/address)"
  # The answer goes to the VLAN of the host.
  bond_udp "without an agent it gets through" "10 0" vin vup 10.73.2.2 9100
  vlan_config false vp0 vp0.20
  vlan_blocked
  if vlan_agent vp0 vp0.20 vi0; then
    bond_udp "the zone below the VLAN judges it" "0 0" vin vup 10.73.2.2 9100
    vlan_mark vg1
    bond_udp "also if it carries the mark of the VLAN's hook" "0 0" vin vup 10.73.2.2 9100
    bond_tcp "what does come from the VLAN passes" 10.73.2.1 vfw vup 10.73.2.2 9100
    agent_stop
  else
    bad "agent start"
  fi
  vlan_gone
}
