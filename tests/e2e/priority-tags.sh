#!/usr/bin/env bash
# Frames with a tag for VLAN 0, sourced by run.sh. The kernel takes such a tag off and
# gives the packet to the same interface, so the zone of that one has to judge it.
#
#   ptc (the peer) t0 ==== pt0  ptf  pi0 ---- ptb (behind it)
#
# The peer reaches the zone on pt0 itself, on a VLAN, a bridge or a bond above it. The
# zone accepts TCP port 8080 and drops the rest.

scenario_priority_tags() {
  if ! have python3 || ! have ethtool; then
    section "Tags for VLAN 0"
    skip "python3 or ethtool missing; skipping"
    return
  fi
  pt_case "an interface, native" pt0 driver
  pt_case "an interface, generic" pt0 skb
  pt_case "a VLAN" pt0.100 auto
  pt_case "a bridge" ptbr auto
  if ip link add velstrabond0 type bond 2>/dev/null && ip link del velstrabond0; then
    pt_case "a bond, native" ptbond driver
    pt_case "a bond, generic" ptbond skb
  else
    skip "no bonding driver; no bond"
  fi
}

pt_case() { # label zone mode
  local zone=$2 kind
  section "Tags for VLAN 0: the zone is on $1"
  pt_topology "$zone"
  # Without these the peer could not send what is tested here.
  pt_tags "$zone" 802.1Q
  pt_open "without the agent a tag for VLAN 0 is none" "open open"

  pt_config drop "$zone"
  if pt_agent "$3" "$zone"; then
    for kind in "" 802.1Q "802.1Q 802.1Q" 802.1ad "802.1ad 802.1Q"; do
      pt_tags "$zone" $kind
      pt_open "${kind:-no tag}: the zone accepts its port and drops the other" "open closed"
      pt_arp "${kind:-no tag}: ARP is answered" answered
    done
    if [ "$zone" = pt0.100 ]; then
      for kind in "802.1Q 802.1Q:100" "802.1Q 802.1Q:100 802.1Q"; do
        pt_tags "$zone" $kind
        pt_open "$kind: the VLAN behind the tag judges" "open closed"
        pt_arp "$kind: ARP is answered" answered
      done
    fi
    pt_tags "$zone" 802.1Q 802.1Q 802.1Q
    if [ "${zone#pt0}" != "$zone" ] || [ "$3" = driver ]; then
      pt_open "three tags: neither" "closed closed"
      pt_arp "three tags: ARP is not answered" silent
      settle
      assert_ge "$LAST_LOG" malformed 1 "they are counted"
    else
      # One is gone before the program of this interface runs.
      pt_open "three tags: as ever" "open closed"
    fi
    agent_stop
  else
    bad "agent start"
  fi

  pt_config pass "$zone"
  if pt_agent "$3" "$zone"; then
    pt_tags "$zone" 802.1Q
    pt_datagrams "a source on the blocklist does not get in with a tag" 0
    settle
    assert_ge "$LAST_LOG" dropped_blocklist 20 "it is counted"
    agent_stop
  else
    bad "agent start"
  fi
  ip netns del ptc; ip netns del ptf; ip netns del ptb
}

pt_topology() { # interface with the zone
  local dev=t0
  ns_add ptc; ns_add ptf; ns_add ptb
  ip link add t0 netns ptc type veth peer name pt0 netns ptf
  veth_pair ptf pi0 10.74.2.1/24 ptb bi0 10.74.2.2/24
  add6 ptf pi0 fd74:2::1/64; add6 ptb bi0 fd74:2::2/64
  nse ptb ip route add default via 10.74.2.1; nse ptb ip -6 route add default via fd74:2::1
  # The tags belong into the frame, as on a wire.
  pt_in_frame ptc t0; pt_in_frame ptf pt0
  case "$1" in
    ptbr) nse ptf ip link add ptbr type bridge; nse ptf ip link set pt0 master ptbr ;;
    ptbond) nse ptf ip link add ptbond type bond mode active-backup miimon 50
      nse ptf ip link set pt0 master ptbond ;;
    pt0.100) nse ptf ip link add link pt0 name pt0.100 type vlan id 100
      nse ptc ip link add link t0 name t0.100 type vlan id 100
      pt_in_frame ptc t0.100; dev=t0.100 ;;
  esac
  nse ptf ip link set pt0 up; nse ptf ip link set "$1" up
  nse ptc ip link set t0 up; nse ptc ip link set "$dev" up
  nse ptf ip addr add 10.74.1.1/24 dev "$1"; add6 ptf "$1" fd74:1::1/64
  nse ptc ip addr add 10.74.1.2/24 dev "$dev"; add6 ptc "$dev" fd74:1::2/64
  nse ptf sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  # An answer has no tag, so it does not come from where the peer sent to.
  nse ptc sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  for dev in "$dev" t0; do nse ptc sysctl -qw "net.ipv4.conf.${dev/./\/}.rp_filter=0"; done
  pt_wait
}

pt_in_frame() {
  nse "$1" ethtool -K "$2" tx off rx off rxvlan off txvlan off \
    tx-vlan-stag-hw-insert off rx-vlan-stag-hw-parse off >/dev/null 2>&1
}

pt_wait() {
  local _
  for _ in $(seq 100); do
    nse ptc ping -c1 -W1 10.74.1.1 >/dev/null 2>&1 && nse ptc ping -6 -c1 -W1 fd74:1::1 >/dev/null 2>&1 &&
      nse ptb ping -c1 -W1 10.74.2.1 >/dev/null 2>&1 && nse ptb ping -6 -c1 -W1 fd74:2::1 >/dev/null 2>&1 && return
    sleep 0.1
  done
  bad "both ends reach the host before the agent starts"
}

# From now on the peer sends with these tags for VLAN 0, the outermost first. They are
# behind the tag of the VLAN with the zone, unless one of them names it.
pt_tags() { # interface with the zone, protocol[:VLAN] of the tags
  local dev=t0 below n=0 id mac address
  mac="$(nse ptf cat "/sys/class/net/$1/address")"
  [ "$1" != pt0.100 ] || dev=t0.100
  shift
  case "$*" in *:100*) dev=t0 ;; esac
  nse ptc ip link del p1 2>/dev/null
  for below in "$@"; do
    n=$((n + 1))
    case "$below" in *:*) id=${below#*:} ;; *) id=0 ;; esac
    nse ptc ip link add link "$dev" name "p$n" type vlan proto "${below%:*}" \
      id "$id" egress-qos-map 0:5 || bad "a tag of $below"
    dev=p$n
    pt_in_frame ptc "$dev"
    nse ptc sysctl -qw "net.ipv4.conf.$dev.rp_filter=0"
    nse ptc ip link set "$dev" up
  done
  PT_DEV=$dev
  for address in 10.74.1.1 10.74.2.2 fd74:1::1 fd74:2::2; do
    nse ptc ip neigh replace "$address" lladdr "$mac" dev "$dev"
    case "$address" in
      *:*) nse ptc ip -6 route replace "$address/128" dev "$dev" src fd74:1::2 ;;
      *) nse ptc ip route replace "$address/32" dev "$dev" src 10.74.1.2 ;;
    esac
  done
}

pt_config() { # drop|pass interface with the zone
  local other=()
  [ "$2" != pt0.100 ] || other=('[[interface]]' 'name = "pt0"' 'policy = 1')
  {
    printf '%s\n' '[[policy]]' 'id = 1' "default_action = \"$1\"" 'stateful = true'
    if [ "$1" = drop ]; then
      printf '%s\n' '[[policy.port_rule]]' 'proto = "tcp"' 'port = 8080' 'action = "pass"'
    else
      echo 'blocklist = ["10.74.1.2/32", "fd74:1::2/128"]'
    fi
    printf '%s\n' '[[policy]]' 'id = 2' 'default_action = "pass"' 'stateful = true' \
      '[[interface]]' "name = \"$2\"" 'policy = 1' "${other[@]}" \
      '[[interface]]' 'name = "pi0"' 'policy = 2'
  } >"$WORKDIR/pt.toml"
}

pt_agent() { # mode, interface with the zone
  local other=()
  # shellcheck disable=SC2034
  local VELSTRA_E2E_XDP_MODE=$1
  [ "$2" != pt0.100 ] || other=(--iface pt0)
  agent_start ptf -- --iface "$2" "${other[@]}" --iface pi0 --config "$WORKDIR/pt.toml" || return
  if [ "$1" = driver ]; then
    assert_cmd "the program runs natively" -- grep -q "attached to $2 in Driver mode" "$LAST_LOG"
  fi
}

pt_open() { # label, whether ports 8080 and 8081 are open
  local where address got
  for where in "ptf 10.74.1.1" "ptb 10.74.2.2" "ptf fd74:1::1" "ptb fd74:2::2"; do
    address=${where#* }
    got="$(python3 -B priority-tags-probe.py tcp ptc "${where% *}" "$address" 8080 8081)"
    if [ "$got" = "$2" ]; then ok "$1, to $address"; else bad "$1, to $address [$got, expected $2]"; fi
  done
}

pt_arp() { # label answered|silent
  local got below=t0
  case "$(nse ptc ip -o link show t0.100 2>/dev/null)" in *t0.100*) below=t0.100 ;; esac
  got="$(python3 -B priority-tags-probe.py arp ptc "$PT_DEV" "$below" 10.74.1.2 10.74.1.1)"
  if [ "$got" = "$2" ]; then ok "$1"; else bad "$1 [$got, expected $2]"; fi
}

pt_datagrams() { # label, how many arrive
  local where address got
  for where in "ptf 10.74.1.1" "ptb fd74:2::2"; do
    address=${where#* }
    got="$(python3 -B priority-tags-probe.py udp ptc "${where% *}" "$address" 9000)"
    if [ "$got" = "$2" ]; then ok "$1, to $address"; else bad "$1, to $address [$got, expected $2]"; fi
  done
}
