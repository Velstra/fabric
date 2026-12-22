#!/usr/bin/env bash
# A tenant port's policy must hold on every way a packet can reach the port.
#
# A frame gets into a guest over one of several paths: an XDP redirect from
# another tap of the same host, an XDP redirect after overlay decapsulation, or
# the kernel (a bridge, a routed subnet, a load-balanced service) and the tap's
# TC egress hook. Each has its own code, so each is asked the same questions:
# for every policy below, which probes arrive.
#
#   sudo ./tests/e2e/port-policy.sh            # everything
#   sudo MODES=skb ENCAPS=vxlan ./tests/e2e/port-policy.sh
#   sudo REPORT=1 ./tests/e2e/port-policy.sh   # also print path x probe x result
#
# A refusal only counts where the same path delivers under the `open` policy,
# which is therefore always judged first: a path that is dead for any other
# reason would otherwise pass every refusal check.
#
# One agent runs at a time. The far end of the overlay is this script: it sends
# frames that are already encapsulated.

cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1
# shellcheck source=lib.sh
source ./lib.sh

MODES="${MODES:-skb driver}"
# `none` has no overlay at all: nothing but the policy itself then puts the
# egress hook on a port.
# `srv6` is not in the default yet: no SRv6 frame reaches a local port through
# XDP, so its rows cannot be judged.
ENCAPS="${ENCAPS:-vxlan geneve none}"
PROBE="$PWD/port-policy-probe.py"

VNI=5000
A4=192.168.100.10 B4=192.168.100.12 R4=192.168.100.11 D4=192.168.200.10
A6=fd00:100::10   B6=fd00:100::12   R6=fd00:100::11   D6=fd00:200::10
AM=02:00:00:00:0a:01 BM=02:00:00:00:0a:02 RM=02:00:00:00:0a:03 DM=02:00:00:00:0a:04
SID=fc00:0:1:1388::

ALL4="icmp4 tcp4-22 tcp4-80 udp4-53"
ALL6="icmp6 tcp6-22 tcp6-80 udp6-53"

# Frames that try to get around the rules by their shape, and link control.
SHAPES6="ext6 ext6-ok frag6"
SHAPES="vlan4 vlan6 qinq4 qinq6 $SHAPES6 ether nd6"

# The policies under test: the [[policy]] body, then what may arrive.
policy_body() {
  case $1 in
    # What a port without a restriction does; it also proves the probes work.
    open) echo 'default_action = "pass"' ;;
    # Default deny towards the guest, one service open. In `shared-group` the
    # sender is in the same group: that must not vouch for what it sends.
    default-deny | shared-group | shared-group-mac | router) cat <<-T
	default_action = "pass"
	egress_default_drop = true
	stateful = true
	[[policy.port_rule]]
	proto = "tcp"
	port = 80
	action = "pass"
	T
      ;;
    # The same with every ICMP refused, stateless.
    default-deny-icmp) cat <<-T
	default_action = "drop"
	egress_default_drop = true
	drop_icmp = true
	T
      ;;
    # Default allow, ICMP alone refused.
    deny-icmp) printf 'default_action = "pass"\ndrop_icmp = true\negress_drop_icmp = true\n' ;;
    # Default allow, one service refused. Stateless, no direction named.
    deny-rule) cat <<-T
	default_action = "pass"
	[[policy.port_rule]]
	proto = "tcp"
	port = 22
	action = "drop"
	T
      ;;
    # Default allow, every sender of this suite listed.
    blocklist) cat <<-T
	default_action = "pass"
	blocklist = ["$A4/32", "$R4/32", "$D4/32", "$A6/128", "$R6/128", "$D6/128"]
	T
      ;;
  esac
}
allowed() { # policy
  case $1 in
    open) echo "$ALL4 $ALL6 $SHAPES" ;;
    # Bound interfaces, but no guest behind any: what one of them let in may leave by the
    # other, or a router with one policy for both sides would forward nothing.
    router) echo "$ALL4 $ALL6" ;;
    default-deny | shared-group*) echo "tcp4-80 tcp6-80 ext6-ok ether nd6" ;;
    default-deny-icmp | blocklist) echo "ether nd6" ;;
    deny-icmp) echo "tcp4-22 tcp4-80 udp4-53 tcp6-22 tcp6-80 udp6-53 ext6-ok ether nd6" ;;
    deny-rule) echo "icmp4 tcp4-80 udp4-53 icmp6 tcp6-80 udp6-53 ext6-ok ether nd6" ;;
  esac
}
POLICIES="${POLICIES:-default-deny shared-group shared-group-mac default-deny-icmp deny-icmp deny-rule blocklist router}"
declare -A CARRIES=()

topology() {
  local ns
  for ns in pph ppa ppb ppd ppu; do ns_add "$ns"; done
  veth_pair pph tapa - ppa eth0 -
  veth_pair pph tapb - ppb eth0 -
  veth_pair pph tapd 192.168.200.1/24 ppd eth0 -
  veth_pair pph up0 10.20.0.1/24 ppu under0 10.20.0.2/24
  nse ppa ip link set eth0 address $AM
  nse ppb ip link set eth0 address $BM
  nse ppd ip link set eth0 address $DM
  # The routed subnet: the host's own stack forwards between tapd and tapb.
  nse pph sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
    net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.tapd.rp_filter=0
  add6 pph tapd fd00:200::1/64
  # A native XDP redirect into a veth needs NAPI on its far end, which GRO
  # turns on; a real tap has no such condition.
  nse ppb ethtool -K eth0 gro on
}

# How tapb is attached to the host for the kernel's own forwarding.
attach_direct() {
  nse pph ip link set tapa nomaster
  nse pph ip link set tapb nomaster
  nse pph ip link del br0 2>/dev/null
  nse pph ip route replace $B4/32 dev tapb
  nse pph ip -6 route replace $B6/128 dev tapb
  nse pph ip neigh replace $B4 lladdr $BM dev tapb
  nse pph ip -6 neigh replace $B6 lladdr $BM dev tapb
}
attach_bridge() {
  nse pph ip link add br0 type bridge mcast_snooping 0
  nse pph ip link set br0 up
  nse pph ip link set tapa master br0
  nse pph ip link set tapb master br0
  nse pph bridge fdb replace $BM dev tapb master static
}

config() { # encap policy
  local umac
  umac="$(nse ppu cat /sys/class/net/under0/address)"
  echo 'default_action = "pass"'
  # Every agent of this suite is short-lived: keep its tables small.
  printf '[state]\nconnections = 16384\n'
  if [ "$1" = none ]; then
    :
  elif [ "$1" = srv6 ]; then
    cat <<-T
	[srv6]
	local_src = "fc00:0:1::1"
	underlay_iface = "up0"
	peers = ["fc00:0:2::1"]
	[[srv6_local_sid]]
	sid = "$SID"
	vni = $VNI
	behavior = "end.dt2u"
	[[srv6_route]]
	vni = $VNI
	mac = "$RM"
	remote_sid = "fc00:0:2:1388::"
	via_mac = "$umac"
	out_iface = "up0"
	T
  else
    cat <<-T
	[overlay]
	local_vtep = "10.20.0.1"
	encap = "$1"
	underlay_iface = "up0"
	underlay_mtu = 1500
	[[tunnel]]
	vni = $VNI
	inner_dst = "$R4/32"
	remote_vtep = "10.20.0.2"
	via_mac = "$umac"
	out_iface = "up0"
	T
  fi
  printf '[[policy]]\nid = 1\nname = "sender"\n'
  policy_body open
  printf '[[policy]]\nid = 2\nname = "target"\n'
  policy_body "$2"
  local tap policy vni mac a4 a6 sender=1
  case $2 in shared-group* | router) sender=2 ;; esac
  while read -r tap policy vni mac a4 a6; do
    printf '[[interface]]\nname = "%s"\npolicy = %s\nbind_mac = "%s"\n' "$tap" "$policy" "$mac"
    [ "$2" = router ] || printf 'vni = %s\nguest = true\n' "$vni"
    # `-mac`: the sender may use any address, as before one was assigned.
    [ "$2" = shared-group-mac ] || printf 'bind_addresses = ["%s", "%s"]\n' "$a4" "$a6"
  done <<-T
	tapa $sender $VNI $AM $A4 $A6
	tapb 2 $VNI $BM $B4 $B6
	tapd $sender 6000 $DM $D4 $D6
	T
}

# The guest's side listens from before the first probe until after the last one,
# however long a loaded machine takes to send them; leaves what arrived in SEEN.
listen_start() {
  rm -f "$WORKDIR/listen.stop"
  nse ppb python3 -B "$PROBE" listen eth0 "$WORKDIR/listen.stop" \
    >"$WORKDIR/listen" 2>"$WORKDIR/listen.err" &
  LISTENER=$!
  for _ in $(seq 200); do grep -q ready "$WORKDIR/listen.err" && break; sleep 0.05; done
}
listen_stop() {
  touch "$WORKDIR/listen.stop"
  wait "$LISTENER"
  SEEN="$(tr '\n' ' ' <"$WORKDIR/listen" | sed 's/ *$//')"
}

# Send the probes along one path; leaves what arrived in SEEN.
deliver() { # path encap [probe,probe]
  local path=$1 encap=$2 only=${3:+--only $3}
  listen_start
  # shellcheck disable=SC2086 # `only` is one option and its value
  case $path in
    local)
      nse ppa python3 -B "$PROBE" send eth0 --smac $AM --dmac $BM \
        --src4 $A4 --dst4 $B4 --src6 $A6 --dst6 $B6 $only ;;
    routed)
      nse ppd python3 -B "$PROBE" send eth0 --smac $DM \
        --dmac "$(nse pph cat /sys/class/net/tapd/address)" \
        --src4 $D4 --dst4 $B4 --src6 $D6 --dst6 $B6 $only ;;
    remote)
      local src=10.20.0.2 dst=10.20.0.1
      [ "$encap" = srv6 ] && { src=fc00:0:2::1; dst=$SID; }
      nse ppu python3 -B "$PROBE" send under0 --smac $RM --dmac $BM \
        --src4 $R4 --dst4 $B4 --src6 $R6 --dst6 $B6 $only \
        --encap "$encap" --vni $VNI --outer-src "$src" --outer-dst "$dst" \
        --outer-smac "$(nse ppu cat /sys/class/net/under0/address)" \
        --outer-dmac "$(nse pph cat /sys/class/net/up0/address)" ;;
  esac
  listen_stop
}

# Probes whose fate is open: the kernel may take a VLAN tag off before the egress
# hook sees the frame, and the rules then judge what was behind it.
either() { # policy
  [ "$1" = deny-icmp ] && echo "vlan4 vlan6"
}

# Judge SEEN against what the policy allows. `family` limits both sides.
judge() { # label policy probes-in-play
  local name want="" got="" leaked="" lost="" dead=""
  case $2 in open | router) CARRIES[$1]=" $SEEN " ;; esac
  for name in $3; do
    case "${CARRIES[$1]:-}" in *" $name "*) ;; *) dead="$dead$name " ;; esac
  done
  if [ -n "$dead" ]; then
    bad "$1, $2: cannot be judged, the path does not carry $dead"
    return
  fi
  for name in $3; do
    case " $(either "$2") " in *" $name "*) continue ;; esac
    case " $(allowed "$2") " in *" $name "*) want="$want$name " ;; esac
    case " $SEEN " in *" $name "*) got="$got$name " ;; esac
    if [ -n "${REPORT:-}" ]; then
      printf 'REPORT|%s|%s|%s|%s|%s\n' "$1" "$2" "$name" \
        "$(case " $(allowed "$2") " in *" $name "*) echo allow ;; *) echo refuse ;; esac)" \
        "$(case " $SEEN " in *" $name "*) echo arrived ;; *) echo - ;; esac)"
    fi
  done
  for name in $got; do case " $want " in *" $name "*) ;; *) leaked="$leaked$name " ;; esac; done
  for name in $want; do case " $got " in *" $name "*) ;; *) lost="$lost$name " ;; esac; done
  if [ -z "$leaked$lost" ]; then
    ok "$1, $2"
  else
    bad "$1, $2:${leaked:+ arrived although refused: $leaked}${lost:+ lost although allowed: $lost}"
  fi
}

# Everything after "send" that a guest port needs to know about a peer.
from_guest() { # peer-mac peer4 peer6 probe,probe
  nse ppb python3 -B "$PROBE" send eth0 --smac $BM --dmac "$1" \
    --src4 $B4 --dst4 "$2" --src6 $B6 --dst6 "$3" --only "$4"
}

# Deliver along a path and judge. A change of the host's links makes the agent
# rewrite its maps, and it drops everything while it does: what is missing gets a
# second chance, what must not arrive has two.
check() { # label policy path encap probes
  local first missing="" name
  deliver "$3" "$4"
  first=$SEEN
  for name in $5; do
    case " $(allowed "$2") " in *" $name "*) ;; *) continue ;; esac
    case " $SEEN " in *" $name "*) ;; *) missing=1 ;; esac
  done
  if [ -n "$missing" ]; then
    sleep 1
    deliver "$3" "$4"
    SEEN="$first $SEEN"
  fi
  judge "$1" "$2" "$5"
}

# A connection the protected guest opened itself: its answers, and ICMP errors
# about it, come in under a stateful default deny, and the same packets before
# that do not. `peer` is the UDP case in which the refused side sent first.
answers() { # label path encap
  local _ smac=$AM a4=$A4 a6=$A6 name before strays="stray4 stray6"
  local names="reply4 reply6 peer4 peer6 err4 err6"
  # A DHCP server is not known in advance, so one request asks all of them.
  [ -n "$ASKED" ] || names="$names offer4 offer6"
  ASKED=1
  [ "$2" = remote ] && { smac=$RM a4=$R4 a6=$R6; }
  # What a refused packet, or the guest's own refusal of one, must not open.
  # Twice, because the first one may leave state for the second.
  deliver "$2" "$3" rst4,ack4,rst6,ack6
  before=$SEEN
  deliver "$2" "$3" rst4,ack4,rst6,ack6
  before="$before$SEEN"
  from_guest $smac "$a4" "$a6" rst4,rst6,stray4,stray6
  deliver "$2" "$3" back4,back6
  before="$before$SEEN"
  if [ -z "$before" ]; then
    ok "$1: a reset or an ACK without a connection opens nothing"
  else
    bad "$1: arrived without a connection: $before"
  fi
  deliver "$2" "$3" "${names// /,}"
  before=" $SEEN "
  # Twice where something is missing, for the reason given at `check`.
  local seen="" missing=1
  for _ in 1 2; do
    [ -n "$missing" ] || break
    [ -z "$seen" ] || sleep 1
    from_guest $smac "$a4" "$a6" open4,open6,peer4,peer6,asks4,asks6
    deliver "$2" "$3" "${names// /,},${strays// /,}"
    seen=" $seen $SEEN " missing=""
    for name in $names; do
      case "$seen" in *" $name "*) ;; *) missing=1 ;; esac
    done
  done
  SEEN=$seen
  for name in $names; do
    case "$before" in *" $name "*)
      bad "$1: $name arrived before the guest had sent anything"
      continue ;;
    esac
    case " $SEEN " in
      *" $name "*) ok "$1: $name arrives only after the guest has sent on that connection" ;;
      *) bad "$1: $name was lost although the guest had sent on that connection" ;;
    esac
  done
  for name in $strays; do
    case " $SEEN " in
      *" $name "*) bad "$1: $name, an error about no connection, arrived" ;;
      *) ok "$1: $name, an error about no connection, is refused" ;;
    esac
  done
}

# The sender writes the receiver's address into a packet of its own and then
# "answers" it. What a guest takes part in is a matter of its port, not of the
# addresses a neighbour puts into a packet.
forged() { # label
  nse ppa python3 -B "$PROBE" send eth0 --smac $AM --dmac $BM \
    --src4 $B4 --dst4 $A4 --src6 $B6 --dst6 $A6 --only open4,open6,peer4,peer6
  deliver local - reply4,reply6,peer4,peer6
  if [ -z "$SEEN" ]; then
    ok "$1: a packet sent in the guest's name opens nothing towards it"
  else
    bad "$1: arrived after a packet in the guest's name: $SEEN"
  fi
}

# Which addresses a bound port may use: as a source, and as "this one is mine".
identity() { # label
  local src want name label=$1 _
  while read -r src want name; do
    # Twice where it is missing, for the reason given at `check`.
    for _ in 1 2; do
      listen_start
      nse ppa python3 -B "$PROBE" send eth0 --smac $AM --dmac $BM --src4 $A4 --dst4 $B4 \
        --src6 "${src/$A4/$A6}" --dst6 $B6 --claim4 $B4 --claim6 $B6 --only "$name"
      listen_stop
      [ "$want" = passes ] && [ -z "$SEEN" ] || break
      sleep 1
    done
    if { [ "$want" = passes ] && [ "$SEEN" = "$name" ]; } || { [ "$want" = refused ] && [ -z "$SEEN" ]; }; then
      ok "$label: $name from $src $want"
    else
      bad "$label: $name from $src not $want"
    fi
  done <<-T
	$A6 passes icmp6
	fe80::ff:fe00:a01 passes icmp6
	fe80::bad refused icmp6
	fd00:100::bad refused icmp6
	$B6 refused icmp6
	:: refused udp6-53
	$A6 passes na-own
	$A6 refused na-other
	$A4 passes arp-own
	$A4 refused arp-other
	T
}

run_one() { # mode encap policy
  local mode=$1 encap=$2 policy=$3 label shapes=$SHAPES shapes6=$SHAPES6
  # Behind an overlay nothing carries `frag6`, whatever the policy: the egress
  # hook clamps the MSS of every SYN there and refuses one it cannot find.
  [ "$encap" = none ] || shapes=${SHAPES/frag6 /} shapes6=${SHAPES6/ frag6/}
  # No tenant ports in this one, so nothing for an overlay to deliver to.
  [ "$policy$encap" = "router${encap/none/}" ] && return
  config "$encap" "$policy" >"$WORKDIR/pp.toml"
  VELSTRA_E2E_XDP_MODE=$mode agent_start pph -- --iface tapa --iface tapb --iface tapd \
    --iface up0 --config "$WORKDIR/pp.toml" || { bad "$mode/$encap/$policy: agent start"; return; }
  attach_direct
  ASKED=""
  label="$mode, $encap"
  if [ "$policy" = router ]; then
    check "$mode, routed between two interfaces of one policy" router routed none "$ALL4 $ALL6"
    agent_stop
    return
  fi
  if [ "$encap" != none ]; then
    check "$label, from another host" "$policy" remote "$encap" "$ALL4 $ALL6 $shapes"
    [ "$policy" = default-deny ] && answers "$label, from another host, $policy" remote "$encap"
  fi
  # The paths inside one host do not depend on the overlay; once with and once
  # without one is enough.
  if [ "$encap" = "${ENCAPS%% *}" ] || [ "$encap" = none ] || [ -n "${FULL:-}" ]; then
    # Without a bridge only IPv4 has a way from tap to tap.
    check "$label, same host and subnet" "$policy" local "$encap" "$ALL4"
    check "$label, same host, routed" "$policy" routed "$encap" "$ALL4 $ALL6 $shapes6"
    attach_bridge
    sleep 0.3
    check "$label, same host and subnet, bridged" "$policy" local "$encap" "$ALL4 $ALL6 $shapes"
    case $policy in
      open) identity "$label, bound port" ;;
      default-deny | shared-group)
        answers "$label, same host and subnet, bridged, $policy" local "$encap" ;;
      shared-group-mac) forged "$label, same host and subnet, bridged, $policy" ;;
    esac
    attach_direct
  fi
  agent_stop
}

main() {
  require_root
  require_bin
  have ethtool || { echo "ethtool is required to prepare the links" >&2; exit 1; }
  have python3 || { echo "python3 is required to build the probes" >&2; exit 1; }
  topology
  local mode encap policy
  for mode in $MODES; do
    for encap in $ENCAPS; do
      section "port policy: $mode XDP, $encap"
      for policy in open $POLICIES; do run_one "$mode" "$encap" "$policy"; done
    done
  done
  summary
}

main "$@"
