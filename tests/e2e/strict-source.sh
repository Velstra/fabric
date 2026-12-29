#!/usr/bin/env bash
# Links of sessions that share a policy, sourced by run.sh. With `strict_source` one
# must not send with the address of another, whatever the policy says.
#
#   ssa ---- ses1  ssx  ses2 ---- ssb      as Ethernet, or both as tun devices in ssx
#          sst ---- tap0  up0 ---- ssu      a guest, and another node on the underlay

SS_COUNT=5

scenario_strict_source() {
  if ! have python3; then
    section "Strict source of an interface"
    skip "python3 missing; skipping"
    return
  fi
  section "Strict source of an interface: Ethernet, its policy checks nothing"
  ss_case veth disable vxlan
  section "Strict source of an interface: no Ethernet header, its policy checks loosely"
  ss_case tun loose vxlan
  section "Strict source of an interface: no Ethernet header, no policy, SRv6"
  SS_POLICY=0 ss_case tun disable srv6
  section "Strict source of an interface: answers that get an address translated"
  ss_translated none
  ss_translated port
  ss_translated policy
}

ss_case() { # veth|tun source_validation vxlan|srv6
  local SS_KIND=$3
  ss_topology "$1" || { skip "no $1 device; skipping"; return; }
  ss_config "$2"
  agent_start ssx -- --iface ssd --iface up0 --config "$WORKDIR/ss.toml" --query-socket "$WORKDIR/ss.sock" \
    || { bad "agent start"; return; }
  ss_attached 1 || bad "both links have a hook"
  ss_arrives "without it a session can use the address of another" "$1" ses1 2
  ss_config "$2" ses1
  ss_reload "it is switched on for one link while the agent runs"
  ss_strict "$1"
  ss_tunnel "$1"
  ss_arrives "the other link goes by its policy" "$1" ses2 1
  # A new login gets a new device with the same name.
  nse ssx ip link del ses1
  ss_link "$1" 1
  if ss_attached 2; then ok "the link of a new login gets its hook"; else bad "the link of a new login gets its hook"; fi
  # Without a segment it gets its rules while the other interfaces go on.
  [ "${SS_POLICY:-7}" != 0 ] ||
    assert_cmd "without closing the gate" -- grep -q 'attached config interface ses1 .*the other interfaces went on' "$LAST_LOG"
  ss_strict "$1"
  ss_tunnel "$1"
  ss_config "$2"
  ss_reload "it is switched off"
  ss_arrives "then the policy alone counts again" "$1" ses1 2
  agent_stop
  kill "$SS_SERVER"
  ip netns del ssx; ip netns del ssa; ip netns del ssb; ip netns del sst; ip netns del ssu
}

ss_topology() { # veth|tun
  ns_add ssx; ns_add ssa; ns_add ssb; ns_add sst; ns_add ssu
  # The kernel's own check would hide what the agent lets through.
  nse ssx sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
    net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  nse ssx ip link add ssd type dummy
  nse ssx ip link set ssd up
  nse ssx ip addr add 10.10.50.254/32 dev ssd
  add6 ssx ssd fd50::fe/128
  veth_pair ssx tap0 - sst tap0c 192.168.100.1/24
  veth_pair ssx up0 10.20.0.1/24 ssu under0 10.20.0.2/24
  add6 ssx up0 fc00:0:1::1/64
  add6 ssu under0 fc00:0:1::2/64
  ss_link "$1" 1 && ss_link "$1" 2 || return 1
  nse ssx python3 -B strict-source-probe.py receive 10.10.50.254 fd50::fe "$WORKDIR/ss.got" &
  SS_SERVER=$!
  _AGENTS+=("$SS_SERVER")
  sleep 1
}

ss_link() { # veth|tun number
  local peer=ssa
  [ "$2" = 1 ] || peer=ssb
  if [ "$1" = tun ]; then
    nse ssx ip tuntap add dev "ses$2" mode tun || return 1
    nse ssx ip link set "ses$2" up
  else
    veth_pair "$peer" c0 - ssx "ses$2" -
  fi
  nse ssx ip route add "10.10.50.$2/32" dev "ses$2"
  nse ssx ip -6 route add "fd50::$2/128" dev "ses$2"
}

ss_config() { # source_validation, and the interface that is strict
  local policy=${SS_POLICY:-7}
  {
    if [ "$SS_KIND" = vxlan ]; then
      printf '[overlay]\nlocal_vtep = "10.20.0.1"\nunderlay_iface = "up0"\n'
      printf '[[mac_route]]\nvni = 5000\nmac = "02:00:00:00:0b:02"\nremote_vtep = "10.20.0.2"\n'
      printf 'via_mac = "%s"\nout_iface = "up0"\n' "$(nse ssu cat /sys/class/net/under0/address)"
    else
      printf '[srv6]\nlocal_src = "fc00:0:1::1"\nunderlay_iface = "up0"\npeers = ["fc00:0:1::2"]\n'
      printf '[[srv6_local_sid]]\nsid = "fc00:0:2:1388::"\nvni = 5000\nbehavior = "end.dt2u"\n'
    fi
    [ "$policy" = 0 ] ||
      printf '[[policy]]\nid = 7\ndefault_action = "pass"\nsource_validation = "%s"\n' "$1"
    printf '[[interface]]\nname = "tap0"\npolicy = 0\nvni = 5000\nbind_mac = "%s"\n' \
      "$(nse sst cat /sys/class/net/tap0c/address)"
    printf '[[interface]]\nname = "ses1"\npolicy = %s\n' "$policy"
    [ "${2:-}" = ses1 ] && echo 'strict_source = true'
    printf '[[interface]]\nname = "ses2"\npolicy = %s\n' "$policy"
  } >"$WORKDIR/ss.toml"
}

ss_attached() { # how often ses1
  wait_for 10 ss_attachments "$1" && grep -q 'attached config interface ses2 ' "$LAST_LOG"
}
ss_attachments() { [ "$(grep -c 'attached config interface ses1 ' "$LAST_LOG")" -ge "$1" ]; }

ss_reload() { # msg
  local reply
  reply="$(python3 -B strict-source-probe.py reload "$WORKDIR/ss.sock" 2>&1)"
  if [ "$reply" = ok ]; then ok "$1"; else bad "$1 [$reply]"; fi
}

# From the client of that link: written to the tun device, or from the other end.
ss_probe() { # send|tunnel veth|tun link arguments...
  local what=$1 ns=ssx dev=$3 to=-
  if [ "$2" = veth ]; then
    dev=c0 to="$(nse ssx cat "/sys/class/net/$3/address")${SS_TAG:-}"
    if [ "$3" = ses1 ]; then ns=ssa; else ns=ssb; fi
  fi
  shift 3
  nse "$ns" python3 -B strict-source-probe.py "$what" "$dev" "$to" "$@"
}

# Sends with that source. SS_GOT says how many arrived.
ss_send() { # veth|tun link source
  local tag="t$RANDOM$RANDOM"
  ss_probe send "$1" "$2" "$3" "$tag" "$SS_COUNT"
  sleep 1
  SS_GOT="$(grep -c "^$tag$" "$WORKDIR/ss.got")"
}

ss_arrives() { # msg veth|tun link number-of-the-source
  local source
  for source in "10.10.50.$4" "fd50::$4"; do
    ss_send "$2" "$3" "$source"
    if [ "$SS_GOT" = "$SS_COUNT" ]; then ok "$1: $source over $3"; else
      bad "$1: $source over $3 [$SS_GOT of $SS_COUNT arrived]"
    fi
  done
}

ss_strict() { # veth|tun
  local SS_TAG
  ss_sources "$1"
  if [ "$1" = veth ]; then
    note "the same in a tag for VLAN 0"
    SS_TAG=+0 ss_sources "$1"
  fi
}

ss_sources() { # veth|tun
  local source snap
  ss_arrives "its own address passes" "$1" ses1 1
  # Of the other session, of the box, and one without a route.
  for source in 10.10.50.2 10.10.50.254 203.0.113.9 fd50::2 fd50::fe 2001:db8:bad::9; do
    settle
    snap="$(snapshot "$LAST_LOG")"
    ss_send "$1" ses1 "$source"
    if [ "$SS_GOT" = 0 ]; then ok "nothing from $source arrives"; else
      bad "nothing from $source arrives [$SS_GOT of $SS_COUNT did]"
    fi
    settle
    assert_rose "$LAST_LOG" "$snap" dropped_spoofed "$SS_COUNT" "it counts as forged" exact
  done
}

# A client may send with the address of another node. What it wraps like that must not
# get into a segment, although it is not looked at before the source is checked.
ss_tunnel() { # veth|tun
  local from=10.20.0.2 to=10.20.0.1 guest snap
  [ "$SS_KIND" = vxlan ] || from=fc00:0:1::2 to=fc00:0:2:1388::
  guest="$(nse sst cat /sys/class/net/tap0c/address)"
  settle
  snap="$(snapshot "$LAST_LOG")"
  hear sst tap0c
  nse ssu python3 -B strict-source-probe.py tunnel under0 "$(nse ssx cat /sys/class/net/up0/address)" \
    "$from" "$to" "$guest" from-the-node
  ss_probe tunnel "$1" ses1 "$from" "$to" "$guest" from-the-session
  heard
  assert_heard "$SS_KIND from another node is unwrapped on the underlay" yes from-the-node
  assert_heard "the same from the session is not" no from-the-session
  settle
  if [ "$SS_KIND" = vxlan ]; then
    assert_rose "$LAST_LOG" "$snap" overlay_drop_untrusted 1 "it is counted" exact
  else
    assert_rose "$LAST_LOG" "$snap" srv6_drop_untrusted 1 "it is counted" exact
  fi
}

# The answers to what a masquerading uplink sent go to a host behind the box before a
# rule is asked. With the address of the server a client must not get in there as well.
#
#   ssa ---- ses1  ssx  up0 ---- ssu (the server)
#                       in0 ---- sst (the host behind the box)
ss_translated() { # none|port|policy: what checks the source
  local name snap got=no
  [ "$1" = none ] && got=yes
  ns_add ssx; ns_add ssa; ns_add sst; ns_add ssu
  nse ssx sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  veth_pair ssa c0 - ssx ses1 -
  veth_pair ssx up0 10.20.0.1/24 ssu under0 10.20.0.2/24
  veth_pair ssx in0 192.168.100.254/24 sst host0 192.168.100.1/24
  nse ssx ip route add 10.10.50.1/32 dev ses1
  nse sst ip route add default via 192.168.100.254
  # Known, so that the first packet finds its way.
  nse ssx ping -c1 -W2 10.20.0.2 >/dev/null; nse ssx ping -c1 -W2 192.168.100.1 >/dev/null
  {
    printf '[[policy]]\nid = 7\ndefault_action = "pass"\nstateful = true\n'
    [ "$1" = policy ] && echo 'source_validation = "strict"'
    printf '[[interface]]\nname = "up0"\npolicy = 7\nmasquerade = true\n'
    printf '[[interface]]\nname = "in0"\npolicy = 7\n[[interface]]\nname = "ses1"\npolicy = 7\n'
    [ "$1" = port ] && echo 'strict_source = true'
  } >"$WORKDIR/st.toml"
  agent_start ssx -- --iface up0 --iface in0 --iface ses1 --config "$WORKDIR/st.toml" ||
    { bad "agent start"; return; }

  hear ssu under0
  ss_part sst host0 ssx in0 192.168.100.1 10.20.0.2 whole asked 1
  heard
  assert_heard "the question of the host behind the box leaves" yes asked
  settle
  snap="$(snapshot "$LAST_LOG")"
  hear sst host0
  ss_part ssu under0 ssx up0 10.20.0.2 10.20.0.1 whole answer 1
  ss_part ssu under0 ssx up0 10.20.0.2 10.20.0.1 first answer-first 1
  ss_part ssu under0 ssx up0 10.20.0.2 10.20.0.1 later answer-later 1
  heard
  for name in answer answer-first answer-later; do
    assert_heard "the server's $name gets to it" yes "$name"
  done
  settle
  assert_rose "$LAST_LOG" "$snap" dropped_spoofed 0 "none of it counts as forged" exact

  snap="$(snapshot "$LAST_LOG")"
  hear sst host0
  ss_part ssa c0 ssx ses1 10.20.0.2 10.20.0.1 whole forged "$SS_COUNT"
  ss_part ssa c0 ssx ses1 10.20.0.2 10.20.0.1 later forged-later "$SS_COUNT"
  heard
  for name in forged forged-later; do
    assert_heard "source checked by: $1; a client's $name gets to it: $got" "$got" "$name"
  done
  settle
  if [ "$got" = no ]; then
    assert_rose "$LAST_LOG" "$snap" dropped_spoofed $((2 * SS_COUNT)) "they count as forged" exact
  fi
  agent_stop
  ip netns del ssx; ip netns del ssa; ip netns del sst; ip netns del ssu
}

ss_part() { # namespace device, namespace device it goes to, arguments for the probe...
  local ns=$1 dev=$2 to
  to="$(nse "$3" cat "/sys/class/net/$4/address")"
  shift 4
  nse "$ns" python3 -B strict-source-probe.py part "$dev" "$to" "$@"
}
