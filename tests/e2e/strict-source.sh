#!/usr/bin/env bash
# Links of sessions that share a policy, sourced by run.sh. With `strict_source` one
# must not send with the address of another, whatever the policy says.
#
#   ssa ---- ses1  ssx  ses2 ---- ssb      as Ethernet, or both as tun devices in ssx

SS_COUNT=5

scenario_strict_source() {
  if ! have python3; then
    section "Strict source of an interface"
    skip "python3 missing; skipping"
    return
  fi
  section "Strict source of an interface: Ethernet, its policy checks nothing"
  ss_case veth disable
  section "Strict source of an interface: no Ethernet header, its policy checks loosely"
  ss_case tun loose
}

ss_case() { # veth|tun source_validation
  ss_topology "$1" || { skip "no $1 device; skipping"; return; }
  ss_config "$2"
  agent_start ssx -- --iface ssd --config "$WORKDIR/ss.toml" --query-socket "$WORKDIR/ss.sock" \
    || { bad "agent start"; return; }
  ss_attached 1 || bad "both links have a hook"
  ss_arrives "without it a session can use the address of another" "$1" ses1 2
  ss_config "$2" ses1
  ss_reload "it is switched on for one link while the agent runs"
  ss_strict "$1"
  ss_arrives "the other link goes by its policy" "$1" ses2 1
  # A new login gets a new device with the same name.
  nse ssx ip link del ses1
  ss_link "$1" 1
  if ss_attached 2; then ok "the link of a new login gets its hook"; else bad "the link of a new login gets its hook"; fi
  ss_strict "$1"
  ss_config "$2"
  ss_reload "it is switched off"
  ss_arrives "then the policy alone counts again" "$1" ses1 2
  agent_stop
  kill "$SS_SERVER"
  ip netns del ssx; ip netns del ssa; ip netns del ssb
}

ss_topology() { # veth|tun
  ns_add ssx; ns_add ssa; ns_add ssb
  # The kernel's own check would hide what the agent lets through.
  nse ssx sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
    net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  nse ssx ip link add ssd type dummy
  nse ssx ip link set ssd up
  nse ssx ip addr add 10.10.50.254/32 dev ssd
  add6 ssx ssd fd50::fe/128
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
  {
    printf '[[policy]]\nid = 7\ndefault_action = "pass"\nsource_validation = "%s"\n' "$1"
    printf '[[interface]]\nname = "ses1"\npolicy = 7\n'
    [ "${2:-}" = ses1 ] && echo 'strict_source = true'
    printf '[[interface]]\nname = "ses2"\npolicy = 7\n'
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

# Sends with that source, over the link or from the other end of it. SS_GOT says how
# many arrived.
ss_send() { # veth|tun link source
  local tag="t$RANDOM$RANDOM" ns=ssx dev=$2 to=-
  if [ "$1" = veth ]; then
    dev=c0 to="$(nse ssx cat "/sys/class/net/$2/address")"
    if [ "$2" = ses1 ]; then ns=ssa; else ns=ssb; fi
  fi
  nse "$ns" python3 -B strict-source-probe.py send "$dev" "$to" "$3" "$tag" "$SS_COUNT"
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
