# shellcheck shell=bash
# Guests on one node, one of them refused everything, and a way to send packets
# the policy refuses while something happens to the control plane or the agent.
# Sourced after lib.sh and controllers.sh.

CLOSED=5000 # the network of the guest whose group refuses everything once tightened
OPEN=5001
WRITERS="1 2 3" # the controllers that may lead

# The refused packets go to the node itself and through it to a machine behind
# it. The kernel answers or routes whatever the data plane lets pass. The link
# addresses of both ends are fixed, so that only the policy is under test.
BEHIND=192.168.103.2
refused_link() { # [arguments of `ip link add`]
  ip netns exec node ip link add tap-refused "$@" type veth peer name eth0 netns refused
  nse node ip addr add 192.168.100.1/24 dev tap-refused
  nse refused ip addr add 192.168.100.12/24 dev eth0
  nse node ip link set tap-refused up
  nse refused ip link set eth0 up
  _no_offload node tap-refused
  _no_offload refused eth0
  nse refused ip neigh replace 192.168.100.1 dev eth0 \
    lladdr "$(nse node cat /sys/class/net/tap-refused/address)"
  nse node ip neigh replace 192.168.100.12 dev tap-refused \
    lladdr "$(mac_of refused)"
  nse refused ip route add default via 192.168.100.1
}
guests() {
  ns_add refused
  refused_link
  ns_add behind
  veth_pair node to-behind 192.168.103.1/24 behind eth0 "$BEHIND/24"
  nse behind ip route add default via 192.168.103.1
  nse node sysctl -qw net.ipv4.ip_forward=1
  local where
  for where in node behind; do
    ip netns exec "$where" python3 ./probe.py serve 7000 &
    _AGENTS+=("$!")
  done
  local name octet
  for name in base:10 allowed:11; do
    octet=${name#*:} name=${name%:*}
    ns_add "$name"
    veth_pair node "tap-$name" - "$name" eth0 "192.168.101.$octet/24"
  done
}
mac_of() { nse "$1" cat /sys/class/net/eth0/address; }

closed_network() { # false|true: refuse everything
  local action=pass
  [ "$1" = false ] || action=drop
  write_on "$WRITERS" add-security-group --name guard --default-action "$action" \
    --drop-icmp "$1" >/dev/null
}
port() { # vni name address
  write_on "$WRITERS" create-port --network "$1" --host n1 --tap "tap-$2" \
    --ip "$3" --mac "$(mac_of "$2")" >/dev/null
}
# The fabric as it was before the network was tightened.
build_fabric() {
  build_host
  build_networks
}
build_host() {
  write_on "$WRITERS" add-host --id n1 --vtep 10.99.0.10 --iface eth0 \
    --mac "$(mac_of node)" >/dev/null
}
build_networks() {
  closed_network false
  write_on "$WRITERS" add-network --vni "$CLOSED" --name closed --subnet 192.168.100.0/24 >/dev/null
  write_on "$WRITERS" add-network --vni "$OPEN" --name open --subnet 192.168.101.0/24 >/dev/null
  port "$CLOSED" refused 192.168.100.12
  write_on "$WRITERS" bind-port --port "port-$CLOSED-192.168.100.12" --group guard >/dev/null
  port "$OPEN" base 192.168.101.10
  port "$OPEN" allowed 192.168.101.11
}

# Close the guest on the node, whatever the fabric says.
# It replaces all the node has, so it names the network of the others as well.
quarantine() { # "controllers that may lead"
  local name octet
  {
    printf '[[policy]]\nid = 7\ndefault_action = "drop"\ndrop_icmp = true\n[[policy]]\nid = 8\n'
    printf '[[interface]]\nname = "tap-refused"\npolicy = 7\nvni = %s\n' "$CLOSED"
    printf '[overlay]\nlocal_vtep = "10.99.0.10"\nunderlay_iface = "eth0"\n'
    for name in base:10 allowed:11; do
      octet=${name#*:} name=${name%:*}
      printf '[[interface]]\nname = "tap-%s"\npolicy = 8\nvni = %s\nbind_mac = "%s"\n' \
        "$name" "$OPEN" "$(mac_of "$name")"
      printf '[[neighbor]]\nvni = %s\nip = "192.168.101.%s"\nmac = "%s"\n' \
        "$OPEN" "$octet" "$(mac_of "$name")"
    done
  } >"$WORKDIR/quarantine.toml"
  on_leader admin "$1" set --node n1 --file "$WORKDIR/quarantine.toml" >/dev/null
}

answered() { nse refused ping -c1 -W1 192.168.100.1 >/dev/null 2>&1; }
# Every kind of refused packet, a second long: "<proto> <address> <answers>".
kinds() {
  ip netns exec refused timeout 1 python3 ./probe.py ask 7000 192.168.100.1 "$BEHIND"
  echo "icmp $BEHIND $(nse refused ping -c5 -i0.1 -W1 "$BEHIND" | grep -c time=)"
}
all_kinds_answered() { ! kinds | found ' 0$'; }
connected() { nse allowed ping -c1 -W1 192.168.101.10 >/dev/null 2>&1; }
refused() { ! answered; }

# Both kinds of packets, 100 a second, while something happens.
FROM=allowed TO=192.168.101.10 # the allowed ones
hold() { # what seconds command...
  local what=$1 seconds=$2 refused_pid probe_pid allowed_pid passed sent got last after
  local pauses_pid lines_pid
  shift 2
  ip netns exec refused ping -i 0.01 192.168.100.1 >"$WORKDIR/refused.txt" 2>&1 &
  refused_pid=$!
  ip netns exec refused python3 ./probe.py ask 7000 192.168.100.1 "$BEHIND" >"$WORKDIR/probe.txt" &
  probe_pid=$!
  python3 -B ./timeline.py pauses >"$WORKDIR/pauses.txt" &
  pauses_pid=$!
  python3 -B ./timeline.py lines "$WORKDIR" >"$WORKDIR/agent.txt" &
  lines_pid=$!
  date +%s.%N >"$WORKDIR/hold.txt"
  ip netns exec "$FROM" ping -D -i 0.01 "$TO" >"$WORKDIR/allowed.txt" 2>&1 &
  allowed_pid=$!
  sleep 0.5
  "$@"
  sleep "$seconds"
  date +%s.%N >>"$WORKDIR/hold.txt"
  kill -TERM "$refused_pid" "$probe_pid" 2>/dev/null
  kill -INT "$allowed_pid" 2>/dev/null # it says how many it has sent
  kill -TERM "$pauses_pid" 2>/dev/null
  wait "$refused_pid" "$probe_pid" "$allowed_pid" "$pauses_pid" 2>/dev/null
  passed=$(grep -c 'icmp_seq=.*time=' "$WORKDIR/refused.txt")
  # From the first packet to the last one. Only that may still be on its way.
  sent=$(sed -n 's/^\([0-9]*\) packets transmitted.*/\1/p' "$WORKDIR/allowed.txt")
  got=$(sed -n 's/.*icmp_seq=\([0-9]*\) .*time=.*/\1/p' "$WORKDIR/allowed.txt" | sort -nu | wc -l)
  last=$(sed -n 's/.*icmp_seq=\([0-9]*\) .*time=.*/\1/p' "$WORKDIR/allowed.txt" | sort -n | tail -1)
  after=$((${sent:-999999} - ${last:-0}))
  lost=$((${sent:-999999} - got))
  [ "$after" != 1 ] || lost=$((lost - 1))
  passed=$((passed + $(awk '{ n += $3 } END { print NR == 4 ? n : 999999 }' "$WORKDIR/probe.txt")))
  if [ "$passed" = 0 ] && [ "${MAY_LOSE:-}" = all ]; then
    ok "$what: the policy held (guests may lose their network here)"
  elif [ "$passed" = 0 ] && [ -n "${MAY_LOSE:-}" ] && [ "$after" -le 20 ]; then
    ok "$what: the policy held ($lost allowed packets were lost)"
  elif [ "$passed" = 0 ] && [ "$lost" = 0 ]; then
    ok "$what: the policy held and running guests lost nothing"
  else
    bad "$what: $passed refused packets passed, $lost allowed ones were lost"
    # An agent that is late may still come.
    wait_for 10 live
    sleep 1
    python3 -B ./timeline.py report "$WORKDIR" | tail -n 40 | sed 's/^/       /'
  fi
  [ -z "${TIMELINE:-}" ] || python3 -B ./timeline.py report "$WORKDIR" | sed 's/^/       /'
  kill "$lines_pid" 2>/dev/null
  wait "$lines_pid" 2>/dev/null
}
# The same when packets may be lost: an update closes the node for a moment. At
# the end the allowed ones have to arrive again.
hold_policy() { MAY_LOSE=some hold "$@"; }
# The same when all guests are closed, or some end up so.
hold_closed() { MAY_LOSE=all hold "$@"; }
