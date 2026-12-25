#!/usr/bin/env bash
# Velstra controller failover: an agent leaves a controller that goes silent.
#
# A controller that is stopped resets its connections, and the agent moves on.
# One that loses its power or its cable resets nothing. The agent only listens
# on its config stream, so nothing would ever tell it. This suite takes the
# network away from the leader and freezes its successor, and each time expects
# a new guest to get its network through another controller, while the guests
# that already ran lose nothing.
#
#   sudo ./tests/e2e/controller-failover.sh
#
# Needs root (loads eBPF), iproute2, ping, and the release binaries:
#   cargo build --release

cd "$(dirname "${BASH_SOURCE[0]}")" || exit
# shellcheck source=lib.sh
source ./lib.sh
# shellcheck source=controllers.sh
source ./controllers.sh

VNI=5000
NODE=n3 # its agent asks controller 1 first
# Longest accepted time from the loss of a controller to the new guest's first
# answer, for changes made right after the loss.
LIMIT=15
# Longest accepted interruption of a running guest, in ms.
OUTAGE_LIMIT=1000
# A guest with its tap on the node, known to nobody yet.
guest() { # name last-octet
  ns_add "$1"
  veth_pair node "tap-$1" - "$1" eth0 "192.168.100.$2/24"
}

create_port() { # "controller ids" name last-octet
  write_on "$1" create-port --network "$VNI" --host "$NODE" --tap "tap-$2" \
    --ip "192.168.100.$3" --mac "$(nse "$2" cat /sys/class/net/eth0/address)" >/dev/null
}

now_ms() { date +%s%3N; }

# Milliseconds until the guest gets an answer, or nothing after `seconds`.
first_answer() { # guest seconds since-ms
  local end=$(($(now_ms) + $2 * 1000))
  while [ "$(now_ms)" -lt "$end" ]; do
    if nse "$1" ping -c1 -W1 192.168.100.10 >/dev/null 2>&1; then
      echo $(($(now_ms) - $3))
      return 0
    fi
    sleep 0.2
  done
  return 1
}

# One ping every 10 ms from a guest that is already running.
pings_start() {
  ip netns exec old ping -i 0.01 192.168.100.10 >"$WORKDIR/running.txt" 2>&1 &
  PINGER=$!
}

# Prints how many answers are missing between the first and the last one, so
# that one still under way does not count.
pings_stop() {
  kill -TERM "$PINGER" 2>/dev/null
  wait "$PINGER" 2>/dev/null
  sed -n 's/.*icmp_seq=\([0-9]*\) .*/\1/p' "$WORKDIR/running.txt" \
    | awk 'NR == 1 { first = $1 } { last = $1 } END { print NR ? last - first + 1 - NR : 999999 }'
}

# Lose a controller, change something at once, and time it.
lose() { # what "surviving ids" guest last-octet lose-command...
  local what=$1 ids=$2 name=$3 octet=$4 lost took
  shift 4
  guest "$name" "$octet"
  pings_start
  lost=$(now_ms)
  "$@"
  if ! create_port "$ids" "$name" "$octet"; then
    bad "$what: no new leader"
    # Left running, it would write into what the next one measures.
    pings_stop >/dev/null
    return
  fi
  note "the new leader took the write $(($(now_ms) - lost)) ms after the loss"
  if took=$(first_answer "$name" 60 "$lost"); then
    if [ "$took" -le $((LIMIT * 1000)) ]; then
      ok "$what: a new guest has its network after $took ms"
    else
      bad "$what: a new guest waited $took ms for its network (limit ${LIMIT} s)"
    fi
  else
    bad "$what: a new guest had no network after 60 s"
    tail -5 "$LAST_LOG" | sed 's/^/       /'
  fi
  local missing
  missing=$(pings_stop)
  # Attaching a tap and applying a config close the packet gate for a moment,
  # with every controller alive as well. The controller's absence must not add
  # to it.
  if [ "$missing" -le $((OUTAGE_LIMIT / 10)) ]; then
    ok "$what: a guest that was already running kept its network (${missing}0 ms lost)"
  else
    bad "$what: a guest that was already running was cut off for ${missing}0 ms"
  fi
}

pull_cable() { nse sw ip link set "p-c$1" down; }
freeze() { kill -STOP "${CTL_PID[$1]}"; }

# How often the agent has chosen a controller, and which one it uses now.
watches() { grep -c 'watching config from' "$LAST_LOG"; }
controller_in_use() {
  grep -o 'watching config from http://10.99.0.[123]' "$LAST_LOG" | tail -1 | grep -o '[123]$'
}

# Agent connections a controller still holds, on its agent-facing port.
agent_connections() { # id
  nse "c$1" ss -Htn state established "sport = :50051" | wc -l
}

main() {
  require_root
  require_bin
  [ -x "$CTL" ] || { echo "error: missing $CTL — build first" >&2; exit 1; }

  section "controller failover — a silent controller is left"
  ns_add sw
  nse sw ip link add br0 type bridge
  nse sw ip link set br0 up
  machine c1 1
  machine c2 2
  machine c3 3
  machine node 10
  machine ops 20
  controller_start 2
  controller_start 3
  controller_start 1

  write_on 1 add-host --id "$NODE" --vtep 10.99.0.10 --iface eth0 \
    --mac "$(nse node cat /sys/class/net/eth0/address)" >/dev/null \
    || { bad "the first controller leads the cluster"; tail -5 "$WORKDIR/c1.log"; return; }
  write_on 1 add-network --vni "$VNI" --name blue --subnet 192.168.100.0/24 >/dev/null
  guest base 10
  guest old 11
  create_port 1 base 10
  create_port 1 old 11

  agent_start node -- --iface eth0 --node-id "$NODE" \
    --controller "$(control 1)" --controller "$(control 2)" --controller "$(control 3)" \
    || { bad "agent start"; return; }
  if first_answer old 20 "$(now_ms)" >/dev/null; then
    ok "guests reach each other with the first controller"
  else
    bad "guests cannot reach each other"
    return
  fi
  # Which one an agent asks first depends on its node. Here it must be the one
  # that will be lost.
  if [ "$(controller_in_use)" = 1 ]; then
    ok "the agent is connected to the first controller"
  else
    bad "node $NODE uses controller $(controller_in_use); choose another node name"
    return
  fi

  # The first one need not lead any more: on a busy machine a vote can come early.
  lose "all controllers alive" "1 2 3" new0 14 true
  lose "leader without a cable" "2 3" new1 12 pull_cable 1
  sleep 12
  if [ "$(agent_connections 1)" = 0 ]; then
    ok "the cut-off controller dropped the agent's connections"
  else
    bad "the cut-off controller still holds $(agent_connections 1) agent connection(s)"
  fi

  # Its cable comes back: it must catch up, and soon.
  local back ports
  nse sw ip link set p-c1 up
  back=$(now_ms)
  while [ $(($(now_ms) - back)) -lt 60000 ]; do
    ports=$(nse ops timeout 5 "$CTL" orch --endpoint "$(admin 1)" list-ports 2>/dev/null | grep -c 192.168.100.12)
    [ "$ports" -ge 1 ] && break
    sleep 0.2
  done
  back=$(($(now_ms) - back))
  if [ "${ports:-0}" -ge 1 ] && [ "$back" -le 10000 ]; then
    ok "the controller caught up $back ms after its cable came back"
  else
    bad "the controller needed $back ms to catch up after its cable came back"
  fi

  # Freeze the one the agent uses now: its kernel still accepts connections.
  local used
  used=$(controller_in_use)
  note "the agent now uses controller $used"
  # shellcheck disable=SC2086 # a list of ids
  lose "frozen controller" "$(echo 1 2 3 | tr -d "$used")" new2 13 freeze "$used"
  kill -CONT "${CTL_PID[$used]}"

  # Lost again, with nothing changed: no reason to touch the datapath.
  local watched
  used=$(controller_in_use)
  watched=$(watches)
  pings_start
  freeze "$used"
  for _ in $(seq 1 150); do
    [ "$(watches)" -gt "$watched" ] && break
    sleep 0.1
  done
  sleep 2
  local missing
  missing=$(pings_stop)
  if [ "$(watches)" -gt "$watched" ] && [ "$missing" = 0 ]; then
    ok "a failover without a change costs running guests no packet"
  else
    bad "a failover without a change cost $missing packet(s) ($(($(watches) - watched)) move(s))"
  fi
  kill -CONT "${CTL_PID[$used]}"

  watched=$(watches)
  sleep 25
  if [ "$(watches)" = "$watched" ]; then
    ok "a quiet controller is not left"
  else
    bad "the agent changed controller without need"
  fi
  if grep -qi 'too_many_pings\|calm' "$LAST_LOG" "$WORKDIR"/c?.log; then
    bad "a server objects to the probes"
  else
    ok "no server objects to the probes"
  fi
  agent_stop
}

main "$@"
summary
