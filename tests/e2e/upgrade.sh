#!/usr/bin/env bash
# Velstra upgrade: the steps of docs/agent.md, "Upgrade from 0.6", in their order.
# The controllers of a cluster are replaced one by one, then the agent, while a
# guest must stay closed. The guest keeps running through the replacement of the
# agent, which the steps advise against, to measure how long it is open.
#
#   sudo VELSTRA_OLD_BIN=... VELSTRA_OLD_CTL=... ./tests/e2e/upgrade.sh
#
# Needs root (loads eBPF), iproute2, ping, python3, the release binaries of this
# version (cargo build --release) and `velstra` and `velstra-controller` of the
# earlier one.

cd "$(dirname "${BASH_SOURCE[0]}")" || exit
# shellcheck source=lib.sh
source ./lib.sh
# shellcheck source=controllers.sh
source ./controllers.sh
# shellcheck source=enforcement.sh
source ./enforcement.sh
# shellcheck source=agents.sh
source ./agents.sh

RAFT_DIRS="$WORKDIR/raft"
NEW_CTL=$CTL

start_as() { # binary ids...
  local id
  CTL=$1
  shift
  for id in "$@"; do controller_start "$id"; done
  CTL=$NEW_CTL
}
# As an init system stops it: with a last snapshot.
stop() { # id
  kill -TERM "${CTL_PID[$1]}"
  wait "${CTL_PID[$1]}" 2>/dev/null
}
upgrade() { # id
  stop "$1"
  start_as "$NEW_CTL" "$1"
}
list() { nse ops "$NEW_CTL" admin --endpoint "$(admin "$1")" list 2>/dev/null; }
all_have_one_id() {
  local ids
  ids=$(for id in 1 2 3; do list "$id" | sed -n 's/^cluster \([0-9a-f]\{16\}\), .*/\1/p'; done)
  [ "$(wc -l <<<"$ids")" = 3 ] && [ "$(sort -u <<<"$ids" | wc -l)" = 1 ]
}
overridden() { # ids...
  local id
  for id in "$@"; do list "$id" | grep -q '^n1 .* admin ' || return 1; done
}

# The first controller is the one that is replaced first.
OTHERS=(--controller "$(control 2)" --controller "$(control 3)")
old_agent_begin() {
  LAST_LOG="$WORKDIR/old-agent-$RANDOM.log"
  nsenter -t "$KEEPER" -m -n "$VELSTRA_OLD_BIN" run --xdp-mode skb --iface eth0 --node-id n1 \
    --controller "$(control 1)" "${OTHERS[@]}" >"$LAST_LOG" 2>&1 &
  LAST_PID=$!
  _AGENTS+=("$LAST_PID")
}
new_agent_begin() { agent_begin --iface eth0 "${OTHERS[@]}" "$@"; }
agent_log() { grep -a '^\[\|^Error' "$LAST_LOG" | tail -4 | sed 's/^/       /'; }

old_agent_restarts() { # when
  agent_end KILL
  old_agent_begin
  if wait_for 30 connected && wait_for 5 refused; then
    ok "an earlier agent that restarts $1 gets its configuration"
  else
    bad "an earlier agent that restarts $1 stays without a configuration"
    agent_log
  fi
}

# How long the refused guest gets through while one agent follows the other.
replaced() { # what command...
  local what=$1 probe
  shift
  wait_for 10 refused || bad "the guest is open before"
  ip netns exec refused python3 ./probe.py window 7000 192.168.100.1 >"$WORKDIR/window.txt" &
  probe=$!
  sleep 0.5
  agent_end TERM
  "$@"
  if ! wait_for 30 live || ! wait_for 20 connected; then
    bad "$what: the agent does not follow the cluster"
    agent_log
  fi
  sleep 1
  kill -TERM "$probe"
  wait "$probe"
  if refused; then
    ok "$what: a guest that kept running was open for $(cat "$WORKDIR/window.txt") ms"
  else
    bad "$what: the guest stays open"
  fi
}

controllers_one_by_one() {
  section "upgrade — 1. the controllers, one by one"
  local id
  for id in 1 2 3; do machine "c$id" "$id"; done
  start_as "$VELSTRA_OLD_CTL" 2 3 1
  build_fabric
  closed_network true
  old_agent_begin
  if ! wait_for 30 connected || ! wait_for 10 refused; then
    bad "the earlier version does not work"
    return 1
  fi
  hold_policy "the first controller" 20 upgrade 1
  old_agent_restarts "while one controller is replaced"
  hold_policy "the second controller" 20 upgrade 2
  if all_have_one_id; then bad "the cluster has an ID that one member cannot know"; fi
  # The old one knows no override and may lead now. Not while it is away.
  stop 3
  if quarantine "1 2" && wait_for 5 overridden 1 2; then
    ok "an override is taken by the members that know of it"
  else
    bad "no override while one controller is of the earlier version"
  fi
  start_as "$VELSTRA_OLD_CTL" 3
  wait_for 10 connected || bad "the override cuts a guest off"
  hold_policy "the last controller" 20 upgrade 3
  if wait_for 20 all_have_one_id; then
    ok "the cluster got one ID once all controllers were replaced"
  else
    bad "the controllers do not agree on an ID"
    for id in 1 2 3; do list "$id" | sed 's/^/       /'; done
  fi
  if wait_for 10 overridden 1 2 3; then
    ok "the last controller knows the override it had missed"
  else
    bad "the controllers do not agree on the override"
  fi
  on_leader admin "1 2 3" delete --node n1 >/dev/null
}

main() {
  require_root
  require_bin
  local file
  for file in "$CTL" "${VELSTRA_OLD_BIN:-}" "${VELSTRA_OLD_CTL:-}"; do
    [ -x "$file" ] || { echo "error: missing ${file:-VELSTRA_OLD_BIN or VELSTRA_OLD_CTL}" >&2; exit 1; }
  done
  ns_add sw
  nse sw ip link add br0 type bridge
  nse sw ip link set br0 up
  machine node 10
  machine ops 20
  guests
  node_keeper
  mkdir -p "$RAFT_DIRS"/{1,2,3}
  controllers_one_by_one || return

  section "upgrade — 2. the agent"
  old_agent_restarts "between the controllers and its own replacement"
  replaced "the new agent with --guest-prefix" new_agent_begin --guest-prefix tap-
  hold "each controller restarts once more" 5 eval 'upgrade 1; sleep 3; upgrade 2; sleep 3; upgrade 3'
  hold "the new agent restarts" 4 agent_again TERM 1 --iface eth0 --guest-prefix tap- "${OTHERS[@]}"

  section "upgrade — back to the earlier agent"
  agent_end TERM
  if on_node "$VELSTRA_OLD_BIN" run --guest-prefix tap- --iface eth0 >/dev/null 2>&1; then
    bad "it knows the new options"
  elif refused; then
    ok "it does not start with the new options, and the filters stay"
  else
    bad "the filters are gone although no agent started"
  fi
  new_agent_begin --guest-prefix tap-
  wait_for 30 live || bad "the new agent does not start again"
  replaced "the earlier agent" old_agent_begin
  # As at the first start of this version: it knows no guests yet.
  find "$STATE" -type f -delete
  replaced "the new agent without --guest-prefix" new_agent_begin
  agent_end TERM
}

main "$@"
summary
