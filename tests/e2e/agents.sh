# shellcheck shell=bash
# An agent on the machine `node` that is stopped, killed and started again.
# Sourced after lib.sh, controllers.sh and enforcement.sh.

STATE="$WORKDIR/state" # what the agent keeps for its next start
LAST_PID=

# `ip netns exec` gives every command a new /sys, and with it no bpffs. One
# process keeps a mount namespace in which the pins of the node outlive agents.
node_keeper() {
  ip netns exec node sh -c 'mount -t bpf bpf /sys/fs/bpf && exec sleep infinity' &
  KEEPER=$!
  _AGENTS+=("$KEEPER")
  # Only then is it in its own namespace, and the mount done.
  wait_for 5 grep -qx sleep "/proc/$KEEPER/comm" || bad "no bpffs for the node"
}
on_node() { nsenter -t "$KEEPER" -m -n "$@"; }

agent_begin() { # args...
  LAST_LOG="$WORKDIR/agent-$RANDOM.log"
  # Not through a function: the PID must be the agent's own.
  nsenter -t "$KEEPER" -m -n env ${NOTIFY:+NOTIFY_SOCKET="$NOTIFY"} "$BIN" run --xdp-mode "${XDP_MODE:-skb}" \
    --stats-interval 1 --state-dir "$STATE" --node-id n1 --controller "${CONTROLLER:-$(control 1)}" \
    "$@" >"$LAST_LOG" 2>&1 &
  LAST_PID=$!
  _AGENTS+=("$LAST_PID")
}
live() { grep -q 'Velstra is live' "$LAST_LOG" 2>/dev/null; }
start_failed() {
  bad "agent start"
  # All but the counters: it is rare, and nobody can ask again.
  grep -avE '^ +[a-z0-9_]+ +[0-9]+$' "$LAST_LOG" | sed 's/^/       /'
  tail -n 40 "$WORKDIR"/c*.log 2>/dev/null | sed 's/^/       /'
}
agent_end() { # signal
  kill "-$1" "$LAST_PID" 2>/dev/null
  wait "$LAST_PID" 2>/dev/null
}
agent_again() { # signal seconds-without args...
  local signal=$1 without=$2
  shift 2
  agent_end "$signal"
  sleep "$without"
  agent_begin "$@"
  wait_for 20 live || start_failed
}
tc_hooks() { on_node find /sys/fs/bpf/velstra/links -name "$1-*" | wc -l; }

single_controller() { # args...
  ip netns exec c1 "$CTL" serve --listen 10.99.0.1:50051 --admin-listen 10.99.0.1:50052 \
    --poll-interval 1 --state-dir "$WORKDIR/c1-state" "$@" >>"$WORKDIR/c1.log" 2>&1 &
  # shellcheck disable=SC2034 # read by controllers.sh
  CTL_PID[1]=$!
  _AGENTS+=("$!")
}
