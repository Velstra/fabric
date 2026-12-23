# shellcheck shell=bash
# Three controllers on a control network, for the suites that lose them.
# Sourced after lib.sh.

CTL="${VELSTRA_CTL:-$(cd ../.. && pwd)/target/release/velstra-controller}"
# shellcheck disable=SC2034 # read by the suites
declare -A CTL_PID=()

control() { echo "http://10.99.0.$1:50051"; }
admin() { echo "http://10.99.0.$1:50052"; }

# A machine on the control network. The cable can be pulled at the switch.
machine() { # ns last-octet
  ns_add "$1"
  veth_pair sw "p-$1" - "$1" eth0 "10.99.0.$2/24"
  nse sw ip link set "p-$1" master br0
}

controller_start() { # id
  local extra=()
  [ "$1" = 1 ] && extra=(--bootstrap --peer "1=10.99.0.1:50053" \
    --peer "2=10.99.0.2:50053" --peer "3=10.99.0.3:50053")
  [ -n "${RAFT_DIRS:-}" ] && extra+=(--raft-dir "$RAFT_DIRS/$1")
  # Version 0.6 has no such option.
  [ "$CTL" = "${VELSTRA_OLD_CTL:-}" ] || extra+=(--state-dir "$WORKDIR/c$1-state")
  ip netns exec "c$1" "$CTL" serve --node-id "$1" \
    --listen "10.99.0.$1:50051" --admin-listen "10.99.0.$1:50052" \
    --raft-listen "10.99.0.$1:50053" "${extra[@]}" >>"$WORKDIR/c$1.log" 2>&1 &
  CTL_PID[$1]=$!
  _AGENTS+=("$!")
}

controller_kill() { # id
  kill -KILL "${CTL_PID[$1]}" 2>/dev/null
  wait "${CTL_PID[$1]}" 2>/dev/null
}

# Run a write on whichever of the given controllers leads, for up to 40 s.
write_on() { on_leader orch "$@"; }
on_leader() { # orch|admin "ids" args...
  local api=$1 ids=$2 id end=$((SECONDS + 40))
  shift 2
  while [ "$SECONDS" -lt "$end" ]; do
    for id in $ids; do
      nse ops timeout 5 "$CTL" "$api" --endpoint "$(admin "$id")" "$@" 2>"$WORKDIR/write.err" \
        && return 0
    done
    sleep 0.2
  done
  sed 's/^/       /' "$WORKDIR/write.err" >&2
  return 1
}
