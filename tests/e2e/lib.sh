#!/usr/bin/env bash
# Shared helpers for the Velstra end-to-end test harness.
#
# These tests load the *real* XDP/TC programs into the kernel, so they need root
# (CAP_NET_ADMIN + CAP_BPF) and a recent kernel. They build a throwaway topology
# out of network namespaces and veth pairs, run the agent inside a namespace,
# generate traffic, and assert on the per-CPU statistics the agent prints.
#
# Everything created is tracked and torn down by an EXIT trap, so a failed test
# never leaves stray namespaces or qdiscs behind.

set -uo pipefail

# The agent binary. Override with VELSTRA_BIN=...
BIN="${VELSTRA_BIN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/target/release/velstra}"

WORKDIR="$(mktemp -d /tmp/velstra-e2e.XXXXXX)"
declare -a _NETNS=() _AGENTS=()
PASS=0
FAIL=0
SKIP=0

# --- output -----------------------------------------------------------------
_c() { printf '\033[%sm' "$1"; }
section() { printf '\n%s=== %s ===%s\n' "$(_c '1;36')" "$*" "$(_c 0)"; }
note()    { printf '       %s\n' "$*"; }
ok()      { PASS=$((PASS + 1)); printf '  %sPASS%s %s\n' "$(_c '32')" "$(_c 0)" "$*"; }
bad()     { FAIL=$((FAIL + 1)); printf '  %sFAIL%s %s\n' "$(_c '31')" "$(_c 0)" "$*"; }
skip()    { SKIP=$((SKIP + 1)); printf '  %sSKIP%s %s\n' "$(_c '33')" "$(_c 0)" "$*"; }

# --- preconditions ----------------------------------------------------------
require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    echo "error: the e2e suite must run as root (loads eBPF). Try: sudo $0" >&2
    exit 1
  fi
}

require_bin() {
  if [ ! -x "$BIN" ]; then
    echo "error: agent binary not found at $BIN" >&2
    echo "       build it first: cargo build --release" >&2
    exit 1
  fi
}

have() { command -v "$1" >/dev/null 2>&1; }

# Run a command in a namespace.
nse() { ip netns exec "$@"; }

# --- topology ---------------------------------------------------------------
ns_add() {
  ip netns add "$1"
  _NETNS+=("$1")
  nse "$1" ip link set lo up
}

# Best-effort: turn off veth checksum offload so the kernel doesn't leave
# packets with bad/partial checksums that confuse our parsing or the peer.
_no_offload() {
  local ns=$1 dev=$2
  have ethtool && nse "$ns" ethtool -K "$dev" tx off rx off >/dev/null 2>&1 || true
}

# With `--xdp-mode auto` a veth gets generic mode. Where a test needs what a card
# gets, a bond of this one veth takes its name: it has native mode.
as_card() { # ns veth
  local member="m$2"
  ip link add velstrabond0 type bond 2>/dev/null || return 0 # it stays a veth
  ip link del velstrabond0
  nse "$1" ip link set "$2" down
  nse "$1" ip link set "$2" name "$member"
  nse "$1" ip link add "$2" type bond mode active-backup miimon 50
  nse "$1" ip link set "$member" master "$2"
  nse "$1" ip link set "$member" up
}

# An IPv6 address without `nodad` cannot send for its first seconds.
add_address() { # ns dev cidr
  case "$3" in
    *:*) add6 "$@" ;;
    *) nse "$1" ip addr add "$3" dev "$2" ;;
  esac
}

# Create a veth pair with one end in each of two namespaces and assign addresses.
# Pass "-" as a cidr to leave that end address-less (e.g. a bridge-side tap).
#   veth_pair ns1 dev1 cidr1  ns2 dev2 cidr2
veth_pair() {
  local ns1=$1 dev1=$2 ip1=$3 ns2=$4 dev2=$5 ip2=$6
  ip link add "$dev1" netns "$ns1" type veth peer name "$dev2" netns "$ns2"
  [ "$ip1" != "-" ] && add_address "$ns1" "$dev1" "$ip1"
  [ "$ip2" != "-" ] && add_address "$ns2" "$dev2" "$ip2"
  nse "$ns1" ip link set "$dev1" up
  nse "$ns2" ip link set "$dev2" up
  _no_offload "$ns1" "$dev1"
  _no_offload "$ns2" "$dev2"
}

# Add an IPv6 address to a device in a namespace.
add6() { nse "$1" ip -6 addr add "$3" dev "$2" nodad; }

# Whether a TCP server listens there. Its start can take a while on a busy machine.
listens() { # namespace port
  [ -n "$(nse "$1" ss -Hltn "sport = :$2")" ]
}

# --- agent ------------------------------------------------------------------
# Start the agent inside a namespace. Sets LAST_LOG / LAST_PID.
#   agent_start <ns> -- <agent args...>
agent_start() {
  local ns=$1
  shift
  [ "$1" = "--" ] && shift
  local log="$WORKDIR/agent-${ns}-$RANDOM.log"
  # What an agent keeps for its next start must not reach another test.
  local state="$WORKDIR/state-$RANDOM$RANDOM"
  # Launch the executable directly: a background shell function leaves its
  # child alive when cleanup kills the function's subshell PID.
  ip netns exec "$ns" "$BIN" run --xdp-mode "${VELSTRA_E2E_XDP_MODE:-skb}" --stats-interval 1 --state-dir "$state" "$@" >"$log" 2>&1 &
  local pid=$!
  _AGENTS+=("$pid")
  LAST_LOG="$log"
  LAST_PID="$pid"
  # Wait until it reports live (or died). A loaded machine needs more than ten
  # seconds for the verifier alone.
  local i
  for i in $(seq 1 600); do
    if grep -q "Velstra is live" "$log" 2>/dev/null; then return 0; fi
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "  agent died on startup; log:" >&2
      sed 's/^/    /' "$log" >&2
      return 1
    fi
    sleep 0.1
  done
  echo "  agent did not become live in time; log:" >&2
  sed 's/^/    /' "$log" >&2
  return 1
}

# Stop the most-recently-started agent. We use SIGTERM, not SIGINT: a
# non-interactive shell sets background jobs to *ignore* SIGINT (POSIX), so
# `kill -INT` would be swallowed and `wait` would block forever. SIGTERM is not
# masked and terminates the agent promptly; the XDP/TC links drop when its fds
# close. Assertions have already read the periodic stats, so this is harmless.
# Poll briefly, then SIGKILL as a last resort, so the suite never hangs.
agent_stop() {
  [ -n "${LAST_PID:-}" ] || return 0
  kill -TERM "$LAST_PID" 2>/dev/null || true
  local i
  for i in $(seq 1 20); do
    kill -0 "$LAST_PID" 2>/dev/null || { wait "$LAST_PID" 2>/dev/null; return 0; }
    sleep 0.1
  done
  kill -KILL "$LAST_PID" 2>/dev/null || true
  wait "$LAST_PID" 2>/dev/null || true
}

# The id of a BPF map the most-recently-started agent holds. Map names are not
# unique and no namespace separates them: any other agent on this kernel has maps
# of the same names, and asking bpftool by name reads those as well.
agent_map() { # name
  local id
  while read -r id; do
    if bpftool -j map show id "$id" 2>/dev/null | found "\"name\":\"$1\""; then
      echo "$id"
      return 0
    fi
  done < <(sed -n 's/^map_id:[[:space:]]*//p' "/proc/$LAST_PID"/fdinfo/* 2>/dev/null | sort -un)
  return 1
}

# Whether what comes in has a match. `grep -q` stops at the first one, and with
# pipefail the program that still writes then makes the whole line fail.
found() { [ -n "$(grep "$@")" ]; }

# The agent has to run with --query-socket "$WORKDIR/query.sock".
query() { # words
  python3 - "$WORKDIR/query.sock" "$*" <<-'EOF'
	import socket, sys
	s = socket.socket(socket.AF_UNIX)
	s.connect(sys.argv[1])
	s.sendall(sys.argv[2].encode() + b"\n")
	s.shutdown(socket.SHUT_WR)
	print(s.recv(65536).decode().strip())
	EOF
}

# --- assertions -------------------------------------------------------------
# Read the latest value of a named counter from an agent log (0 if absent).
counter() {
  local log=$1 name=$2 val
  val="$(grep -E "^[[:space:]]*${name}[[:space:]]" "$log" 2>/dev/null | tail -1 | awk '{print $NF}')"
  echo "${val:-0}"
}

# Give the periodic stats dump time to land in the log.
settle() { sleep "${1:-2}"; }

# The seconds are for a fast machine. A slow one gets three times as many: there
# the verifier alone takes ten seconds to load the agent's programs.
wait_for() { # seconds command...
  local end=$((SECONDS + 3 * $1))
  shift
  while [ "$SECONDS" -lt "$end" ]; do
    "$@" && return 0
    sleep 0.2
  done
  return 1
}

# A counter that is still too low gets ten more seconds to reach the log.
assert_ge() { # log name min msg
  local v i
  for i in $(seq 1 20); do
    v="$(counter "$1" "$2")"
    [ "${v:-0}" -ge "$3" ] 2>/dev/null && break
    sleep 0.5
  done
  if [ "${v:-0}" -ge "$3" ] 2>/dev/null; then ok "$4 [$2=$v ≥ $3]"; else
    bad "$4 [$2=$v, expected ≥ $3]"
    _dump "$1"
  fi
}

assert_zero() { # log name msg
  local v
  v="$(counter "$1" "$2")"
  if [ "${v:-0}" -eq 0 ] 2>/dev/null; then ok "$3 [$2=0]"; else
    bad "$3 [$2=$v, expected 0]"
    _dump "$1"
  fi
}

# Passes when a counter has NOT moved since `want` was read. Distinct from
# `assert_zero`, which only works for a counter that was never meant to fire at
# all: a gate that must refuse *some* traffic while still passing the rest leaves
# the counter non-zero, and "it did not go up" is then the only true statement.
assert_unchanged() { # log name want msg
  local v
  v="$(counter "$1" "$2")"
  if [ "${v:-0}" -eq "$3" ] 2>/dev/null; then ok "$4 [$2 still $v]"; else
    bad "$4 [$2=$v, expected it to stay $3]"
    _dump "$1"
  fi
}

# Freeze an agent log's counters as they stand; prints a path `counter` reads.
# Pair with `assert_rose` to judge one phase's traffic and nothing before it.
snapshot() { # log
  local snap="$WORKDIR/snap.$RANDOM$RANDOM"
  cp "$1" "$snap" 2>/dev/null || : >"$snap"
  echo "$snap"
}

# Passes when a counter rose by at least `min` since `snapshot` (or by exactly
# `min` when the sixth argument is `exact`).
assert_rose() { # log snapshot name min msg [exact]
  local before now delta want="≥ $4"
  [ "${6:-}" = exact ] && want="exactly $4"
  before="$(counter "$2" "$3")"
  now="$(counter "$1" "$3")"
  delta=$((now - before))
  if { [ "${6:-}" = exact ] && [ "$delta" -eq "$4" ]; } \
    || { [ "${6:-}" != exact ] && [ "$delta" -ge "$4" ]; }; then
    ok "$5 [$3 +$delta]"
  else
    bad "$5 [$3 +$delta ($before -> $now), expected $want]"
    _dump "$1"
  fi
}

# A packet count read from sysfs, for traffic no agent counts.
rx_packets() { # ns dev
  nse "$1" cat "/sys/class/net/$2/statistics/rx_packets" 2>/dev/null || echo 0
}

assert_grew() { # msg now before min
  local delta=$(($2 - $3))
  if [ "$delta" -ge "$4" ]; then ok "$1 [+$delta]"; else bad "$1 [+$delta, expected ≥ $4]"; fi
}

assert_cmd() { # msg -- cmd...   (passes if cmd succeeds)
  local msg=$1
  shift
  [ "$1" = "--" ] && shift
  if "$@" >/dev/null 2>&1; then ok "$msg"; else bad "$msg [cmd failed: $*]"; fi
}

assert_fail() { # msg -- cmd...  (passes if cmd FAILS, e.g. traffic was dropped)
  local msg=$1
  shift
  [ "$1" = "--" ] && shift
  if "$@" >/dev/null 2>&1; then bad "$msg [cmd unexpectedly succeeded: $*]"; else ok "$msg"; fi
}

_dump() {
  echo "       --- last stats table ---" >&2
  # `[a-z0-9_]+`, not `[a-z_]+`: every counter with a digit in its name was being
  # filtered out of this dump — srv6_encap, srv6_decap, srv6_drop_untrusted,
  # srv6_bum_replicated, npt66_* — which is precisely the set you need to read
  # when an SRv6 or IPv6 assertion fails. The dump looked complete, so nobody
  # noticed it was answering a different question than the one being asked.
  grep -E '^[[:space:]]*(counter|[a-z0-9_]+ +[0-9]+|drop rate)' "$1" 2>/dev/null \
    | tail -40 | sed 's/^/       /' >&2
}

# Print every counter whose name matches $2, from log $1. For the moments when
# the failing assertion names one number and the answer is in its neighbours.
dump_matching() { # log pattern label
  echo "       --- $3 ---" >&2
  grep -E "^[[:space:]]*$2 +[0-9]+" "$1" 2>/dev/null | tail -12 | sed 's/^/       /' >&2
}

# --- cleanup ----------------------------------------------------------------
cleanup() {
  local p ns
  for p in "${_AGENTS[@]:-}"; do kill -TERM "$p" 2>/dev/null || true; done
  sleep 0.3
  for p in "${_AGENTS[@]:-}"; do kill -KILL "$p" 2>/dev/null || true; done
  for ns in "${_NETNS[@]:-}"; do ip netns del "$ns" 2>/dev/null || true; done
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

summary() {
  printf '\n%s──────── %d passed, %d failed, %d skipped ────────%s\n' \
    "$(_c '1')" "$PASS" "$FAIL" "$SKIP" "$(_c 0)"
  [ "$FAIL" -eq 0 ]
}
