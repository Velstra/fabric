#!/usr/bin/env bash
# The links of sessions, which a VPN or PPP server makes and removes all the time.
# They get their rules while the traffic between other interfaces goes on.
#
#   sudo ./tests/e2e/session-links.sh
#
# Needs root (loads eBPF), iproute2, bpftool, python3, a kernel with TCX (6.6), and
# the release binary:
#   cargo build --release

cd "$(dirname "${BASH_SOURCE[0]}")" || exit
# shellcheck source=lib.sh
source ./lib.sh
# shellcheck source=controllers.sh
source ./controllers.sh
# shellcheck source=enforcement.sh
source ./enforcement.sh # for wait_for

STREAM=7000
OPEN=7001   # the rules of the sessions let it in
CLOSED=7002 # and this one not
SERVER=10.9.0.1 # what every session calls the server
SESSIONS=64
PERSIST=${PERSIST:-true} # whether the hooks outlive the agent
STATE=true               # whether the policies are stateful
TUNNELS=                 # overlay or srv6: every-feature.toml with these tunnels

# The agent runs beside a bpffs that outlives it. `ip netns exec` has none.
keeper() {
  ip netns exec node sh -c 'mount -t bpf bpf /sys/fs/bpf && exec sleep infinity' &
  KEEPER=$!
  _AGENTS+=("$KEEPER")
  wait_for 5 grep -qx sleep "/proc/$KEEPER/comm" || bad "no bpffs for the node"
}
on_node() { nsenter -t "$KEEPER" -m -n "$@"; }

agent() {
  LAST_LOG="$WORKDIR/agent-$RANDOM.log"
  nsenter -t "$KEEPER" -m -n env NOTIFY_SOCKET="${NOTIFY:-}" \
    RUST_LOG=info,velstra::firewall::single_link=debug "$BIN" run --xdp-mode skb --stats-interval 1 \
    --iface lan0 --config "$WORKDIR/node.toml" --query-socket "$WORKDIR/query.sock" \
    >"$LAST_LOG" 2>&1 &
  LAST_PID=$!
  _AGENTS+=("$LAST_PID")
  wait_for 60 grep -q 'Velstra is live' "$LAST_LOG" && return
  bad "agent start"
  grep -avE '^ +[a-z0-9_]+ +[0-9]+$' "$LAST_LOG" | tail -30 | sed 's/^/       /'
  return 1
}
agent_killed() {
  kill -KILL "$LAST_PID" 2>/dev/null
  wait "$LAST_PID" 2>/dev/null
}

# The programs that close a new link. Loading them takes per-CPU memory, which a
# device that comes up at that moment lacks for its IPv6 route.
closing_programs() {
  bpftool -j prog show | python3 -c '
import json, sys
print(*sorted(p["id"] for p in json.load(sys.stdin) if p.get("name", "").startswith("velstra_closed")))'
}
loaded_at_start() {
  section "session links — what closes them is there from the start"
  local first start late=
  # Two threads of the agent may load them, so one start says little.
  for start in 1 2 3 4; do
    if [ "$start" != 1 ]; then
      agent_killed
      agent || return
    fi
    first=$(closing_programs)
    sleep 2
    [ -n "$first" ] && [ "$(closing_programs)" = "$first" ] ||
      late+="[${first:-none}, then $(closing_programs)]"
  done
  if [ -z "$late" ]; then ok "nothing is loaded after the agent is live"; else
    bad "nothing is loaded after the agent is live $late"
  fi
}

# Interfaces are "name" or "name:mss". A session ("ses...") may use its own address only.
# Without a policy that keeps STATE, and without an MSS, none needs a program at the egress.
# The second rule makes a reload one that counts.
configure() { # [rule=PORT] interfaces...
  local entry extra=
  case "${1:-}" in rule=*) extra=${1#rule=}; shift ;; esac
  {
    if [ -n "$TUNNELS" ]; then every_feature; else plain; fi
    # A policy that no interface has. It is new, so everything is written anew.
    [ -z "$extra" ] || printf '[[policy]]\nid = %s\n' "$extra"
    for entry in "$@"; do
      printf '[[interface]]\nname = "%s"\npolicy = 3\n' "${entry%:*}"
      [ "$entry" = "${entry%:*}" ] || printf 'mss = %s\n' "${entry#*:}"
      [ "$entry" = "${entry#ses}" ] || echo 'strict_source = true'
      [ -z "$TUNNELS" ] || echo 'vni = 0'
    done
  } >"$WORKDIR/node.toml"
}
plain() {
  printf 'virtual_addresses = ["%s"]\n[state]\npersist = %s\n' "$SERVER" "$PERSIST"
  printf '[[policy]]\nid = 1\nstateful = %s\n' "$STATE"
  printf '[[policy]]\nid = 2\ndefault_action = "drop"\nstateful = %s\n' "$STATE"
  printf '[[policy]]\nid = 3\ndefault_action = "drop"\nstateful = %s\n' "$STATE"
  printf '[[policy.port_rule]]\nproto = "udp"\nport = %s\naction = "pass"\ndst-local = true\n' "$OPEN"
  printf '[[interface]]\nname = "lan0"\npolicy = 1\n[[interface]]\nname = "wan0"\npolicy = 2\n'
}
every_feature() { # without the other format of tunnels
  local other=srv6
  [ "$TUNNELS" = srv6 ] && other=overlay
  sed "/^# $other: /,/^# end of $other/d" every-feature.toml
}
all() { seq -f 'ses%.0f' 1 "$SESSIONS"; }

# As a PPP daemon does it: the device has another name first, and its addresses
# before it goes up. Prints lines for `ip -batch`.
login() { # name number [address of the server] [index]
  local tag=${4:+index $4}
  echo "link add tmp$2 $tag type veth peer name to-$2 netns clients"
  echo "link set tmp$2 name $1"
  echo "addr add ${3:-$SERVER}/32 peer 10.9.1.$2 dev $1"
  echo "link set $1 up"
}
logout() { echo "link del $1"; }
on_links() { nse node ip -force -batch -; }
client() { # number: give its end an address and the way to the server
  nse clients ip addr add "10.9.1.$1/32" dev "to-$1"
  nse clients ip link set "to-$1" up
}

is_filtered() { [ "$(query port "$1")" = filtered ]; }
all_filtered() { # names...
  query hooks | python3 -c '
import json, sys
hooks = json.load(sys.stdin)
sys.exit(any(hooks.get(name, {}).get("xdp") != "generic" for name in sys.argv[1:]))' "$@"
}
program_of() { nse node ip -details link show "$1" 2>/dev/null | grep -o 'name velstra[a-z_]*' | head -1; }
is_closed() { [ "$(program_of "$1")" = "name velstra_closed" ]; }
egress_program_of() { on_node bpftool net show dev "$1" 2>/dev/null | grep -o 'egress.*velstra[a-z_]*' | tr '\n' ' '; }
egress_is_closed() { [[ "$(egress_program_of "$1")" == *velstra_closed* ]]; }
has_no_program() { [ -z "$(program_of "$1")" ]; }
closures() { grep -c 'configuration gate closed' "$LAST_LOG"; }

# How many entries of a map name this interface. Its number is the first part of
# every key here. The kernel keeps 15 characters of the name of a map.
entries_of() { # index maps...
  local index=$1 map id n=0
  shift
  for map in "$@"; do
    id=$(agent_map "${map:0:15}") || { echo "no map $map"; return; }
    n=$((n + $(bpftool -j map dump id "$id" | python3 -c '
import json, sys
index = int(sys.argv[1])
def number(key):
    if isinstance(key, int):
        return key
    return int.from_bytes(bytes(int(b, 16) for b in key[:4]), sys.byteorder)
print(sum(number(e["key"]) == index for e in json.load(sys.stdin)))' "$index")))
  done
  echo "$n"
}
OF_A_LINK="IFACE_POLICY IFACE_VNI IFACE_L3 MSS_CLAMP PORT_LIMITS TX_PORTS LOCAL_EGRESS_ADDRS XDP_DEVICES PORT_NUMBERS PORT_BINDINGS UNDERLAYS"
index_of() { nse node cat "/sys/class/net/$1/ifindex"; }

# Between the other two interfaces, all the time.
stream_begins() {
  rm -f "$WORKDIR/arrived"
  nse wan python3 ./probe.py count "$STREAM" >"$WORKDIR/arrived" &
  COUNTS=$!
  wait_for 5 test -s "$WORKDIR/arrived" || bad "nobody counts the packets"
  nse lan python3 ./probe.py stream "$STREAM" 10.2.0.2 >"$WORKDIR/sent" &
  STREAMS=$!
  _AGENTS+=("$COUNTS" "$STREAMS")
  sleep 0.5
  BEFORE=$(closures)
}
stream_ends() { # sets LOST and CLOSURES
  sleep 0.5
  CLOSURES=$(($(closures) - BEFORE))
  pkill -TERM -f "probe.py stream $STREAM"
  wait "$STREAMS"
  sleep 0.5
  pkill -TERM -f "probe.py count $STREAM"
  wait "$COUNTS"
  SENT=$(cat "$WORKDIR/sent")
  LOST=$((SENT - $(tail -n 1 "$WORKDIR/arrived")))
}
went_on() { # what
  if [ "$SENT" -lt 500 ]; then
    bad "$1: only $SENT packets were sent, so nothing here proves anything"
  elif [ "$LOST" -eq 0 ] && [ "$CLOSURES" -eq 0 ]; then
    ok "$1: none of $SENT packets between other interfaces is lost"
  else
    bad "$1: $LOST of $SENT packets between other interfaces are lost, the gate closed $CLOSURES times"
    echo "       the receiver had no room for $(nse wan nstat -asz UdpRcvbufErrors | awk '/Rcvbuf/ {print $2}') of them"
    grep 'configuration gate\|stays\|WARN\|not to be followed' "$LAST_LOG" | tail -5 | cut -c1-300 | sed 's/^/       /'
  fi
}

listen() { # port
  rm -f "$WORKDIR/heard-$1"
  nse node python3 ./probe.py count "$1" >"$WORKDIR/heard-$1" &
  _AGENTS+=("$!")
  wait_for 5 test -s "$WORKDIR/heard-$1" || bad "nobody counts the packets"
}
heard() { # port
  pkill -TERM -f "probe.py count $1"
  sleep 0.4
  tail -n 1 "$WORKDIR/heard-$1"
}
# Sends from the moment the session has its link.
talk() { # number port
  nse clients python3 ./probe.py flood "$2" "$SERVER" &
  _AGENTS+=("$!")
}

one() {
  section "session links — one comes and goes"
  local index
  listen "$OPEN"
  listen "$CLOSED"
  # The only client, so the server is behind its link.
  talk 1 "$OPEN"
  talk 1 "$CLOSED"
  stream_begins
  login ses1 1 | on_links
  client 1
  nse clients ip route add "$SERVER" dev to-1
  if wait_for 6 is_filtered ses1; then
    ok "it is filtered"
  else
    bad "it is not filtered: $(query port ses1)"
  fi
  sleep 1
  index=$(index_of ses1)
  if [ "$(entries_of "$index" IFACE_POLICY LOCAL_EGRESS_ADDRS TX_PORTS XDP_DEVICES PORT_BINDINGS UNDERLAYS)" = 6 ]; then
    ok "it has its entries"
  else
    bad "its entries are not complete"
  fi
  logout ses1 | on_links
  sleep 3
  stream_ends
  went_on "a login and a logout"
  local accepted refused
  accepted=$(heard "$OPEN") refused=$(heard "$CLOSED")
  if [ "$accepted" -gt 50 ]; then ok "what its rules let in arrives ($accepted)"; else bad "its rules let $accepted packets in"; fi
  if [ "$refused" -eq 0 ]; then ok "nothing else does, from its first packet on"; else bad "$refused refused packets came in"; fi
  # shellcheck disable=SC2086 # a list
  if [ "$(entries_of "$index" $OF_A_LINK)" = 0 ]; then ok "it leaves no entries"; else bad "it leaves entries"; fi
  pkill -f "probe.py flood"
}

# The link is closed in both directions first, and here only the ingress gets a
# program after that.
stateless() {
  section "session links — their rules need no program at the egress"
  local STATE=false
  configure ses1
  [ "$(query reload)" = ok ] || bad "the reload failed"
  stream_begins
  login ses1 1 | on_links
  client 1
  # Without a way back, a client with rp_filter drops what arrives. Ubuntu sets it.
  nse clients ip route add "$SERVER" dev to-1
  wait_for 6 is_filtered ses1 || bad "it is not filtered: $(query port ses1)"
  reaches_client "packets leave by a new link"
  stream_ends
  went_on "its login"
  # The link is there before the configuration names it. That closes the gate.
  configure
  query reload >/dev/null
  configure ses1
  query reload >/dev/null
  wait_for 6 is_filtered ses1 || bad "it is not filtered: $(query port ses1)"
  reaches_client "packets leave by a link that a reload adds"
  logout ses1 | on_links
  sleep 2.5
}
reaches_client() { # what
  local count
  nse clients python3 ./probe.py count "$OPEN" >"$WORKDIR/client" &
  _AGENTS+=("$!")
  wait_for 5 test -s "$WORKDIR/client" || bad "nobody counts the packets"
  nse node timeout 1 python3 ./probe.py stream "$OPEN" 10.9.1.1 >/dev/null
  pkill -TERM -f "probe.py count $OPEN"
  sleep 0.4
  count=$(tail -n 1 "$WORKDIR/client")
  if [ "$count" -gt 50 ]; then ok "$1 ($count)"; else
    bad "$1: $count came out, its egress runs [$(egress_program_of ses1)]"
  fi
}

# Links that are there before the agent: it is ready when they have their rules.
at_the_start() {
  section "session links — the agent starts and they are there"
  local n=0 name names
  names=$(all | head -8)
  agent_killed
  for name in $names; do n=$((n + 1)); login "$name" "$n"; done | on_links
  rm -f "$WORKDIR/notify"
  python3 ./probe.py notified "$WORKDIR/notify" sh -c \
    "ip -netns node -details link show >'$WORKDIR/links'" >"$WORKDIR/ready.txt" &
  _AGENTS+=("$!")
  wait_for 5 test -S "$WORKDIR/notify"
  NOTIFY="$WORKDIR/notify" agent || return
  if ! wait_for 20 grep -q READY "$WORKDIR/ready.txt"; then
    bad "the agent is never ready"
  elif [ "$(grep -A9 '^[0-9]*: ses' "$WORKDIR/links" | grep -c 'name velstra ')" = 8 ]; then
    ok "it is ready once they are filtered"
  else
    bad "it is ready before they are filtered"
  fi
  for name in $names; do logout "$name"; done | on_links
  sleep 2.5
}

many() {
  section "session links — $SESSIONS at once"
  local name n=0 began
  stream_begins
  for name in $(all); do n=$((n + 1)); login "$name" "$n"; done | on_links
  began=$(date +%s%N)
  # shellcheck disable=SC2046 # a list
  if wait_for 30 all_filtered $(all); then
    ok "all are filtered $((($(date +%s%N) - began) / 1000000)) ms after the last one came"
  else
    bad "not all are filtered"
  fi
  for name in $(all); do logout "$name"; done | on_links
  sleep 4
  stream_ends
  went_on "$SESSIONS logins and logouts"
}

again() {
  section "session links — one comes back"
  local round index=
  stream_begins
  for round in 1 2 3; do
    login ses1 1 "" 4711 | on_links
    wait_for 6 is_filtered ses1 || bad "round $round: it is not filtered: $(query port ses1)"
    index=$(index_of ses1)
    # Too quick for the agent to see that it was gone.
    { logout ses1; login ses1 1 "" 4711; } | on_links
    sleep 0.2
    wait_for 6 is_filtered ses1 || bad "round $round: it is not filtered again: $(query port ses1)"
    logout ses1 | on_links
    sleep 2.2
  done
  stream_ends
  if [ "$index" = 4711 ]; then ok "it had the same number"; else bad "it had the number $index"; fi
  went_on "the same name and number"
}

new_address() {
  section "session links — one brings an address that the rules do not know"
  local other=10.9.0.77
  listen "$OPEN"
  BEFORE=$(closures)
  login ses1 1 "$other" | on_links
  client 1
  nse clients ip route add "$other" dev to-1
  wait_for 8 is_filtered ses1 || bad "it is not filtered: $(query port ses1)"
  sleep 2.5
  if [ "$(($(closures) - BEFORE))" -eq 1 ]; then
    ok "the gate closes once"
  else
    bad "the gate closed $(($(closures) - BEFORE)) times"
  fi
  nse clients timeout 2 python3 ./probe.py flood "$OPEN" "$other"
  local arrived
  arrived=$(heard "$OPEN")
  if [ "$arrived" -gt 50 ]; then ok "the rules for the host hold for it"; else bad "the rules for the host let $arrived packets in"; fi
  logout ses1 | on_links
  sleep 4.5
  if [ "$(query status)" = Ready ]; then ok "the gate is open afterwards"; else bad "$(query status)"; fi
}

address_later() {
  section "session links — an address comes and goes on one that is open"
  stream_begins
  login ses1 1 | grep -v 'addr add' | on_links
  wait_for 6 is_filtered ses1 || bad "it is not filtered: $(query port ses1)"
  local index with without
  index=$(index_of ses1)
  echo "addr add $SERVER/32 peer 10.9.1.1 dev ses1" | on_links
  sleep 2.5
  with=$(entries_of "$index" LOCAL_EGRESS_ADDRS)
  echo "addr flush dev ses1" | on_links
  sleep 2.5
  without=$(entries_of "$index" LOCAL_EGRESS_ADDRS)
  if [ "$with $without" = "1 0" ]; then ok "the agent follows it"; else bad "entries: $with, then $without"; fi
  # A server may set it without the peer first, and then once more with it.
  local round
  for round in 1 2 3 4 5; do
    printf 'addr add %s/32 dev ses1\naddr del %s/32 dev ses1\naddr add %s/32 peer 10.9.1.1 dev ses1\n' \
      "$SERVER" "$SERVER" "$SERVER" | on_links
    sleep "0.$((round * 3 % 10))"
    echo "addr flush dev ses1" | on_links
    sleep "0.$((round * 7 % 10))"
  done
  echo "addr add $SERVER/32 peer 10.9.1.1 dev ses1" | on_links
  sleep 2.5
  if [ "$(entries_of "$index" LOCAL_EGRESS_ADDRS)" = 1 ]; then ok "also if it changes quickly"; else bad "it misses a quick change"; fi
  logout ses1 | on_links
  sleep 2.5
  stream_ends
  went_on "an address that is known"
}

renamed() {
  section "session links — an open one gets another name"
  login ses1 1 | on_links
  wait_for 6 is_filtered ses1 || bad "it is not filtered: $(query port ses1)"
  local index
  index=$(index_of ses1)
  printf 'link set ses1 down\nlink set ses1 name ses2\nlink set ses2 up\n' | on_links
  sleep 5
  if is_filtered ses2 && [ "$(entries_of "$index" IFACE_POLICY)" = 1 ]; then
    ok "the rules of the new name apply"
  else
    bad "under its new name: $(query port ses2)"
  fi
  logout ses2 | on_links
  sleep 2.5
  if [ "$(entries_of "$index" IFACE_POLICY)" = 0 ]; then ok "it leaves no policy"; else bad "its policy stays"; fi
}

reload() {
  section "session links — the configuration changes while many come"
  local name n=0 reply logins
  for name in $(all); do n=$((n + 1)); login "$name" "$n"; done | on_links &
  logins=$!
  for n in 1 2 3 4 5 6; do
    # shellcheck disable=SC2046 # a list
    configure "rule=$((7100 + n))" $(all)
    # It may give up: the host does not stay the same for long enough.
    reply=$(query reload)
    [ "$reply" = ok ] || note "$reply"
    sleep 0.4
  done
  wait "$logins"
  [ "$(query reload)" = ok ] || bad "a reload fails when no more links come"
  # shellcheck disable=SC2046 # a list
  if wait_for 30 all_filtered $(all); then ok "all are filtered"; else bad "not all are filtered"; fi
  if [ "$(query status)" = Ready ]; then ok "the gate is open"; else bad "$(query status)"; fi
  # shellcheck disable=SC2046 # a list
  configure $(all)
  query reload >/dev/null
  for name in $(all); do logout "$name"; done | on_links
  sleep 4
  # Now none is connected.
  query reload >/dev/null
  if grep -q 'no interface named ses' "$LAST_LOG"; then
    bad "the log warns of sessions that are not connected"
  else
    ok "a session that is not connected is no warning"
  fi
}

# The table for the MSS has 1024 places. All but two are taken by links that are not
# there, until the agent writes all maps anew.
full() {
  section "session links — no room for the entries of some"
  local n names=() late=0
  for n in 1 2 3 4; do names+=("mss$n:1300"); done
  configure "${names[@]}"
  [ "$(query reload)" = ok ] || bad "the reload failed"
  fill MSS_CLAMP 1022 || bad "cannot fill the table"
  stream_begins
  { login mss1 1; login mss2 2; } | on_links
  wait_for 8 all_filtered mss1 mss2 || bad "the first are not filtered"
  { login mss3 3; login mss4 4; } | on_links
  sleep 5
  for n in 3 4; do is_closed "mss$n" && late=$((late + 1)); done
  if [ "$late" -eq 2 ]; then ok "those without room stay closed"; else bad "$late of 2 are closed"; fi
  if grep -q 'mss3 stays closed: writing the MSS clamp' "$LAST_LOG"; then ok "the agent says why"; else
    bad "the agent does not say why"
  fi
  if [ "$(entries_of "$(index_of mss3)" IFACE_POLICY TX_PORTS)" = 0 ]; then
    ok "nothing of them stays in the maps"
  else
    bad "entries of one that is closed stay"
  fi
  { logout mss1; logout mss2; } | on_links
  if wait_for 8 all_filtered mss3 mss4; then ok "they are filtered once there is room"; else bad "they stay closed with room"; fi
  stream_ends
  went_on "a full table"
  { logout mss3; logout mss4; } | on_links
  sleep 3
}
fill() { # map entries: with keys that are no interface, the value 1300
  local id
  id=$(agent_map "$1") || return
  python3 -c '
import struct, sys
for n in range(int(sys.argv[2])):
    key = " ".join(map(str, struct.pack("I", 0x70000000 + n)))
    print("map update id", sys.argv[1], "key", key, "value 20 5")' "$id" "$2" >"$WORKDIR/fill"
  bpftool batch file "$WORKDIR/fill" >/dev/null
}

# What every map of the agent has, as "name id entries hash" lines.
maps_as() { # file
  python3 - "$LAST_PID" >"$WORKDIR/$1" <<'EOF'
import glob, hashlib, json, re, subprocess, sys
ids = set()
for path in glob.glob(f"/proc/{sys.argv[1]}/fdinfo/*"):
    try:
        ids |= set(re.findall(r"^map_id:\s*(\d+)", open(path).read(), re.M))
    except OSError:
        pass  # closed meanwhile
def bpftool(*words):
    return subprocess.run(["bpftool", "-j", "map", *words], capture_output=True, text=True).stdout
for number in sorted(ids, key=int):
    shown = json.loads(bpftool("show", "id", number) or "{}")
    # The programs of the tail calls are no rules, and rings cannot be read.
    if shown.get("type") in (None, "prog_array", "ringbuf", "perf_event_array"):
        continue
    entries = json.loads(bpftool("dump", "id", number) or "[]")
    text = "\n".join(sorted(json.dumps(entry, sort_keys=True) for entry in entries))
    print(shown.get("name"), number, len(entries), hashlib.sha256(text.encode()).hexdigest())
EOF
}
differ() { # two files: the names of the maps that are not the same
  diff "$WORKDIR/$1" "$WORKDIR/$2" | awk '/^[<>]/ {print $2}' | sort -u
}
rewrite() { # interfaces...: write all maps anew, for the same configuration
  configure rule=99 "$@"
  [ "$(query reload)" = ok ] || bad "the reload failed"
  configure "$@"
  [ "$(query reload)" = ok ] || bad "the reload failed"
}

no_connections() {
  [ "$(bpftool -j map dump id "$(agent_map FW_FLOWS)" | python3 -c 'import json, sys; print(len(json.load(sys.stdin)))')" = 0 ]
}
# Two maps may differ. PORT_NUMBERS says which hook a link has, until the next rewrite.
# Only what comes out of a tunnel is looked up in LOCAL_VNIS, so it counts with tunnels.
may_differ() {
  echo PORT_NUMBERS
  [ -n "$TUNNELS" ] || echo LOCAL_VNIS
}
# Whatever else a full rewrite writes for the links that are there, they have already.
same_as_rewritten() { # what has happened; interfaces that are configured...
  local what=$1 changed always hooks
  shift
  sleep 2.5
  [ "$(closures)" = "$BEFORE" ] || bad "$what: the gate closed, so nothing here proves anything"
  maps_as followed
  # shellcheck disable=SC2046 # a list
  hooks=$(programs_of $(all))
  rewrite "$@"
  maps_as rewritten
  # What changes at every rewrite: counters, and the number of the rewrite.
  rewrite "$@"
  maps_as control
  always=$(differ rewritten control)
  changed=$(differ followed rewritten | grep -vxF "${always:-none}" | grep -vxF "$(may_differ)")
  if grep -qE 'IFACE|TX_PORTS|LOCAL_|XDP_DEVICES|MSS_CLAMP|DST_RULES|PORT_LIMITS|BINDINGS|UNDERLAYS' <<<"$always"; then
    bad "$what: every rewrite changes $(tr '\n' ' ' <<<"$always"), and that is what this is about"
  elif [ -z "$always" ]; then
    bad "$what: a rewrite changes nothing at all, so there was none"
  elif [ -z "$changed" ]; then
    note "every rewrite changes: $(tr '\n' ' ' <<<"$always")"
    ok "$what: the maps are the same ($(wc -l <"$WORKDIR/followed"))"
  else
    bad "$what: a rewrite changes $(tr '\n' ' ' <<<"$changed")"
    grep -hF "$changed" "$WORKDIR/followed" "$WORKDIR/rewritten" | sed 's/^/       /'
  fi
  # shellcheck disable=SC2046 # a list
  if [ "$(programs_of $(all))" != "$hooks" ]; then
    bad "$what: a rewrite changes the programs of the links"
    # shellcheck disable=SC2046 # a list
    diff <(echo "$hooks") <(programs_of $(all)) | sed 's/^/       /'
  fi
  BEFORE=$(closures)
}
same_maps() {
  section "session links — a full rewrite finds nothing to change${TUNNELS:+, with every feature and $TUNNELS}"
  local names name n=0
  names=$(all | sed 's/^ses3$/ses3:1300/')
  # shellcheck disable=SC2086 # a list
  configure $names
  if [ -z "$TUNNELS" ]; then
    [ "$(query reload)" = ok ] || bad "the reload failed"
  else
    # The sizes of some maps are read at the start.
    agent_killed
    on_node "$BIN" release-datapath >/dev/null 2>&1
    agent || return
    sleep 2.5
  fi
  # The stream of the test before is forgotten after 30 seconds, with or without a rewrite.
  wait_for 40 no_connections || bad "there are connections still"
  BEFORE=$(closures)
  login ses1 1 | on_links
  wait_for 8 all_filtered ses1 || bad "it is not filtered"
  # shellcheck disable=SC2086 # a list
  same_as_rewritten "one login" $names
  for name in $(all | tail -n +2); do n=$((n + 1)); login "$name" "$((n + 1))"; done | on_links
  # shellcheck disable=SC2046 # a list
  wait_for 30 all_filtered $(all) || bad "they are not filtered"
  # shellcheck disable=SC2086 # a list
  same_as_rewritten "$SESSIONS logins" $names
  for name in $(all | tail -n +5); do logout "$name"; done | on_links
  # shellcheck disable=SC2086 # a list
  same_as_rewritten "$((SESSIONS - 4)) logouts" $names
  { logout ses1; logout ses3; login ses1 65; login ses3 66; } | on_links
  wait_for 8 all_filtered ses1 ses2 ses3 ses4 || bad "they are not filtered"
  # shellcheck disable=SC2086 # a list
  same_as_rewritten "the same names again" $names
  { logout ses1; logout ses2; logout ses3; logout ses4; } | on_links
  sleep 3
}
same_maps_with_every_feature() {
  local port
  # What the file has beside lan0 and wan0.
  for port in ten0 cus0 nni0; do veth_pair node "$port" - lan "to-$port" -; done
  for TUNNELS in overlay srv6; do same_maps; done
}
programs_of() { # names...
  local name
  for name in "$@"; do echo "$name: $(program_of "$name"), $(egress_program_of "$name")"; done
}

# No place for the program at its egress: the hook fails, not the entries.
login_crowded() {
  SAID=$(grep -c 'ses1 stays closed' "$LAST_LOG")
  login ses1 1 | head -1 | on_links
  rm -f "$WORKDIR/crowd"
  nse node tc qdisc add dev tmp1 clsact
  nse node tc filter add dev tmp1 egress prio 1 protocol ip matchall action pass
  ip netns exec node python3 ./probe.py crowd tmp1 >"$WORKDIR/crowd" &
  CROWD=$!
  _AGENTS+=("$CROWD")
  wait_for 5 test -s "$WORKDIR/crowd" || bad "cannot take the places"
  login ses1 1 | tail -n +2 | on_links
}
said_once() { # name; SAID is how often the log had it before
  local n
  n=$(($(grep -c "$1 stays closed" "$LAST_LOG") - SAID))
  if [ "$n" = 1 ]; then ok "the agent says so once"; else bad "the agent says so $n times"; fi
}
uncrowd() {
  kill "$CROWD"
  wait "$CROWD" 2>/dev/null
}
no_hook() {
  section "session links — one gets no egress hook"
  stream_begins
  login_crowded
  { login ses2 2; login ses3 3; } | on_links
  if wait_for 4 all_filtered ses2 ses3; then ok "the others are filtered"; else bad "the others wait for it"; fi
  sleep 3
  if is_closed ses1; then ok "it takes nothing in"; else bad "it runs $(program_of ses1)"; fi
  said_once ses1
  uncrowd
  nse node tc filter del dev ses1 egress prio 1
  if wait_for 4 is_filtered ses1; then ok "it is filtered once there is a place"; else bad "it stays closed: $(query port ses1)"; fi
  { logout ses1; logout ses2; logout ses3; } | on_links
  sleep 2.5
  stream_ends
  went_on "a hook that fails"
}

# Another program has the ingress, in the mode that keeps the one of the agent out. By
# then the hook at the egress has the rules already.
no_ingress_hook() {
  local id
  section "session links — one gets no ingress hook"
  SAID=$(grep -c 'ses1 stays closed' "$LAST_LOG")
  stream_begins
  id=$(bpftool -j prog show | python3 -c '
import json, sys
print(next(p["id"] for p in json.load(sys.stdin) if p["type"] == "xdp" and p.get("name") == "velstra_closed"))')
  login ses1 1 | head -1 | on_links
  on_node bpftool net attach xdpdrv id "$id" dev tmp1 || bad "no program at the ingress"
  { login ses1 1 | tail -n +2; login ses2 2; } | on_links
  if wait_for 4 all_filtered ses2; then ok "the other is filtered"; else bad "the other waits for it"; fi
  sleep 5
  said_once ses1
  if is_filtered ses1; then bad "it is called filtered"; else ok "it is not called filtered"; fi
  if wait_for 1 egress_is_closed ses1; then ok "nothing leaves by it"; else
    bad "at its egress is [$(egress_program_of ses1)]"
  fi
  on_node bpftool net detach xdpdrv dev ses1
  if wait_for 4 is_filtered ses1; then ok "it is filtered once the other program is gone"; else bad "it stays closed: $(query port ses1)"; fi
  { logout ses1; logout ses2; } | on_links
  sleep 2.5
  stream_ends
  went_on "a hook that fails after the other"
}

# Closed since it came. Who opens it once no configuration names it any more?
left_closed() {
  section "session links — one that is closed loses its configuration"
  login_crowded
  sleep 3
  is_closed ses1 || bad "it runs $(program_of ses1), so nothing here proves anything"
  configure ses2
  query reload >/dev/null
  if wait_for 2 has_no_program ses1; then ok "a reload without it opens it"; else bad "after a reload it runs $(program_of ses1)"; fi
  uncrowd
  logout ses1 | on_links

  [ "$PERSIST" = true ] || return
  configure ses1 ses2
  query reload >/dev/null
  login_crowded
  sleep 3
  is_closed ses1 || bad "it runs $(program_of ses1), so nothing here proves anything"
  agent_killed
  if is_closed ses1; then ok "it stays closed without an agent"; else bad "without an agent it runs $(program_of ses1)"; fi
  configure ses2
  agent || return
  if wait_for 2 has_no_program ses1; then ok "the next agent opens it"; else bad "under the next agent it runs $(program_of ses1)"; fi
  uncrowd
  logout ses1 | on_links
}

main() {
  require_root
  require_bin
  command -v bpftool >/dev/null 2>&1 || { echo "error: bpftool not found" >&2; exit 1; }
  local ns
  for ns in lan node wan clients; do
    ns_add "$ns"
    # An address of its own for every link would be a new one of the host.
    nse "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
  done
  nse node sysctl -qw net.ipv4.ip_forward=1
  veth_pair lan eth0 10.1.0.2/24 node lan0 10.1.0.1/24
  veth_pair wan eth0 10.2.0.2/24 node wan0 10.2.0.1/24
  nse lan ip route add default via 10.1.0.1
  nse wan ip route add default via 10.2.0.1
  keeper
  # shellcheck disable=SC2046 # a list
  configure $(all)
  agent || return
  loaded_at_start
  one
  many
  again
  new_address
  address_later
  renamed
  reload
  stateless
  same_maps
  # shellcheck disable=SC2046 # a list
  configure $(all)
  query reload >/dev/null
  full
  # shellcheck disable=SC2046 # a list
  configure $(all)
  query reload >/dev/null
  no_hook
  no_ingress_hook
  at_the_start
  left_closed
  same_maps_with_every_feature
}

main "$@"
summary
