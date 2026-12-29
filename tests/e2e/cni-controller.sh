#!/usr/bin/env bash
# Velstra controller-integrated CNI end-to-end test.
#
# Validates the whole control path on a single host, in one throwaway netns:
#   CNI ADD -> controller.CreatePort -> Raft -> derived config pushed
#           -> agent attaches the XDP firewall to the pod veth
#           -> TCP between two pods.
#
#   sudo ./tests/e2e/cni-controller.sh
#
# Needs root (loads eBPF), iproute2, python3, and the release binaries:
#   cargo build --release
#
# It reuses the output/assert/topology/cleanup helpers from lib.sh and adds the
# controller + cni process management this scenario needs.

cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=lib.sh
source ./lib.sh

CTL="${VELSTRA_CTL:-$(cd ../.. && pwd)/target/release/velstra-controller}"
CNI="${VELSTRA_CNI:-$(cd ../.. && pwd)/target/release/velstra-cni}"

VNI=5000
SUBNET="192.168.100.0/24"
ADMIN="http://127.0.0.1:50052"

require_ctl_cni() {
  local b
  for b in "$CTL" "$CNI"; do
    if [ ! -x "$b" ]; then
      echo "error: missing $b — build first: cargo build --release" >&2
      exit 1
    fi
  done
}

# Run the orchestrator CLI against the controller in namespace $1.
ctl_orch() { # ns args...
  local ns=$1
  shift
  nse "$ns" "$CTL" orch --endpoint "$ADMIN" "$@"
}

# Start a single-node controller cluster in namespace $1 and wait until its
# admin API answers. Its PID joins _AGENTS so the cleanup trap reaps it.
controller_start() { # ns
  local ns=$1 log="$WORKDIR/controller.log" i
  nse "$ns" "$CTL" serve --node-id 1 --bootstrap --state-dir "$WORKDIR/ctl-state" \
    --listen 127.0.0.1:50051 --admin-listen 127.0.0.1:50052 --raft-listen 127.0.0.1:50053 \
    >"$log" 2>&1 &
  _AGENTS+=("$!")
  for i in $(seq 1 100); do
    ctl_orch "$ns" list-ports >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  echo "  controller did not come up; log:" >&2
  sed 's/^/    /' "$log" >&2
  return 1
}

# Wait until the agent log records a successful host self-registration.
wait_host_registered() { # log
  local i
  for i in $(seq 1 60); do
    grep -q "registered host" "$1" 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

# A second pod on the node, with the interface exactly as the CNI leaves it. A
# ping does not show a checksum nobody computed; a TCP transfer hangs or crawls.
tcp_between_pods() { # conf
  local address seconds
  ns_add pod2
  nse host env CNI_COMMAND=ADD CNI_CONTAINERID=pod2 CNI_NETNS=/var/run/netns/pod2 \
    CNI_IFNAME=eth0 "$CNI" <<<"$1" >/dev/null 2>"$WORKDIR/cni-add2.err" \
    || { bad "CNI ADD of a second pod"; sed 's/^/    /' "$WORKDIR/cni-add2.err" >&2; return; }
  address=$(nse pod2 ip -4 -o addr show eth0 | awk '{ sub("/.*", "", $4); print $4 }')
  ip netns exec pod2 python3 -c '
import socket
peer = socket.create_server(("", 7000)).accept()[0]
size = 0
while data := peer.recv(1 << 16):
    size += len(data)
peer.sendall(str(size).encode())
' &
  _AGENTS+=("$!")
  sleep 1
  seconds=$(nse pod timeout 5 python3 -c '
import socket, sys, time
start = time.monotonic()
peer = socket.create_connection((sys.argv[1], 7000), 5)
peer.settimeout(5)
size = 50_000_000
peer.sendall(bytes(size))
peer.shutdown(socket.SHUT_WR)
assert int(peer.recv(64)) == size
print(round(time.monotonic() - start, 1))
' "$address" 2>"$WORKDIR/tcp.err")
  if [ -n "$seconds" ]; then
    ok "50 MB over TCP from pod to pod in $seconds s"
  else
    bad "50 MB over TCP from pod to pod do not arrive within 5 s"
    tail -1 "$WORKDIR/tcp.err" | sed 's/^/    /' >&2
  fi
  nse host env CNI_COMMAND=DEL CNI_CONTAINERID=pod2 CNI_NETNS=/var/run/netns/pod2 \
    CNI_IFNAME=eth0 "$CNI" <<<"$1" >/dev/null 2>&1
}

scenario_cni_controller() {
  section "Kubernetes CNI — controller-integrated ADD/attach/DEL"
  ns_add host # the "node": controller + agent + cni live here
  ns_add pod  # the workload sandbox the CNI wires up

  # A dummy underlay so the agent can read a VTEP MAC for self-registration
  # (the firewall attaches to the pod veth, not this device).
  nse host ip link add dummy0 type dummy
  nse host ip addr add 10.20.0.1/24 dev dummy0
  nse host ip link set dummy0 up

  controller_start host || { bad "controller start"; return; }
  ok "controller up (single-node Raft leader)"

  # Retry: a freshly-bootstrapped single node may not have won its election yet,
  # so the first write can hit "not the leader".
  local i defined=
  for i in $(seq 1 30); do
    if ctl_orch host add-network --vni "$VNI" --name blue --subnet "$SUBNET" \
         --drop-icmp false >/dev/null 2>&1; then
      defined=1
      break
    fi
    sleep 0.2
  done
  if [ -n "$defined" ]; then
    ok "network $VNI defined"
  else
    bad "add-network failed"
    note "last add-network error:"
    ctl_orch host add-network --vni "$VNI" --name blue --subnet "$SUBNET" \
      --drop-icmp false 2>&1 | sed 's/^/      /' >&2
    note "controller log:"
    sed 's/^/      /' "$WORKDIR/controller.log" >&2
    return
  fi

  # The agent: no --iface (config-driven attach), self-registers host "node-a".
  agent_start host -- --underlay-iface dummy0 --node-id node-a --vtep-ip 10.20.0.1 \
    --controller http://127.0.0.1:50051 --orchestrator "$ADMIN" \
    || { bad "agent start"; return; }
  if wait_host_registered "$LAST_LOG"; then
    ok "agent self-registered node-a as a VTEP host"
  else
    bad "agent never registered its host"
    return
  fi

  # Drive the CNI in controller mode for a pod.
  local conf out
  conf="{\"cniVersion\":\"1.0.0\",\"name\":\"blue\",\"type\":\"velstra-cni\",\"vni\":$VNI,\"subnet\":\"$SUBNET\",\"node\":\"node-a\",\"controllers\":[\"$ADMIN\"]}"
  # An agent that takes its time: whatever the plugin does without it, it does now.
  kill -STOP "$LAST_PID"
  {
    sleep 3
    nse host ip -br link show type veth >"$WORKDIR/unfiltered.txt"
    kill -CONT "$LAST_PID"
  } &
  out="$(nse host env CNI_COMMAND=ADD CNI_CONTAINERID=pod1 \
           CNI_NETNS=/var/run/netns/pod CNI_IFNAME=eth0 \
           "$CNI" <<<"$conf" 2>"$WORKDIR/cni-add.err")"
  local filtered
  filtered=$(grep -c 'attached config interface vel' "$LAST_LOG")
  if printf '%s' "$out" | found '192\.168\.100\.'; then
    ok "CNI ADD got a controller-allocated IP [$(printf '%s' "$out" | grep -oE '192\.168\.100\.[0-9]+/[0-9]+' | head -1)]"
  else
    bad "CNI ADD did not return an allocated IP"
    note "stdout: $out"
    sed 's/^/    /' "$WORKDIR/cni-add.err" >&2
    return
  fi

  # A pod starts when ADD returns. The program that closes a port until its rules
  # are there is not what it has to wait for.
  if [ "$filtered" = 1 ]; then
    ok "CNI ADD returned once the rules of the pod were in force"
  else
    bad "CNI ADD returned before the pod had its rules"
  fi

  if ! found '^vel' <"$WORKDIR/unfiltered.txt"; then
    bad "the pod had no interface yet, so its state proves nothing"
  elif found '^vel.*[<,]UP[,>]' <"$WORKDIR/unfiltered.txt"; then
    bad "the interface of the pod is up before anything filters it"
  else
    ok "the interface of the pod stays down until something filters it"
  fi

  # The controller knows the port, on node-a.
  if ctl_orch host list-ports 2>/dev/null | found "node-a"; then
    ok "controller list-ports shows the port on node-a"
  else
    bad "port not visible in the controller"
  fi

  # The pod got the address inside its sandbox. (`ip netns exec` directly — the
  # `nse` helper is a shell function, unavailable inside a `bash -c` subshell.)
  if nse pod ip -4 addr show eth0 2>/dev/null | found '192\.168\.100\.'; then
    ok "pod eth0 has a 192.168.100.x address"
  else
    bad "pod eth0 has no tenant address"
  fi

  # Within a couple of config-attach ticks, the agent attaches XDP to the veth.
  local veth attached=
  veth="$(nse host ip -o link show type veth 2>/dev/null | grep -oE 'vel[0-9a-f]+' | head -1)"
  if [ -z "$veth" ]; then
    bad "no vel* host veth was created"
    return
  fi
  for i in $(seq 1 40); do
    if nse host ip link show "$veth" 2>/dev/null | found -i xdp; then attached=1; break; fi
    sleep 0.1
  done
  if [ -n "$attached" ]; then
    ok "agent attached XDP to the pod veth $veth"
  else
    bad "XDP never attached to $veth"
    nse host ip link show "$veth" 2>&1 | sed 's/^/    /' >&2
  fi

  tcp_between_pods "$conf"

  # DEL tears the port down and calls RemovePort.
  nse host env CNI_COMMAND=DEL CNI_CONTAINERID=pod1 \
    CNI_NETNS=/var/run/netns/pod CNI_IFNAME=eth0 "$CNI" <<<"$conf" >/dev/null 2>&1
  settle 1
  if ctl_orch host list-ports 2>/dev/null | found "node-a"; then
    bad "port still present after CNI DEL"
  else
    ok "CNI DEL removed the port from the controller"
  fi

  agent_stop
}

# Without a controller nothing but its name says that a pod is behind an interface.
# What it sends in a tunnel must not get into a segment all the same.
scenario_cni_standalone() {
  section "Kubernetes CNI — standalone, on a node with an overlay"
  local conf veth vmac hmac
  ns_add alone # the node
  ns_add apod  # the pod
  ns_add avm   # a VM on a segment
  ns_add anode # the other node
  veth_pair alone tap0 - avm tap0c 192.168.50.1/24
  veth_pair alone uplink0 10.30.0.1/24 anode under0 10.30.0.2/24
  vmac="$(nse avm cat /sys/class/net/tap0c/address)"
  cat >"$WORKDIR/alone.toml" <<-EOF
	default_action = "pass"
	[overlay]
	local_vtep = "10.30.0.1"
	underlay_iface = "uplink0"
	[[mac_route]]
	vni = 5000
	mac = "02:00:00:00:0b:02"
	remote_vtep = "10.30.0.2"
	via_mac = "$(nse anode cat /sys/class/net/under0/address)"
	out_iface = "uplink0"
	[[interface]]
	name = "tap0"
	policy = 0
	vni = 5000
	bind_mac = "$vmac"
	EOF
  agent_start alone -- --iface tap0 --iface uplink0 --auto-attach 'vel*' \
    --config "$WORKDIR/alone.toml" || { bad "agent start"; return; }
  conf='{"cniVersion":"1.0.0","name":"alone","type":"velstra-cni","subnet":"10.244.7.0/24"}'
  if ! nse alone env CNI_COMMAND=ADD CNI_CONTAINERID=apod CNI_NETNS=/var/run/netns/apod \
    CNI_IFNAME=eth0 "$CNI" <<<"$conf" >/dev/null 2>"$WORKDIR/alone.err"; then
    bad "CNI ADD without a controller"
    sed 's/^/    /' "$WORKDIR/alone.err" >&2
    return
  fi
  veth="$(nse alone ip -o link show type veth | grep -oE 'vel[0-9a-f]+' | head -1)"
  assert_cmd "the interface of the pod gets its hook" -- \
    wait_for 10 grep -q "auto-attached $veth" "$LAST_LOG"

  : >"$WORKDIR/seen.err" # not what the listener before said
  ip netns exec avm python3 -B tunnel-probe.py listen tap0c >"$WORKDIR/seen" 2>"$WORKDIR/seen.err" &
  local listener=$!
  wait_for 5 grep -q ready "$WORKDIR/seen.err"
  hmac="$(nse alone cat /sys/class/net/uplink0/address)"
  nse anode python3 -B tunnel-probe.py wrap vxlan under0 "$hmac" 10.30.0.2 10.30.0.1 5000 "$vmac" node
  hmac="$(nse alone cat "/sys/class/net/$veth/address")"
  nse apod python3 -B tunnel-probe.py wrap vxlan eth0 "$hmac" 10.30.0.2 10.30.0.1 5000 "$vmac" pod
  sleep 1
  kill -TERM "$listener"
  wait "$listener"
  assert_cmd "a tunnel packet of the other node is unwrapped" -- grep -qw node "$WORKDIR/seen"
  assert_fail "one of the pod is not" -- grep -qw pod "$WORKDIR/seen"
  settle
  assert_ge "$LAST_LOG" overlay_drop_untrusted 1 "it is counted"
  nse alone env CNI_COMMAND=DEL CNI_CONTAINERID=apod CNI_NETNS=/var/run/netns/apod \
    CNI_IFNAME=eth0 "$CNI" <<<"$conf" >/dev/null 2>&1
  agent_stop
}

main() {
  require_root
  require_bin
  require_ctl_cni
  scenario_cni_controller
  scenario_cni_standalone
  summary
}

main "$@"
