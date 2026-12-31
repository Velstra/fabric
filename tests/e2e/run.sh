#!/usr/bin/env bash
# Velstra end-to-end suite. Loads the real eBPF programs and exercises every
# phase against a throwaway netns/veth topology.
#
#   sudo ./tests/e2e/run.sh            # run all scenarios
#   sudo ./tests/e2e/run.sh fw_icmp    # run one scenario by name
#
# Needs root, a recent kernel, iproute2, and (optionally) ethtool / arping.
# Build the agent first: cargo build --release
#
# Each scenario builds its own uniquely-named topology so they never collide;
# the EXIT trap in lib.sh tears everything down.

cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=lib.sh
source ./lib.sh
source ./bond.sh
source ./hook-order.sh
source ./vlan-egress.sh
# shellcheck source=priority-tags.sh
source ./priority-tags.sh
# shellcheck source=strict-source.sh
source ./strict-source.sh

# A TCP connect attempt using bash's /dev/tcp (no `nc` dependency). Succeeds if
# the SYN gets through and is accepted/refused; fails (times out) if dropped.
tcp_connect() { # ns host port
  nse "$1" timeout 2 bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null
}

# ---------------------------------------------------------------------------
scenario_fw_pass() {
  section "Phase 1 — default pass lets traffic through"
  ns_add fpa; ns_add fpb
  veth_pair fpa va 10.10.1.1/24 fpb vb 10.10.1.2/24
  printf 'default_action = "pass"\n' >"$WORKDIR/pass.toml"
  agent_start fpb -- --iface vb --config "$WORKDIR/pass.toml" || { bad "agent start"; return; }
  nse fpa ping -c2 -W1 10.10.1.2 >/dev/null 2>&1 || true
  settle
  assert_ge   "$LAST_LOG" rx_packets     1 "agent saw ingress traffic"
  assert_ge   "$LAST_LOG" passed_default 1 "ICMP passed by default"
  assert_cmd  "ping succeeds under default-pass" -- nse fpa ping -c1 -W1 10.10.1.2
  agent_stop
}

scenario_fw_default_drop() {
  section "Phase 1 — default drop blocks unmatched traffic"
  ns_add fda; ns_add fdb
  veth_pair fda va 10.10.2.1/24 fdb vb 10.10.2.2/24
  printf 'default_action = "drop"\n' >"$WORKDIR/drop.toml"
  agent_start fdb -- --iface vb --config "$WORKDIR/drop.toml" || { bad "agent start"; return; }
  nse fda ping -c2 -W1 10.10.2.2 >/dev/null 2>&1 || true
  settle
  assert_ge   "$LAST_LOG" dropped_default 1 "ICMP dropped by default-drop"
  assert_fail "ping fails under default-drop" -- nse fda ping -c1 -W1 10.10.2.2
  agent_stop
}

scenario_fw_blocklist_v4() {
  section "Phase 1 — IPv4 source blocklist"
  ns_add fba; ns_add fbb
  veth_pair fba va 10.10.3.1/24 fbb vb 10.10.3.2/24
  cat >"$WORKDIR/bl4.toml" <<-EOF
	default_action = "pass"
	blocklist = ["10.10.3.1/32"]
	EOF
  agent_start fbb -- --iface vb --config "$WORKDIR/bl4.toml" || { bad "agent start"; return; }
  nse fba ping -c2 -W1 10.10.3.2 >/dev/null 2>&1 || true
  settle
  assert_ge   "$LAST_LOG" dropped_blocklist 1 "blocklisted source dropped"
  assert_fail "ping from blocklisted source fails" -- nse fba ping -c1 -W1 10.10.3.2
  agent_stop
}

scenario_fw_icmp() {
  section "Phase 1 — ICMP filter"
  ns_add fia; ns_add fib
  veth_pair fia va 10.10.4.1/24 fib vb 10.10.4.2/24
  cat >"$WORKDIR/icmp.toml" <<-EOF
	default_action = "pass"
	drop_icmp = true
	EOF
  agent_start fib -- --iface vb --config "$WORKDIR/icmp.toml" || { bad "agent start"; return; }
  nse fia ping -c2 -W1 10.10.4.2 >/dev/null 2>&1 || true
  settle
  assert_ge   "$LAST_LOG" dropped_icmp 1 "ICMP dropped by the filter"
  assert_fail "ping fails with drop_icmp" -- nse fia ping -c1 -W1 10.10.4.2
  agent_stop
}

scenario_fw_port() {
  section "Phase 1 — per-port rule (tcp/9999 drop)"
  ns_add fpoa; ns_add fpob
  veth_pair fpoa va 10.10.5.1/24 fpob vb 10.10.5.2/24
  cat >"$WORKDIR/port.toml" <<-EOF
	default_action = "pass"
	[[port_rule]]
	proto = "tcp"
	port = 9999
	action = "drop"
	EOF
  agent_start fpob -- --iface vb --config "$WORKDIR/port.toml" || { bad "agent start"; return; }
  tcp_connect fpoa 10.10.5.2 9999 || true
  settle
  assert_ge   "$LAST_LOG" dropped_rule 1 "SYN to tcp/9999 dropped by rule"
  assert_fail "connect to blocked port fails" -- tcp_connect fpoa 10.10.5.2 9999
  agent_stop
}

# A reload that takes an address out of the group a rule allows ends that
# address's established connection at once (#79); a connection the new policy
# still admits survives the same reload.
scenario_fw_reload_revoke() {
  section "Phase 1 — reload ends connections the new policy no longer admits"
  if ! have python3; then
    skip "python3 missing; skipping"
    return
  fi
  ns_add rra; ns_add rrb
  veth_pair rra va 10.10.9.1/24 rrb vb 10.10.9.2/24
  nse rra ip addr add 10.10.9.3/24 dev va
  # The group {10.10.9.1, 10.10.9.3} may reach tcp/7001; anything else is dropped.
  local member
  : >"$WORKDIR/rr-full.toml"
  printf 'default_action = "drop"\nstateful = true\n' >>"$WORKDIR/rr-full.toml"
  cp "$WORKDIR/rr-full.toml" "$WORKDIR/rr-narrow.toml"
  for member in 10.10.9.1 10.10.9.3; do
    printf '[[port_rule]]\nproto = "tcp"\nport = 7001\nsrc = "%s/32"\naction = "pass"\n' \
      "$member" >>"$WORKDIR/rr-full.toml"
  done
  printf '[[port_rule]]\nproto = "tcp"\nport = 7001\nsrc = "10.10.9.3/32"\naction = "pass"\n' \
    >>"$WORKDIR/rr-narrow.toml"
  cp "$WORKDIR/rr-full.toml" "$WORKDIR/rr.toml"
  agent_start rrb -- --iface vb --config "$WORKDIR/rr.toml" --query-socket "$WORKDIR/rr.sock" \
    || { bad "agent start"; return; }
  local agent_log=$LAST_LOG

  cat >"$WORKDIR/rr-server.py" <<'PY'
import socketserver


class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            self.wfile.write(line)


socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer.daemon_threads = True
socketserver.ThreadingTCPServer(("10.10.9.2", 7001), Echo).serve_forever()
PY
  cat >"$WORKDIR/rr-client.py" <<'PY'
import os
import socket
import sys
import time

work = sys.argv[1]


def connect(source):
    try:
        return socket.create_connection(
            ("10.10.9.2", 7001), timeout=3, source_address=(source, 0)
        )
    except OSError:
        return None


def echoes(sock, message):
    if sock is None:
        return False
    try:
        sock.settimeout(3)
        sock.sendall(message)
        return sock.recv(64) == message
    except OSError:
        return False


revoked, kept = connect("10.10.9.1"), connect("10.10.9.3")
print("before", echoes(revoked, b"a1\n"), echoes(kept, b"b1\n"), flush=True)
open(os.path.join(work, "rr-ready"), "w").close()
deadline = time.time() + 30
while not os.path.exists(os.path.join(work, "rr-go")) and time.time() < deadline:
    time.sleep(0.1)
print("after", echoes(revoked, b"a2\n"), echoes(kept, b"b2\n"), flush=True)
fresh_revoked, fresh_kept = connect("10.10.9.1"), connect("10.10.9.3")
print("fresh", echoes(fresh_revoked, b"a3\n"), echoes(fresh_kept, b"b3\n"), flush=True)
PY
  cat >"$WORKDIR/rr-reload.py" <<'PY'
import socket
import sys

with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
    control.settimeout(10)
    control.connect(sys.argv[1])
    control.sendall(b"reload\n")
    print(control.recv(256).decode().strip())
PY

  nse rrb python3 -B "$WORKDIR/rr-server.py" >/dev/null 2>&1 &
  local server=$!
  _AGENTS+=("$server")
  sleep 0.5
  nse rra python3 -B "$WORKDIR/rr-client.py" "$WORKDIR" >"$WORKDIR/rr-client.out" 2>&1 &
  local client=$!
  local waited=0
  while [ ! -e "$WORKDIR/rr-ready" ] && [ "$waited" -lt 100 ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  if grep -q '^before True True$' "$WORKDIR/rr-client.out"; then
    ok "both group members connected through the allow rule"
  else
    bad "connections before the reload [$(tr '\n' ' ' <"$WORKDIR/rr-client.out")]"
  fi

  cp "$WORKDIR/rr-narrow.toml" "$WORKDIR/rr.toml"
  local reply
  reply="$(python3 -B "$WORKDIR/rr-reload.py" "$WORKDIR/rr.sock" 2>&1)"
  if [ "$reply" = "ok" ]; then ok "reload without 10.10.9.1 applied"; else bad "reload [reply: $reply]"; fi
  : >"$WORKDIR/rr-go"
  wait "$client" 2>/dev/null || true

  if grep -q '^after False True$' "$WORKDIR/rr-client.out"; then
    ok "the removed member's connection is cut; the other member's survives"
  else
    bad "connections after the reload [$(tr '\n' ' ' <"$WORKDIR/rr-client.out")]"
  fi
  if grep -q '^fresh False True$' "$WORKDIR/rr-client.out"; then
    ok "the removed member cannot reconnect; the other member can"
  else
    bad "new connections after the reload [$(tr '\n' ' ' <"$WORKDIR/rr-client.out")]"
  fi
  if grep -q 'ended 1 connection(s) the new policy refuses' "$agent_log"; then
    ok "the agent reports exactly one connection ended"
  else
    bad "no 'ended 1 connection(s)' line in the agent log"
    grep -i 'policy change' "$agent_log" | tail -3 | sed 's/^/       /' >&2
  fi
  kill -TERM "$server" 2>/dev/null || true
  wait "$server" 2>/dev/null || true
  agent_stop
}

scenario_fw_blocklist_v6() {
  section "Phase 1 — IPv6 source blocklist (dual-stack)"
  if ! ping -6 -c1 -W1 ::1 >/dev/null 2>&1 && ! ping6 -c1 -W1 ::1 >/dev/null 2>&1; then
    skip "no working IPv6 ping; skipping"
    return
  fi
  ns_add f6a; ns_add f6b
  veth_pair f6a va 10.10.6.1/24 f6b vb 10.10.6.2/24
  add6 f6a va fd00:6::1/64
  add6 f6b vb fd00:6::2/64
  sleep 1 # DAD settle
  cat >"$WORKDIR/bl6.toml" <<-EOF
	default_action = "pass"
	blocklist = ["fd00:6::1"]
	EOF
  agent_start f6b -- --iface vb --config "$WORKDIR/bl6.toml" || { bad "agent start"; return; }
  nse f6a ping -6 -c2 -W1 fd00:6::2 >/dev/null 2>&1 || nse f6a ping6 -c2 -W1 fd00:6::2 >/dev/null 2>&1 || true
  settle
  assert_ge "$LAST_LOG" dropped_blocklist 1 "blocklisted IPv6 source dropped"
  agent_stop
}

scenario_egress_blocklist() {
  section "Phase B — egress firewall (destination blocklist)"
  ns_add ega; ns_add egb
  veth_pair ega va 10.10.7.1/24 egb vb 10.10.7.2/24
  cat >"$WORKDIR/egress.toml" <<-EOF
	default_action = "pass"
	blocklist = ["10.10.7.1/32"]
	EOF
  # Agent on vb with --egress; traffic LEAVING vb toward 10.10.7.1 is filtered.
  agent_start egb -- --iface vb --egress --config "$WORKDIR/egress.toml" || { bad "agent start"; return; }
  nse egb ping -c2 -W1 10.10.7.1 >/dev/null 2>&1 || true
  settle
  assert_ge   "$LAST_LOG" tx_packets     1 "egress hook saw outgoing traffic"
  assert_ge   "$LAST_LOG" egress_dropped 1 "egress to blocklisted dst dropped"
  assert_fail "egress ping to blocklisted dst fails" -- nse egb ping -c1 -W1 10.10.7.1
  agent_stop
}

scenario_overlay_arp() {
  section "Phase 4 — overlay ARP suppression"
  if ! have arping; then skip "arping not installed; skipping"; return; fi
  ns_add oah  # host (VTEP)
  ns_add oac  # tenant VM
  veth_pair oah tap0 - oac tap0c 192.168.100.1/24
  # A dummy underlay device so the overlay's local_vtep MAC resolves.
  nse oah ip link add uplink0 type dummy
  nse oah ip addr add 10.20.0.1/24 dev uplink0
  nse oah ip link set uplink0 up
  cat >"$WORKDIR/arp.toml" <<-EOF
	default_action = "pass"
	[overlay]
	local_vtep = "10.20.0.1"
	underlay_iface = "uplink0"
	[[interface]]
	name = "tap0"
	policy = 0
	vni = 5000
	[[neighbor]]
	vni = 5000
	ip = "192.168.100.2"
	mac = "02:00:00:00:0b:02"
	EOF
  agent_start oah -- --iface tap0 --config "$WORKDIR/arp.toml" || { bad "agent start"; return; }
  # The VM ARPs for a peer that lives "on another host"; the agent answers.
  nse oac arping -c2 -w2 -I tap0c 192.168.100.2 >/dev/null 2>&1 || true
  settle
  assert_ge  "$LAST_LOG" arp_suppressed 1 "ARP answered locally from the table"
  assert_cmd "arping gets a (synthetic) reply" -- nse oac arping -c1 -w2 -I tap0c 192.168.100.2
  agent_stop
}

# B3 — IPv6 Neighbor-Discovery suppression. The IPv6 mirror of overlay_arp: a
# tenant VM sends an ICMPv6 Neighbor Solicitation for a peer that lives "on
# another host"; the agent answers it locally from ND_TABLE (a `[[nd_neighbor]]`)
# with a synthesised Neighbor Advertisement, so the solicitation never floods
# the overlay. Asserts the nd_suppressed counter fires.
scenario_overlay_nd() {
  section "B3 — overlay IPv6 ND suppression"
  if ! have ndisc6; then skip "ndisc6 not installed; skipping"; return; fi
  ns_add onh  # host (VTEP)
  ns_add onc  # tenant VM
  veth_pair onh tap0 - onc tap0c fd00:100::1/64
  # A dummy underlay device so the overlay's local_vtep MAC resolves.
  nse onh ip link add uplink0 type dummy
  nse onh ip addr add 10.20.0.1/24 dev uplink0
  nse onh ip link set uplink0 up
  cat >"$WORKDIR/nd.toml" <<-EOF
	default_action = "pass"
	[overlay]
	local_vtep = "10.20.0.1"
	underlay_iface = "uplink0"
	[[interface]]
	name = "tap0"
	policy = 0
	vni = 5000
	[[nd_neighbor]]
	vni = 5000
	ip = "fd00:100::2"
	mac = "02:00:00:00:0b:02"
	EOF
  agent_start onh -- --iface tap0 --config "$WORKDIR/nd.toml" || { bad "agent start"; return; }
  # The VM solicits a peer that lives "on another host"; the agent answers. A
  # real solicited NS carries the SLLA option (≥ 32-byte ICMPv6 body), which is
  # what the in-place NA write requires.
  # Not before duplicate address detection has released the VM's own address.
  local _
  for _ in $(seq 50); do
    [ -z "$(nse onc ip -6 addr show dev tap0c tentative)" ] && break
    sleep 0.1
  done
  nse onc ndisc6 -1 -w 2000 fd00:100::2 tap0c >/dev/null 2>&1 || true
  settle
  assert_ge "$LAST_LOG" nd_suppressed 1 "NS answered locally from the ND table"
  agent_stop
}

scenario_overlay_encap() {
  section "Phase 4 — overlay encap + MTU guard"
  ns_add oeh  # host (VTEP)
  ns_add oec  # tenant VM
  ns_add oeu  # remote underlay peer
  veth_pair oeh tap0 - oec tap0c 192.168.100.1/24
  veth_pair oeh uplink0 10.20.0.1/24 oeu under0 10.20.0.2/24
  local umac
  umac="$(nse oeu cat /sys/class/net/under0/address)"
  cat >"$WORKDIR/encap.toml" <<-EOF
	default_action = "pass"
	[overlay]
	local_vtep = "10.20.0.1"
	underlay_iface = "uplink0"
	underlay_mtu = 1500
	[[interface]]
	name = "tap0"
	policy = 0
	vni = 5000
	[[tunnel]]
	vni = 5000
	inner_dst = "192.168.100.0/24"
	remote_vtep = "10.20.0.2"
	via_mac = "$umac"
	out_iface = "uplink0"
	EOF
  agent_start oeh -- --iface tap0 --iface uplink0 --config "$WORKDIR/encap.toml" \
    || { bad "agent start"; return; }
  # Pre-seed the VM's neighbour so it emits an IP frame (no ARP) into tap0.
  nse oec ip neigh replace 192.168.100.2 lladdr 02:00:00:00:0b:02 dev tap0c
  nse oec ping -c2 -W1 192.168.100.2 >/dev/null 2>&1 || true
  settle
  assert_ge "$LAST_LOG" overlay_encap 1 "tenant frame to remote subnet encapsulated"
  # Oversized frame must be dropped by the MTU guard, not silently black-holed.
  nse oec ping -c1 -W1 -s 1600 192.168.100.2 >/dev/null 2>&1 || true
  settle
  assert_ge "$LAST_LOG" overlay_too_big 1 "oversized inner frame dropped by MTU guard"
  agent_stop
}

# Overlay path MTU (fabric#31). A 1500-byte underlay leaves 1450 bytes for the
# tenant's IP packet (outer IPv4 20 + UDP 8 + VXLAN 8 + inner Ethernet 14). The
# tenant interface keeps its 1500-byte MTU, so the guard — not the sender's own
# stack — is what refuses these packets:
#   * DF ICMP echo and DF UDP: answered with Fragmentation Needed, mtu 1450, and
#     the sender's kernel records that MTU for the destination (`ip route get`);
#   * the same size without DF: dropped, unanswered (XDP cannot fragment).
# Each probe uses its own destination, because the learned MTU is per destination
# and would otherwise make the sender fragment locally before the guard sees it.
scenario_overlay_pmtu() {
  section "Phase 4 — overlay PMTU: Fragmentation Needed for DF senders"
  ns_add oph  # host (VTEP)
  ns_add opc  # tenant VM
  ns_add opu  # remote underlay peer
  veth_pair oph tap0 - opc tap0c 192.168.100.1/24
  veth_pair oph uplink0 10.20.0.1/24 opu under0 10.20.0.2/24
  local umac
  umac="$(nse opu cat /sys/class/net/under0/address)"
  cat >"$WORKDIR/pmtu.toml" <<-EOF
	default_action = "pass"
	[overlay]
	local_vtep = "10.20.0.1"
	underlay_iface = "uplink0"
	underlay_mtu = 1500
	[[interface]]
	name = "tap0"
	policy = 0
	vni = 5000
	[[tunnel]]
	vni = 5000
	inner_dst = "192.168.100.0/24"
	remote_vtep = "10.20.0.2"
	via_mac = "$umac"
	out_iface = "uplink0"
	EOF
  agent_start oph -- --iface tap0 --iface uplink0 --config "$WORKDIR/pmtu.toml" \
    || { bad "agent start"; return; }
  local peer
  for peer in 2 3 4; do
    nse opc ip neigh replace "192.168.100.$peer" lladdr "02:00:00:00:0b:0$peer" dev tap0c
  done
  # A packet that fits is encapsulated and not answered.
  nse opc ping -c1 -W1 -M do -s 1422 192.168.100.2 >/dev/null 2>&1 || true
  settle
  assert_ge "$LAST_LOG" overlay_encap 1 "a 1450-byte DF packet fits the overlay"
  assert_zero "$LAST_LOG" overlay_pmtu_icmp "a packet that fits is not answered"

  # DF ICMP echo, IP length 1468.
  nse opc ping -c1 -W1 -M do -s 1440 192.168.100.2 >/dev/null 2>&1 || true
  settle
  assert_ge "$LAST_LOG" overlay_pmtu_icmp 1 "DF echo answered with Fragmentation Needed"
  assert_cmd "sender learned mtu 1450 for the echo destination" -- \
    bash -c "ip netns exec opc ip -4 route get 192.168.100.2 | grep -q 'mtu 1450'"

  # DF UDP: Linux sets DF on UDP by default (IP_PMTUDISC_WANT). IP length 1468.
  # The socket stays open for a second: the kernel records a UDP sender's MTU
  # only when the error finds the socket.
  nse opc bash -c 'exec 3>/dev/udp/192.168.100.3/9; head -c 1440 /dev/zero >&3; sleep 1' \
    2>/dev/null || true
  settle
  assert_ge "$LAST_LOG" overlay_pmtu_icmp 2 "DF UDP answered with Fragmentation Needed"
  assert_cmd "sender learned mtu 1450 for the UDP destination" -- \
    bash -c "ip netns exec opc ip -4 route get 192.168.100.3 | grep -q 'mtu 1450'"

  # Without DF: refused by the guard, not answered.
  local icmp_before big_before
  icmp_before="$(counter "$LAST_LOG" overlay_pmtu_icmp)"
  big_before="$(counter "$LAST_LOG" overlay_too_big)"
  nse opc ping -c1 -W1 -M dont -s 1440 192.168.100.4 >/dev/null 2>&1 || true
  settle
  assert_ge "$LAST_LOG" overlay_too_big "$((big_before + 1))" "non-DF oversized packet dropped"
  assert_unchanged "$LAST_LOG" overlay_pmtu_icmp "$icmp_before" "non-DF oversized packet not answered"
  agent_stop
}

# B1 — per-MAC MAC-FDB forwarding. Programs a `[[mac_route]]` (and NO `[[tunnel]]`)
# so the ONLY way a tenant frame can be encapsulated is by matching its inner
# destination MAC in MAC_FDB. The inner dst IP is deliberately left out of any
# OVERLAY_FDB entry, so a hit here proves the L2 MAC path resolves independently
# of the L3 (inner-IP) FDB.
scenario_overlay_mac_fdb() {
  section "B1 — overlay per-MAC MAC-FDB encap"
  ns_add omh  # host (VTEP)
  ns_add omc  # tenant VM
  ns_add omu  # remote underlay peer
  veth_pair omh tap0 - omc tap0c 192.168.100.1/24
  veth_pair omh uplink0 10.20.0.1/24 omu under0 10.20.0.2/24
  local umac
  umac="$(nse omu cat /sys/class/net/under0/address)"
  # The tenant peer's MAC — the frame's inner dst MAC, and the MAC-FDB key.
  local peer_mac="02:00:00:00:0b:02"
  cat >"$WORKDIR/mac.toml" <<-EOF
	default_action = "pass"
	[overlay]
	local_vtep = "10.20.0.1"
	underlay_iface = "uplink0"
	underlay_mtu = 1500
	[[interface]]
	name = "tap0"
	policy = 0
	vni = 5000
	[[mac_route]]
	vni = 5000
	mac = "$peer_mac"
	remote_vtep = "10.20.0.2"
	via_mac = "$umac"
	out_iface = "uplink0"
	EOF
  agent_start omh -- --iface tap0 --iface uplink0 --config "$WORKDIR/mac.toml" \
    || { bad "agent start"; return; }
  # Pre-seed the VM's neighbour so it emits an IP frame addressed to peer_mac at
  # L2 (no ARP). There is NO tunnel for 192.168.100.2, so only the MAC-FDB can
  # resolve it — the encap counter firing proves the L2 path works standalone.
  nse omc ip neigh replace 192.168.100.2 lladdr "$peer_mac" dev tap0c
  nse omc ping -c2 -W1 192.168.100.2 >/dev/null 2>&1 || true
  settle
  assert_ge "$LAST_LOG" overlay_encap 1 "tenant frame encapsulated via MAC-FDB (no L3 FDB entry)"
  agent_stop
}

# A virtual device can hand over a frame whose checksum is left open, with a note of
# where it goes. The note does not follow when the outer headers go. Cards that are
# given one that points outside the frame can stop sending, so such a frame must
# not get to any port but a veth, whoever wrote the note.
scenario_overlay_checksums() {
  section "tunnel frames with an open checksum"
  ns_add cks
  ns_add ckt
  local card_mac=02:00:00:00:00:01 port_mac=02:00:00:00:0a:01 veth_mac=02:00:00:00:0a:02
  local dir="$WORKDIR/checksums" note answer
  mkdir -p "$dir"
  mkfifo "$dir/in"
  ip netns exec cks python3 -B checksum-probe.py card0 porta "$card_mac" "$port_mac,$veth_mac" \
    other0 guest0 guest1 <"$dir/in" >"$dir/out" 2>"$dir/err" &
  local probe=$!
  exec 7>"$dir/in"
  local i
  for i in $(seq 1 50); do grep -q ready "$dir/out" && break; sleep 0.1; done
  grep -q ready "$dir/out" || { bad "the taps: $(tail -1 "$dir/err")"; exec 7>&-; return; }
  nse cks ip link set card0 address "$card_mac" up
  nse cks ip link add link card0 name card0.10 type vlan id 10
  nse cks ip addr add 10.20.0.1/24 dev card0.10
  nse cks ip link set card0.10 up
  nse cks ip link set porta up
  for i in other0 guest0 guest1; do nse cks ip link set "$i" address "$card_mac" up; done
  veth_pair cks portb - ckt e0 192.168.100.1/24
  nse ckt ip link set e0 address "$veth_mac"
  cat >"$dir/node.toml" <<-EOF
	default_action = "pass"
	[overlay]
	local_vtep = "10.20.0.1"
	underlay_iface = "card0.10"
	underlay_mtu = 1500
	[[interface]]
	name = "porta"
	policy = 0
	vni = 5000
	bind_mac = "$port_mac"
	[[interface]]
	name = "portb"
	policy = 0
	vni = 5000
	bind_mac = "$veth_mac"
	[[interface]]
	name = "guest0"
	policy = 0
	vni = 5000
	[[interface]]
	name = "guest1"
	policy = 0
	guest = true
	[[mac_route]]
	vni = 5000
	mac = "02:00:00:00:0b:02"
	remote_vtep = "10.20.0.2"
	via_mac = "02:00:00:00:00:02"
	out_iface = "card0.10"
	EOF
  local iface ifaces=()
  for iface in card0.10 porta portb other0 guest0 guest1; do ifaces+=(--iface "$iface"); done
  VELSTRA_E2E_XDP_MODE=auto agent_start cks -- "${ifaces[@]}" \
    --config "$dir/node.toml" || { bad "agent start"; exec 7>&-; return; }
  local before after count=0 sent=0
  before=$(nse ckt cat /sys/class/net/e0/statistics/rx_packets)
  # The outer UDP checksum, the first and the last byte, inside the tunnel, the end.
  for note in none 38:6 0:0 24:10 54:0 96:6 -2:0; do
    count=$((count + 1))
    echo "10.20.0.2 $note" >&7
    for i in $(seq 1 30); do
      [ "$(grep -c frames "$dir/out")" -ge "$count" ] && break
      sleep 0.1
    done
    # The answer to the note before must not count for this one.
    answer=$(grep frames "$dir/out" | sed -n "${count}p")
    case "$answer" in
      "frames 0 outside 0 sent 0") skip "note $note" "the kernel does not take it" ;;
      "frames 0 outside 0 sent 2")
        ok "note $note: the tap gets no frame"
        sent=$((sent + 1))
        ;;
      *) bad "note $note: the tap gets no frame ($answer)" ;;
    esac
  done
  after=$(nse ckt cat /sys/class/net/e0/statistics/rx_packets)
  settle
  if [ "$sent" -ge 4 ] && [ $((after - before)) -ge "$sent" ]; then
    ok "the veth port gets each of them ($((after - before)) of $sent)"
  else
    bad "the veth port gets each of them ($((after - before)) of $sent)"
  fi
  assert_ge "$LAST_LOG" overlay_drop_checksum 4 "the refused ones are counted"
  if grep -q 'tunnel packets that arrive on card0.10 reach veth ports only' "$LAST_LOG"; then
    ok "the log names the interface"
  else
    bad "the log names the interface"
  fi
  echo "10.20.0.66 none" >&7
  sleep 1
  settle
  assert_ge "$LAST_LOG" overlay_drop_untrusted 2 "an address that is no peer's is refused as before"
  if grep -q 'say so with `--underlay-checksums finished`' "$LAST_LOG"; then
    ok "and the option that lifts this"
  else
    bad "and the option that lifts this"
  fi
  agent_stop

  VELSTRA_E2E_XDP_MODE=auto agent_start cks -- "${ifaces[@]}" \
    --underlay-checksums finished --query-socket "$WORKDIR/query.sock" \
    --config "$dir/node.toml" || { bad "agent start"; exec 7>&-; return; }
  count=$(grep -c frames "$dir/out")
  echo "10.20.0.2 none" >&7
  for i in $(seq 1 30); do
    [ "$(grep -c frames "$dir/out")" -gt "$count" ] && break
    sleep 0.1
  done
  answer=$(grep frames "$dir/out" | sed -n "$((count + 1))p")
  case "$answer" in
    "frames 0 "* | "") bad "the operator vouches for the underlay: the tap gets the frame ($answer)" ;;
    *) ok "the operator vouches for the underlay: the tap gets the frame" ;;
  esac
  # They are cards of the same kind, but the option is about the underlay only.
  local other
  for other in other0 guest0 guest1; do
    count=$(grep -c frames "$dir/out")
    echo "10.20.0.2 none $other" >&7
    for i in $(seq 1 30); do
      [ "$(grep -c frames "$dir/out")" -gt "$count" ] && break
      sleep 0.1
    done
    answer=$(grep frames "$dir/out" | sed -n "$((count + 1))p")
    if [ "$answer" = "frames 0 outside 0 sent 2" ]; then
      ok "it does not hold for $other: the tap gets no tunnel frame from there"
    else
      bad "it does not hold for $other: the tap gets no tunnel frame from there ($answer)"
    fi
  done
  assert_ge "$LAST_LOG" overlay_drop_checksum 1 "the one from other0 is counted"
  assert_ge "$LAST_LOG" overlay_drop_untrusted 4 "and so are those of the guests"
  if grep -q 'arrive on card0.10 are unwrapped for every port' "$LAST_LOG"; then
    ok "the log says at the start that nothing is checked on the interface"
  else
    bad "the log says at the start that nothing is checked on the interface"
  fi
  if query hooks | found 'arrive on card0.10 are unwrapped for every port'; then
    ok "and so does the hooks query"
  else
    bad "and so does the hooks query"
  fi
  # The agent holds the pipe as well, so the probe ends after it.
  exec 7>&-
  agent_stop
  wait "$probe" 2>/dev/null || true
}

# Whether a connection attempt gets an answer, a reset counting as one: no
# listener is needed to tell a packet that arrived from one that was dropped.
tcp_answered() { # ns host port
  nse "$1" timeout 2 bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null
  [ $? -ne 124 ]
}

# Whether a host answers a ping within ten attempts.
ping_answered() { # ns host
  local _
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    nse "$1" ping -c1 -W1 "$2" >/dev/null 2>&1 && return 0
  done
  return 1
}

# Send the named frames through the tunnel of `overlay_port_rules`; leaves what
# reached the tenant's port in SEEN.
through_tunnel() { # name,name
  local listener _
  : >"$WORKDIR/seen.err" # not what the listener before said
  ip netns exec orc python3 -B tunnel-probe.py listen tap0c >"$WORKDIR/seen" 2>"$WORKDIR/seen.err" &
  listener=$!
  for _ in $(seq 100); do grep -q ready "$WORKDIR/seen.err" && break; sleep 0.05; done
  nse oru python3 -B tunnel-probe.py send vx0 "$peer_mac" "$vmac" "$1"
  sleep 1 # for what is on its way, however long the sender took to start
  kill -TERM "$listener"
  wait "$listener"
  SEEN=" $(cat "$WORKDIR/seen") "
}

# Every named frame arrives, or none does.
assert_frames() { # label arrive|refused name,name
  local name wrong=""
  through_tunnel "$3"
  for name in ${3//,/ }; do
    case "$SEEN" in
      *" $name "*) [ "$2" = arrive ] || wrong="$wrong $name" ;;
      *) [ "$2" = refused ] || wrong="$wrong $name" ;;
    esac
  done
  if [ -z "$wrong" ]; then ok "$1"; else bad "$1, not so:$wrong"; fi
}

# A frame that arrives in a tunnel is redirected into the tenant port, past the
# port's TC egress hook. The rules for what leaves through the port have to hold
# all the same, over IPv6 as over IPv4. The kernel's own VXLAN device is the far
# end. The same goes for the blocklist and the source inside the tunnel, which
# no port has looked at before: a listed address may only answer the tenant. IP
# behind a VLAN tag cannot be judged, so a port that can refuse something does
# not get it.
scenario_overlay_port_rules() {
  section "Port rules for frames that arrive in a tunnel"
  ns_add orh  # host (VTEP)
  ns_add orc  # tenant VM
  ns_add oru  # remote VTEP, and the tenant VM behind it
  veth_pair orh tap0 - orc tap0c 192.168.100.1/24
  veth_pair orh uplink0 10.20.0.1/24 oru under0 10.20.0.2/24
  add6 orc tap0c fd00:100::1/64
  local umac vmac peer_mac="02:00:00:00:0b:02" scope addr drops
  local tagged="ctag4,ctag6,stag4,stag6,stacked4,stacked6,prio4,prio6,deep4"
  umac="$(nse oru cat /sys/class/net/under0/address)"
  vmac="$(nse orc cat /sys/class/net/tap0c/address)"
  nse oru ip link add vx0 address "$peer_mac" mtu 1400 type vxlan id 5000 \
    local 10.20.0.2 remote 10.20.0.1 dstport 4789 dev under0
  nse oru ip addr add 192.168.100.2/24 dev vx0
  add6 oru vx0 fd00:100::2/64
  nse oru ip link set vx0 up
  _no_offload oru vx0
  # A native XDP redirect into a veth needs NAPI on its far end.
  have ethtool && nse orc ethtool -K tap0c gro on >/dev/null 2>&1
  for addr in 192.168.100. fd00:100::; do
    nse orc ip neigh replace "${addr}2" lladdr "$peer_mac" dev tap0c
    nse oru ip neigh replace "${addr}1" lladdr "$vmac" dev vx0
  done
  # The far MAC stays unknown, so that the answers are flooded: IPv6 leaves the
  # host no other way.
  for scope in none in out both listed listed-guest closed; do
    cat >"$WORKDIR/rules.toml" <<-EOF
	default_action = "pass"
	[overlay]
	local_vtep = "10.20.0.1"
	underlay_iface = "uplink0"
	[[policy]]
	id = 7
	name = "tenant"
	default_action = "pass"
	stateful = true
	[[interface]]
	name = "tap0"
	policy = 7
	vni = 5000
	[[flood_vtep]]
	vni = 5000
	remote_vtep = "10.20.0.2"
	via_mac = "$umac"
	out_iface = "uplink0"
	EOF
    if [ "${scope%-guest}" = listed ]; then
      echo 'blocklist = ["192.168.100.2/32", "fd00:100::2/128"]' >"$WORKDIR/rule"
      echo 'blocklist_ingress_only = true' >>"$WORKDIR/rule"
      sed -i "/^stateful = true/r $WORKDIR/rule" "$WORKDIR/rules.toml"
      [ "$scope" = listed ] || sed -i 's/^policy = 7$/&\nguest = true/' "$WORKDIR/rules.toml"
    elif [ "$scope" = closed ]; then
      echo 'egress_default_drop = true' >"$WORKDIR/rule"
      sed -i "/^stateful = true/r $WORKDIR/rule" "$WORKDIR/rules.toml"
    elif [ "$scope" != none ]; then
      cat >"$WORKDIR/rule" <<-EOF
	[[policy.port_rule]]
	proto = "tcp"
	port = 22
	action = "drop"
	EOF
      [ "$scope" = both ] || echo "direction = \"$scope\"" >>"$WORKDIR/rule"
      sed -i "/^stateful = true/r $WORKDIR/rule" "$WORKDIR/rules.toml"
    fi
    agent_start orh -- --iface tap0 --iface uplink0 --config "$WORKDIR/rules.toml" \
      --query-socket "$WORKDIR/query.sock" \
      || { bad "agent start"; return; }
    # The host learns which port the tenant's MAC is behind from what it sends.
    # Until then nothing arrives, and "refused" below would mean nothing.
    assert_cmd "$scope: the tenant's MAC is learnt" -- \
      ping_answered orc 192.168.100.2
    for addr in 192.168.100.1 fd00:100::1; do
      if [ "$scope" = none ] || [ "$scope" = in ]; then
        assert_cmd "$scope: tcp/22 to $addr arrives" -- tcp_answered oru "$addr" 22
      elif [ "$scope" = closed ]; then
        assert_fail "default drop: tcp/80 to $addr refused" -- tcp_answered oru "$addr" 80
        assert_cmd "default drop: the answer to $addr arrives" -- tcp_answered orc "${addr%1}2" 80
      elif [ "${scope%-guest}" = listed ]; then
        assert_fail "$scope inner source: refused to $addr" -- tcp_answered oru "$addr" 80
        assert_cmd "$scope inner source: its answer to $addr arrives" -- tcp_answered orc "${addr%1}2" 80
      else
        assert_fail "drop tcp/22, direction $scope: refused to $addr" -- tcp_answered oru "$addr" 22
        assert_cmd "drop tcp/22, direction $scope: tcp/80 to $addr arrives" -- tcp_answered oru "$addr" 80
      fi
    done
    case $scope in
      none | in) assert_frames "$scope: IP behind VLAN tags arrives" arrive "$tagged" ;;
      *)
        assert_frames "$scope: IP behind VLAN tags is refused" refused "$tagged"
        settle
        drops="$(counter "$LAST_LOG" egress_tagged_dropped)"
        if [ "$drops" = 9 ]; then ok "$scope: each is counted"; else bad "$scope: counted $drops of 9"; fi
        ;;
    esac
    assert_frames "$scope: link control behind a VLAN tag arrives" arrive ctag-lldp
    if [ "$scope" = none ]; then
      query block 198.51.100.7 60 >/dev/null
      assert_frames "a block at run time: IP behind VLAN tags is refused" refused "$tagged"
      query unblock 198.51.100.7 >/dev/null
      assert_frames "the block lifted: it arrives again" arrive "$tagged"
    elif [ "$scope" = closed ]; then
      nse orc ip neigh del fd00:100::2 dev tap0c
      assert_cmd "default drop: neighbour discovery works" -- ping_answered orc fd00:100::2
      nse orc ip neigh replace fd00:100::2 lladdr "$peer_mac" dev tap0c
      nse orc python3 -c 'import socket; s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind(("fd00:100::1", 40000)); s.sendto(b"x", ("fd00:100::2", 5000))'
      assert_frames "default drop: packet too big about a connection arrives" arrive too-big
      assert_frames "default drop: about none it is refused" refused too-big-stray
    fi
    agent_stop
  done
}

# A tenant can have the address of another node, or claim it. A frame it sends in a
# tunnel must not get into a segment, whatever its outer addresses say: neither from
# a port on a segment nor from a guest's port without one. A tunnel between guests of
# one segment is ordinary UDP all the same, on the port of the host's own tunnels too.
scenario_overlay_tenant_ingress() {
  local kind
  ns_add tih # host (VTEP)
  ns_add tiv # the tenant VM that must get none of it
  ns_add tiu # the other node
  ns_add tis # another VM on the segment
  ns_add tib # a VM on another one, with the other node's address
  ns_add tip # a guest without a segment
  veth_pair tih tap0 - tiv tap0c 192.168.100.1/24
  veth_pair tih uplink0 10.20.0.1/24 tiu under0 10.20.0.2/24
  veth_pair tih seg0 - tis seg0c 192.168.100.3/24
  veth_pair tih bound0 - tib bound0c 10.20.0.2/24
  veth_pair tih plain0 10.9.0.1/24 tip plain0c 10.9.0.2/24
  add6 tih uplink0 fc00:0:1::1/64
  add6 tiu under0 fc00:0:1::2/64
  nse tiu ip addr add 10.20.0.66/24 dev under0
  # Without these the host itself would drop what must not get through.
  nse tih sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 \
    net.ipv4.conf.plain0.rp_filter=0 net.ipv4.conf.seg0.rp_filter=0
  nse tih ip neigh replace 10.20.0.66 lladdr "$(nse tiu cat /sys/class/net/under0/address)" dev uplink0
  for kind in vxlan geneve srv6; do
    section "Tunnel frames that a tenant sends: $kind"
    tenant_ingress "$kind"
  done
}

# The host routes IPv6 for these ports, and another node trusts its peers.
tenant_srv6_leaves() { # MAC behind tap0
  local vmac=$1 before name hmac kind
  nse tih sysctl -qw net.ipv6.conf.all.forwarding=1
  nse tih ip -6 neigh replace fc00:0:1::66 lladdr "$(nse tiu cat /sys/class/net/under0/address)" dev uplink0
  before="$(snapshot "$LAST_LOG")"
  hear tiu under0
  for name in seg0:tis plain0:tip; do
    hmac="$(nse tih cat "/sys/class/net/${name%:*}/address")"
    nse "${name#*:}" python3 -B tunnel-probe.py wrap srv6 "${name%:*}c" "$hmac" fc00:0:1::2 fc00:0:1::66 0 "$vmac" "${name%:*}"
    # A node on the way may take these headers off. What is no tunnel is routed as ever.
    for kind in srv6-srh srv6-opts srv6-deep plain6 plain6-srh; do
      nse "${name#*:}" python3 -B tunnel-probe.py wrap "$kind" "${name%:*}c" "$hmac" fc00:0:1::2 fc00:0:1::66 0 "$vmac" "$kind-${name%:*}"
    done
  done
  heard
  assert_heard "from a port on a segment none is routed to a SID of another node" no seg0
  assert_heard "from a guest without one neither" no plain0
  for name in seg0 plain0; do
    assert_heard "nor behind a segment routing header, from $name" no "srv6-srh-$name"
    assert_heard "nor behind options" no "srv6-opts-$name"
    assert_heard "nor behind more headers than the agent reads" no "srv6-deep-$name"
    assert_heard "other IPv6 from $name is routed" yes "plain6-$name"
    assert_heard "with a segment routing header as well" yes "plain6-srh-$name"
  done
  settle
  assert_rose "$LAST_LOG" "$before" srv6_drop_untrusted 8 "all of them are counted" exact

  # A tenant can use the MAC address of the host's end, which is learned then.
  hmac="$(nse tih cat /sys/class/net/seg0/address)"
  nse tis ip link set seg0c address "$hmac"
  nse tis ip neigh replace 192.168.100.1 lladdr "$vmac" dev seg0c # only IPv4 is learned
  nse tis ping -c2 -i 0.2 -W1 192.168.100.1 >/dev/null 2>&1
  hear tiu under0
  nse tis python3 -B tunnel-probe.py wrap srv6 seg0c "$hmac" fc00:0:1::2 fc00:0:1::66 0 "$vmac" learned
  heard
  assert_heard "not with an address that it had learned either" no learned

  # The kernel's bridge takes IPv6 from one port of a segment to another.
  nse tih ip link add tibr type bridge
  nse tih ip link set tap0 master tibr
  nse tih ip link set seg0 master tibr
  nse tih ip link set tibr up
  hear tiv tap0c
  nse tis python3 -B tunnel-probe.py wrap srv6 seg0c "$vmac" fd00:100::3 fd00:100::1 0 "$vmac" own-local
  heard
  assert_heard "a tunnel between two guests on this host works" yes own-local
}

tenant_ingress() { # vxlan|geneve|srv6
  local kind=$1 vmac umac hmac peer_mac="02:00:00:00:0b:02" ns dev name before us=10.20.0.1 them=10.20.0.2
  vmac="$(nse tiv cat /sys/class/net/tap0c/address)"
  umac="$(nse tiu cat /sys/class/net/under0/address)"
  if [ "$kind" = srv6 ]; then
    us="fc00:0:2:1388::" them="fc00:0:1::2"
    cat >"$WORKDIR/tenant.toml" <<-EOF
	default_action = "pass"
	[srv6]
	local_src = "fc00:0:1::1"
	underlay_iface = "uplink0"
	peers = ["$them"]
	[[srv6_local_sid]]
	sid = "$us"
	vni = 5000
	behavior = "end.dt2u"
	EOF
  else
    cat >"$WORKDIR/tenant.toml" <<-EOF
	default_action = "pass"
	[overlay]
	local_vtep = "$us"
	underlay_iface = "uplink0"
	encap = "$kind"
	[[mac_route]]
	vni = 5000
	mac = "$peer_mac"
	remote_vtep = "$them"
	via_mac = "$umac"
	out_iface = "uplink0"
	EOF
  fi
  cat >>"$WORKDIR/tenant.toml" <<-EOF
	[[interface]]
	name = "tap0"
	policy = 0
	vni = 5000
	bind_mac = "$vmac"
	[[interface]]
	name = "seg0"
	policy = 0
	vni = 5000
	[[interface]]
	name = "bound0"
	policy = 0
	vni = 6000
	guest = true
	bind_addresses = ["10.20.0.2", "fc00:0:1::2"]
	[[interface]]
	name = "plain0"
	policy = 0
	guest = true
	[[policy]]
	id = 9
	name = "underlay"
	default_action = "pass"
	[[interface]]
	name = "uplink0"
	policy = 9
	EOF
  agent_start tih -- --iface tap0 --iface uplink0 --iface seg0 --iface bound0 --iface plain0 \
    --config "$WORKDIR/tenant.toml" || { bad "agent start"; return; }

  hear tiv tap0c
  while read -r name ns dev hook; do
    hmac="$(nse tih cat "/sys/class/net/$hook/address")"
    nse "$ns" python3 -B tunnel-probe.py wrap "$kind" "$dev" "$hmac" "$them" "$us" 5000 "$vmac" "$name"
  done <<-EOF
	underlay tiu under0 uplink0
	segment tis seg0c seg0
	bound tib bound0c bound0
	plain tip plain0c plain0
	EOF
  heard
  assert_heard "from the other node: it arrives" yes underlay
  assert_heard "from a port on the same segment: it does not" no segment
  assert_heard "from a port that holds a guest to this very address: it does not" no bound
  assert_heard "from a guest without a segment: it does not" no plain
  settle
  if [ "$kind" = srv6 ]; then
    assert_ge "$LAST_LOG" srv6_decap 1 "one was unwrapped"
    tenant_srv6_leaves "$vmac"
    agent_stop
    return
  fi
  assert_ge "$LAST_LOG" overlay_drop_untrusted 3 "the three are counted"

  # VNI 77 is none of the host's, so it cannot unwrap these.
  hear tiv tap0c
  nse tis python3 -B tunnel-probe.py wrap "$kind" seg0c "$vmac" 192.168.100.3 192.168.100.1 77 "$vmac" own-local
  heard
  assert_heard "a tunnel between two guests on this host works" yes own-local
  local far=far0
  nse tiu ip link add "$far" address "$peer_mac" type "$kind" id 5000 remote 10.20.0.1 \
    dstport "$([ "$kind" = vxlan ] && echo 4789 || echo 6081)" $([ "$kind" = vxlan ] && echo dev under0)
  nse tiu ip link set "$far" up
  _no_offload tiu "$far"
  hear tiu "$far"
  nse tis python3 -B tunnel-probe.py wrap "$kind" seg0c "$peer_mac" 192.168.100.3 192.168.100.2 77 "$vmac" own-remote
  heard
  assert_heard "and one to a guest on the other node" yes own-remote
  nse tiu ip link del "$far"

  # The host would route these to a third node, which may trust that address.
  before="$(snapshot "$LAST_LOG")"
  hear tiu under0
  for name in seg0:tis plain0:tip; do
    hmac="$(nse tih cat "/sys/class/net/${name%:*}/address")"
    nse "${name#*:}" python3 -B tunnel-probe.py wrap "$kind" "${name%:*}c" "$hmac" 10.20.0.3 10.20.0.66 77 "$vmac" "${name%:*}"
  done
  heard
  assert_heard "from a port on a segment none is routed to another node" no seg0
  assert_heard "from a guest without one neither" no plain0
  settle
  assert_rose "$LAST_LOG" "$before" overlay_drop_untrusted 2 "both are counted"
  agent_stop

  # An underlay with a guest behind it is a tenant's port as well.
  sed -i 's/^policy = 9$/&\nguest = true/' "$WORKDIR/tenant.toml"
  agent_start tih -- --iface tap0 --iface uplink0 --config "$WORKDIR/tenant.toml" \
    || { bad "agent start"; return; }
  assert_cmd "the log says why nothing is unwrapped on an underlay with a guest" -- \
    grep -q 'arrive on uplink0 are not unwrapped' "$LAST_LOG"
  agent_stop
}

# A host with two uplinks, each with a policy as a firewall's zones have one. The
# tunnels leave by the first, and what comes back may arrive on either.
scenario_overlay_underlays() {
  local kind
  ns_add ulh # host (VTEP)
  ns_add ulv # the VM the tunnels lead to
  ns_add ulu # the other node
  ns_add ulp # a pod whose interface only its name makes a guest's
  veth_pair ulh tap0 - ulv tap0c 192.168.100.1/24
  veth_pair ulh uplink0 10.20.0.1/24 ulu under0 10.20.0.2/24
  veth_pair ulh uplink1 10.21.0.1/24 ulu under1 10.21.0.2/24
  veth_pair ulh pod-a 10.9.0.1/24 ulp pod-ac 10.9.0.2/24
  add6 ulh uplink0 fc00:0:1::1/64
  add6 ulu under0 fc00:0:1::2/64
  for kind in vxlan geneve srv6; do
    section "Tunnels over two uplinks with a policy: $kind"
    underlays "$kind"
  done
}

underlays() { # vxlan|geneve|srv6
  local kind=$1 vmac us=10.20.0.1 them=10.20.0.2 counted=overlay_drop_untrusted before
  vmac="$(nse ulv cat /sys/class/net/tap0c/address)"
  if [ "$kind" = srv6 ]; then
    us="fc00:0:2:1388::" them="fc00:0:1::2" counted=srv6_drop_untrusted
    cat >"$WORKDIR/ends.toml" <<-EOF
	[srv6]
	local_src = "fc00:0:1::1"
	underlay_iface = "uplink0"
	peers = ["$them"]
	[[srv6_local_sid]]
	sid = "$us"
	vni = 5000
	behavior = "end.dt2u"
	EOF
  else
    cat >"$WORKDIR/ends.toml" <<-EOF
	[overlay]
	local_vtep = "$us"
	underlay_iface = "uplink0"
	encap = "$kind"
	[[mac_route]]
	vni = 5000
	mac = "02:00:00:00:0b:02"
	remote_vtep = "$them"
	via_mac = "02:00:00:00:0b:03"
	out_iface = "uplink0"
	EOF
  fi
  cat >>"$WORKDIR/ends.toml" <<-EOF
	[[policy]]
	id = 7
	name = "wan"
	default_action = "pass"
	[[interface]]
	name = "tap0"
	policy = 0
	vni = 5000
	bind_mac = "$vmac"
	[[interface]]
	name = "uplink0"
	policy = 7
	[[interface]]
	name = "uplink1"
	policy = 7
	[[interface]]
	name = "uplink2"
	policy = 7
	EOF

  underlay_list ''
  agent_start ulh -- --iface tap0 --iface uplink0 --iface uplink1 --auto-attach 'pod-*' \
    --config "$WORKDIR/list.toml" --query-socket "$WORKDIR/query.sock" ||
    { bad "agent start"; return; }
  assert_cmd "the port of the pod gets its hook" -- \
    wait_for 10 grep -q 'auto-attached pod-a' "$LAST_LOG"
  before="$(snapshot "$LAST_LOG")"
  arrivals "$kind" "$them" "$us" "$vmac"
  assert_heard "without a list, over the uplink the tunnels leave by" yes uplink0
  assert_heard "not over the other one, which counts as a tenant's" no uplink1
  assert_heard "and not from the pod" no pod-a
  settle
  assert_rose "$LAST_LOG" "$before" "$counted" 2 "both are counted"
  assert_cmd "the log names the uplink and the list" -- \
    wait_for 5 grep -q 'arrive on uplink1 .*underlay_ifaces' "$LAST_LOG"
  assert_fail "and not the pod" -- grep -q 'arrive on pod-a' "$LAST_LOG"

  underlay_list '"uplink0", "uplink1", "uplink2"'
  assert_cmd "a reload takes the list" -- [ "$(query reload)" = ok ]
  arrivals "$kind" "$them" "$us" "$vmac"
  assert_heard "with both on the list, over the first" yes uplink0
  assert_heard "and over the second" yes uplink1
  assert_heard "still not from the pod" no pod-a
  veth_pair ulh uplink2 10.22.0.1/24 ulu under2 10.22.0.2/24
  assert_cmd "one on the list appears later" -- \
    wait_for 10 grep -q 'attached config interface uplink2' "$LAST_LOG"
  hear ulv tap0c
  wrap_on ulu under2 uplink2 "$kind" "$them" "$us" "$vmac"
  heard
  assert_heard "over that one as well" yes uplink2
  nse ulh ip link del uplink2

  underlay_list '"uplink0"'
  assert_cmd "a reload takes the second off" -- [ "$(query reload)" = ok ]
  arrivals "$kind" "$them" "$us" "$vmac"
  assert_heard "over the first as before" yes uplink0
  assert_heard "over the second no more" no uplink1

  sed -i '/^name = "uplink1"$/,/^policy/ s/^policy = 7$/&\nvni = 0/' "$WORKDIR/ends.toml"
  underlay_list '"uplink0"'
  assert_cmd "a reload says that the second is on no segment" -- [ "$(query reload)" = ok ]
  arrivals "$kind" "$them" "$us" "$vmac"
  assert_heard "over the first as before" yes uplink0
  assert_heard "and none over the second, which is not on the list" no uplink1

  underlay_list ''
  sed -i '1i underlay_ifaces = []' "$WORKDIR/list.toml"
  assert_cmd "an empty list is refused" -- \
    sh -c 'case "$1" in *"underlay_ifaces is empty"*) ;; *) echo "$1"; false ;; esac' _ "$(query reload)"
  arrivals "$kind" "$them" "$us" "$vmac"
  assert_heard "and what was in force stays" yes uplink0
  assert_heard "for both" no uplink1
  agent_stop
}

underlay_list() { # the names as in TOML, or nothing for no list
  { [ -z "$1" ] || echo "underlay_ifaces = [$1]"; cat "$WORKDIR/ends.toml"; } >"$WORKDIR/list.toml"
}

arrivals() { # kind src dst inner-dmac
  hear ulv tap0c
  wrap_on ulu under0 uplink0 "$@"
  wrap_on ulu under1 uplink1 "$@"
  wrap_on ulu under0 uplink0 "$@"
  wrap_on ulp pod-ac pod-a "$@"
  heard
}

wrap_on() { # ns dev hook kind src dst inner-dmac
  nse "$1" python3 -B tunnel-probe.py wrap "$4" "$2" "$(nse ulh cat "/sys/class/net/$3/address")" \
    "$5" "$6" 5000 "$7" "$3"
}

# Listen on an interface until `heard`, which leaves the names in SEEN.
hear() { # ns dev
  : >"$WORKDIR/seen.err" # not what the listener before said
  ip netns exec "$1" python3 -B tunnel-probe.py listen "$2" >"$WORKDIR/seen" 2>"$WORKDIR/seen.err" &
  LISTENER=$!
  local _
  for _ in $(seq 400); do grep -q ready "$WORKDIR/seen.err" && return; sleep 0.05; done
  bad "nothing listens on $2 in $1"
}

heard() {
  sleep 1
  kill -TERM "$LISTENER"
  wait "$LISTENER"
  SEEN=" $(cat "$WORKDIR/seen") "
}

assert_heard() { # label yes|no name
  local is=no
  case "$SEEN" in *" $3 "*) is=yes ;; esac
  if [ "$is" = "$2" ]; then ok "$1"; return; fi
  bad "$1 (heard:$SEEN)"
  _dump "$LAST_LOG"
  grep -vE '^[[:space:]]|^(counter|drop rate)' "$LAST_LOG" | tail -12 | sed 's/^/       /' >&2
}

# A VLAN as a tenant's port. Unlike a veth or a card it has no transmit function
# for XDP, so the kernel refuses a redirect to it from a native program.
# Sets up the hosts and tenants, and the configuration vlan.toml.
overlay_vlan_topology() { # veth|bond, what the underlay is
  local ns dev umac csum="" far_mac="02:00:00:00:0b:02"
  # The scenarios with this topology run one after the other.
  for ns in ovh ovv ovl ovu; do ip netns del "$ns" 2>/dev/null || true; done
  ns_add ovh # host (VTEP)
  ns_add ovv # tenant VM behind the VLAN
  ns_add ovl # tenant VM on the same host
  ns_add ovu # remote VTEP, and the tenant VM behind it
  veth_pair ovh trunk0 - ovv eth0 -
  veth_pair ovh tap1 - ovl eth0 192.168.100.3/24
  case "$1" in
    veth) veth_pair ovh uplink0 10.20.0.1/24 ovu under0 10.20.0.2/24 ;;
    bond)
      bond_underlay
      # Over these links nobody completes the checksum of the outer header, and
      # in generic mode the kernel then drops the frame that was in the tunnel.
      csum=noudpcsum
      ;;
  esac
  # The program has to see the tag in the frame, and a native redirect into a
  # veth needs NAPI on its far end.
  for dev in "ovh trunk0" "ovv eth0" "ovl eth0" "ovu under0"; do
    # shellcheck disable=SC2086 # two words
    nse ${dev% *} ethtool -K ${dev#* } rxvlan off txvlan off gro on >/dev/null 2>&1
  done
  nse ovh ip link add link trunk0 name trunk0.20 type vlan id 20
  nse ovv ip link add link eth0 name eth0.20 type vlan id 20
  nse ovh ip link set trunk0.20 up
  nse ovv ip link set eth0.20 up
  nse ovv ip addr add 192.168.100.1/24 dev eth0.20
  umac="$(nse ovu cat /sys/class/net/under0/address)"
  # shellcheck disable=SC2086 # nothing, or one word
  nse ovu ip link add vx0 address "$far_mac" mtu 1400 type vxlan id 5000 \
    local 10.20.0.2 remote 10.20.0.1 dstport 4789 dev under0 $csum
  nse ovu ip addr add 192.168.100.2/24 dev vx0
  nse ovu ip link set vx0 up
  _no_offload ovu vx0
  local -A mac=([ovv]="$(nse ovv cat /sys/class/net/eth0.20/address)"
    [ovl]="$(nse ovl cat /sys/class/net/eth0/address)" [ovu]="$far_mac")
  local -A host=([ovv]=1 [ovu]=2 [ovl]=3) port=([ovv]=eth0.20 [ovl]=eth0 [ovu]=vx0)
  local peer
  for ns in ovv ovl ovu; do
    for peer in ovv ovl ovu; do
      [ "$ns" = "$peer" ] || nse "$ns" ip neigh replace "192.168.100.${host[$peer]}" \
        lladdr "${mac[$peer]}" dev "${port[$ns]}"
    done
  done
  cat >"$WORKDIR/vlan.toml" <<-EOF
	default_action = "pass"
	[overlay]
	local_vtep = "10.20.0.1"
	underlay_iface = "uplink0"
	[[policy]]
	id = 7
	name = "tenant"
	default_action = "pass"
	[[interface]]
	name = "trunk0.20"
	policy = 7
	vni = 5000
	bind_mac = "${mac[ovv]}"
	[[interface]]
	name = "tap1"
	policy = 7
	vni = 5000
	bind_mac = "${mac[ovl]}"
	[[mac_route]]
	vni = 5000
	mac = "$far_mac"
	remote_vtep = "10.20.0.2"
	via_mac = "$umac"
	out_iface = "uplink0"
	EOF
}

# uplink0 is a bond of two links, under0 a bridge that has their other ends.
bond_underlay() {
  local i
  nse ovh ip link add uplink0 type bond mode active-backup miimon 50
  nse ovu ip link add under0 type bridge
  for i in 0 1; do
    veth_pair ovh "um$i" - ovu "us$i" -
    nse ovh ip link set "um$i" down
    nse ovh ip link set "um$i" master uplink0
    nse ovh ip link set "um$i" up
    nse ovu ip link set "us$i" master under0
    # TCP crosses the wire in segments that the kernel has merged.
    nse ovu ethtool -K "us$i" tx on sg on tso on gso on >/dev/null
  done
  nse ovh ip addr add 10.20.0.1/24 dev uplink0
  nse ovu ip addr add 10.20.0.2/24 dev under0
  nse ovh ip link set uplink0 up
  nse ovu ip link set under0 up
  nse ovu ethtool -K under0 tx on sg on tso on gso on >/dev/null 2>&1
  # Strict source validation asks the routing, which answers a router.
  nse ovh sysctl -qw net.ipv4.ip_forward=1
}

scenario_overlay_vlan_port() {
  section "A VLAN as a tenant's port"
  overlay_vlan_topology veth
  # The tunnel arrives on a veth, and a VLAN is none.
  overlay_vlan_agent skb --iface trunk0 --iface trunk0.20 --underlay-checksums finished || return
  # What a tenant sends tells the host which port it is behind.
  nse ovv ping -c1 -W1 192.168.100.2 >/dev/null 2>&1
  nse ovl ping -c1 -W1 192.168.100.2 >/dev/null 2>&1
  assert_cmd "skb: from the tunnel to the VLAN and back" -- ping_answered ovu 192.168.100.1
  assert_cmd "skb: from another port to the VLAN and back" -- ping_answered ovl 192.168.100.1
  assert_cmd "skb: from the tunnel to a port without a VLAN" -- ping_answered ovu 192.168.100.3
  assert_cmd "skb: the agent knows of no frames that get lost" -- undelivered none
  agent_stop
  overlay_vlan_merged

  overlay_vlan_agent auto --iface trunk0 --iface trunk0.20 || return
  assert_cmd "auto: from the tunnel to a port without a VLAN" -- ping_answered ovu 192.168.100.3
  assert_cmd "auto: native hooks do not reach the VLAN" -- not ping_answered ovu 192.168.100.1
  assert_cmd "auto: the agent says whose frames get lost" -- undelivered "trunk0.20 tap1 uplink0"
  assert_cmd "auto: its log says so too" -- \
    within 15 grep "Native XDP on tap1, uplink0 cannot deliver to trunk0.20" "$LAST_LOG"
  agent_stop

  # The VLAN comes while the agent runs.
  nse ovh ip link del trunk0.20
  overlay_vlan_agent auto --iface trunk0 || return
  assert_cmd "nothing gets lost while there is no VLAN" -- undelivered none
  nse ovh ip link add link trunk0 name trunk0.20 type vlan id 20
  nse ovh ip link set trunk0.20 up
  assert_cmd "a running agent notices a new VLAN" -- within 15 undelivered "trunk0.20 tap1 uplink0"
  agent_stop

  # The tunnel over a VLAN: its interface is one that ports have to reach.
  nse ovh ip link del trunk0.20
  nse ovh ip link add link uplink0 name uplink0.10 type vlan id 10
  nse ovh ip link set uplink0.10 up
  sed -i 's/"uplink0"/"uplink0.10"/' "$WORKDIR/vlan.toml"
  overlay_vlan_agent auto || return
  assert_cmd "the agent says that a tunnel over a VLAN gets no frames" -- \
    undelivered "uplink0.10 tap1"
  assert_cmd "its log says so too" -- \
    within 15 grep "Native XDP on tap1 cannot deliver to uplink0.10" "$LAST_LOG"
  agent_stop
}

overlay_vlan_agent() { # mode [argument...]
  local mode=$1
  shift
  VELSTRA_E2E_XDP_MODE=$mode agent_start ovh -- --iface uplink0 --iface tap1 "$@" \
    --config "$WORKDIR/vlan.toml" --query-socket "$WORKDIR/query.sock" ||
    { bad "agent start"; return 1; }
}

# A redirect takes no frame longer than the MTU, and the program on a VLAN sees the
# TCP segments that the kernel has merged on the interface below. That one merges
# nothing while it has a generic hook itself.
overlay_vlan_merged() {
  local snap
  # A veth merges only what its peer sends in single segments.
  nse ovv ethtool -K eth0 tso off gso off >/dev/null
  nse ovh ethtool -K trunk0 gro on >/dev/null
  overlay_vlan_agent skb --iface trunk0 --iface trunk0.20 || return
  nse ovv ping -c1 -W1 192.168.100.3 >/dev/null 2>&1
  snap="$(snapshot "$LAST_LOG")"
  assert_cmd "TCP from the VLAN while trunk0 has a hook too" -- transfer ovv ovl 192.168.100.3
  settle
  assert_rose "$LAST_LOG" "$snap" redirect_too_big 0 "trunk0 merges nothing then" exact
  assert_cmd "the agent warns of no merged segments" -- not merges trunk0.20 trunk0
  agent_stop

  overlay_vlan_agent skb --iface trunk0.20 || return
  nse ovv ping -c1 -W1 192.168.100.3 >/dev/null 2>&1
  assert_cmd "without that hook the agent names trunk0" -- merges trunk0.20 trunk0
  assert_cmd "its log does too" -- within 15 grep \
    "Generic XDP on trunk0.20 cannot send on the TCP segments that the kernel merges on trunk0" \
    "$LAST_LOG"
  snap="$(snapshot "$LAST_LOG")"
  transfer ovv ovl 192.168.100.3
  settle
  assert_rose "$LAST_LOG" "$snap" redirect_too_big 10 "merged segments that got lost are counted"
  nse ovh ethtool -K trunk0 gro off >/dev/null
  assert_cmd "without merging TCP is fast" -- transfer ovv ovl 192.168.100.3
  assert_cmd "the log says that it is over" -- \
    within 15 grep "no device merges TCP segments" "$LAST_LOG"
  agent_stop
}

# The hook of the underlay in generic mode sees merged segments. They must not
# count as forged, or TCP crawls.
scenario_overlay_vlan_bond() {
  local snap bytes packets
  section "A VLAN as a tenant's port, over a bond"
  if ! ip link add velstrabond0 type bond 2>/dev/null; then
    skip "no bonding driver; skipping"
    return
  fi
  ip link del velstrabond0
  overlay_vlan_topology bond
  cat >>"$WORKDIR/vlan.toml" <<-EOF
	[[policy]]
	id = 8
	name = "underlay"
	default_action = "pass"
	source_validation = "strict"
	[[interface]]
	name = "uplink0"
	policy = 8
	EOF
  assert_cmd "the bond carries traffic before the agent starts" -- ping_answered ovu 10.20.0.1
  # The links of this bond are veths.
  overlay_vlan_agent skb --iface trunk0 --iface trunk0.20 --underlay-checksums finished || return
  assert_cmd "the agent knows of no frames that get lost" -- undelivered none
  assert_cmd "from the tunnel to the VLAN and back" -- ping_answered ovu 192.168.100.1
  snap="$(snapshot "$LAST_LOG")"
  assert_cmd "TCP from the tunnel to the VLAN" -- transfer ovu ovv 192.168.100.1
  assert_cmd "TCP from the VLAN into the tunnel" -- transfer ovv ovu 192.168.100.2
  settle
  assert_rose "$LAST_LOG" "$snap" dropped_spoofed 0 "none of it counts as forged" exact
  snap="$(snapshot "$LAST_LOG")"
  assert_cmd "TCP to the host over the bond" -- transfer ovu ovh 10.20.0.1
  settle
  bytes=$(($(counter "$LAST_LOG" rx_bytes) - $(counter "$snap" rx_bytes)))
  packets=$(($(counter "$LAST_LOG" rx_packets) - $(counter "$snap" rx_packets)))
  if [ "$packets" -gt 0 ] && [ $((bytes / packets)) -gt 1600 ]; then
    ok "in merged segments [$((bytes / packets)) bytes on average]"
  else
    bad "in merged segments [$bytes bytes in $packets packets]"
  fi
  assert_rose "$LAST_LOG" "$snap" dropped_spoofed 0 "none of it counts as forged" exact
  # The validation is on: this source belongs to another interface.
  nse ovu ip addr add 10.20.9.9/32 dev under0
  nse ovh ip link add other type dummy
  nse ovh ip link set other up
  nse ovh ip route add 10.20.9.0/24 dev other
  nse ovu ping -c3 -i 0.2 -W1 -I 10.20.9.9 10.20.0.1 >/dev/null 2>&1
  settle
  assert_rose "$LAST_LOG" "$snap" dropped_spoofed 3 "a forged source is refused" exact
  agent_stop
}
undelivered() { [ "$(query undelivered)" = "$1" ]; }
merges() { # interface device
  query hooks | found "\"$1\":{[^}]*\"merges_segments\":\\[\"$2\"\\]"
}
not() { ! "$@"; }

# 8 MB, which take about 0.1 s. Three seconds are far more than that on a busy
# machine, and less than any transfer that waits for lost segments.
transfer() { # from to address
  local server status
  : >"$WORKDIR/transfer" # not what the server before said
  nse "$2" timeout 10 python3 -c '
import socket, sys
with socket.create_server((sys.argv[1], 9100)) as server:
    print("ready", flush=True)
    peer, _ = server.accept()
    left = 8_000_000
    while left > 0 and (data := peer.recv(1 << 16)):
        left -= len(data)
    peer.sendall(b"x")
sys.exit(left > 0)' "$3" >"$WORKDIR/transfer" &
  server=$!
  within 5 grep -q ready "$WORKDIR/transfer"
  nse "$1" timeout 10 python3 -c '
import socket, sys, time
begin = time.monotonic()
with socket.create_connection((sys.argv[1], 9100), 5) as sock:
    sock.sendall(bytes(8_000_000))
    answered = sock.recv(1) == b"x"
took = time.monotonic() - begin
sys.exit(not answered or took > 3)' "$3"
  status=$?
  wait "$server" && return "$status"
}
within() { # seconds command...
  local end=$((SECONDS + $1))
  shift
  until "$@"; do
    [ "$SECONDS" -lt "$end" ] || return 1
    sleep 0.2
  done
}

# A block at run time goes into every policy. If the table has no room for all
# of them it is refused, and then nothing of it may stay behind: nobody would
# lift it. Policy 0 comes first and takes the one free entry.
scenario_block_without_room() {
  section "A run-time block the table has no room for"
  ns_add bfh
  ns_add bfc
  veth_pair bfh tap0 192.168.100.254/24 bfc tap0c 192.168.100.1/24
  {
    echo 'default_action = "pass"'
    echo '[[interface]]'
    echo 'name = "tap0"'
    echo 'policy = 0'
    echo '[[policy]]'
    echo 'id = 5'
    python3 -c 'import ipaddress
print("blocklist = [%s]" % ",".join("\"%s/32\"" % (ipaddress.ip_address("10.0.0.0") + n) for n in range(262143)))'
  } >"$WORKDIR/full.toml"
  agent_start bfh -- --iface tap0 --config "$WORKDIR/full.toml" \
    --query-socket "$WORKDIR/query.sock" || { bad "agent start"; return; }
  assert_cmd "the neighbour is reached" -- ping_answered bfc 192.168.100.254
  case "$(query block 192.168.100.1 600)" in
    *"no space"* | *"No space"* | *error*) ok "the block is refused" ;;
    *) bad "the block is refused" ;;
  esac
  assert_cmd "the neighbour is still reached" -- ping_answered bfc 192.168.100.254
  agent_stop
}

# A link of a zone whose hooks come later than those of another link of it: at the
# agent's start, because the link comes up later, or because a reload puts it
# into the zone. Until then nothing judges what it brings in, and what of that
# leaves through the other link is tracked there, in the same zone. That entry
# must not let the sender in once the link has its hooks.
#
#   hl2 ── wan2 hlr (router, agent) wan1 ── hl1
#
# Flows from hl2 to hl1, over IPv4 and IPv6: to port 5000, which no rule accepts,
# to 5001, which a rule does, and to 5002, started after the hooks.
scenario_late_ingress() {
  if ! have python3; then
    section "A link that gets its hooks late"
    skip "python3 missing; skipping"
    return
  fi
  cat >"$WORKDIR/hl-send.py" <<'PY'
import socket
import sys
import time

port = int(sys.argv[1])
targets = []
for family, address in ((socket.AF_INET, "10.41.0.2"), (socket.AF_INET6, "fd41::2")):
    sock = socket.socket(family, socket.SOCK_DGRAM)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind(("", port + 1000))
    targets.append((sock, (address, port)))
while True:
    for sock, target in targets:
        try:
            sock.sendto(b"x", target)
        except OSError:
            pass
    time.sleep(0.005)
PY
  cat >"$WORKDIR/hl-count.py" <<'PY'
import os
import selectors
import socket
import sys
import time

ready = selectors.DefaultSelector()
seen = {}
for family, name in ((socket.AF_INET, "v4"), (socket.AF_INET6, "v6")):
    for port in (5000, 5001, 5002):
        sock = socket.socket(family, socket.SOCK_DGRAM)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind(("", port))
        ready.register(sock, selectors.EVENT_READ, f"{name}-{port}")
        seen[f"{name}-{port}"] = 0
wrote = 0
while True:
    for key, _ in ready.select(0.05):
        key.fileobj.recv(64)
        seen[key.data] += 1
    if time.monotonic() - wrote > 0.05:
        wrote = time.monotonic()
        with open(sys.argv[1] + ".new", "w") as out:
            out.write("".join(f"{name} {count}\n" for name, count in seen.items()))
        os.replace(sys.argv[1] + ".new", sys.argv[1])
PY
  local when
  for when in start late reload; do late_ingress "$when"; done
}

late_seen() { # flow, e.g. v4-5000
  awk -v flow="$1" '$1 == flow { print $2 }' "$WORKDIR/hl-seen"
}

late_hooked() { # how often the agent must have hooked the link by now
  [ "$(grep -c "attached config interface wan2" "$LAST_LOG")" -ge "$1" ]
}

hooked() { # interface of hlr
  nse hlr ip -d link show dev "$1" | found "prog/xdp"
}

late_link() { # the link to hl2, with everything it needs to carry traffic
  ip link add wan2 netns hlr type veth peer name far2 netns hl2
  nse hl2 ip addr add 10.42.0.2/24 dev far2
  nse hl2 ip -6 addr add fd42::2/64 dev far2 nodad
  nse hlr ip addr add 10.42.0.1/24 dev wan2
  nse hlr ip -6 addr add fd42::1/64 dev wan2 nodad
  _no_offload hlr wan2
  _no_offload hl2 far2
  nse hl2 ip link set far2 up
  nse hlr ip link set wan2 up
  nse hl2 ip route add default via 10.42.0.1
  # When a device comes up, the kernel adds the network of an address that it had
  # before. That fails now and then if it has no per-CPU memory at hand.
  nse hl2 ip -6 route replace fd42::/64 dev far2
  nse hl2 ip -6 route add default via fd42::1
}

# At the start only the order of the hooks is tested: what came in before the
# agent left no state behind. The other two also need the mark that a connection
# was opened by a packet on its way out.
late_ingress() { # start|late|reload
  local when=$1 pids=() family before now i
  case "$when" in
    start) section "A link that gets its hooks late: at the agent's start" ;;
    late) section "A link that gets its hooks late: it comes up after the agent" ;;
    reload) section "A link that gets its hooks late: a reload puts it into the zone" ;;
  esac
  ns_add hlr; ns_add hl1; ns_add hl2
  nse hlr sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  veth_pair hlr wan1 10.41.0.1/24 hl1 far1 10.41.0.2/24
  add6 hlr wan1 fd41::1/64
  add6 hl1 far1 fd41::2/64
  nse hl1 ip route add default via 10.41.0.1
  nse hl1 ip -6 route add default via fd41::1

  cat >"$WORKDIR/hl-one.toml" <<-EOF
	default_action = "pass"
	[[policy]]
	id = 1
	default_action = "drop"
	stateful = true
	[[policy.port_rule]]
	proto = "udp"
	port = 5001
	action = "pass"
	[[interface]]
	name = "wan1"
	policy = 1
	EOF
  { cat "$WORKDIR/hl-one.toml"; printf '[[interface]]\nname = "wan2"\npolicy = 1\n'; } \
    >"$WORKDIR/hl-both.toml"
  cp "$WORKDIR/hl-both.toml" "$WORKDIR/hl.toml"
  [ "$when" = reload ] && cp "$WORKDIR/hl-one.toml" "$WORKDIR/hl.toml"

  rm -f "$WORKDIR/hl-seen"
  ip netns exec hl1 python3 -B "$WORKDIR/hl-count.py" "$WORKDIR/hl-seen" >/dev/null 2>&1 &
  pids+=($!)
  [ "$when" = late ] || late_link
  for i in 5000 5001; do
    ip netns exec hl2 python3 -B "$WORKDIR/hl-send.py" "$i" >/dev/null 2>&1 &
    pids+=($!)
  done
  _AGENTS+=("${pids[@]}")
  # Neighbours are resolved before the agent, so the first packets get through.
  sleep 1
  agent_start hlr -- --iface wan1 --config "$WORKDIR/hl.toml" \
    --query-socket "$WORKDIR/query.sock" || { bad "agent start"; return; }
  case "$when" in
    late) late_link ;;
    reload)
      sleep 1
      # First an update that adds the link and fails half way: more port forwards
      # than the kernel table holds. The link is not hooked before its rules are
      # there, so it stays what it was.
      local reply
      {
        cat "$WORKDIR/hl-both.toml"
        for i in $(seq 1100); do
          printf '[[port_forward]]\npolicy = 1\nproto = "udp"\nport = %d\ndst_ip = "10.41.0.2"\n' $((20000 + i))
        done
      } >"$WORKDIR/hl.toml"
      reply="$(query reload)"
      if [ "$reply" != ok ]; then ok "an update that does not fit is refused [$reply]"; else
        bad "an update that does not fit is refused [reply: $reply]"
      fi
      assert_fail "it has never hooked the link" -- late_hooked 1
      assert_fail "the link has no hook after it" -- hooked wan2
      assert_cmd "the other link still has its hook" -- hooked wan1
      sleep 3 # the gate opens again with the next look at the host's interfaces
      before="$(late_seen v4-5000)"
      sleep 1
      assert_grew "the link carries traffic as before" "$(late_seen v4-5000)" "${before:-0}" 50
      cp "$WORKDIR/hl-both.toml" "$WORKDIR/hl.toml"
      reply="$(query reload)"
      if [ "$reply" = ok ]; then ok "reload applied"; else bad "reload [reply: $reply]"; fi
      # The agent writes its log a moment later, so this asks the kernel.
      if nse hlr ip -details link show dev wan2 | found 'name velstra '; then
        ok "the reload does not return before the link has its hooks"
      else
        bad "the reload does not return before the link has its hooks"
      fi
      ;;
  esac
  for i in $(seq 50); do
    late_hooked 1 && break
    sleep 0.1
  done
  assert_cmd "the link has its hooks" -- late_hooked 1
  ip netns exec hl2 python3 -B "$WORKDIR/hl-send.py" 5002 >/dev/null 2>&1 &
  pids+=($!)
  _AGENTS+=($!)
  sleep 1
  cp "$WORKDIR/hl-seen" "$WORKDIR/hl-before"
  sleep 2
  for family in v4 v6; do
    before="$(awk -v flow="$family-5000" '$1 == flow { print $2 }' "$WORKDIR/hl-before")"
    now="$(late_seen "$family-5000")"
    # Without this the next check would pass for the wrong reason.
    i="before the hooks"
    [ "$when" != start ] || i="before the agent"
    if [ "${before:-0}" -gt 0 ]; then ok "$family: packets came in $i [$before]"
    # A link that appears is closed at once, sometimes before its first packet.
    elif [ "$when" = late ]; then ok "$family: the link was closed before a packet came in"
    else bad "$family: packets came in $i [none, the check says nothing]"
    fi
    if [ "$now" -eq "$before" ]; then ok "$family: that flow is not let in any more"; else
      bad "$family: that flow is not let in any more [+$((now - before)) in 2 s]"
    fi
    before="$(awk -v flow="$family-5001" '$1 == flow { print $2 }' "$WORKDIR/hl-before")"
    assert_grew "$family: a flow a rule accepts goes on" "$(late_seen "$family-5001")" "$before" 50
  done
  assert_zero_flow v4-5002
  assert_zero_flow v6-5002
  assert_cmd "the router's own connection through the link is answered" \
    -- nse hlr ping -c1 -W2 10.42.0.2
  agent_stop
  for i in "${pids[@]}"; do kill -TERM "$i" 2>/dev/null || true; done
  wait "${pids[@]}" 2>/dev/null || true
  for i in hlr hl1 hl2; do ip netns del "$i"; done
}

assert_zero_flow() { # flow that started after the hooks
  local count
  count="$(late_seen "$1")"
  if [ "${count:-1}" -eq 0 ]; then ok "${1%-*}: a new flow is not let in"; else
    bad "${1%-*}: a new flow is not let in [$count packets]"
  fi
}

# Connections that are open while the agent restarts with pinned hooks and while a
# reload puts a link into the zone: nothing that is allowed may break. TCP here is
# in the middle of a connection; there is no SYN to come.
#
# The topology is that of `late_ingress`. `rule` and `bulk` come from hl2 and a rule
# accepts them; `none` comes from there too, and no rule does. `back` goes the other
# way, and the rule is for that direction only; with NAT it is a port forward, whose
# answers need a hook on the second link. `own` and `far` are the router's own, on
# either link, and no rule names them. The TCP one on the second link ends when that
# gets its zone: nothing has tracked it, and its answers are no beginning.
#
# With OLD_BIN, the agent is also replaced by that older one and back.
scenario_running_connections() {
  if ! have python3 || ! have bpftool; then
    section "Connections that are open while the hooks change"
    skip "python3 or bpftool missing; skipping"
    return
  fi
  local plain=$BIN case
  RUNNING_NEW=$BIN
  mkdir -p "$WORKDIR/bpf"
  running_binary "$plain"
  BIN="$WORKDIR/pinning"
  for case in routed nat; do
    # One each: a namespace that is being deleted keeps its links for a while.
    mount -t bpf bpf "$WORKDIR/bpf" || { bad "a bpffs to pin state in"; break; }
    running_connections "$case"
    umount "$WORKDIR/bpf"
  done
  BIN=$plain
}

running_binary() { # the agent to start from now on, with pins of its own
  cat >"$WORKDIR/pinning" <<-T
	#!/bin/sh
	mount --bind "$WORKDIR/bpf" /sys/fs/bpf && exec "$1" "\$@"
	T
  chmod +x "$WORKDIR/pinning"
}

# How many entries of the zone for a TCP server port say that the connection was
# opened on its way out, and how many there are: "marked/all". An entry that lost
# its phase or what both sides acknowledged is reported as "broken".
running_marks() { # server port
  bpftool map dump pinned "$(echo "$WORKDIR"/bpf/velstra/state-*/FW_FLOWS)" -j | python3 -c '
import json, struct, sys
marked = found = 0
for entry in json.load(sys.stdin):
    key = bytes(int(x, 16) for x in entry["key"])
    value = bytes(int(x, 16) for x in entry["value"])
    policy, = struct.unpack_from("<I", key)
    if policy != 1 or key[40] != 6 or int(sys.argv[1]) not in struct.unpack_from("<HH", key, 36):
        continue
    track, = struct.unpack_from("<I", value, 36)
    if struct.unpack_from("<I", value, 16)[0] != 3 or track & 3 != 3:
        sys.exit(print("broken", entry) or 0)
    found += 1
    marked += track >> 31
print(f"{marked}/{found}")' "$1"
}

running_config() { # routed|nat one|both
  cat <<-EOF
	default_action = "pass"
	[state]
	persist = true
	[[policy]]
	id = 1
	default_action = "drop"
	stateful = true
	[[policy.port_rule]]
	proto = "tcp"
	port = 7001
	action = "pass"
	[[policy.port_rule]]
	proto = "udp"
	port = 7001
	action = "pass"
	[[policy.port_rule]]
	proto = "tcp"
	port = 7003
	action = "pass"
	[[policy.port_rule]]
	proto = "tcp"
	port = 7004
	action = "pass"
	[[interface]]
	name = "wan1"
	policy = 1
	EOF
  [ "$1" = nat ] && echo 'masquerade = true'
  [ "$2" = both ] && printf '[[interface]]\nname = "wan2"\npolicy = 1\n'
  [ "$1" = nat ] && printf '[[port_forward]]\npolicy = 1\nproto = "tcp"\nport = 7003\ndst_ip = "10.42.0.2"\n'
  return 0
}

running_agent() {
  agent_start hlr -- --iface wan1 --config "$WORKDIR/rc.toml" --query-socket "$WORKDIR/query.sock"
}

still_open() { # label name...
  local label=$1 open
  shift
  echo check >&"${RC[1]}"
  read -r -t 30 open <&"${RC[0]}"
  if [ "$open" = "$*" ]; then ok "$label: open are $open"; else
    bad "$label: open are ${open:-none}, expected $*"
  fi
}

running_connections() { # routed|nat
  local nat=$1 flows=() all rest pid i version old got crowd a1=10.41.0.2 a2=10.42.0.2 back=10.42.0.2
  section "Connections that are open while the hooks change: $nat"
  ns_add hlr; ns_add hl1; ns_add hl2
  nse hlr sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  veth_pair hlr wan1 10.41.0.1/24 hl1 far1 10.41.0.2/24
  add6 hlr wan1 fd41::1/64
  add6 hl1 far1 fd41::2/64
  nse hl1 ip route add default via 10.41.0.1
  nse hl1 ip -6 route add default via fd41::1
  late_link
  [ "$nat" = nat ] && back=10.41.0.1
  flows=(rule4,tcp,hl2,hl1,$a1,7001 rule4u,udp,hl2,hl1,$a1,7001 none4,tcp,hl2,hl1,$a1,7002
    back4,tcp,hl1,hl2,$back,7003 bulk4,bulk,hl2,hl1,$a1,7004
    own4,tcp,hlr,hl1,$a1,7005 own4u,udp,hlr,hl1,$a1,7005 far4,tcp,hlr,hl2,$a2,7006 far4u,udp,hlr,hl2,$a2,7006)
  all="rule4 rule4u none4 back4 bulk4 own4 own4u far4 far4u"
  if [ "$nat" = routed ]; then
    flows+=(rule6,tcp,hl2,hl1,fd41::2,7001 none6,tcp,hl2,hl1,fd41::2,7002 back6,tcp,hl1,hl2,fd42::2,7003
      own6,tcp,hlr,hl1,fd41::2,7005 far6u,udp,hlr,hl2,fd42::2,7006)
    all+=" rule6 none6 back6 own6 far6u"
  fi
  rest="$(tr ' ' '\n' <<<"$all" | grep -v '^none' | tr '\n' ' ')"
  [ "$nat" = nat ] && all="${all/ back4/}"

  running_config "$nat" one >"$WORKDIR/rc.toml"
  running_agent || { bad "agent start"; return; }
  coproc RC { exec python3 -B running-connections.py "${flows[@]}" 2>"$WORKDIR/rc-errors"; }
  pid=$RC_PID
  _AGENTS+=("$pid")
  # shellcheck disable=SC2086
  still_open "one link without a zone" $all
  if [ "$nat" = nat ]; then
    settle 2
    assert_ge "$LAST_LOG" egress_masqueraded 1 "what leaves is masqueraded"
  fi
  agent_stop
  running_agent || { bad "agent start"; return; }
  # shellcheck disable=SC2086
  still_open "after a restart" $all

  # The new link has no place left for an egress hook, so the update fails before
  # any rule is written, and nothing gets a hook.
  nse hlr tc qdisc add dev wan2 clsact
  nse hlr tc filter add dev wan2 egress prio 1 protocol ip matchall action pass
  ip netns exec hlr python3 -B probe.py crowd wan2 >"$WORKDIR/crowd" &
  crowd=$!
  _AGENTS+=("$crowd")
  for i in $(seq 50); do [ -s "$WORKDIR/crowd" ] && break; sleep 0.1; done
  running_config "$nat" both >"$WORKDIR/rc.toml"
  i="$(query reload)"
  if [ "$i" != ok ]; then ok "an update that cannot hook the egress side is refused"; else
    bad "an update that cannot hook the egress side is refused [reply: $i]"
  fi
  assert_fail "it has never hooked the ingress side" -- grep -q "attached config interface wan2" "$LAST_LOG"
  assert_fail "the link has no hook after it" -- hooked wan2
  assert_cmd "the other link still has its hook" -- hooked wan1
  # shellcheck disable=SC2086
  still_open "after the refused update" $all
  kill "$crowd"
  wait "$crowd" 2>/dev/null
  nse hlr tc filter del dev wan2 egress prio 1
  if [ "$nat" = routed ]; then
    got="$(running_marks 7001)"
    if [[ "$got" == [1-9]*/* ]]; then ok "no rule has judged the connections to 7001 yet"; else
      bad "no rule has judged the connections to 7001 yet [marked: $got]"
    fi
  fi

  i="$(query reload)"
  if [ "$i" = ok ]; then ok "reload applied"; else bad "reload [reply: $i]"; fi
  sleep 3 # An agent that hooks the link at its next poll has done so by then.
  # shellcheck disable=SC2086
  still_open "both links in the zone" $(tr ' ' '\n' <<<"${all/ far4 / }" | grep -v '^none')
  if [ "$nat" = routed ]; then
    for i in 7001 7004; do
      got="$(running_marks "$i")"
      if [[ "$got" == 0/[1-9]* ]]; then ok "the rules have judged the connection to $i"; else
        bad "the rules have judged the connection to $i [marked: $got]"
      fi
    done
  fi
  agent_stop

  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  # A start with both links in the zone, with new connections, and a restart.
  running_agent || { bad "agent start"; return; }
  coproc RC { exec python3 -B running-connections.py "${flows[@]}" 2>"$WORKDIR/rc-errors"; }
  pid=$RC_PID
  _AGENTS+=("$pid")
  # shellcheck disable=SC2086
  still_open "opened with both links in the zone" $rest
  agent_stop
  running_agent || { bad "agent start"; return; }
  # shellcheck disable=SC2086
  still_open "after a restart" $rest
  agent_stop
  if [ -n "${OLD_BIN:-}" ]; then
    for version in "$OLD_BIN" "$RUNNING_NEW"; do
      running_binary "$version"
      old=
      [ "$version" = "$RUNNING_NEW" ] || old=1
      OLD=$old running_agent || { bad "agent start"; return; }
      assert_cmd "its connection state is taken over" -- \
        grep -q "adopting the connection state" "$LAST_LOG"
      # shellcheck disable=SC2086
      still_open "with $(basename "$version")" $rest
      agent_stop
    done
  fi
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  for i in hlr hl1 hl2; do ip netns del "$i"; done
}

# Interface numbers only grow until the next boot. A port and an underlay with a
# large one work like any other, whether the agent finds them at its start or
# later.
scenario_large_index() {
  section "Interfaces with a large index"
  ns_add lih  # host (VTEP)
  ns_add lic  # tenant VM
  ns_add liu  # remote VTEP
  ip link add up0 netns lih index 70000 type veth peer name under0 netns liu
  nse lih ip addr add 10.20.0.1/24 dev up0
  nse liu ip addr add 10.20.0.2/24 dev under0
  nse lih ip link set up0 up
  nse liu ip link set under0 up
  _no_offload lih up0
  _no_offload liu under0
  # A native XDP redirect into a veth needs NAPI on its far end.
  have ethtool && nse liu ethtool -K under0 gro on >/dev/null 2>&1
  nse liu ip link add vx0 address 02:00:00:00:0b:02 mtu 1400 type vxlan id 5000 \
    local 10.20.0.2 remote 10.20.0.1 dstport 4789 dev under0
  nse liu ip addr add 192.168.100.2/24 dev vx0
  nse liu ip link set vx0 up
  _no_offload liu vx0
  large_index_port 300 01
  cat >"$WORKDIR/index.toml" <<-EOF
	default_action = "pass"
	[overlay]
	local_vtep = "10.20.0.1"
	underlay_iface = "up0"
	[[policy]]
	id = 7
	name = "tenant"
	default_action = "pass"
	stateful = true
	[[policy.port_rule]]
	proto = "tcp"
	port = 22
	action = "drop"
	[[interface]]
	name = "tap0"
	policy = 7
	vni = 5000
	[[mac_route]]
	vni = 5000
	mac = "02:00:00:00:0b:02"
	remote_vtep = "10.20.0.2"
	via_mac = "$(nse liu cat /sys/class/net/under0/address)"
	out_iface = "up0"
	EOF
  agent_start lih -- --iface tap0 --iface up0 --config "$WORKDIR/index.toml" \
    || { bad "the agent starts with interfaces 300 and 70000"; return; }
  large_index_works 300
  nse lih ip link del tap0
  # Another tenant: the host has learnt the first one's MAC on the port that is gone.
  large_index_port 301 03
  large_index_works 301
  agent_stop
}

large_index_port() { # index mac-suffix
  ip link add tap0 netns lih index "$1" type veth peer name tap0c netns lic
  nse lic ip link set tap0c address "02:00:00:00:0b:$2"
  nse lic ip addr add 192.168.100.1/24 dev tap0c
  nse lih ip link set tap0 up
  nse lic ip link set tap0c up
  _no_offload lih tap0
  _no_offload lic tap0c
  have ethtool && nse lic ethtool -K tap0c gro on >/dev/null 2>&1
  nse lic ip neigh replace 192.168.100.2 lladdr 02:00:00:00:0b:02 dev tap0c
  nse liu ip neigh replace 192.168.100.1 lladdr "02:00:00:00:0b:$2" dev vx0
}

large_index_works() { # index
  assert_cmd "index $1: the tenant reaches the far end" -- ping_answered lic 192.168.100.2
  assert_cmd "index $1: tcp/80 to the tenant arrives" -- tcp_answered liu 192.168.100.1 80
  assert_fail "index $1: tcp/22 to the tenant is refused" -- tcp_answered liu 192.168.100.1 22
}

# B9 — SRv6 per-MAC End.DT2U encap. The SRv6 analogue of `overlay_mac_fdb`:
# programs an `[srv6]` endpoint + a `[[srv6_route]]` (and NO `[overlay]`), so the
# ONLY way a tenant frame leaves is by matching its inner destination MAC in
# SRV6_FDB and being wrapped in outer Ethernet+IPv6 (reduced encap, a single
# End.DT2U service SID). The `srv6_encap` counter firing proves the L2-over-SRv6
# headend path resolves and redirects; the exact outer-header bytes are covered
# by the `build_srv6_encap` unit test in velstra-common.
scenario_srv6_encap() {
  section "B9 — SRv6 per-MAC End.DT2U encap"
  ns_add s6h  # host (SRv6 source)
  ns_add s6c  # tenant VM
  ns_add s6u  # remote underlay peer
  veth_pair s6h tap0 - s6c tap0c 192.168.100.1/24
  veth_pair s6h uplink0 fc00:0:1::1/64 s6u under0 fc00:0:1::2/64
  local umac
  umac="$(nse s6u cat /sys/class/net/under0/address)"
  # The tenant peer's MAC — the frame's inner dst MAC, and the SRV6_FDB key.
  local peer_mac="02:00:00:00:0b:02"
  cat >"$WORKDIR/srv6.toml" <<-EOF
	default_action = "pass"
	[srv6]
	local_src = "fc00:0:1::1"
	underlay_iface = "uplink0"
	underlay_mtu = 1500
	[[interface]]
	name = "tap0"
	policy = 0
	vni = 10000
	[[srv6_route]]
	vni = 10000
	mac = "$peer_mac"
	remote_sid = "fc00:0:2:2710::"
	via_mac = "$umac"
	out_iface = "uplink0"
	EOF
  agent_start s6h -- --iface tap0 --iface uplink0 --config "$WORKDIR/srv6.toml" \
    || { bad "agent start"; return; }
  # Pre-seed the VM's neighbour so it emits an IP frame addressed to peer_mac at
  # L2 (no ARP). There is NO tunnel/overlay for 192.168.100.2, so only SRV6_FDB
  # can resolve it — the srv6_encap counter firing proves the SRv6 path standalone.
  nse s6c ip neigh replace 192.168.100.2 lladdr "$peer_mac" dev tap0c
  nse s6c ping -c2 -W1 192.168.100.2 >/dev/null 2>&1 || true
  settle
  assert_ge "$LAST_LOG" srv6_encap 1 "tenant frame encapsulated via SRv6 End.DT2U (SRV6_FDB)"
  agent_stop
}

# B9 — SRv6 End.DT2U encap↔decap round-trip across TWO agents. Host A encaps a
# tenant frame toward host B's service SID; host B, whose SID this is, decaps it.
# Asserts both halves: A's `srv6_encap` and B's `srv6_decap` counters. This is the
# true L2-over-SRv6 datapath, end to end, with no packet crafting — just the two
# real agents and a ping from the tenant.
scenario_srv6_roundtrip() {
  section "B9 — SRv6 End.DT2U encap↔decap round-trip"
  ns_add s6a   # host A: SRv6 source (encap)
  ns_add s6ac  # tenant VM behind A
  ns_add s6b   # host B: SRv6 endpoint (decap)
  veth_pair s6a tap0 - s6ac tap0c 192.168.100.1/24
  veth_pair s6a uplink0 fc00:0:1::1/64 s6b under0 fc00:0:1::2/64
  local bmac sid peer_mac
  bmac="$(nse s6b cat /sys/class/net/under0/address)"
  sid="fc00:0:2:2710::"
  peer_mac="02:00:00:00:0b:02"
  # Host A: encap tenant (vni 10000) frames whose inner dst MAC = peer_mac toward
  # host B's service SID.
  cat >"$WORKDIR/srv6-a.toml" <<-EOF
	default_action = "pass"
	[srv6]
	local_src = "fc00:0:1::1"
	underlay_iface = "uplink0"
	[[interface]]
	name = "tap0"
	policy = 0
	vni = 10000
	[[srv6_route]]
	vni = 10000
	mac = "$peer_mac"
	remote_sid = "$sid"
	via_mac = "$bmac"
	out_iface = "uplink0"
	EOF
  # Host B: instantiate that SID and decapsulate End.DT2U into vni 10000. B
  # decapsulates only from trusted peers (`[srv6] peers`, fail-closed when
  # empty), so it must list host A's outer source, A's `local_src`.
  cat >"$WORKDIR/srv6-b.toml" <<-EOF
	default_action = "pass"
	[srv6]
	local_src = "fc00:0:2::1"
	underlay_iface = "under0"
	peers = ["fc00:0:1::1"]
	[[srv6_local_sid]]
	sid = "$sid"
	vni = 10000
	behavior = "end.dt2u"
	EOF
  # Without the option, B does not unwrap for its own stack what comes over a veth.
  agent_start s6b -- --iface under0 --config "$WORKDIR/srv6-b.toml" || { bad "agent B start"; return; }
  local logb="$LAST_LOG" pidb="$LAST_PID"
  agent_start s6a -- --iface tap0 --iface uplink0 --config "$WORKDIR/srv6-a.toml" \
    || { bad "agent A start"; kill -TERM "$pidb" 2>/dev/null; return; }
  nse s6ac ip neigh replace 192.168.100.2 lladdr "$peer_mac" dev tap0c
  nse s6ac ping -c3 -W1 192.168.100.2 >/dev/null 2>&1 || true
  settle
  assert_ge "$logb" overlay_drop_checksum 1 "a checksum that may be open: host B drops the frame"
  assert_zero "$logb" srv6_decap "and does not unwrap it"
  agent_stop
  LAST_PID="$pidb"
  agent_stop

  # Host B hands the frame to its own stack, over a veth.
  agent_start s6b -- --iface under0 --underlay-checksums finished --config "$WORKDIR/srv6-b.toml" \
    || { bad "agent B start"; return; }
  logb="$LAST_LOG" pidb="$LAST_PID"
  agent_start s6a -- --iface tap0 --iface uplink0 --config "$WORKDIR/srv6-a.toml" \
    || { bad "agent A start"; kill -TERM "$pidb" 2>/dev/null; return; }
  local loga="$LAST_LOG"
  # Tenant emits an IP frame addressed to peer_mac at L2 (no ARP), which A encaps
  # toward the SID and B (owning the SID) decaps.
  nse s6ac ping -c3 -W1 192.168.100.2 >/dev/null 2>&1 || true
  settle
  assert_ge "$loga" srv6_encap 1 "host A encapsulated the tenant frame (End.DT2U)"
  assert_ge "$logb" srv6_decap 1 "host B decapsulated it into the tenant (End.DT2U)"
  agent_stop                              # stops A (LAST_PID)
  kill -TERM "$pidb" 2>/dev/null || true  # stop B (the EXIT trap also reaps it)
}

# B9 — SRv6 BUM head-end replication (End.DT2M). The SRv6 analogue of the VXLAN
# flood path, and the half that was missing for long enough to matter: without
# it a tenant on an SRv6 segment can never ARP, never get a DHCP lease, and never
# reach anything it has not already learned — a segment that looks configured and
# cannot resolve.
#
# The frame has to be genuinely BUM to reach the replicator: XDP's `try_srv6_encap`
# consumes any KNOWN unicast (an SRV6_FDB hit) before TC ever sees it, so this
# programs NO srv6_route and sends to a broadcast destination. `srv6_bum_replicated`
# firing proves the TC clone path built the outer stack and redirected a copy.
scenario_srv6_flood() {
  section "B9 — SRv6 BUM head-end replication (End.DT2M)"
  ns_add s6f   # host (SRv6 source)
  ns_add s6fc  # tenant VM
  ns_add s6fu  # remote underlay peer
  veth_pair s6f tap0 - s6fc tap0c 192.168.100.1/24
  veth_pair s6f uplink0 fc00:0:1::1/64 s6fu under0 fc00:0:1::2/64
  local umac
  umac="$(nse s6fu cat /sys/class/net/under0/address)"
  # The peer's End.DT2M SID — discriminator 1, distinct from the End.DT2U SID a
  # unicast route would name. Sending a flood copy to a unicast SID would have it
  # bridged to one MAC on arrival instead of flooded, which is why they differ.
  cat >"$WORKDIR/srv6-flood.toml" <<-EOF
	default_action = "pass"
	[srv6]
	local_src = "fc00:0:1::1"
	underlay_iface = "uplink0"
	underlay_mtu = 1500
	[[interface]]
	name = "tap0"
	policy = 0
	vni = 10000
	[[srv6_flood]]
	vni = 10000
	remote_sid = "fc00:0:2:1:2710::"
	via_mac = "$umac"
	out_iface = "uplink0"
	EOF
  agent_start s6f -- --iface tap0 --iface uplink0 --config "$WORKDIR/srv6-flood.toml" \
    || { bad "agent start"; return; }
  # A broadcast frame: an ARP request for an address nothing answers. There is no
  # SRV6_FDB entry at all here, so XDP falls through and TC is the only thing that
  # can act on it.
  nse s6fc arping -c3 -w2 -I tap0c 192.168.100.2 >/dev/null 2>&1 \
    || nse s6fc ping -c2 -W1 192.168.100.2 >/dev/null 2>&1 || true
  settle
  assert_ge "$LAST_LOG" srv6_bum_replicated 1 \
    "broadcast frame head-end replicated toward the End.DT2M SID"
  agent_stop
}

# B9 — SRv6 symmetric IRB. A tenant frame addressed at L2 to its anycast gateway
# and at L3 to a REMOTE subnet is routed, not bridged: the inner Ethernet header
# is rewritten toward the egress router's MAC, the TTL comes down by one, and the
# frame is encapsulated toward the peer's End.DT2U SID for the tenant's *L3* VNI.
#
# Two counters, and both matter. `irb_routed` alone would fire on the VXLAN path
# too; `srv6_encap` alone would fire on a bridged frame. Together they say this
# frame was routed AND left over SRv6, which is the thing being tested.
#
# The gateway-MAC gate is asserted by the second half: an identical frame sent to
# some other MAC must NOT be routed, because bridged traffic that merely matches a
# remote prefix would otherwise arrive with the wrong MACs.
scenario_srv6_irb() {
  section "B9 — SRv6 symmetric IRB (routed, not bridged)"
  ns_add s6i   # host (SRv6 source)
  ns_add s6ic  # tenant VM
  ns_add s6iu  # remote underlay peer
  veth_pair s6i tap0 - s6ic tap0c 192.168.100.1/24
  veth_pair s6i uplink0 fc00:0:1::1/64 s6iu under0 fc00:0:1::2/64
  local umac gw_mac router_mac
  umac="$(nse s6iu cat /sys/class/net/under0/address)"
  gw_mac="02:00:5e:00:00:01"      # the tenant's anycast gateway
  router_mac="02:00:5e:00:00:bb"  # the egress router (inner dst after the rewrite)
  cat >"$WORKDIR/srv6-irb.toml" <<-EOF
	default_action = "pass"
	[srv6]
	local_src = "fc00:0:1::1"
	underlay_iface = "uplink0"
	underlay_mtu = 1500
	[[interface]]
	name = "tap0"
	policy = 0
	vni = 10000
	[[srv6_irb_route]]
	vni = 10000
	inner_dst = "10.20.0.0/24"
	l3_vni = 50100
	remote_sid = "fc00:0:2:0:c3b4::"
	via_mac = "$umac"
	out_iface = "uplink0"
	router_mac = "$router_mac"
	gateway_mac = "$gw_mac"
	EOF
  agent_start s6i -- --iface tap0 --iface uplink0 --config "$WORKDIR/srv6-irb.toml" \
    || { bad "agent start"; return; }
  # Route 10.20.0.0/24 via the gateway MAC, so the VM emits a frame addressed to
  # the gateway at L2 and to the remote subnet at L3 — which is exactly what
  # inter-subnet traffic looks like to the datapath.
  nse s6ic ip route replace 10.20.0.0/24 via 192.168.100.254 dev tap0c
  nse s6ic ip neigh replace 192.168.100.254 lladdr "$gw_mac" dev tap0c
  nse s6ic ping -c3 -W1 10.20.0.5 >/dev/null 2>&1 || true
  settle
  assert_ge "$LAST_LOG" irb_routed 1 "inter-subnet frame was routed by the SRv6 IRB entry"
  assert_ge "$LAST_LOG" srv6_encap 1 "...and left over SRv6, toward the L3 VNI's SID"

  # The gate: the same destination subnet, but addressed at L2 to somebody other
  # than the gateway. That is bridged traffic and must stay bridged — routing it
  # would deliver it with a rewritten source MAC nobody expects.
  local before
  before="$(counter "$LAST_LOG" irb_routed)"
  nse s6ic ip neigh replace 192.168.100.254 lladdr 02:00:00:00:0b:99 dev tap0c
  nse s6ic ping -c2 -W1 10.20.0.5 >/dev/null 2>&1 || true
  settle
  assert_unchanged "$LAST_LOG" irb_routed "$before" \
    "a frame not addressed to the gateway MAC was left bridged"
  agent_stop
}

# B4b — local MAC learning. A tenant frame ingressing a tenant port (`vni != 0`)
# is learned into the `LOCAL_MACS` map on the firewall-allowed path, so the agent
# can advertise it to a co-located Wren daemon (EVPN type-2). This asserts the
# datapath half — the map gets populated — which happens regardless of
# `--wren-socket`; the advertise half needs a running Wren and is covered by unit
# tests. BPF maps are not netns-scoped, so `bpftool` in the root netns can dump
# the agent's map; the scenario skips cleanly when bpftool is unavailable.
scenario_local_mac_learn() {
  section "B4b — local MAC learning into LOCAL_MACS"
  if ! command -v bpftool >/dev/null 2>&1; then
    skip "local MAC learning (bpftool not available to dump LOCAL_MACS)"
    return
  fi
  ns_add lmh  # host (VTEP)
  ns_add lmc  # tenant VM
  veth_pair lmh tap0 192.168.100.1/24 lmc tap0c 192.168.100.2/24
  cat >"$WORKDIR/learn.toml" <<-EOF
	default_action = "pass"
	[[interface]]
	name = "tap0"
	policy = 0
	vni = 6000
	EOF
  agent_start lmh -- --iface tap0 --config "$WORKDIR/learn.toml" \
    || { bad "agent start"; return; }
  # Pre-seed the host neighbour so the tenant emits an IP frame (no ARP) straight
  # into tap0, where the XDP program learns its source MAC/IP.
  local hmac
  hmac="$(nse lmh cat /sys/class/net/tap0/address)"
  nse lmc ip neigh replace 192.168.100.1 lladdr "$hmac" dev tap0c
  nse lmc ping -c2 -W1 192.168.100.1 >/dev/null 2>&1 || true
  settle
  # A populated LOCAL_MACS (≥1 key) proves the tenant's src MAC/IP was learned.
  local keys
  keys="$(bpftool map dump id "$(agent_map LOCAL_MACS)" 2>/dev/null | grep -c 'key')"
  if [ "${keys:-0}" -ge 1 ] 2>/dev/null; then
    ok "tenant src MAC/IP learned into LOCAL_MACS [keys=$keys ≥ 1]"
  else
    bad "LOCAL_MACS empty after tenant frame [keys=$keys, expected ≥ 1]"
  fi
  agent_stop
}

scenario_routing() {
  section "Phase 2 — routing redirect"
  ns_add rtc; ns_add rtr; ns_add rtb
  veth_pair rtc vc 10.20.0.1/24 rtr vrc 10.20.0.254/24    # client ── router
  veth_pair rtr vrb 10.30.0.254/24 rtb vb 10.30.0.2/24    # router ── backend
  nse rtc ip route add 10.30.0.0/24 via 10.20.0.254       # client → backend via router
  local bmac
  bmac="$(nse rtb cat /sys/class/net/vb/address)"
  cat >"$WORKDIR/route.toml" <<-EOF
	default_action = "pass"
	[[route]]
	dest = "10.30.0.0/24"
	out_iface = "vrb"
	via_mac = "$bmac"
	mode = "switch"
	EOF
  # Attach on the router; the packet ingresses vrc and is redirected out vrb.
  agent_start rtr -- --iface vrc --iface vrb --config "$WORKDIR/route.toml" \
    || { bad "agent start"; return; }
  nse rtc ping -c2 -W1 10.30.0.2 >/dev/null 2>&1 || true
  settle
  # `forwarded` is bumped when a route matches and the packet is redirected
  # (asserting the counter, not a full round-trip, which needs reverse routing).
  assert_ge "$LAST_LOG" forwarded 1 "packet redirected by a matching route"
  agent_stop
}

# A route whose out-interface carries the TC egress hook must not take the XDP
# redirect: a redirect hands the frame to that interface's driver and the hook
# never runs. Two of the things the hook does, each one visible on the wire.
#
#   rec (client) vc ── vrc rer (router, agent) vrb ── vb reb (backend)
#
# The backend has no route back to the client's subnet, so only a masqueraded
# echo request can be answered.
scenario_routing_egress() {
  section "Phase 2 — a routed packet still meets the out-interface's egress hook"
  ns_add rec; ns_add rer; ns_add reb
  veth_pair rec vc 10.21.0.1/24 rer vrc 10.21.0.254/24
  veth_pair rer vrb 10.31.0.254/24 reb vb 10.31.0.2/24
  nse rec ip route add 10.31.0.0/24 via 10.21.0.254
  nse rer sysctl -qw net.ipv4.ip_forward=1
  local bmac
  bmac="$(nse reb cat /sys/class/net/vb/address)"

  cat >"$WORKDIR/route-masq.toml" <<-EOF
	default_action = "pass"
	[[interface]]
	name = "vrb"
	policy = 0
	masquerade = true
	[[route]]
	dest = "10.31.0.0/24"
	out_iface = "vrb"
	via_mac = "$bmac"
	EOF
  agent_start rer -- --iface vrc --iface vrb --config "$WORKDIR/route-masq.toml" \
    || { bad "agent start"; return; }
  nse rec ping -c2 -W1 10.31.0.2 >/dev/null 2>&1 || true
  settle
  assert_cmd "a routed ping out a masquerade interface is answered" \
    -- nse rec ping -c1 -W1 10.31.0.2
  settle
  assert_ge   "$LAST_LOG" egress_masqueraded 1 "the routed packet was masqueraded"
  assert_zero "$LAST_LOG" forwarded "the route was left to the kernel, not redirected"
  agent_stop

  # The egress firewall: a destination blocklist on the out-interface. The
  # source (the client) is not listed, so ingress lets it through.
  cat >"$WORKDIR/route-egress.toml" <<-EOF
	default_action = "pass"
	blocklist = ["10.31.0.2/32"]
	[[route]]
	dest = "10.31.0.0/24"
	out_iface = "vrb"
	via_mac = "$bmac"
	EOF
  agent_start rer -- --iface vrc --iface vrb --egress --config "$WORKDIR/route-egress.toml" \
    || { bad "agent start"; return; }
  nse rec ping -c3 -W1 10.31.0.2 >/dev/null 2>&1 || true
  settle
  assert_ge   "$LAST_LOG" egress_dropped 1 "the routed packet met the egress blocklist"
  assert_zero "$LAST_LOG" forwarded "the route was left to the kernel, not redirected"
  agent_stop
}

scenario_lb() {
  section "Phase 3 — load balancer DNAT"
  ns_add lbc; ns_add lbh
  veth_pair lbc vc 10.40.0.1/24 lbh vh 10.40.0.254/24
  nse lbc ip route add 10.40.99.0/24 via 10.40.0.254      # client → VIP via lb host
  cat >"$WORKDIR/lb.toml" <<-EOF
	default_action = "pass"
	[[service]]
	vip = "10.40.99.10"
	port = 80
	proto = "tcp"
	backends = [{ ip = "10.40.0.5", port = 8080 }]
	EOF
  agent_start lbh -- --iface vh --config "$WORKDIR/lb.toml" || { bad "agent start"; return; }
  tcp_connect lbc 10.40.99.10 80 || true
  settle
  # The SYN to the VIP is DNAT-rewritten to the backend (counter fires before the
  # rewritten packet is passed on; a completed round-trip needs host prep — see
  # docs/TESTING.md §4).
  assert_ge "$LAST_LOG" load_balanced 1 "SYN to the VIP DNAT-rewritten to a backend"
  agent_stop
}

# EVPN multihoming (fabric#81): two PEs share an Ethernet Segment toward one
# CE, a single-homed host hangs off the non-DF, and a remote VTEP floods into
# the segment's VNI.
#
#   mhr (remote, kernel vxlan) --+
#   mh1 (PE1, DF)  uplink0 ------+-- mhu (underlay switch)
#   mh2 (PE2, non-DF) uplink0 ---+
#   mh1 es0 -- ce1 (mhc, the CE) ce2 -- es0 mh2 lp0 -- mhl (single-homed)
#
# Each PE bridges its underlay port with its local ports, so a decapsulated BUM
# frame reaches the segment through the kernel bridge, where the egress filter
# sits. The CE is attached to BOTH PEs, so whatever it sends into one PE comes
# back to the other through the overlay; the other PE's `es_split_horizon`
# counts exactly that traffic. That is the design working, not a leak, and it
# is why every assertion below is a delta over one phase's own traffic, with
# the link-local IPv6 chatter (DAD, MLD, router solicitations) that every
# interface emits by default switched off first.
scenario_evpn_multihoming() {
  section "EVPN multihoming — DF filtering and split horizon"
  local esi="03:02:00:5e:00:00:01:00:00:01" n=3
  local ns
  for ns in mhu mh1 mh2 mhr mhc mhl; do ns_add "$ns"; done
  nse mhu ip link add sw0 type bridge
  nse mhu ip link set sw0 up
  veth_pair mh1 uplink0 - mhu sw1 -
  veth_pair mh2 uplink0 - mhu sw2 -
  veth_pair mhr under0 10.30.0.9/24 mhu sw9 -
  local p
  for p in sw1 sw2 sw9; do nse mhu ip link set "$p" master sw0; done
  veth_pair mh1 es0 - mhc ce1 192.168.51.11/24
  veth_pair mh2 es0 - mhc ce2 192.168.50.12/24
  veth_pair mh2 lp0 - mhl lp0c 192.168.50.20/24
  local pe
  for pe in mh1 mh2; do
    nse "$pe" ip link add br0 type bridge
    nse "$pe" ip link set uplink0 master br0
    nse "$pe" ip link set es0 master br0
    nse "$pe" ip link set br0 up
  done
  nse mh2 ip link set lp0 master br0
  local m1 m2 m9
  m1="$(nse mh1 cat /sys/class/net/uplink0/address)"
  m2="$(nse mh2 cat /sys/class/net/uplink0/address)"
  m9="$(nse mhr cat /sys/class/net/under0/address)"

  # The remote VTEP: a kernel vxlan device that head-end replicates its BUM
  # traffic to both PEs. The PEs' underlay ports carry no address, so their
  # MACs are given rather than resolved.
  nse mhr ip link add vx0 type vxlan id 5000 local 10.30.0.9 dstport 4789 dev under0 nolearning
  nse mhr ip addr add 192.168.50.9/24 dev vx0
  nse mhr ip link set vx0 up
  nse mhr bridge fdb append 00:00:00:00:00:00 dev vx0 dst 10.30.0.1
  nse mhr bridge fdb append 00:00:00:00:00:00 dev vx0 dst 10.30.0.2
  nse mhr ip neigh replace 10.30.0.1 lladdr "$m1" dev under0
  nse mhr ip neigh replace 10.30.0.2 lladdr "$m2" dev under0

  # Only the frames each phase sends may move its counters. `all` applies to
  # every interface already in the namespace.
  for ns in mhu mh1 mh2 mhr mhc mhl; do
    nse "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 >/dev/null 2>&1 || true
  done

  # pe_config <n> <other n> <other mac> <non_df_vnis>
  pe_config() {
    cat <<-EOF
	default_action = "pass"
	[overlay]
	local_vtep = "10.30.0.$1"
	underlay_iface = "uplink0"
	[[interface]]
	name = "es0"
	policy = 0
	vni = 5000
	esi = "$esi"
	[[ethernet_segment]]
	esi = "$esi"
	peers = ["10.30.0.$2"]
	non_df_vnis = [$4]
	[[flood_vtep]]
	vni = 5000
	remote_vtep = "10.30.0.$2"
	via_mac = "$3"
	out_iface = "uplink0"
	[[flood_vtep]]
	vni = 5000
	remote_vtep = "10.30.0.9"
	via_mac = "$m9"
	out_iface = "uplink0"
	EOF
  }
  pe_config 1 2 "$m2" "" >"$WORKDIR/mh-pe1.toml"
  pe_config 2 1 "$m1" "5000" >"$WORKDIR/mh-pe2.toml"
  # PE2's single-homed port: same VNI, no segment.
  cat >>"$WORKDIR/mh-pe2.toml" <<-EOF
	[[interface]]
	name = "lp0"
	policy = 0
	vni = 5000
	EOF

  # flood <ns> <dev> <target>: $n ARP requests, one a second (a ping's ARP
  # retries if arping is missing). Rising counters are asserted as lower bounds.
  flood() {
    nse "$1" timeout $((n + 3)) arping -c "$n" -I "$2" "$3" >/dev/null 2>&1 \
      || nse "$1" ping -c "$n" -W1 -I "$2" "$3" >/dev/null 2>&1 || true
  }

  # 0. The PEs deliver through the bridge of the host, and a veth can leave a
  #    checksum open. Unless the operator vouches for the underlay they drop that.
  agent_start mh1 -- --iface es0 --iface uplink0 --config "$WORKDIR/mh-pe1.toml" \
    || { bad "PE1 agent start"; return; }
  flood mhr vx0 192.168.50.99
  settle
  assert_ge "$LAST_LOG" overlay_drop_checksum "$n" "without the option the DF drops and counts remote BUM"
  assert_zero "$LAST_LOG" es_bum_delivered "and delivers none"
  agent_stop

  agent_start mh1 -- --iface es0 --iface uplink0 --underlay-checksums finished \
    --config "$WORKDIR/mh-pe1.toml" || { bad "PE1 agent start"; return; }
  local log1="$LAST_LOG" pid1="$LAST_PID"
  agent_start mh2 -- --iface es0 --iface lp0 --iface uplink0 --underlay-checksums finished \
    --config "$WORKDIR/mh-pe2.toml" || { bad "PE2 agent start"; kill -TERM "$pid1" 2>/dev/null; return; }
  local log2="$LAST_LOG"
  settle

  local s1 s2 rx

  # 1. Remote BUM: the DF delivers it onto the segment, the non-DF does not.
  s1="$(snapshot "$log1")"
  s2="$(snapshot "$log2")"
  flood mhr vx0 192.168.50.99
  settle
  assert_rose "$log1" "$s1" es_bum_delivered "$n" "the DF delivers remote BUM onto the segment"
  assert_rose "$log2" "$s2" es_df_filtered "$n" "the non-DF keeps remote BUM off the segment"
  assert_rose "$log1" "$s1" es_df_filtered 0 "the DF filters none of it" exact
  assert_rose "$log2" "$s2" es_bum_delivered 0 "the non-DF delivers none of it" exact
  assert_rose "$log1" "$s1" es_split_horizon 0 "remote BUM is no split-horizon case (PE1)" exact
  assert_rose "$log2" "$s2" es_split_horizon 0 "remote BUM is no split-horizon case (PE2)" exact

  # 2. The CE floods into PE2. PE2 replicates every frame (its own CE's traffic
  #    is never filtered) and the remote VTEP receives them; PE1 does not hand
  #    them back to the segment they came from.
  s1="$(snapshot "$log1")"
  s2="$(snapshot "$log2")"
  rx="$(rx_packets mhr vx0)"
  flood mhc ce2 192.168.50.98
  settle
  assert_rose "$log2" "$s2" bum_replicated $((2 * n)) "PE2 replicates each CE frame to PE1 and the remote"
  assert_grew "remote VTEP received the CE's frames" "$(rx_packets mhr vx0)" "$rx" "$n"
  assert_rose "$log1" "$s1" es_split_horizon "$n" "PE1 keeps its segment peer's BUM off the segment"
  assert_rose "$log1" "$s1" es_bum_delivered 0 "PE1 delivers none of it to the segment" exact

  # 3. The same from the CE's other link: now PE2 is the one that must refuse
  #    it, which is what its es_split_horizon counts in normal operation.
  s1="$(snapshot "$log1")"
  s2="$(snapshot "$log2")"
  flood mhc ce1 192.168.51.97
  settle
  assert_rose "$log1" "$s1" bum_replicated $((2 * n)) "PE1 replicates each CE frame to PE2 and the remote"
  assert_rose "$log2" "$s2" es_split_horizon "$n" "PE2 keeps its segment peer's BUM off the segment"
  assert_rose "$log2" "$s2" es_df_filtered 0 "a peer's BUM is split horizon, not DF filtering" exact

  # 4. Local bias: BUM from PE2's single-homed host reaches the CE through
  #    PE2, the non-DF, because it never crossed the overlay; PE1 refuses its
  #    overlay copy, since PE2 has delivered it.
  s1="$(snapshot "$log1")"
  s2="$(snapshot "$log2")"
  rx="$(rx_packets mhc ce2)"
  flood mhl lp0c 192.168.50.97
  settle
  assert_grew "the non-DF delivers local BUM onto the segment" "$(rx_packets mhc ce2)" "$rx" "$n"
  assert_rose "$log2" "$s2" es_df_filtered 0 "the non-DF filters none of its local BUM" exact
  assert_rose "$log2" "$s2" es_split_horizon 0 "nor counts it as split horizon" exact
  assert_rose "$log1" "$s1" es_split_horizon "$n" "PE1 refuses the overlay copy (local bias)"

  agent_stop                              # stops PE2 (LAST_PID)
  kill -TERM "$pid1" 2>/dev/null || true  # stop PE1 (the EXIT trap also reaps it)
}

# EVPN aliasing (fabric#81): an ingress VTEP shares unicast toward a MAC behind
# an all-active Ethernet Segment across both of the segment's PEs, one PE per
# inner flow, and each PE delivers it to its own attachment.
#
#   eat (client) ti0c -- ti0 eai (ingress VTEP 10.30.0.8) uplink0 --+
#   ea1 (PE1 10.30.0.1) uplink0 -------------------------------------+-- eau (underlay)
#   ea2 (PE2 10.30.0.2) uplink0 -------------------------------------+
#   ea1 es0 -- ce1 (eac, the CE) ce2 -- es0 ea2
#
# The CE's two links share one MAC, as a bond's do. Each PE bridges its
# underlay port with its attachment, so a PE's bridge learns the CE's MAC on
# its underlay port as soon as the CE's flooded traffic arrives from the other
# PE: a frame aliased to that PE and left to the bridge would go back out the
# port it came in on and be dropped. The `[[ethernet_segment.mac]]` pin
# delivers it to the attachment instead; phase 3 takes the pin away to show it.
scenario_evpn_aliasing() {
  section "EVPN aliasing — unicast shared across an all-active segment"
  if ! have python3; then
    skip "python3 missing; skipping"
    return
  fi
  local esi="03:02:00:5e:00:00:01:00:00:02" cemac="02:00:00:00:00:c1" k=32 n=10
  local ns
  for ns in eau ea1 ea2 eai eac eat; do ns_add "$ns"; done
  nse eau ip link add sw0 type bridge
  nse eau ip link set sw0 up
  veth_pair ea1 uplink0 - eau sw1 -
  veth_pair ea2 uplink0 - eau sw2 -
  veth_pair eai uplink0 - eau sw8 -
  local p
  for p in sw1 sw2 sw8; do nse eau ip link set "$p" master sw0; done
  veth_pair ea1 es0 - eac ce1 192.168.60.12/24
  veth_pair ea2 es0 - eac ce2 -
  for p in ce1 ce2; do
    nse eac ip link set "$p" down
    nse eac ip link set "$p" address "$cemac"
    nse eac ip link set "$p" up
  done
  veth_pair eai ti0 - eat ti0c 192.168.60.30/24
  local pe
  for pe in ea1 ea2; do
    nse "$pe" ip link add br0 type bridge
    nse "$pe" ip link set uplink0 master br0
    nse "$pe" ip link set es0 master br0
    nse "$pe" ip link set br0 up
  done
  for ns in eau ea1 ea2 eai eac eat; do
    nse "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 >/dev/null 2>&1 || true
  done
  local m1 m2 m8 cmac
  m1="$(nse ea1 cat /sys/class/net/uplink0/address)"
  m2="$(nse ea2 cat /sys/class/net/uplink0/address)"
  m8="$(nse eai cat /sys/class/net/uplink0/address)"
  cmac="$(nse eat cat /sys/class/net/ti0c/address)"
  # Static neighbours: only the traffic each phase sends crosses the overlay.
  nse eat ip neigh replace 192.168.60.12 lladdr "$cemac" dev ti0c
  nse eac ip neigh replace 192.168.60.30 lladdr "$cmac" dev ce1

  # ea_pe_config <n> <other n> <other mac> <pin: yes|no>
  ea_pe_config() {
    cat <<-EOF
	default_action = "pass"
	[overlay]
	local_vtep = "10.30.0.$1"
	underlay_iface = "uplink0"
	[[interface]]
	name = "es0"
	policy = 0
	vni = 5000
	esi = "$esi"
	[[ethernet_segment]]
	esi = "$esi"
	peers = ["10.30.0.$2"]
	EOF
    if [ "$4" = yes ]; then
      cat <<-EOF
	[[ethernet_segment.mac]]
	vni = 5000
	mac = "$cemac"
	EOF
    fi
    cat <<-EOF
	[[flood_vtep]]
	vni = 5000
	remote_vtep = "10.30.0.$2"
	via_mac = "$3"
	out_iface = "uplink0"
	[[mac_route]]
	vni = 5000
	mac = "$cmac"
	remote_vtep = "10.30.0.8"
	via_mac = "$m8"
	out_iface = "uplink0"
	EOF
  }
  # ea_ingress_config <alias: yes|no>
  ea_ingress_config() {
    cat <<-EOF
	default_action = "pass"
	[overlay]
	local_vtep = "10.30.0.8"
	underlay_iface = "uplink0"
	[[interface]]
	name = "ti0"
	policy = 0
	vni = 5000
	[[mac_route]]
	vni = 5000
	mac = "$cemac"
	remote_vtep = "10.30.0.1"
	via_mac = "$m1"
	out_iface = "uplink0"
	EOF
    if [ "$1" = yes ]; then
      cat <<-EOF
	[[mac_alias]]
	vni = 5000
	mac = "$cemac"
	out_iface = "uplink0"
	peers = [
	  { remote_vtep = "10.30.0.1", via_mac = "$m1" },
	  { remote_vtep = "10.30.0.2", via_mac = "$m2" },
	]
	EOF
    fi
  }
  ea_pe_config 1 2 "$m2" yes >"$WORKDIR/ea-pe1.toml"
  ea_pe_config 2 1 "$m1" yes >"$WORKDIR/ea-pe2.toml"
  ea_ingress_config yes >"$WORKDIR/ea-in.toml"

  cat >"$WORKDIR/ea-reload.py" <<'PY'
import socket
import sys

with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
    control.settimeout(10)
    control.connect(sys.argv[1])
    control.sendall(b"reload\n")
    print(control.recv(256).decode().strip())
PY
  # flows <first source port> <flows> <packets each>: UDP to the CE, each flow
  # from its own source port, so each is one inner 5-tuple.
  cat >"$WORKDIR/ea-flows.py" <<'PY'
import socket
import sys
import time

first, flows, packets = (int(a) for a in sys.argv[1:4])
for port in range(first, first + flows):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("192.168.60.30", port))
        for _ in range(packets):
            s.sendto(b"aliasing", ("192.168.60.12", 9000))
            time.sleep(0.01)
PY
  # big <source port>: one 3000-byte UDP datagram, which the client's
  # 1400-byte MTU splits into three fragments.
  cat >"$WORKDIR/ea-big.py" <<'PY'
import socket
import sys

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IP, 10, 0)  # IP_MTU_DISCOVER = IP_PMTUDISC_DONT
    s.bind(("192.168.60.30", int(sys.argv[1])))
    s.sendto(b"f" * 3000, ("192.168.60.12", 9000))
PY
  # The CE drains the flows, so it answers nothing (no ICMP port unreachable).
  cat >"$WORKDIR/ea-sink.py" <<'PY'
import socket

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 9000))
while True:
    s.recv(2048)
PY
  nse eac python3 -B "$WORKDIR/ea-sink.py" >/dev/null 2>&1 &
  _AGENTS+=("$!")

  agent_start ea1 -- --iface es0 --iface uplink0 --underlay-checksums finished --config "$WORKDIR/ea-pe1.toml" \
    || { bad "PE1 agent start"; return; }
  local log1="$LAST_LOG" pid1="$LAST_PID"
  agent_start ea2 -- --iface es0 --iface uplink0 --underlay-checksums finished --config "$WORKDIR/ea-pe2.toml" \
    --query-socket "$WORKDIR/ea-pe2.sock" \
    || { bad "PE2 agent start"; kill -TERM "$pid1" 2>/dev/null; return; }
  local log2="$LAST_LOG" pid2="$LAST_PID"
  agent_start eai -- --iface ti0 --iface uplink0 --config "$WORKDIR/ea-in.toml" \
    --query-socket "$WORKDIR/ea-in.sock" \
    || { bad "ingress agent start"; kill -TERM "$pid1" "$pid2" 2>/dev/null; return; }
  local logi="$LAST_LOG"
  settle

  # The CE floods from its PE1 link: PE2's bridge learns the CE's MAC on its
  # underlay port, the precondition for the black hole the pin prevents.
  ea_ce_flood() {
    nse eac timeout 4 arping -c 2 -I ce1 192.168.60.99 >/dev/null 2>&1 \
      || nse eac ping -c 2 -W1 -I ce1 192.168.60.99 >/dev/null 2>&1 || true
  }
  ea_ce_flood
  if nse ea2 bridge fdb show br br0 2>/dev/null | found -i "^$cemac dev uplink0"; then
    ok "PE2's bridge has the CE's MAC on its underlay port"
  else
    bad "PE2's bridge did not learn the CE's MAC on uplink0 [$(nse ea2 bridge fdb show br br0 2>/dev/null | grep -i "$cemac" | tr '\n' ' ')]"
  fi

  local s1 s2 si r1 r2 d1 d2
  # 1. K flows, one packet each: every one is aliased, both PEs get some, and
  #    the CE receives all of them.
  s1="$(snapshot "$log1")"; s2="$(snapshot "$log2")"; si="$(snapshot "$logi")"
  r1="$(rx_packets eac ce1)"; r2="$(rx_packets eac ce2)"
  nse eat python3 -B "$WORKDIR/ea-flows.py" 41000 "$k" 1
  settle
  assert_rose "$logi" "$si" overlay_aliased "$k" "every flow to the CE is aliased" exact
  assert_rose "$log1" "$s1" overlay_decap 1 "PE1 decapsulates a share of the flows"
  assert_rose "$log2" "$s2" overlay_decap 1 "PE2 decapsulates a share of the flows"
  assert_grew "the CE receives every flow" \
    "$(($(rx_packets eac ce1) + $(rx_packets eac ce2)))" "$((r1 + r2))" "$k"
  assert_grew "PE2 delivers its share past its bridge (the pin)" "$(rx_packets eac ce2)" "$r2" 1

  # 2. One flow, N packets: all of them through the same PE.
  s1="$(snapshot "$log1")"; s2="$(snapshot "$log2")"
  nse eat python3 -B "$WORKDIR/ea-flows.py" 42000 1 "$n"
  settle
  d1=$(($(counter "$log1" overlay_decap) - $(counter "$s1" overlay_decap)))
  d2=$(($(counter "$log2" overlay_decap) - $(counter "$s2" overlay_decap)))
  if { [ "$d1" -eq "$n" ] && [ "$d2" -eq 0 ]; } || { [ "$d1" -eq 0 ] && [ "$d2" -eq "$n" ]; }; then
    ok "one flow sticks to one PE [PE1 +$d1, PE2 +$d2]"
  else
    bad "one flow spread over both PEs [PE1 +$d1, PE2 +$d2, expected $n on one]"
  fi

  # 3. Fragments: only the first carries the ports, yet every fragment of a
  #    datagram must take the same PE. Each datagram is three frames on one
  #    of the CE's links and none on the other.
  nse eat ip link set ti0c mtu 1400
  local sport c1 c2 whole=0 split=""
  for sport in $(seq 45000 45007); do
    c1="$(rx_packets eac ce1)"; c2="$(rx_packets eac ce2)"
    nse eat python3 -B "$WORKDIR/ea-big.py" "$sport"
    sleep 0.5
    c1=$(($(rx_packets eac ce1) - c1)); c2=$(($(rx_packets eac ce2) - c2))
    if { [ "$c1" -eq 3 ] && [ "$c2" -eq 0 ]; } || { [ "$c1" -eq 0 ] && [ "$c2" -eq 3 ]; }; then
      whole=$((whole + 1))
    else
      split="$split $sport:$c1/$c2"
    fi
  done
  nse eat ip link set ti0c mtu 1500
  if [ "$whole" -eq 8 ]; then
    ok "every fragment of a datagram takes one PE [8 datagrams]"
  else
    bad "fragments of a datagram took two PEs or were lost [ce1/ce2 frames:$split]"
  fi

  # 4. PE2's attachment goes away and comes back with a new ifindex: the pin
  #    waits for it (and says so), then follows it.
  nse ea2 ip link del es0
  sleep 3
  if grep -q "interface es0 not present yet; traffic aliased" "$log2"; then
    ok "PE2 warns that its pin waits for es0"
  else
    bad "PE2 did not warn about the missing pin interface"
  fi
  veth_pair ea2 es0 - eac ce2 -
  nse eac ip link set ce2 down
  nse eac ip link set ce2 address "$cemac"
  nse eac ip link set ce2 up
  nse ea2 ip link set es0 master br0
  sleep 4
  ea_ce_flood
  r2="$(rx_packets eac ce2)"
  s2="$(snapshot "$log2")"
  nse eat python3 -B "$WORKDIR/ea-flows.py" 46000 "$k" 1
  settle
  assert_rose "$log2" "$s2" overlay_decap 1 "PE2 receives its share again"
  assert_grew "the recreated attachment gets PE2's share (the pin followed it)" \
    "$(rx_packets eac ce2)" "$r2" 1

  # 5. Without its pin, PE2 hands its share to the bridge, which has the CE's
  #    MAC on the underlay port: the frames are lost. This is the black hole
  #    the pin closes.
  ea_pe_config 2 1 "$m1" no >"$WORKDIR/ea-pe2.toml"
  local reply
  reply="$(python3 -B "$WORKDIR/ea-reload.py" "$WORKDIR/ea-pe2.sock" 2>&1)"
  if [ "$reply" = "ok" ]; then ok "PE2 reloaded without its pin"; else bad "PE2 reload [reply: $reply]"; fi
  ea_ce_flood
  settle 1
  s2="$(snapshot "$log2")"
  r2="$(rx_packets eac ce2)"
  nse eat python3 -B "$WORKDIR/ea-flows.py" 43000 "$k" 1
  settle
  assert_rose "$log2" "$s2" overlay_decap 1 "PE2 still receives its share"
  local lost=$(($(rx_packets eac ce2) - r2))
  if [ "$lost" -eq 0 ]; then
    ok "without the pin none of PE2's share reaches the CE [+0]"
  else
    bad "without the pin PE2 still delivered [+$lost, expected +0]"
  fi

  # 6. The ingress VTEP drops the alias (PE2 withdrawn): everything goes to
  #    PE1 by the MAC route, none to PE2, and the CE receives all of it.
  ea_ingress_config no >"$WORKDIR/ea-in.toml"
  reply="$(python3 -B "$WORKDIR/ea-reload.py" "$WORKDIR/ea-in.sock" 2>&1)"
  if [ "$reply" = "ok" ]; then ok "ingress reloaded without the alias"; else bad "ingress reload [reply: $reply]"; fi
  settle 1
  s1="$(snapshot "$log1")"; s2="$(snapshot "$log2")"; si="$(snapshot "$logi")"
  r1="$(rx_packets eac ce1)"
  nse eat python3 -B "$WORKDIR/ea-flows.py" 44000 "$k" 1
  settle
  assert_rose "$logi" "$si" overlay_aliased 0 "nothing is aliased any more" exact
  assert_rose "$log2" "$s2" overlay_decap 0 "the withdrawn PE gets none of it" exact
  assert_rose "$log1" "$s1" overlay_decap "$k" "PE1 gets every flow"
  assert_grew "the CE receives every flow through PE1" "$(rx_packets eac ce1)" "$r1" "$k"

  agent_stop                                      # the ingress agent (LAST_PID)
  kill -TERM "$pid1" "$pid2" 2>/dev/null || true  # the PEs (the EXIT trap reaps them)
}

# ---------------------------------------------------------------------------
# With a generic hook the program sees TCP segments the kernel has merged, longer
# than the MTU. That says nothing about their source.
scenario_source_validation() {
  local check on
  if ! have python3 || ! have ethtool; then
    section "Source validation"
    skip "python3 or ethtool missing; skipping"
    return
  fi
  for on in vb svbr; do
    for check in strict loose; do
      section "Source validation: $check, generic hook on $on"
      sv_topology "$on"
      sv_case "$check" "$on"
      ip netns del sva; ip netns del svb
    done
  done
}

sv_topology() { # the interface that gets the hook: vb, or a bridge above it
  ns_add sva; ns_add svb
  nse svb sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  if [ "$1" = vb ]; then
    veth_pair sva va 10.10.40.1/24 svb vb 10.10.40.2/24
  else
    veth_pair sva va 10.10.40.1/24 svb vb -
    nse svb ip link add "$1" type bridge
    nse svb ip link set vb master "$1"
    nse svb ip addr add 10.10.40.2/24 dev "$1"
    nse svb ip link set "$1" up
  fi
  add6 sva va fd40::1/64; add6 svb "$1" fd40::2/64
  # The sender leaves it to the device to cut TCP into segments.
  nse sva ethtool -K va tx on sg on tso on gso on >/dev/null
  # Another network, behind another interface.
  nse svb ip link add svother type dummy
  nse svb ip link set svother up
  nse svb ip addr add 10.10.41.2/24 dev svother
  add6 svb svother fd41::2/64
  # Sources the peer has no business with: of that network, and without a route.
  nse sva ip addr add 10.10.41.9/32 dev va
  nse sva ip addr add 203.0.113.9/32 dev va
  add6 sva va fd41::9/128; add6 sva va 2001:db8:bad::9/128
  nse sva ping -c1 -W2 10.10.40.2 >/dev/null 2>&1
  nse sva ping -6 -c1 -W2 fd40::2 >/dev/null 2>&1
}

sv_case() { # strict|loose interface
  local VELSTRA_E2E_XDP_MODE=skb snap before bytes packets source target other=3
  # A loose check asks for a route only, over whatever interface.
  [ "$1" = strict ] || other=0
  printf 'default_action = "pass"\nsource_validation = "%s"\n' "$1" >"$WORKDIR/sv.toml"
  agent_start svb -- --iface "$2" --config "$WORKDIR/sv.toml" || { bad "agent start"; return; }
  # Neighbor Discovery speaks from a global address to a multicast or a
  # link-local one.
  settle
  snap="$(snapshot "$LAST_LOG")"
  nse sva ip -6 neigh flush dev va; nse svb ip -6 neigh flush dev "$2"
  assert_cmd "the peer finds the address of the box" -- nse sva ping -6 -c1 -W3 -I fd40::1 fd40::2
  nse svb ip -6 neigh flush dev "$2"
  assert_cmd "the box finds the address of the peer" -- nse svb ping -6 -c1 -W3 fd40::1
  assert_cmd "the peer answers a link-local address" -- sv_probe "$2"
  settle
  assert_rose "$LAST_LOG" "$snap" dropped_spoofed 0 "none of it counts as forged" exact
  for target in 10.10.40.2 fd40::2; do
    settle
    snap="$(snapshot "$LAST_LOG")"
    assert_cmd "a TCP transfer to $target arrives" -- sv_transfer "$target"
    settle
    bytes=$(($(counter "$LAST_LOG" rx_bytes) - $(counter "$snap" rx_bytes)))
    packets=$(($(counter "$LAST_LOG" rx_packets) - $(counter "$snap" rx_packets)))
    if [ "$packets" -gt 0 ] && [ $((bytes / packets)) -gt 1600 ]; then
      ok "in merged segments [$((bytes / packets)) bytes on average]"
    else
      bad "in merged segments [$bytes bytes in $packets packets]"
    fi
    assert_rose "$LAST_LOG" "$snap" dropped_spoofed 0 "none of it counts as forged" exact
  done
  for source in "10.10.41.9 $other" "203.0.113.9 3" "fd41::9 $other" "2001:db8:bad::9 3"; do
    before="${source#* }" source="${source% *}"
    case "$source" in *:*) target=fd40::2 ;; *) target=10.10.40.2 ;; esac
    snap="$(snapshot "$LAST_LOG")"
    nse sva ping -c3 -i 0.2 -W1 -I "$source" "$target" >/dev/null 2>&1
    settle
    assert_rose "$LAST_LOG" "$snap" dropped_spoofed "$before" "from $source: $before of 3 refused" exact
  done
  for source in "fd41::9 $other" "2001:db8:bad::9 3"; do
    before="${source#* }" source="${source% *}"
    snap="$(snapshot "$LAST_LOG")"
    nse sva ping -6 -c3 -i 0.2 -W1 -I "$source" ff02::1%va >/dev/null 2>&1
    settle
    assert_rose "$LAST_LOG" "$snap" dropped_spoofed "$before" \
      "from $source to a multicast address: $before of 3 refused" exact
    snap="$(snapshot "$LAST_LOG")"
    nse sva ping -6 -c3 -i 0.2 -W1 -I "$source" "$(sv_link_local "$2")%va" >/dev/null 2>&1
    settle
    assert_rose "$LAST_LOG" "$snap" dropped_spoofed "$before" \
      "from $source to a link-local address: $before of 3 refused" exact
  done
  agent_stop
}

# The kernel checks a neighbour it knows with a question from its link-local
# address, and the answer comes from the global one.
sv_probe() { # interface
  local mac
  mac="$(nse sva cat /sys/class/net/va/address)"
  nse svb ip -6 neigh replace fd40::1 lladdr "$mac" dev "$1" nud probe
  sleep 4
  nse svb ip -6 neigh show fd40::1 dev "$1" | found -E 'REACHABLE|STALE|DELAY'
}

sv_link_local() { # interface
  nse svb ip -6 -o addr show dev "$1" scope link | awk '{ sub("/.*", "", $4); print $4; exit }'
}

sv_transfer() { # address
  nse svb timeout 20 python3 -c '
import socket, sys
family = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
with socket.create_server((sys.argv[1], 9100), family=family) as server:
    peer, _ = server.accept()
    left = 8_000_000
    while left > 0 and (data := peer.recv(1 << 16)):
        left -= len(data)
sys.exit(left > 0)' "$1" &
  local server=$!
  within 10 listens svb 9100 || { kill "$server"; wait "$server"; return 1; }
  nse sva timeout 20 python3 -c '
import socket, sys
socket.create_connection((sys.argv[1], 9100), 5).sendall(bytes(8_000_000))' "$1"
  wait "$server"
}

# Answers are written over the frame they answer, and leave where it came in. A frame
# may have come with a note about its checksum, which no program can take off and
# which has to stay inside the frame.
scenario_answers() {
  local mode
  for mode in skb driver; do
    section "Answers to a frame whose checksum may be open: $mode"
    answers "$mode"
  done
  section "Data that the kernel has merged, on a connection the agent does not know"
  answer_to_merged
}

# A merged segment is refused without an answer. The sender repeats its first packet
# alone, and that one is answered: the connection ends, and not by a timeout.
answer_to_merged() {
  local dir="$WORKDIR/merged" i
  if ! have python3; then skip "python3 missing; skipping"; return; fi
  ns_add amh
  ns_add amc
  veth_pair amh card0 10.30.0.1/24 amc far0 10.30.0.2/24
  nse amh ethtool -K card0 gro on >/dev/null
  nse amc ethtool -K far0 tx on sg on tso on gso on >/dev/null
  mkdir -p "$dir"
  mkfifo "$dir/in"
  cat >"$dir/server.py" <<-'PY'
	import socket
	server = socket.create_server(("10.30.0.1", 4444))
	print("ready", flush=True)
	peer, _ = server.accept()
	while peer.recv(65536):
	    pass
	PY
  cat >"$dir/client.py" <<-'PY'
	import socket, sys, time
	sock = socket.create_connection(("10.30.0.1", 4444), 5)
	print("connected", flush=True)
	sys.stdin.readline()
	sock.settimeout(30)
	start = time.monotonic()
	try:
	    sock.sendall(bytes(60000))
	    sock.recv(1)
	    print("ended", flush=True)
	except ConnectionResetError:
	    print("reset after %d ms" % ((time.monotonic() - start) * 1000), flush=True)
	except TimeoutError:
	    print("timeout", flush=True)
	PY
  ip netns exec amh python3 "$dir/server.py" >"$dir/server" 2>&1 &
  local server=$!
  for i in $(seq 1 50); do grep -q ready "$dir/server" && break; sleep 0.1; done
  ip netns exec amc python3 "$dir/client.py" <"$dir/in" >"$dir/out" 2>&1 &
  local client=$!
  exec 8>"$dir/in"
  for i in $(seq 1 50); do grep -q connected "$dir/out" && break; sleep 0.1; done
  assert_cmd "the connection is there before the agent" -- grep -q connected "$dir/out"
  cat >"$dir/node.toml" <<-EOF
	default_action = "pass"
	stateful = true
	[[port_rule]]
	proto = "tcp"
	port = 4444
	action = "reject"
	EOF
  VELSTRA_E2E_XDP_MODE=skb agent_start amh -- --iface card0 --config "$dir/node.toml" \
    || { bad "agent start"; exec 8>&-; return; }
  echo >&8
  exec 8>&-
  wait "$client"
  settle
  assert_ge "$LAST_LOG" reject_unanswered 1 "its data came merged"
  if grep -q "^reset" "$dir/out"; then
    ok "the sender learns of it: $(tail -1 "$dir/out")"
  else
    bad "the sender learns of it: $(tail -1 "$dir/out")"
  fi
  agent_stop
  kill "$server" 2>/dev/null || true
}

answers() { # mode
  local dir="$WORKDIR/answers-$1" ns="ans-$1" verdict text refused=none i
  ns_add "$ns"
  mkdir -p "$dir"
  mkfifo "$dir/in"
  ip netns exec "$ns" python3 -B answer-probe.py card0 <"$dir/in" >"$dir/out" 2>"$dir/err" &
  local probe=$!
  exec 8>"$dir/in"
  for i in $(seq 1 50); do grep -q ready "$dir/out" && break; sleep 0.1; done
  grep -q ready "$dir/out" || { bad "the tap: $(tail -1 "$dir/err")"; exec 8>&-; return; }
  nse "$ns" ip link set card0 address 02:00:00:00:00:01 up
  nse "$ns" ip link add uplink0 type dummy
  nse "$ns" ip addr add 10.20.0.1/24 dev uplink0
  nse "$ns" ip link set uplink0 up
  cat >"$dir/node.toml" <<-EOF
	default_action = "pass"
	[overlay]
	local_vtep = "10.20.0.1"
	underlay_iface = "uplink0"
	underlay_mtu = 1500
	[[tunnel]]
	vni = 5000
	inner_dst = "192.168.200.0/24"
	remote_vtep = "10.20.0.2"
	via_mac = "02:00:00:00:00:02"
	out_iface = "uplink0"
	[[policy]]
	id = 7
	name = "answers"
	default_action = "pass"
	stateful = true
	[[policy.port_rule]]
	proto = "tcp"
	port = 4444
	action = "reject"
	[[policy.port_rule]]
	proto = "udp"
	port = 4444
	action = "reject"
	[[synproxy]]
	port = 80
	policy = 7
	[[interface]]
	name = "card0"
	policy = 7
	vni = 5000
	[[neighbor]]
	vni = 5000
	ip = "192.168.100.2"
	mac = "02:00:00:00:0b:02"
	[[nd_neighbor]]
	vni = 5000
	ip = "fd00:100::2"
	mac = "02:00:00:00:0b:02"
	EOF
  VELSTRA_E2E_XDP_MODE=$1 agent_start "$ns" -- --iface card0 --config "$dir/node.toml" \
    || { bad "agent start"; exec 8>&-; return; }
  echo >&8
  for i in $(seq 1 900); do grep -q done "$dir/out" && break; kill -0 "$probe" 2>/dev/null || break; sleep 0.1; done
  grep -q done "$dir/out" || bad "the probe ends: $(tail -1 "$dir/err")"
  while read -r verdict text; do
    case "$verdict" in ok | bad) "$verdict" "$text" ;; skip) skip "$text" ;; refused) refused="$text" ;; esac
  done <"$dir/out"
  settle
  assert_ge "$LAST_LOG" overlay_too_big 7 "those too big for the tunnel are counted"
  assert_cmd "each of the four refused ones without an answer is counted" -- \
    test "$(counter "$LAST_LOG" reject_unanswered)" = 4
  assert_cmd "all $refused refused packets are counted, got $(counter "$LAST_LOG" rejected)" -- \
    test "$(counter "$LAST_LOG" rejected)" = "$refused"
  exec 8>&-
  agent_stop
  wait "$probe" 2>/dev/null || true
}

# What the program itself sends out of a veth, with the pods' ends as the CNI leaves
# them: only the checksums are turned off, and with them TSO. Longer frames than the
# MTU would be lost between two ports.
scenario_answers_on_veth() {
  section "Pods on veths: answers, and a transfer from one to the other"
  if ! have python3 || ! have ethtool; then skip "python3 or ethtool missing; skipping"; return; fi
  ns_add wah # the host
  ns_add wac # a pod
  ns_add wad # another one on the same segment
  nse wah ip link add uplink0 type dummy
  nse wah ip addr add 10.20.0.1/24 dev uplink0
  nse wah ip link set uplink0 up
  cat >"$WORKDIR/wa.toml" <<-EOF
	[overlay]
	local_vtep = "10.20.0.1"
	underlay_iface = "uplink0"
	[[policy]]
	id = 3
	[[policy.port_rule]]
	proto = "tcp"
	port = 4444
	action = "reject"
	[[policy.port_rule]]
	proto = "udp"
	port = 4444
	action = "reject"
	EOF
  local pod i=0 mac
  for pod in wac wad; do
    nse wah ip link add "wa$i" type veth peer name eth0 netns "$pod"
    nse wah ip link set "wa$i" up
    nse "$pod" ethtool -K eth0 tx off >/dev/null
    nse "$pod" ip addr add "192.168.110.$((i + 1))/24" dev eth0
    nse "$pod" ip link set eth0 up
    mac="$(nse "$pod" cat /sys/class/net/eth0/address)"
    cat >>"$WORKDIR/wa.toml" <<-EOF
	[[interface]]
	name = "wa$i"
	policy = 3
	vni = 5000
	bind_mac = "$mac"
	[[neighbor]]
	vni = 5000
	ip = "192.168.110.$((i + 1))"
	mac = "$mac"
	EOF
    i=$((i + 1))
  done
  VELSTRA_E2E_XDP_MODE=skb agent_start wah -- --iface wa0 --iface wa1 --config "$WORKDIR/wa.toml" ||
    { bad "agent start"; return; }
  assert_cmd "an ARP answer arrives" -- nse wac arping -c 3 -w 5 -I eth0 192.168.110.2
  assert_cmd "what goes to another port arrives, and so does its answer" -- \
    nse wac ping -c 3 -i 0.2 -W 2 192.168.110.2
  assert_cmd "a reset arrives" -- nse wac python3 -B probe.py refused tcp 192.168.110.2 4444
  assert_cmd "port unreachable arrives" -- nse wac python3 -B probe.py refused udp 192.168.110.2 4444
  assert_cmd "50 MB over TCP arrive within 10 s" -- pod_transfer wad wac 192.168.110.2
  agent_stop
}

pod_transfer() { # receiver sender address
  : >"$WORKDIR/pod.ready"
  ip netns exec "$1" timeout 60 python3 -c '
import socket
server = socket.create_server(("", 7000))
print("ready", flush=True)
peer, size = server.accept()[0], 0
while data := peer.recv(1 << 20):
    size += len(data)
peer.sendall(str(size).encode())
' >"$WORKDIR/pod.ready" &
  _AGENTS+=("$!")
  wait_for 10 grep -q ready "$WORKDIR/pod.ready" || return 1
  nse "$2" timeout 10 python3 -c '
import socket, sys
peer, size = socket.create_connection((sys.argv[1], 7000), 5), 50 << 20
peer.settimeout(10)
peer.sendall(bytes(size))
peer.shutdown(socket.SHUT_WR)
sys.exit(int(peer.recv(64)) != size)
' "$3"
}

# Every port on a segment has an MSS limit of its own, derived from the tunnel.
scenario_many_ports() {
  section "A host with many ports on a segment"
  if ! have python3; then skip "python3 missing; skipping"; return; fi
  ns_add mph
  ns_add mpa
  ns_add mpb
  veth_pair mph tap0 - mpa tap0c 192.168.111.1/24
  veth_pair mph tap1 - mpb tap1c 192.168.111.2/24
  nse mph ip link add uplink0 type dummy
  nse mph ip addr add 10.20.0.1/24 dev uplink0
  nse mph ip link set uplink0 up
  local i
  for i in $(seq 2 255); do nse mph ip link add "tap$i" type dummy; done
  many_ports_config 10
  agent_start mph -- --iface uplink0 --iface tap0 --iface tap1 --config "$WORKDIR/many.toml" \
    --query-socket "$WORKDIR/query.sock" || { bad "agent start"; return; }
  assert_cmd "two guests reach each other" -- ping_answered mpa 192.168.111.2
  many_ports_config 256
  assert_cmd "a reload with 256 ports is taken" -- \
    test "$(python3 -B bond-probe.py query "$WORKDIR/query.sock" reload)" = ok
  assert_cmd "the guests still do" -- ping_answered mpa 192.168.111.2
  agent_stop
}

many_ports_config() { # ports
  local i
  {
    printf 'default_action = "pass"\n[overlay]\nlocal_vtep = "10.20.0.1"\nunderlay_iface = "uplink0"\n'
    for i in 0 1; do
      printf '[[neighbor]]\nvni = 5000\nip = "192.168.111.%d"\nmac = "%s"\n' $((i + 1)) \
        "$(if [ $i = 0 ]; then nse mpa cat /sys/class/net/tap0c/address; else nse mpb cat /sys/class/net/tap1c/address; fi)"
    done
    printf '[[interface]]\nname = "tap0"\npolicy = 0\nvni = 5000\nbind_mac = "%s"\n' "$(nse mpa cat /sys/class/net/tap0c/address)"
    printf '[[interface]]\nname = "tap1"\npolicy = 0\nvni = 5000\nbind_mac = "%s"\n' "$(nse mpb cat /sys/class/net/tap1c/address)"
    for i in $(seq 2 $(($1 - 1))); do
      printf '[[interface]]\nname = "tap%d"\npolicy = 0\nvni = 5000\n' "$i"
    done
  } >"$WORKDIR/many.toml"
}

# ---------------------------------------------------------------------------
ALL=(
  fw_pass fw_default_drop fw_blocklist_v4 fw_icmp fw_port fw_reload_revoke fw_blocklist_v6
  egress_blocklist routing routing_egress lb overlay_arp overlay_nd overlay_encap overlay_pmtu
  overlay_mac_fdb overlay_checksums overlay_port_rules large_index overlay_tenant_ingress overlay_underlays overlay_vlan_port overlay_vlan_bond block_without_room
  late_ingress running_connections srv6_encap srv6_roundtrip srv6_flood srv6_irb local_mac_learn
  evpn_multihoming evpn_aliasing bond ha_bond hook_order vlan_egress listed_peer answers answers_on_veth many_ports both_ways source_validation
  strict_source priority_tags
)

main() {
  require_root
  require_bin
  local sel=("$@")
  [ "${#sel[@]}" -eq 0 ] && sel=("${ALL[@]}")
  for s in "${sel[@]}"; do
    if declare -F "scenario_$s" >/dev/null; then
      "scenario_$s"
    else
      echo "unknown scenario: $s (have: ${ALL[*]})" >&2
      FAIL=$((FAIL + 1))
    fi
  done
  summary
}

main "$@"
