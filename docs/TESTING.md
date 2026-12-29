# Verify packet handling

Choose the check that answers your question. Use a disposable Linux host for privileged tests; the harness creates networking fixtures and attaches actual kernel programs. Build the [release binaries](development.md#build) first.

| Question | Check | Observable result |
|---|---|---|
| Does the node config parse? | `./target/release/velstra validate examples/rules.toml` | Resolved policy printed, exit 0; no interfaces touched. |
| Will this kernel accept the object? | `sudo ./tests/e2e/loadcheck.sh` | The real eBPF verifier accepts the programs. |
| Will the object load as Velstra Sentinel builds it? | `./tests/appliance-verifier.sh 6-12` | Sentinel's own verifier check accepts this tree, compiled with Sentinel's toolchain, in a 6.12 VM (Nix with flakes and `/dev/kvm`; `6-18` builds the appliance kernel). |
| Does a policy affect traffic? | `sudo ./tests/e2e/run.sh fw_pass fw_icmp` | The namespace cases compare allowed traffic and the expected ICMP drop. |
| Did both overlay endpoints process a frame? | `sudo ./tests/e2e/run.sh srv6_roundtrip` | Sender encapsulation and receiver decapsulation counters advance. |
| Does connection state count only for the guest it belongs to? | `sudo ./tests/e2e/port-state.sh` | Answers reach a guest that has sent, and no port with the same addresses, a reused interface index or a replaced interface. |
| What happens to connections when an older agent is replaced? | `sudo ./tests/e2e/upgrade-from.sh v0.6.0` | The same suite, plus TCP connections that stay open while the agent built from that tag is replaced. |
| Does a port's policy hold whatever way a packet takes? | `sudo ./tests/e2e/port-policy.sh` | The same probes arrive or are refused from the same host (bridged, routed, load-balanced, redirected), from another host over VXLAN and Geneve, and from the guest itself. |
| Does the CNI create a controller-managed port? | `sudo ./tests/e2e/cni-controller.sh` | CNI, the controller and the node agent agree on the allocated port and interface. |

## Run a focused dataplane check

```sh
sudo ./tests/e2e/run.sh fw_pass fw_icmp
```

The test uses interfaces joined by veth pairs so packets cross the XDP receive hook. Traffic to a local dummy address can travel through loopback and miss that hook entirely. Read the assertion next to each case; a green routing or load-balancing counter alone cannot demonstrate a full application round trip.

## Troubleshoot an unexpected result

| Symptom | Check next |
|---|---|
| Agent binary missing | Run the release build, or set `VELSTRA_BIN` to the intended binary before starting the harness. |
| Load check fails | Read the verifier output and confirm that this Linux kernel supports eBPF, XDP and TC. |
| ARP or ND case skips | Install `arping` or `ndisc6`, respectively, then rerun [the two cases](overlay.md#local-neighbor-discovery). |
| A VIP rewrites requests but replies fail | Check return routing, backend reachability, and that the agent sees both directions with shared NAT maps. |

[Scenario definitions and assertions](https://github.com/Velstra/fabric/blob/main/tests/e2e/run.sh) · [CNI fixture](https://github.com/Velstra/fabric/blob/main/tests/e2e/cni-controller.sh) · [Kubernetes lab](kubernetes.md)

## Scenario inventory

The runnable names below come from [the scenario registry](https://github.com/Velstra/fabric/blob/main/tests/e2e/run.sh). Append one or more names to `sudo ./tests/e2e/run.sh` to select them.

| Area | Cases |
|---|---|
| Ingress policy | `fw_pass`, `fw_default_drop`, `fw_icmp`, `fw_port`, `fw_blocklist_v4`, `fw_blocklist_v6`, `source_validation`, `strict_source` |
| Egress, forwarding and NAT | `egress_blocklist`, `routing`, `routing_egress`, `lb` |
| Tenant Ethernet | `overlay_arp`, `overlay_nd`, `overlay_encap`, `overlay_pmtu`, `overlay_mac_fdb`, `overlay_checksums`, `overlay_port_rules`, `large_index`, `overlay_tenant_ingress`, `overlay_vlan_port`, `overlay_vlan_bond`, `block_without_room`, `local_mac_learn` |
| Interfaces that are hooked later | `late_ingress`, `running_connections` |
| Answers to refused packets, ARP, neighbour discovery and the SYN proxy | `answers` |
| Bonds and their VLANs | `bond` |
| Frames with a tag for VLAN 0 | `priority_tags` |
| Interfaces hooked below others | `hook_order` |
| What leaves over a VLAN | `vlan_egress` |
| SRv6 | `srv6_encap`, `srv6_roundtrip`, `srv6_flood`, `srv6_irb` |
| EVPN multihoming | `evpn_multihoming`, `evpn_aliasing` |

Other integration fixtures target different layers:

- [Controller-driven CNI](https://github.com/Velstra/fabric/blob/main/tests/e2e/cni-controller.sh) exercises allocation and attachment in a disposable namespace. The [Kubernetes guide](kubernetes.md) covers a cluster deployment.
- [Live reconciliation](https://github.com/Velstra/fabric/blob/main/tests/e2e/reconcile.sh) exercises a policy update pushed by the controller to a running agent; install `bpftool` for its map checks.
- [Controller failover](https://github.com/Velstra/fabric/blob/main/tests/e2e/controller-failover.sh) takes the network from the leading controller, freezes others, and checks that a new guest still gets its network and running guests keep theirs.
- [Controller state](https://github.com/Velstra/fabric/blob/main/tests/e2e/controller-state.sh) restarts controllers without their state, with an old one, all at once and with unreadable files, and checks that nodes keep enforcing what they had.
- [Agent restart](https://github.com/Velstra/fabric/blob/main/tests/e2e/agent-restart.sh) kills, stops and restarts the agent, also during updates and when it cannot start, and checks that refused packets stay refused and running guests lose nothing.
- [Upgrade](https://github.com/Velstra/fabric/blob/main/tests/e2e/upgrade.sh) follows the steps of [Upgrade from 0.6](agent.md#upgrade-from-06), and prints how long a guest that keeps running is open. It needs the binaries of that version and does not run in CI.
- [Agent start](https://github.com/Velstra/fabric/blob/main/tests/e2e/agent-start.sh) starts the agent after a kill during an update, a reboot, renamed devices and failed starts, and checks that the host stays reachable and no guest is without a filter.
- [New ports](https://github.com/Velstra/fabric/blob/main/tests/e2e/new-port.sh) creates guests that send all the time while the agent is idle, busy or starting, and measures how long they get anything through before their rules are in force.
- [Session links](https://github.com/Velstra/fabric/blob/main/tests/e2e/session-links.sh) lets links come and go, one and 64 at a time, and counts the packets that other interfaces lose meanwhile.
- [Port policy by path](https://github.com/Velstra/fabric/blob/main/tests/e2e/port-policy.sh) sends IPv4 and IPv6 probes along the paths into and out of a tenant port, in generic and native XDP, and judges a refusal only where the same path delivers under an open policy. It also covers tagged frames, extension headers, fragments, ICMP errors, DHCP answers, and the addresses a guest may use or claim. Delivery from another host over SRv6 is not covered. `MODES`, `ENCAPS` and `POLICIES` narrow it.
- [Controller-driven SRv6](https://github.com/Velstra/fabric/blob/main/tests/e2e/srv6-controller.sh) starts from self-registration and follows generated state through to the node agent.

For the original multi-terminal IPv4 NAT lab, see the [versioned walkthrough](https://github.com/Velstra/fabric/blob/a3c27e2ff45e08b0789c7f23459118081f724c13/docs/TESTING.md#4-load-balancer--nat-phase-3). It describes checksum offload, host forwarding and return-path assumptions specific to that topology.
