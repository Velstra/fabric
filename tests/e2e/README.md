# Dataplane tests

Loads the actual XDP/TC programs in disposable Linux namespaces and sends
traffic through veth links. Requires root, XDP/TC kernel support and `iproute2`.
Install `arping` and `ndisc6` to exercise both neighbor-discovery scenarios.

From the repository root, after [toolchain setup](../../docs/development.md):

```sh
cargo build --release --locked
sudo ./tests/e2e/loadcheck.sh
sudo ./tests/e2e/run.sh
```

Run selected scenarios:

```sh
sudo ./tests/e2e/run.sh fw_icmp overlay_arp
```

The suite covers firewall rules, egress filtering, routing, load balancing and
overlay behavior. Routing/LB counter assertions do not prove a complete
round trip; verify the backend application and the return path separately. See [packet verification](../../docs/TESTING.md).

Losing controllers has two scripts of its own, `controller-failover.sh` (also
needs `ss`) and `controller-state.sh` (also needs `python3`). `agent-restart.sh` (`python3`,
kernel 6.6) restarts the agent, and `agent-start.sh` (the same) starts it under
bad conditions. `new-port.sh` (the same) measures what a new guest sends before
its rules are in force, and `session-links.sh` (`python3`, `bpftool`, kernel 6.6) what the
other interfaces lose while links come and go. Each takes one to four minutes.

`upgrade.sh` replaces an earlier version, whose binaries it takes from
`VELSTRA_OLD_BIN` and `VELSTRA_OLD_CTL`.

`sudo ./tests/e2e/port-policy.sh` checks a tenant port's policy on the paths
into and out of the port, `sudo ./tests/e2e/port-state.sh` whose connection state counts at
which port, and `sudo ./tests/e2e/srv6-controller.sh` drives an SRv6 fabric from
the controller, security groups included. All three run in CI on every pull
request. They also need `ethtool` and Python 3.

Shortest Path Bridging has its own script, which also needs a wren with SPB:
`sudo WREN_BIN=/path/to/wren ./tests/e2e/spb.sh` (see [the handbook page](../../docs/spb.md)).

Override the agent with `VELSTRA_BIN`. To add a case, add a
`scenario_<name>` function and its name to `ALL` in [run.sh](run.sh).
