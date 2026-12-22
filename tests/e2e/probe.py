#!/usr/bin/env python3
"""Count which packets get through, for as long as something else happens.

  probe.py serve PORT               answer TCP and UDP on PORT
  probe.py ask PORT ADDRESS...      try both on every address until SIGTERM,
                                    then print "<proto> <address> <answers>"
"""
import select
import signal
import socket
import sys
import time

INTERVAL = 0.02
PATIENCE = 0.5


def serve(port):
    tcp = socket.create_server(("0.0.0.0", port), backlog=1024)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", port))
    while True:
        for ready in select.select([tcp, udp], [], [])[0]:
            if ready is tcp:
                tcp.accept()[0].close()
            else:
                data, peer = udp.recvfrom(64)
                udp.sendto(data, peer)


def ask(port, addresses):
    answers = {(proto, a): 0 for a in addresses for proto in ("tcp", "udp")}
    running = [True]
    signal.signal(signal.SIGTERM, lambda *_: running.clear())
    udp = {}
    for address in addresses:
        udp[address] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp[address].connect((address, port))
        udp[address].setblocking(False)
    connecting = {}
    while running:
        for address in addresses:
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp.setblocking(False)
            tcp.connect_ex((address, port))
            connecting[tcp] = (address, time.monotonic())
            try:
                udp[address].send(b"x")
            except OSError:
                pass
        time.sleep(INTERVAL)
        for address in addresses:
            try:
                while udp[address].recv(64):
                    answers["udp", address] += 1
            except OSError:
                pass
        writable = select.select([], list(connecting), [], 0)[1]
        for tcp, (address, since) in list(connecting.items()):
            if tcp in writable:
                # Refused connections are writable too: a reset is an answer.
                answers["tcp", address] += 1
            elif time.monotonic() - since < PATIENCE:
                continue
            tcp.close()
            del connecting[tcp]
    for (proto, address), count in answers.items():
        print(proto, address, count)


if sys.argv[1] == "serve":
    serve(int(sys.argv[2]))
else:
    ask(int(sys.argv[2]), sys.argv[3:])
