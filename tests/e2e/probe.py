#!/usr/bin/env python3
"""Count which packets get through, for as long as something else happens.

  probe.py serve PORT               answer TCP and UDP on PORT
  probe.py ask PORT ADDRESS...      try both on every address until SIGTERM,
                                    then print "<proto> <address> <answers>"
  probe.py tick PORT                send whoever connects one byte every 0.1 s
  probe.py follow PORT ADDRESS      connect once and copy what comes to stdout
  probe.py notified PATH COMMAND... be the service manager at PATH: print its
                                    messages, and run COMMAND when it is ready
"""
import select
import signal
import socket
import subprocess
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


def tick(port):
    peer = socket.create_server(("0.0.0.0", port)).accept()[0]
    while True:
        peer.sendall(b".")
        time.sleep(0.1)


def follow(port, address):
    peer = socket.create_connection((address, port))
    while data := peer.recv(64):
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()


def notified(path, command):
    manager = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    manager.bind(path)
    while True:
        message = manager.recv(1024).decode()
        print(message, flush=True)
        if "READY=1" in message:
            subprocess.run(command, check=False)


match sys.argv[1:]:
    case ["serve", port]:
        serve(int(port))
    case ["ask", port, *addresses]:
        ask(int(port), addresses)
    case ["tick", port]:
        tick(int(port))
    case ["follow", port, address]:
        follow(int(port), address)
    case ["notified", path, *command]:
        notified(path, command)
    case _:
        sys.exit(__doc__)
