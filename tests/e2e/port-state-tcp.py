#!/usr/bin/env python3
"""TCP connections across the replacement of the agent, for port-state.sh.

    port-state-tcp.py SERVER-NS GUEST-NS SERVER-ADDRESS DIRECTORY

The guest opens four connections to a server on its host and `open` appears in
DIRECTORY. Once `replaced` appears there, one is used by the guest, one by the
server alone, and on the other two the server sends without a pause throughout;
the guest has TCP keepalive on for the last one.
Verdicts go to DIRECTORY/tcp, one "ok|bad|info text" per line.
"""

import ctypes
import os
import socket
import sys
import threading
import time

PORT = 9400


def enter(name):
    """Move this thread into the network namespace `name`."""
    with open(f"/run/netns/{name}", "rb") as handle:
        if ctypes.CDLL(None, use_errno=True).setns(handle.fileno(), 0x40000000):
            raise OSError(ctypes.get_errno(), name)


def receives(sock, seconds):
    sock.settimeout(seconds)
    try:
        return sock.recv(65536) != b""
    except socket.timeout:
        return False


def stream(sock, stop):
    while not stop.is_set():
        try:
            sock.sendall(b"x" * 1000)
        except OSError:
            return
        time.sleep(0.02)


def watch(sock, replaced, gaps):
    """Read until 8 s after `replaced` appears: the longest gap, and the last."""
    last, longest, until = time.monotonic(), 0.0, None
    sock.settimeout(0.05)
    while until is None or time.monotonic() < until:
        if until is None and os.path.exists(replaced):
            until = time.monotonic() + 8
        try:
            sock.recv(65536)
            now = time.monotonic()
            longest, last = max(longest, now - last), now
        except socket.timeout:
            pass
    gaps[sock] = longest, time.monotonic() - last


def main():
    server_ns, guest_ns, address, directory = sys.argv[1:]
    lines = []

    def judge(good, text):
        lines.append(("ok " if good else "bad ") + text)

    enter(server_ns)
    listener = socket.create_server((address, PORT))
    enter(guest_ns)
    guests, servers = [], []
    for _ in range(4):
        guests.append(socket.create_connection((address, PORT), timeout=5))
        servers.append(listener.accept()[0])
    for guest, server in zip(guests, servers):
        guest.sendall(b"hello")
        server.recv(16)
        server.sendall(b"hello")
        judge(receives(guest, 5), "a connection through the older agent works")
    for option, value in ((socket.TCP_KEEPIDLE, 2), (socket.TCP_KEEPINTVL, 1)):
        guests[3].setsockopt(socket.IPPROTO_TCP, option, value)
    guests[3].setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    stop, gaps = threading.Event(), {}
    for server in servers[2:]:
        threading.Thread(target=stream, args=(server, stop), daemon=True).start()
    open(os.path.join(directory, "open"), "w").close()
    replaced = os.path.join(directory, "replaced")
    watchers = [threading.Thread(target=watch, args=(g, replaced, gaps)) for g in guests[2:]]
    for watcher in watchers:
        watcher.start()
    for watcher in watchers:
        watcher.join()
    for guest, name in zip(guests[2:], ("without a pause", "without a pause, keepalive on")):
        longest, silent = gaps[guest]
        lines.append(f"info the server sends {name}: longest gap {longest:.1f} s, "
                     f"then nothing for {silent:.1f} s")
    judge(gaps[guests[3]][1] < 1, "with keepalive on in the guest it goes on by itself")
    guests[2].sendall(b"here")
    judge(receives(guests[2], 15), "without, it goes on once the guest sends")
    stop.set()
    guests[0].sendall(b"again")
    judge(receives(servers[0], 5), "the guest sends: it gets through")
    servers[0].sendall(b"again")
    judge(receives(guests[0], 5), "and the answer arrives")
    servers[1].sendall(b"alone")
    judge(not receives(guests[1], 5), "only the server sends: refused, nobody knows who asked")
    guests[1].sendall(b"here")
    judge(receives(guests[1], 15), "until the guest sends: then what was held back arrives")
    with open(os.path.join(directory, "tcp"), "w") as handle:
        handle.write("\n".join(lines) + "\n")


main()
