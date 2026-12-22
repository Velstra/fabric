#!/usr/bin/env python3
"""TCP connections across the replacement of the agent, for port-state.sh.

    port-state-tcp.py SERVER-NS GUEST-NS SERVER-ADDRESS DIRECTORY

The guest opens three connections to a server on its host and `open` appears in
DIRECTORY. Once `replaced` appears there, one is used by the guest, one by the
server alone, and on the third the server sends without a pause throughout.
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


def main():
    server_ns, guest_ns, address, directory = sys.argv[1:]
    lines = []

    def judge(good, text):
        lines.append(("ok " if good else "bad ") + text)

    enter(server_ns)
    listener = socket.create_server((address, PORT))
    enter(guest_ns)
    guests, servers = [], []
    for _ in range(3):
        guests.append(socket.create_connection((address, PORT), timeout=5))
        servers.append(listener.accept()[0])
    for guest, server in zip(guests, servers):
        guest.sendall(b"hello")
        server.recv(16)
        server.sendall(b"hello")
        judge(receives(guest, 5), "a connection through the older agent works")
    stop = threading.Event()
    threading.Thread(target=stream, args=(servers[2], stop), daemon=True).start()
    open(os.path.join(directory, "open"), "w").close()
    last, longest = time.monotonic(), 0.0
    guests[2].settimeout(0.05)
    until = None
    while until is None or time.monotonic() < until:
        if until is None and os.path.exists(os.path.join(directory, "replaced")):
            until = time.monotonic() + 8
        try:
            guests[2].recv(65536)
            now = time.monotonic()
            longest, last = max(longest, now - last), now
        except socket.timeout:
            pass
    silent = time.monotonic() - last
    lines.append(f"info the server sends without a pause: longest gap {longest:.1f} s, "
                 f"then nothing for {silent:.1f} s")
    guests[2].sendall(b"here")
    judge(receives(guests[2], 15), "it goes on once the guest sends")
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
