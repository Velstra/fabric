#!/usr/bin/env python3
"""Traffic for bond.sh. Clients and servers sit in network namespaces.

    bond-probe.py udp CLIENT SERVER ADDRESS PORT [SOURCE]
        ten datagrams; prints how many arrived and how many were answered
    bond-probe.py tcp CLIENT SERVER ADDRESS PORT
        some megabytes each way in large segments; prints "ok PEER" or the error
    bond-probe.py stream CLIENT SERVER ADDRESS SECONDS PORT...
        a datagram per millisecond and port; prints for each port how many
        arrived and the longest time without one, in milliseconds
    bond-probe.py hook SOCKET INTERFACE
        how the agent says it is attached: the mode, and "warning" or "error"
    bond-probe.py query SOCKET WORDS
        the agent's answer
    bond-probe.py hold PIN...
        keep what is pinned there open until killed; prints "open" once it is
"""

import ctypes
import json
import multiprocessing
import os
import platform
import socket
import subprocess
import sys
import threading
import time

NEWNET = 0x40000000
SIZE = 4_000_000


def enter(name):
    with open(f"/run/netns/{name}", "rb") as handle:
        if ctypes.CDLL(None, use_errno=True).setns(handle.fileno(), NEWNET):
            raise OSError(ctypes.get_errno(), name)


def bound(namespace, address, port, kind):
    enter(namespace)
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, kind)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind(("", port))
    return sock


def client(namespace, address, kind, source=None):
    enter(namespace)
    sock = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, kind)
    if source:
        sock.setsockopt(socket.IPPROTO_IP, 15, 1)  # IP_FREEBIND: the address may be anyone's
        sock.bind((source, 0))
    return sock


def drain(sock):
    packets = []
    while True:
        try:
            packets.append(sock.recvfrom(2048))
        except (BlockingIOError, socket.timeout):
            return packets


def udp(there, here, address, port, source=None):
    server = bound(here, address, int(port), socket.SOCK_DGRAM)
    sender = client(there, address, socket.SOCK_DGRAM, source)
    server.setblocking(False)
    sender.setblocking(False)
    arrived = 0
    for _ in range(10):
        sender.sendto(b"probe", (address, int(port)))
        time.sleep(0.03)
        for data, peer in drain(server):
            arrived += 1
            server.sendto(data, peer)
    time.sleep(0.2)
    print(arrived, len(drain(sender)))


def take(sock, size):
    left = size
    while left:
        data = sock.recv(min(left, 1 << 20))
        if not data:
            raise OSError(f"closed {left} bytes too early")
        if data.strip(b"x"):
            raise OSError("not what was sent")
        left -= len(data)


def tcp(there, here, address, port):
    # A veth whose other end runs native XDP takes 256 packets and drops the rest
    # of a segment it had to split. The sender then does not know that a part of
    # it arrived, and the connection hangs. So never have that much on the way.
    room = (socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 16)
    server = bound(here, address, int(port), socket.SOCK_STREAM)
    server.setsockopt(*room)
    server.listen()
    server.settimeout(10)
    result = []

    def serve():
        try:
            sock, peer = server.accept()
            sock.settimeout(10)
            take(sock, SIZE)
            sock.sendall(b"x" * SIZE)
            result.append(peer[0])
        except OSError as error:
            result.append(f"server: {error}")

    thread = threading.Thread(target=serve)
    thread.start()
    try:
        sock = client(there, address, socket.SOCK_STREAM)
        sock.setsockopt(*room)
        sock.settimeout(10)
        sock.connect((address, int(port)))
        sock.sendall(b"x" * SIZE)
        take(sock, SIZE)
        thread.join()
        print("ok", result[0])
    except OSError as error:
        thread.join()
        print("failed:", error, *result)


def stream(there, here, address, seconds, *ports):
    servers = {int(p): bound(here, address, int(p), socket.SOCK_DGRAM) for p in ports}
    sender = client(there, address, socket.SOCK_DGRAM)
    start = time.monotonic()
    last = dict.fromkeys(servers, start)
    count = dict.fromkeys(servers, 0)
    gap = dict.fromkeys(servers, 0.0)
    for server in servers.values():
        server.setblocking(False)
    while (now := time.monotonic()) < start + float(seconds):
        for port, server in servers.items():
            try:
                sender.sendto(b"probe", (address, port))
            except OSError:
                pass  # no route while the links change
            if drain(server):
                count[port] += 1
                gap[port] = max(gap[port], now - last[port])
                last[port] = now
        time.sleep(0.001)
    for port in servers:
        longest = max(gap[port], time.monotonic() - last[port])
        print(port, count[port], round(longest * 1000))


def query(path, words):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect(path)
        sock.sendall(words.encode() + b"\n")
        sock.shutdown(socket.SHUT_WR)
        return sock.makefile().read()


def hook(path, interface):
    answer = json.loads(query(path, "hooks"))[interface]
    print(answer.pop("xdp"), *answer)


def both(there, here, address, port, seconds, flows):
    # Both ends of every flow send as fast as they can, from processes of their own,
    # so that several CPUs work on the same connection. How many answers arrived.
    end = time.monotonic() + float(seconds)

    def send(sock):
        while time.monotonic() < end:
            for _ in range(100):
                try:
                    sock.send(b"x")
                except OSError:
                    pass

    def receive(sock, result):
        sock.settimeout(0.05)
        while time.monotonic() < end:
            try:
                sock.recv(16)
                result.value += 1
            except OSError:
                pass

    workers, results = [], []
    for number in range(int(flows)):
        server = bound(here, address, int(port) + number, socket.SOCK_DGRAM)
        sock = client(there, address, socket.SOCK_DGRAM)
        sock.connect((address, int(port) + number))
        sock.send(b"x")
        server.settimeout(5)
        server.connect(server.recvfrom(16)[1])
        results.append(multiprocessing.Value("Q", 0))
        for what in ((send, sock), (send, server), (receive, sock, results[-1])):
            workers.append(multiprocessing.Process(target=what[0], args=what[1:]))
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    print(sum(result.value for result in results))


def listed(there, here, kind, path, command, *addresses):
    # The client of every flow and its server send as fast as they can, from
    # processes of their own, two flows to each address. After 15 seconds the agent
    # gets the command. How much the servers got before it, and how much from a
    # second after it.
    kind = {"udp": socket.SOCK_DGRAM, "tcp": socket.SOCK_STREAM}[kind]
    before, after, stop = (multiprocessing.Value("Q", 0) for _ in range(3))
    changed = multiprocessing.Value("d", 0.0)

    def send(sock):
        sock.settimeout(0.1)
        while not stop.value:
            for _ in range(100):
                try:
                    sock.send(b"x" * 16)
                except OSError:
                    break

    def receive(sock, counts):
        sock.settimeout(0.1)
        while not stop.value:
            try:
                if not sock.recv(1 << 16):
                    return
            except OSError:
                continue
            if not counts:
                continue
            count = after if changed.value else before
            if count is before or time.monotonic() > changed.value + 1:
                with count.get_lock():
                    count.value += 1

    workers = []
    for port, address in enumerate(addresses * 2, 9300):
        server = bound(here, address, port, kind)
        server.settimeout(5)
        sock = client(there, address, kind)
        sock.settimeout(5)
        if kind == socket.SOCK_STREAM:
            server.listen()
        sock.connect((address, port))
        if kind == socket.SOCK_STREAM:
            server = server.accept()[0]
        else:
            sock.send(b"x")
            server.connect(server.recvfrom(16)[1])
        for end in (sock, server):  # no more than a veth can queue
            end.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 16)
        for what in ((send, sock), (send, server), (receive, sock, False), (receive, server, True)):
            workers.append(multiprocessing.Process(target=what[0], args=what[1:]))
    for worker in workers:
        worker.start()
    time.sleep(15)
    answer = [query(path, line).strip() for line in command.split(";")][-1]
    changed.value = time.monotonic()
    time.sleep(6)
    stop.value = 1
    for worker in workers:
        worker.join()
    print(before.value, after.value, answer[:60])


def half(there, here, address, path, table):
    # The client opens a connection. Then the entry for what its server sends is
    # gone, as if a full table had evicted it, and the server sends first. Prints
    # how many entries were removed, whether both still get through, and how many
    # of five packets of the client arrive after a reload.
    def passes(source, target):
        source.send(b"x")
        try:
            return bool(target.recv(16))
        except OSError:
            return False

    server = bound(here, address, 9300, socket.SOCK_DGRAM)
    sock = client(there, address, socket.SOCK_DGRAM)
    for end in (server, sock):
        end.settimeout(1)
    sock.connect((address, 9300))
    sock.send(b"x")
    server.connect(server.recvfrom(16)[1])
    works = passes(server, sock)
    entries = subprocess.run(
        ["bpftool", "-j", "map", "dump", "id", table], check=True, capture_output=True
    ).stdout
    removed = 0
    for entry in json.loads(entries):
        key = bytes(int(byte, 16) for byte in entry["key"])
        if key[40] == socket.IPPROTO_UDP and int.from_bytes(key[36:38], "little") == 9300:
            command = ["bpftool", "map", "delete", "id", table, "key", "hex"]
            subprocess.run(command + [f"{byte:02x}" for byte in key], check=True)
            removed += 1
    works = works and passes(server, sock) and passes(sock, server)
    query(path, "reload")
    print(removed, "ok" if works else "broken", sum(passes(sock, server) for _ in range(5)))


def hold(*pins):
    libc = ctypes.CDLL(None, use_errno=True)
    number = {"x86_64": 321, "aarch64": 280}[platform.machine()]
    for pin in pins:
        path = ctypes.create_string_buffer(pin.encode())
        # BPF_OBJ_GET: the path, then no descriptor and no flags.
        attribute = (ctypes.c_uint64 * 2)(ctypes.addressof(path), 0)
        if libc.syscall(number, 7, attribute, 16) < 0:
            raise OSError(ctypes.get_errno(), pin)
    print("open", flush=True)
    while True:
        time.sleep(60)


{
    "listed": listed,
    "half": half,
    "udp": udp,
    "tcp": tcp,
    "stream": stream,
    "both": both,
    "hook": hook,
    "hold": hold,
    "query": lambda *words: print(query(*words), end=""),
}[sys.argv[1]](*sys.argv[2:])
