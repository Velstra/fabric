#!/usr/bin/env python3
"""Whether connections come up, for priority-tags.sh.

priority-tags-probe.py tcp CLIENT SERVER ADDRESS PORT...   prints open or closed for each port
priority-tags-probe.py udp CLIENT SERVER ADDRESS PORT      sends ten datagrams and prints how many arrive
CLIENT and SERVER are network namespaces.
"""

import ctypes
import socket
import sys
import threading
import time

NEWNET = 0x40000000


def enter(name):
    with open(f"/run/netns/{name}", "rb") as handle:
        if ctypes.CDLL(None, use_errno=True).setns(handle.fileno(), NEWNET):
            raise OSError(ctypes.get_errno(), name)


def family(address):
    return socket.AF_INET6 if ":" in address else socket.AF_INET


def serve(server):
    try:
        peer, _ = server.accept()
        peer.settimeout(2)
        peer.sendall(peer.recv(16))
    except OSError:
        pass


def connect(address, port, results):
    with socket.socket(family(address)) as sock:
        sock.settimeout(1.5)
        try:
            sock.connect((address, port))
            sock.sendall(b"probe")
            results[port] = "open" if sock.recv(16) == b"probe" else "closed"
        except OSError:
            results[port] = "closed"


def tcp(client, server, address, *ports):
    ports = [int(port) for port in ports]
    results = {}
    enter(server)
    listeners = []
    for port in ports:
        sock = socket.socket(family(address))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", port))
        sock.listen()
        sock.settimeout(2)
        listeners.append(sock)
    threads = [threading.Thread(target=serve, args=(sock,)) for sock in listeners]
    for thread in threads:
        thread.start()
    enter(client)
    # A thread takes the namespace of the one that starts it.
    clients = [threading.Thread(target=connect, args=(address, port, results)) for port in ports]
    for thread in clients:
        thread.start()
    for thread in threads + clients:
        thread.join()
    print(*(results[port] for port in ports))


def udp(client, server, address, port):
    enter(server)
    receiver = socket.socket(family(address), socket.SOCK_DGRAM)
    receiver.bind(("", int(port)))
    receiver.setblocking(False)
    enter(client)
    sender = socket.socket(family(address), socket.SOCK_DGRAM)
    for _ in range(10):
        sender.sendto(b"probe", (address, int(port)))
        time.sleep(0.02)
    time.sleep(0.2)
    count = 0
    try:
        while receiver.recv(16):
            count += 1
    except BlockingIOError:
        pass
    print(count)


{"tcp": tcp, "udp": udp}[sys.argv[1]](*sys.argv[2:])
