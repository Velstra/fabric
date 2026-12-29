#!/usr/bin/env python3
"""Whether connections come up, for priority-tags.sh.

priority-tags-probe.py tcp CLIENT SERVER ADDRESS PORT...   prints open or closed for each port
priority-tags-probe.py udp CLIENT SERVER ADDRESS PORT      sends ten datagrams and prints how many arrive
priority-tags-probe.py arp CLIENT DEVICE LISTEN SOURCE ADDRESS
    asks for ADDRESS over DEVICE and prints whether LISTEN, the device below the tags, hears the answer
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


def arp(client, device, listen, source, address):
    enter(client)
    listener = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
    listener.bind((listen, 0x0806))
    sender = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sender.bind((device, 0))
    own = sender.getsockname()[4]
    source, address = socket.inet_aton(source), socket.inet_aton(address)
    request = b"\x00\x01\x08\x00\x06\x04\x00\x01" + own + source + bytes(6) + address
    sender.send(b"\xff" * 6 + own + b"\x08\x06" + request)
    end = time.monotonic() + 1
    while (left := end - time.monotonic()) > 0:
        listener.settimeout(left)
        try:
            frame = listener.recv(128)
        except TimeoutError:
            break
        if frame[20:22] == b"\x00\x02" and frame[28:32] == address:
            print("answered")
            return
    print("silent")


{"tcp": tcp, "udp": udp, "arp": arp}[sys.argv[1]](*sys.argv[2:])
