#!/usr/bin/env python3
"""Count which packets get through, for as long as something else happens.

  probe.py serve PORT               answer TCP and UDP on PORT
  probe.py ask PORT ADDRESS...      try both on every address until SIGTERM,
                                    then print "<proto> <address> <answers>"
  probe.py window PORT ADDRESS      send UDP every 5 ms until SIGTERM, then print the
                                    ms between the first and the last one answered
  probe.py refused PROTO ADDRESS PORT   whether the port says at once that it is closed
  probe.py flood PORT ADDRESS       send UDP every 2 ms, whatever becomes of it
  probe.py heard PORT               until SIGTERM, then print for every sender when the
                                    first and the last packet that arrived was sent,
                                    and the longest time without one between them
  probe.py stream PORT ADDRESS      send a UDP packet every ms until SIGTERM, then print
                                    how many
  probe.py count PORT               print `ready`, and after SIGTERM how many of them arrived
  probe.py now                      the time as `heard` prints it
  probe.py tick PORT                send whoever connects one byte every 0.1 s
  probe.py follow PORT ADDRESS      connect once and copy what comes to stdout
  probe.py gate PATH VALUE          write entry 0 of the BPF array pinned at PATH
  probe.py gates DIRECTORY VALUE    the same for every APPLY_STATE below it, until
                                    SIGTERM
  probe.py names ADDRESS                be a name server, ADDRESS its only answer
  probe.py crowd INTERFACE              leave no place for a program at its egress
  probe.py notified PATH COMMAND... be the service manager at PATH: print its
                                    messages, after COMMAND when it is ready
"""
import ctypes
import glob
import os
import platform
import select
import signal
import socket
import struct
import subprocess
import sys
import time

INTERVAL = 0.02
PATIENCE = 0.5
SO_RCVBUFFORCE = 33
SYS_BPF = {"x86_64": 321, "aarch64": 280}
BPF_MAP_UPDATE_ELEM = 2
BPF_PROG_LOAD = 5
BPF_OBJ_GET = 7
BPF_LINK_CREATE = 28
BPF_PROG_TYPE_SCHED_CLS = 3
BPF_TCX_EGRESS = 47
MAX_PROGRAMS = 64  # of the kernel, for one interface and direction


def refused(proto, address, port):
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, kind) as client:
        client.settimeout(0.8)  # TCP asks again after a second
        try:
            client.connect((address, port))
            client.send(b"x" * 200)
            client.recv(1)
        except ConnectionRefusedError:
            return True
        except OSError:
            pass
        return False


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


def window(port, address):
    running = [True]
    signal.signal(signal.SIGTERM, lambda *_: running.clear())
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.connect((address, port))
    udp.setblocking(False)
    answered = []
    while running:
        try:
            udp.send(struct.pack("d", time.monotonic()))
        except OSError:
            pass
        time.sleep(0.005)
        try:
            while data := udp.recv(64):
                answered.append(struct.unpack("d", data)[0])
        except OSError:
            pass
    print(round((max(answered) - min(answered)) * 1000) if answered else 0)


def flood(port, address):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    while True:
        try:
            udp.sendto(struct.pack("d", time.monotonic()), (address, port))
        except OSError:
            pass  # its interface is not there yet
        time.sleep(0.002)


def heard(port):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", port))
    udp.settimeout(0.1)
    running = [True]
    signal.signal(signal.SIGTERM, lambda *_: running.clear())
    senders = {}
    while running:
        try:
            data, (sender, _) = udp.recvfrom(64)
        except TimeoutError:
            continue
        sent = struct.unpack("d", data)[0]
        first, last, silence = senders.get(sender, (sent, sent, 0))
        senders[sender] = (first, sent, max(silence, sent - last))
    for sender, (first, last, silence) in senders.items():
        print(sender, first, last, silence)


def stream(port, address):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    running = [True]
    signal.signal(signal.SIGTERM, lambda *_: running.clear())
    sent = 0
    while running:
        udp.sendto(struct.pack("d", time.monotonic()), (address, port))
        sent += 1
        time.sleep(0.001)
    print(sent)


def count(port):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 1 << 24)
    udp.bind(("0.0.0.0", port))
    udp.settimeout(0.1)
    print("ready", flush=True)
    running = [True]
    signal.signal(signal.SIGTERM, lambda *_: running.clear())
    arrived = 0
    while running:
        try:
            udp.recv(64)
            arrived += 1
        except TimeoutError:
            continue
    print(arrived)


def names(address):
    """Be a name server that knows one address for every name."""
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("0.0.0.0", 53))
    while True:
        query, peer = server.recvfrom(512)
        end = query.index(0, 12) + 5  # the name, its type and its class
        is_a = query[end - 3] == 1
        reply = query[:2] + struct.pack(">HHHHH", 0x8180, 1, int(is_a), 0, 0) + query[12:end]
        if is_a:
            reply += struct.pack(">HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(address)
        server.sendto(reply, peer)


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


def bpf(command, attributes):
    libc = ctypes.CDLL(None, use_errno=True)
    result = libc.syscall(SYS_BPF[platform.machine()], command, attributes, len(attributes))
    if result < 0:
        raise OSError(ctypes.get_errno(), f"bpf command {command}")
    return result


def address(buffer):
    return ctypes.cast(buffer, ctypes.c_void_p).value


def crowd(interface):
    """Take every place for a program at the egress of `interface`."""
    # r0 = -1, which hands the packet to the next program; exit
    code = ctypes.create_string_buffer(struct.pack("BBhiBBhi", 0xB7, 0, 0, -1, 0x95, 0, 0, 0))
    license = ctypes.create_string_buffer(b"GPL")
    program = struct.pack("IIQQ", BPF_PROG_TYPE_SCHED_CLS, 2, address(code), address(license))
    index = socket.if_nametoindex(interface)
    links = []
    for _ in range(MAX_PROGRAMS):
        loaded = bpf(BPF_PROG_LOAD, program)
        try:
            target = struct.pack("IIIIQQ", loaded, index, BPF_TCX_EGRESS, 0, 0, 0)
            links.append(bpf(BPF_LINK_CREATE, target))
        except OSError:
            break
    print(len(links), flush=True)
    signal.pause()


def gate(path, value):
    """Leave the data plane as an agent does that dies during an update."""
    name = ctypes.create_string_buffer(path.encode())
    key, entry = ctypes.create_string_buffer(4), ctypes.create_string_buffer(4)
    struct.pack_into("I", entry, 0, value)
    fd = bpf(BPF_OBJ_GET, struct.pack("QII", address(name), 0, 0))
    bpf(BPF_MAP_UPDATE_ELEM, struct.pack("IIQQQ", fd, 0, address(key), address(entry), 0))
    return fd


def gates(directory, value):
    """Keep the gates of every agent under `directory` as they are for `gate`."""
    while True:
        for path in glob.glob(f"{directory}/**/APPLY_STATE", recursive=True):
            try:
                fd = gate(path, value)
                os.close(fd)
            except OSError:
                pass  # the agent removed it


def notified(path, command):
    manager = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    manager.bind(path)
    while True:
        message = manager.recv(1024).decode()
        if "READY=1" in message:
            subprocess.run(command, check=False)
        print(message, flush=True)


match sys.argv[1:]:
    case ["serve", port]:
        serve(int(port))
    case ["ask", port, *addresses]:
        ask(int(port), addresses)
    case ["window", port, address]:
        window(int(port), address)
    case ["refused", proto, address, port]:
        sys.exit(not refused(proto, address, int(port)))
    case ["flood", port, address]:
        flood(int(port), address)
    case ["heard", port]:
        heard(int(port))
    case ["stream", port, address]:
        stream(int(port), address)
    case ["count", port]:
        count(int(port))
    case ["now"]:
        print(time.monotonic())
    case ["names", address]:
        names(address)
    case ["tick", port]:
        tick(int(port))
    case ["follow", port, address]:
        follow(int(port), address)
    case ["gate", path, value]:
        gate(path, int(value))
    case ["gates", directory, value]:
        gates(directory, int(value))
    case ["crowd", interface]:
        crowd(interface)
    case ["notified", path, *command]:
        notified(path, command)
    case _:
        sys.exit(__doc__)
