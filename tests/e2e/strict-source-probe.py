#!/usr/bin/env python3
"""Packets with any source address, over an Ethernet link or a tun device.

receive IPV4 IPV6 FILE       write a line with the payload of each datagram
send DEV MAC SOURCE TAG N    N datagrams; MAC is the receiver's, or - for a tun device
tunnel DEV MAC SOURCE TARGET INNER NAME   a tunnel packet with a frame for the MAC address
                             INNER, that tunnel-probe.py knows as NAME
part DEV MAC SOURCE TARGET first|later|whole NAME N   N GRE packets that tunnel-probe.py knows as
                             NAME, each whole or as this fragment of the same datagram
reload SOCKET                have the agent read its configuration again
"""

import fcntl
import ipaddress
import os
import selectors
import socket
import struct
import sys

PORT = 9150
SEGMENT = 5000
TARGETS = {4: "10.10.50.254", 6: "fd50::fe"}
TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454CA, 0x0001, 0x1000


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ip(source, target, proto, body, identity=1, fragment=0):
    source, target = ipaddress.ip_address(source), ipaddress.ip_address(target)
    addresses = source.packed + target.packed
    if source.version == 6:
        return struct.pack("!IHBB", 6 << 28, len(body), proto, 64) + addresses + body
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), identity, fragment, 64, proto, 0) + addresses
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:] + body


def udp(source, target, port, body):
    length = 8 + len(body)
    addresses = ipaddress.ip_address(source).packed + ipaddress.ip_address(target).packed
    pseudo = addresses + struct.pack("!IHBB", length, 0, 0, 17)
    head = struct.pack("!HHH", 4000, port, length)
    total = checksum(pseudo + head + b"\0\0" + body) or 0xFFFF
    return ip(source, target, 17, head + struct.pack("!H", total) + body)


def mac(text):
    return bytes.fromhex(text.replace(":", ""))


def put(device, to, data, count=1):
    """Have `data` arrive over the tun device, or send it to the MAC address `to`."""
    if to == "-":
        tun = os.open("/dev/net/tun", os.O_RDWR)
        fcntl.ioctl(tun, TUNSETIFF, struct.pack("16sH22x", device.encode(), IFF_TUN | IFF_NO_PI))
        for _ in range(count):
            os.write(tun, data)
        return
    kind = b"\x86\xdd" if data[0] >> 4 == 6 else b"\x08\x00"
    if to.endswith("+0"):  # in a tag for VLAN 0, which the kernel takes off
        to, kind = to[:-2], b"\x81\x00\x00\x00" + kind
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as raw:
        raw.bind((device, 0))
        for _ in range(count):
            raw.send(mac(to) + b"\x02\0\0\0\0\x09" + kind + data)


def send(device, to, source, tag, count):
    target = TARGETS[ipaddress.ip_address(source).version]
    put(device, to, udp(source, target, PORT, tag.encode()), int(count))


def tunnel(device, to, source, target, inner_mac, name):
    """As another node sends it: VXLAN over IPv4, SRv6 over IPv6."""
    inner = mac(inner_mac) + b"\x02\0\0\0\x0b\x02" + b"\x08\x00"
    inner += udp("192.168.100.2", "192.168.100.1", 7000, f"<{name}>".encode())
    if ":" in source:
        put(device, to, ip(source, target, 143, inner))
    else:
        shim = struct.pack("!II", 0x08000000, SEGMENT << 8)
        put(device, to, udp(source, target, 4789, shim + inner))


def part(device, to, source, target, which, name, count):
    """GRE: a protocol without ports, so a fragment differs from the whole in little."""
    body = struct.pack("!HH", 0, 0x0800) + f"<{name}>".encode()
    body += b"\0" * (64 - len(body))
    # More follow, or 64 bytes were before.
    identity, fragment = {"whole": (1, 0), "first": (77, 0x2000), "later": (77, 8)}[which]
    put(device, to, ip(source, target, 47, body, identity, fragment), int(count))


def receive(v4, v6, path):
    ready = selectors.DefaultSelector()
    for family, address in ((socket.AF_INET, v4), (socket.AF_INET6, v6)):
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.bind((address, PORT))
        ready.register(sock, selectors.EVENT_READ)
    with open(path, "w", buffering=1) as got:
        while True:
            for key, _ in ready.select():
                print(key.fileobj.recv(100).decode(), file=got)


def reload(path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
        control.settimeout(30)
        control.connect(path)
        control.sendall(b"reload\n")
        print(control.recv(256).decode().strip())


COMMANDS = {"send": send, "tunnel": tunnel, "part": part, "receive": receive, "reload": reload}
COMMANDS[sys.argv[1]](*sys.argv[2:])
