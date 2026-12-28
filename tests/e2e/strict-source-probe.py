#!/usr/bin/env python3
"""UDP with any source address, over an Ethernet link or a tun device.

receive IPV4 IPV6 FILE       write a line with the payload of each datagram
send DEV MAC SOURCE TAG N    N datagrams; MAC is the receiver's, or - for a tun device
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
TARGETS = {4: "10.10.50.254", 6: "fd50::fe"}
TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454CA, 0x0001, 0x1000


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def packet(source, tag):
    source = ipaddress.ip_address(source)
    target = ipaddress.ip_address(TARGETS[source.version])
    length = 8 + len(tag)
    pseudo = source.packed + target.packed + struct.pack("!IHBB", length, 0, 0, 17)
    udp = struct.pack("!HHHH", 4000, PORT, length, 0) + tag
    udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp) or 0xFFFF) + udp[8:]
    if source.version == 6:
        return struct.pack("!IHBB", 6 << 28, length, 17, 64) + source.packed + target.packed + udp
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + length, 1, 0, 64, 17, 0)
    head += source.packed + target.packed
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:] + udp


def send(device, mac, source, tag, count):
    data = packet(source, tag.encode())
    if mac == "-":
        tun = os.open("/dev/net/tun", os.O_RDWR)
        fcntl.ioctl(tun, TUNSETIFF, struct.pack("16sH22x", device.encode(), IFF_TUN | IFF_NO_PI))
        for _ in range(int(count)):
            os.write(tun, data)
        return
    kind = b"\x86\xdd" if ":" in source else b"\x08\x00"
    frame = bytes.fromhex(mac.replace(":", "")) + b"\x02\0\0\0\0\x09" + kind + data
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as raw:
        raw.bind((device, 0))
        for _ in range(int(count)):
            raw.send(frame)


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


{"send": send, "receive": receive, "reload": reload}[sys.argv[1]](*sys.argv[2:])
