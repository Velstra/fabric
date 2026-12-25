#!/usr/bin/env python3
"""Frames no ordinary socket sends, for `overlay_port_rules` in run.sh.

    tunnel-probe.py send DEV SMAC DMAC NAME,NAME   on the far side of the tunnel
    tunnel-probe.py listen DEV                     prints the names that arrive until SIGTERM
"""
import re
import signal
import socket
import struct
import sys

S4, D4 = "192.168.100.2", "192.168.100.1"
S6, D6 = "fd00:100::2", "fd00:100::1"
C, S = 0x8100, 0x88A8
# name: (VLAN tags from the outside in, what is behind them)
TAGGED = {
    "ctag4": ([(C, 7)], 4), "ctag6": ([(C, 7)], 6),
    "stag4": ([(S, 7)], 4), "stag6": ([(S, 7)], 6),
    "stacked4": ([(S, 7), (C, 8)], 4), "stacked6": ([(S, 7), (C, 8)], 6),
    # A receiver takes a tag for VLAN 0 off and treats the frame as untagged.
    "prio4": ([(C, 0)], 4), "prio6": ([(C, 0)], 6),
    "deep4": ([(S, 7), (C, 8), (C, 9)], 4),
    "ctag-lldp": ([(C, 7)], 0x88CC),
}


def csum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def udp(payload, sport=7001, dport=7000):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def ipv4(body):
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), 0, 0, 64, 17, 0)
    head += socket.inet_aton(S4) + socket.inet_aton(D4)
    return head[:10] + struct.pack("!H", csum(head)) + head[12:] + body


def ipv6(src, dst, proto, body):
    addresses = socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
    return struct.pack("!IHBB", 6 << 28, len(body), proto, 64) + addresses + body


def too_big(mark, sport):
    """The path cannot carry what the tenant sent from `sport`."""
    quoted = ipv6(D6, S6, 17, udp(mark, sport, 5000))
    body = struct.pack("!BBHI", 2, 0, 0, 1280) + quoted
    pseudo = socket.inet_pton(socket.AF_INET6, S6) + socket.inet_pton(socket.AF_INET6, D6)
    pseudo += struct.pack("!II", len(body), 58)
    return ipv6(S6, D6, 58, body[:2] + struct.pack("!H", csum(pseudo + body)) + body[4:])


def frame(name, smac, dmac):
    mark = b"<" + name.encode() + b">"
    head = bytes.fromhex(dmac.replace(":", "")) + bytes.fromhex(smac.replace(":", ""))
    if name == "too-big":
        return head + b"\x86\xdd" + too_big(mark, 40000)
    if name == "too-big-stray":
        return head + b"\x86\xdd" + too_big(mark, 40001)
    tags, inner = TAGGED[name]
    for kind, vlan in tags:
        head += struct.pack("!HH", kind, vlan)
    if inner == 4:
        return head + b"\x08\x00" + ipv4(udp(mark))
    if inner == 6:
        return head + b"\x86\xdd" + ipv6(S6, D6, 17, udp(mark))
    return head + struct.pack("!H", inner) + mark + bytes(40)


def main():
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    raw.bind((sys.argv[2], 0))
    if sys.argv[1] == "send":
        for name in sys.argv[5].split(","):
            raw.send(frame(name, sys.argv[3], sys.argv[4]))
        return
    raw.settimeout(0.2)
    print("ready", file=sys.stderr, flush=True)
    seen, running = [], [True]
    signal.signal(signal.SIGTERM, lambda *_: running.clear())
    while running:
        try:
            data, sender = raw.recvfrom(4096)
        except TimeoutError:
            continue
        if sender[2] == socket.PACKET_OUTGOING:
            continue
        for mark in re.findall(rb"<([a-z0-9-]+)>", data):
            if mark.decode() not in seen:
                seen.append(mark.decode())
    print(*seen)


main()
