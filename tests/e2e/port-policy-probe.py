#!/usr/bin/env python3
"""Packets and listener for port-policy.sh. Standard library only.

    port-policy-probe.py listen DEV SECONDS
        print the name of every probe that reaches DEV, one per line
    port-policy-probe.py send DEV --smac M --dmac M --src4 A --dst4 A \
        --src6 A --dst6 A [--only NAME,NAME] [--encap KIND ...]
        send one frame per probe, optionally inside an overlay header

The frames are built here instead of by the sender's own IP stack. A probe then
needs neither ARP nor ND, and a refused packet cannot be confused with an
address that did not resolve.
"""

import argparse
import socket
import struct
import sys
import time

MARK = b"velstra-port-policy:"

# name -> (family, protocol, source port, destination port, TCP flags)
SYN, SYNACK = 0x02, 0x12
PROBES = {
    "icmp4": (4, "icmp", 0, 0, 0),
    "udp4-53": (4, "udp", 40053, 53, 0),
    "tcp4-80": (4, "tcp", 40080, 80, SYN),
    "tcp4-22": (4, "tcp", 40022, 22, SYN),
    "icmp6": (6, "icmp", 0, 0, 0),
    "udp6-53": (6, "udp", 40053, 53, 0),
    "tcp6-80": (6, "tcp", 40080, 80, SYN),
    "tcp6-22": (6, "tcp", 40022, 22, SYN),
}
# A connection the protected guest opens, and the answer to it. `peer` is UDP
# between two equal ports, where either side may send first.
FLOWS = {
    "open4": (4, "tcp", 41000, 9000, SYN),
    "reply4": (4, "tcp", 9000, 41000, SYNACK),
    "open6": (6, "tcp", 41000, 9000, SYN),
    "reply6": (6, "tcp", 9000, 41000, SYNACK),
    "peer4": (4, "udp", 4500, 4500, 0),
    "peer6": (6, "udp", 4500, 4500, 0),
}


def mac(text):
    return bytes.fromhex(text.replace(":", ""))


def csum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4(src, dst, proto, payload):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0, src, dst)
    return head[:10] + struct.pack("!H", csum(head)) + head[12:] + payload


def ipv6(src, dst, proto, payload):
    return struct.pack("!IHBB16s16s", 6 << 28, len(payload), proto, 64, src, dst) + payload


def packet(name, spec, src, dst):
    family, kind, sport, dport, flags = spec
    data = MARK + name.encode() + b"\n"
    if kind == "icmp":
        number = 1 if family == 4 else 58
        kind8 = 8 if family == 4 else 128
        l4, at = struct.pack("!BBHHH", kind8, 0, 0, 77, 1) + data, 2
    elif kind == "udp":
        number, at = 17, 6
        l4 = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    else:
        number, at = 6, 16
        ack = 1 if flags & 0x10 else 0
        l4 = struct.pack("!HHIIBBHHH", sport, dport, 1, ack, 0x50, flags, 64240, 0, 0) + data
    pseudo = b""
    if family == 6:
        pseudo = src + dst + struct.pack("!II", len(l4), number)
    elif number != 1:
        pseudo = src + dst + struct.pack("!BBH", 0, number, len(l4))
    value = csum(pseudo + l4) or 0xFFFF
    l4 = l4[:at] + struct.pack("!H", value) + l4[at + 2 :]
    return (ipv4 if family == 4 else ipv6)(src, dst, number, l4)


def wrap(args, inner):
    ether = mac(args.outer_dmac) + mac(args.outer_smac)
    if args.encap == "srv6":
        src = socket.inet_pton(socket.AF_INET6, args.outer_src)
        dst = socket.inet_pton(socket.AF_INET6, args.outer_dst)
        return ether + b"\x86\xdd" + ipv6(src, dst, 143, inner)
    if args.encap == "vxlan":
        port, shim = 4789, struct.pack("!II", 0x08000000, args.vni << 8)
    else:
        port, shim = 6081, struct.pack("!HHI", 0, 0x6558, args.vni << 8)
    udp = struct.pack("!HHHH", 50000, port, 16 + len(inner), 0) + shim + inner
    src, dst = socket.inet_aton(args.outer_src), socket.inet_aton(args.outer_dst)
    return ether + b"\x08\x00" + ipv4(src, dst, 17, udp)


def send(args):
    known = {**PROBES, **FLOWS}
    names = args.only.split(",") if args.only else list(PROBES)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((args.dev, 0))
    for name in names:
        spec = known[name]
        family = socket.AF_INET if spec[0] == 4 else socket.AF_INET6
        src, dst = (args.src4, args.dst4) if spec[0] == 4 else (args.src6, args.dst6)
        body = packet(name, spec, socket.inet_pton(family, src), socket.inet_pton(family, dst))
        ethertype = b"\x08\x00" if spec[0] == 4 else b"\x86\xdd"
        frame = mac(args.dmac) + mac(args.smac) + ethertype + body
        sock.send(wrap(args, frame) if args.encap else frame)
        time.sleep(0.01)


def listen(args):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sock.bind((args.dev, 0))
    sock.settimeout(0.1)
    print("ready", file=sys.stderr, flush=True)
    seen, end = set(), time.monotonic() + args.seconds
    while time.monotonic() < end:
        try:
            frame, address = sock.recvfrom(65535)
        except socket.timeout:
            continue
        if address[2] == socket.PACKET_OUTGOING or MARK not in frame:
            continue
        seen.add(frame.split(MARK, 1)[1].split(b"\n", 1)[0].decode())
    print("\n".join(sorted(seen)))


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    one = sub.add_parser("listen")
    one.add_argument("dev")
    one.add_argument("seconds", type=float)
    two = sub.add_parser("send")
    two.add_argument("dev")
    for name in ("smac", "dmac", "src4", "dst4", "src6", "dst6"):
        two.add_argument("--" + name, required=True)
    two.add_argument("--only")
    two.add_argument("--encap", choices=("vxlan", "geneve", "srv6"))
    two.add_argument("--vni", type=int)
    for name in ("outer-smac", "outer-dmac", "outer-src", "outer-dst"):
        two.add_argument("--" + name)
    args = parser.parse_args()
    (listen if args.command == "listen" else send)(args)


main()
