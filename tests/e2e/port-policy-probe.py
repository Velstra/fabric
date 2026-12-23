#!/usr/bin/env python3
"""Packets and listener for port-policy.sh. Standard library only.

    port-policy-probe.py listen DEV STOPFILE
        print the name of every probe that reaches DEV, one per line
    port-policy-probe.py send DEV --smac M --dmac M --src4 A --dst4 A \
        --src6 A --dst6 A [--only NAME,NAME] [--encap KIND ...]
        send one frame per probe, optionally inside an overlay header

`NAME@FORM` sends a probe in another form: `v0` in VLAN 0, `tags` behind three
tags, `snap` behind an LLC/SNAP header, `ext` with more extension headers in
front than anybody follows.

The frames are built here instead of by the sender's own IP stack. A probe then
needs neither ARP nor ND, and a refused packet cannot be confused with an
address that did not resolve.
"""

import argparse
import os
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
# One packet every policy lets in. It shows that the path is alive where all
# others are refused.
LIVE = {
    "live4": (4, "udp", 40777, 7777, 0),
    "live6": (6, "udp", 40777, 7777, 0),
}
# Frames a port must not receive whatever they look like: IP behind one or two
# VLAN tags, a chain of extension headers too long to follow, and a first
# fragment that ends before the ports. `ether` is not IP at all.
SHAPES = {
    "vlan4": (4, "tcp", 40022, 22, SYN),
    "vlan6": (6, "tcp", 40022, 22, SYN),
    "qinq4": (4, "tcp", 40022, 22, SYN),
    "qinq6": (6, "tcp", 40022, 22, SYN),
    "ext6": (6, "tcp", 40022, 22, SYN),
    "ext6-ok": (6, "tcp", 40080, 80, SYN),
    "frag6": (6, "tcp", 40022, 22, SYN),
    "ether": (0, "ether", 0, 0, 0),
    "nd6": (6, "nd", 0, 0, 0),
}
# ICMP errors. `err` quotes the connection the guest opened (`open`), `stray` a
# connection nobody opened.
ERRORS = {
    "err4": (4, "err", 41000, 9000, 0),
    "err6": (6, "err", 41000, 9000, 0),
    "stray4": (4, "err", 41001, 9000, 0),
    "stray6": (6, "err", 41001, 9000, 0),
}
# First packets that open nothing.
CRAFTED = {
    "rst4": (4, "tcp", 9000, 42000, 0x14),
    "ack4": (4, "tcp", 9000, 42000, 0x10),
    "rst6": (6, "tcp", 9000, 42000, 0x14),
    "ack6": (6, "tcp", 9000, 42000, 0x10),
}
# What the other side sends on the connection of CRAFTED.
BACK = {
    "back4": (4, "tcp", 42000, 9000, 0x10),
    "back6": (6, "tcp", 42000, 9000, 0x10),
}
# A neighbour's answer "this address is mine": for --src*, and for --claim*.
CLAIMS = {
    "arp-own": (4, "arp", 0, 0, 0),
    "arp-other": (4, "arp", 0, 0, 1),
    "arp-mac": (4, "arp", 0, 0, 2),
    "na-own": (6, "na", 0, 0, 0),
    "na-other": (6, "na", 0, 0, 1),
}
# What only a router says to its neighbours: "send through me", "send there".
ROUTER = {
    "ra6": (6, "router", 134, 0, 0),
    "redirect6": (6, "router", 137, 0, 0),
    "redirect4": (4, "redirect", 0, 0, 0),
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
    # DHCP: the request goes to everybody, the answer comes from one server.
    "asks4": (4, "udp", 68, 67, 0),
    "offer4": (4, "udp", 67, 68, 0),
    "asks6": (6, "udp", 546, 547, 0),
    "offer6": (6, "udp", 547, 546, 0),
    # A client looks at the port an answer comes to, not at where it is from.
    "lease4": (4, "udp", 1234, 68, 0),
    "lease6": (6, "udp", 1234, 546, 0),
}


def addresses(args, name, family):
    """Source and destination of one probe, as text."""
    if name in LIVE:
        source = args.live4 if family == 4 else args.live6
        ours, theirs = (args.src4, args.dst4) if family == 4 else (args.src6, args.dst6)
        return source or ours, theirs
    if name == "asks4":
        return "0.0.0.0", "255.255.255.255"
    if name == "asks6":
        return link_local(args.smac), "ff02::1:2"
    if name in ("offer6", "lease6"):
        return args.src6, link_local(args.dmac)
    return (args.src4, args.dst4) if family == 4 else (args.src6, args.dst6)


def link_local(address):
    """The link-local address a host derives from its MAC."""
    raw = mac(address)
    raw = bytes([raw[0] ^ 2]) + raw[1:3] + b"\xff\xfe" + raw[3:]
    return socket.inet_ntop(socket.AF_INET6, b"\xfe\x80" + bytes(6) + raw)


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


def options(count, last, text=b""):
    """`count` destination-options headers in front of protocol `last`, the
    last one with `text` in its padding."""
    chain = b"".join(bytes([60, 0, 1, 4, 0, 0, 0, 0]) for _ in range(count - 1))
    padding = text.ljust(-(len(text) + 4) % 8 + len(text), b"\0")
    return chain + bytes([last, (len(padding) + 4) // 8 - 1, 1, len(padding)]) + padding


def error(family, name, src, dst, sport, dport):
    """An ICMP "packet too big" about the TCP segment dst:sport -> src:dport."""
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, SYN, 64240, 0, 0)
    data = MARK + name.encode() + b"\n"
    if family == 4:
        body = struct.pack("!BBHHH", 3, 4, 0, 0, 1400) + ipv4(dst, src, 6, tcp) + data
        return ipv4(src, dst, 1, body[:2] + struct.pack("!H", csum(body)) + body[4:])
    body = struct.pack("!BBHI", 2, 0, 0, 1400) + ipv6(dst, src, 6, tcp) + data
    value = csum(src + dst + struct.pack("!II", len(body), 58) + body)
    return ipv6(src, dst, 58, body[:2] + struct.pack("!H", value) + body[4:])


def neighbour(name, src, dst):
    """A unicast neighbour solicitation for dst, as unreachability detection sends it."""
    body = struct.pack("!BBHI", 135, 0, 0, 0) + dst + MARK + name.encode() + b"\n"
    value = csum(src + dst + struct.pack("!II", len(body), 58) + body)
    body = body[:2] + struct.pack("!H", value) + body[4:]
    return struct.pack("!IHBB16s16s", 6 << 28, len(body), 58, 255, src, dst) + body


def router(name, kind, src, dst):
    """A router advertisement, or a redirect of dst to src, hop limit 255."""
    if kind == 134:
        body = struct.pack("!BBHBBHII", kind, 0, 0, 64, 0, 1800, 0, 0)
    else:
        body = struct.pack("!BBHI", kind, 0, 0, 0) + src + dst
    body += b"\xfd\x05" + (MARK + name.encode() + b"\n").ljust(38, b"\0")
    value = csum(src + dst + struct.pack("!II", len(body), 58) + body)
    body = body[:2] + struct.pack("!H", value) + body[4:]
    return struct.pack("!IHBB16s16s", 6 << 28, len(body), 58, 255, src, dst) + body


def redirect4(name, src, dst):
    """An ICMP redirect: "send what is for 192.0.2.1 to me"."""
    quoted = ipv4(dst, socket.inet_aton("192.0.2.1"), 17, struct.pack("!HHHH", 9, 9, 8, 0))
    body = struct.pack("!BBH", 5, 1, 0) + src + quoted + MARK + name.encode() + b"\n"
    return ipv4(src, dst, 1, body[:2] + struct.pack("!H", csum(body)) + body[4:])


def claim(args, name, spec):
    """An ARP reply or a neighbour advertisement for one IPv4 or IPv6 address."""
    mark = MARK + name.encode() + b"\n"
    if spec[1] == "arp":
        address = socket.inet_aton(args.claim4 if spec[4] == 1 else args.src4)
        # `arp-mac` says that its own address is at the receiver's MAC.
        sender = mac(args.dmac if spec[4] == 2 else args.smac)
        head = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + sender + address
        return b"\x08\x06" + head + mac(args.dmac) + socket.inet_aton(args.dst4) + mark
    src, dst, target = (
        socket.inet_pton(socket.AF_INET6, text)
        for text in (args.src6, args.dst6, args.claim6 if spec[4] else args.src6)
    )
    body = struct.pack("!BBHI", 136, 0, 0, 0x60000000) + target + b"\x02\x01" + mac(args.smac)
    # Padded with an option of its own, which holds the mark.
    text = mark.ljust(38, b"\0")
    body += b"\xfd\x05" + text
    value = csum(src + dst + struct.pack("!II", len(body), 58) + body)
    body = body[:2] + struct.pack("!H", value) + body[4:]
    return b"\x86\xdd" + struct.pack("!IHBB16s16s", 6 << 28, len(body), 58, 255, src, dst) + body


def packet(name, spec, src, dst):
    family, kind, sport, dport, flags = spec
    if kind == "err":
        return error(family, name, src, dst, sport, dport)
    if kind == "nd":
        return neighbour(name, src, dst)
    if kind == "redirect":
        return redirect4(name, src, dst)
    if kind == "router":
        return router(name, sport, src, dst)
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
    if name.startswith("ext6"):
        return ipv6(src, dst, 60, options(4 if name == "ext6-ok" else 9, number) + l4)
    if name == "frag6":
        # First fragment, more to come: options only, the ports are in the next.
        return ipv6(src, dst, 44, struct.pack("!BBHI", 60, 0, 1, 7) + options(1, number, data))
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


def ether_frame(args, name, spec):
    """The Ethernet frame of one probe."""
    if spec[1] == "ether":
        # LLDP: link control that is not IP.
        return mac(args.dmac) + mac(args.smac) + b"\x88\xcc" + MARK + name.encode() + b"\n"
    if spec[1] in ("arp", "na"):
        return mac(args.dmac) + mac(args.smac) + claim(args, name, spec)
    family = socket.AF_INET if spec[0] == 4 else socket.AF_INET6
    src, dst = addresses(args, name, spec[0])
    body = packet(name, spec, socket.inet_pton(family, src), socket.inet_pton(family, dst))
    tags = {"vlan": b"\x81\x00\x00\x07", "qinq": b"\x88\xa8\x00\x07\x81\x00\x00\x08"}
    ethertype = b"\x08\x00" if spec[0] == 4 else b"\x86\xdd"
    return mac(args.dmac) + mac(args.smac) + tags.get(name[:4], b"") + ethertype + body


def reshape(frame, name, form):
    """The same frame in another form, marked `name@form`."""
    if not form:
        return frame
    # The mark grows by what padding there is, or by a few bytes at the end.
    old, new = MARK + name.encode() + b"\n", MARK + f"{name}@{form}".encode() + b"\n"
    grown = len(new) - len(old)
    if frame.endswith(old):
        frame = frame.replace(old, new[: len(old) - 1] + new[len(old) - 1 :])
    else:
        frame = frame.replace(old + bytes(grown), new)
    head, kind, body = frame[:12], frame[12:14], frame[14:]
    if form == "v0":
        return head + b"\x81\x00\x00\x00" + kind + body
    if form == "tags":
        return head + b"\x88\xa8\x00\x07" + b"\x81\x00\x00\x08" * 2 + kind + body
    if form == "snap":
        inner = b"\xaa\xaa\x03\x00\x00\x00" + kind + body
        return head + struct.pack("!H", len(inner)) + inner
    # `ext`: the receiver finds the message, whoever stops looking does not.
    rest = options(9, body[6]) + body[40:]
    return head + kind + body[:4] + struct.pack("!HB", len(rest), 60) + body[7:40] + rest


def send(args):
    known = {**PROBES, **LIVE, **SHAPES, **ERRORS, **CRAFTED, **BACK, **CLAIMS, **ROUTER, **FLOWS}
    names = args.only.split(",") if args.only else [*PROBES, *LIVE, *SHAPES]
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((args.dev, 0))
    for name in names:
        plain, _, form = name.partition("@")
        frame = reshape(ether_frame(args, plain, known[plain]), plain, form)
        sock.send(wrap(args, frame) if args.encap else frame)
        time.sleep(0.01)


def listen(args):
    """Collect marks until the file `stop` appears, and a little longer."""
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sock.bind((args.dev, 0))
    sock.settimeout(0.1)
    print("ready", file=sys.stderr, flush=True)
    seen, end = set(), time.monotonic() + 30
    while time.monotonic() < end:
        if args.stop and os.path.exists(args.stop):
            args.stop, end = None, time.monotonic() + 0.4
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
    one.add_argument("stop")
    two = sub.add_parser("send")
    two.add_argument("dev")
    for name in ("smac", "dmac", "src4", "dst4", "src6", "dst6"):
        two.add_argument("--" + name, required=True)
    two.add_argument("--only")
    two.add_argument("--claim4")
    two.add_argument("--claim6")
    two.add_argument("--live4")
    two.add_argument("--live6")
    two.add_argument("--encap", choices=("vxlan", "geneve", "srv6"))
    two.add_argument("--vni", type=int)
    for name in ("outer-smac", "outer-dmac", "outer-src", "outer-dst"):
        two.add_argument("--" + name)
    args = parser.parse_args()
    (listen if args.command == "listen" else send)(args)


main()
