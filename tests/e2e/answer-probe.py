#!/usr/bin/env python3
"""The answers that the data plane writes over the frame it got, for `answers` in run.sh.

    answer-probe.py CARD

Makes the tap CARD, prints "ready", and on the first line on standard input sends one
frame per case and judges what comes back. It prints `ok TEXT` or `bad TEXT` for each.

A card may note for a frame where its checksum is still to be filled in. The note
stays with an answer, so an answer must not end before it. What follows the length
in the IP header of an answer must be nothing but what the sender sent, or zero.
"""
import errno
import fcntl
import os
import select
import socket
import struct
import sys
import time

TUNSETIFF = 0x400454CA
TUNSETOFFLOAD = 0x400454D0
IFF_TAP, IFF_NO_PI, IFF_VNET_HDR = 0x2, 0x1000, 0x4000
TUN_F_CSUM, TUN_F_TSO4 = 1, 2
HEADER = struct.Struct("=BBHHHH")
NEEDS_CSUM, GSO_TCPV4, GSO_TCPV6, GSO_UDP_L4 = 1, 1, 4, 5
OWN, GATEWAY = bytes.fromhex("020000000a01"), bytes.fromhex("020000000b02")
S4, D4 = "192.168.100.1", "192.168.100.2"
FAR = "192.168.200.2"  # behind a tunnel, for which 1450 bytes are the most
S6, D6 = "fd00:100::1", "fd00:100::2"
TCP, UDP, ICMP, ICMP6 = 6, 17, 1, 58
REFUSED, PROXIED = 4444, 80


def tap(name):
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", name.encode(), IFF_TAP | IFF_NO_PI | IFF_VNET_HDR))
    fcntl.ioctl(fd, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4)
    return fd


def folded(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def pton(address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    return socket.inet_pton(family, address)


def ip(proto, body, version, target=D4, flags=0):
    head = GATEWAY + OWN
    if version == 6:
        return head + b"\x86\xdd" + struct.pack("!IHBB", 6 << 28, len(body), proto, 255) + pton(S6) + pton(D6) + body
    fixed = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), 1, flags, 64, proto, 0) + pton(S4) + pton(target)
    return head + b"\x08\x00" + fixed[:10] + struct.pack("!H", ~folded(fixed) & 0xFFFF) + fixed[12:] + body


def syn(port, options=b"", data=b""):
    size = (20 + len(options)) // 4 << 4
    return struct.pack("!HHIIBBHHH", 40000, port, 1000, 0, size, 2, 64240, 0, 0) + options + data


def udp(data, port=REFUSED):
    return struct.pack("!HHHH", 40001, port, 8 + len(data), 0) + data


def arp():
    return b"\xff" * 6 + OWN + struct.pack("!HHHBBH", 0x0806, 1, 0x0800, 6, 4, 1) + OWN + pton(S4) + bytes(6) + pton(D4)


def solicitation():
    body = struct.pack("!BBHI", 135, 0, 0, 0) + pton(D6) + b"\x01\x01" + OWN
    pseudo = pton(S6) + pton(D6) + struct.pack("!II", len(body), ICMP6)
    return ip(ICMP6, body[:2] + struct.pack("!H", ~folded(pseudo + body) & 0xFFFF) + body[4:], 6)


def far(proto, body):
    return ip(proto, body, 4, FAR, 0x4000)


DATA = bytes(range(1, 251)) * 2
BIG = (DATA * 3)[:1440]
OPTIONS = bytes.fromhex("020405b40402080a000000010000000001030307")
# name, frame, protocol of the answer, notes to send it with
CASES = [
    ("a refused TCP segment", ip(TCP, syn(REFUSED, data=DATA), 4), TCP, ("", "34:16", "300:16")),
    ("a refused TCP segment without data", ip(TCP, syn(REFUSED), 4), TCP, ("", "34:16")),
    ("a refused TCP segment over IPv6", ip(TCP, syn(REFUSED, data=DATA), 6), TCP, ("", "54:16", "300:16")),
    ("a refused datagram", ip(UDP, udp(DATA), 4), ICMP, ("", "34:6", "300:6")),
    ("a refused datagram of one byte", ip(UDP, udp(b"x"), 4), ICMP, ("", "34:6")),
    ("a refused datagram over IPv6", ip(UDP, udp(DATA), 6), ICMP6, ("", "54:6", "300:6")),
    ("a refused datagram of one byte over IPv6", ip(UDP, udp(b"x"), 6), ICMP6, ("", "54:6")),
    ("a SYN to a port with a SYN proxy", ip(TCP, syn(PROXIED, OPTIONS), 4), TCP, ("", "34:16", "60:8")),
    ("a SYN with data to that port", ip(TCP, syn(PROXIED, OPTIONS, DATA), 4), TCP, ("", "34:16", "300:16")),
    ("a SYN without options to that port", ip(TCP, syn(PROXIED), 4), TCP, ("", "34:16")),
    ("a segment too big for the tunnel", far(TCP, syn(9, data=BIG)), ICMP, ("", "34:16", "300:16")),
    ("a datagram too big for the tunnel", far(UDP, udp(BIG, 9)), ICMP, ("", "34:6", "300:6")),
    ("an ARP request", arp(), None, ("", "38:2")),
    ("a padded ARP request", arp() + DATA, None, ("", "300:16")),
    ("a neighbour solicitation", solicitation(), ICMP6, ("", "54:2")),
    ("a padded neighbour solicitation", solicitation() + DATA, ICMP6, ("", "300:16")),
]


# name, frame with this data, protocol of an answer, note, how it is merged, length of its headers
MERGED = [
    ("a segment", lambda data: ip(TCP, syn(REFUSED, data=data), 4), TCP, "34:16", GSO_TCPV4, 54),
    ("a segment over IPv6", lambda data: ip(TCP, syn(REFUSED, data=data), 6), TCP, "54:16", GSO_TCPV6, 74),
    ("a datagram", lambda data: ip(UDP, udp(data), 4), ICMP, "34:6", GSO_UDP_L4, 42),
    ("a datagram over IPv6", lambda data: ip(UDP, udp(data), 6), ICMP6, "54:6", GSO_UDP_L4, 62),
]


def answer(card, kind, sent):
    """The next frame for us from the address that `sent` was for."""
    end = time.monotonic() + 1.5
    while (left := end - time.monotonic()) > 0:
        if not select.select([card], [], [], left)[0]:
            break
        data = os.read(card, 65536)
        frame = data[HEADER.size:]
        if frame[:6] != OWN or frame[12:14] != sent[12:14]:
            continue
        version = {0x0800: 4, 0x86DD: 6}.get(struct.unpack_from("!H", frame, 12)[0])
        proto = {4: 23, 6: 20}.get(version)
        if (frame[proto] if proto else None) == kind:
            return HEADER.unpack_from(data), frame
    return None


def judge(sent, header, frame, kind):
    """What is wrong with an answer."""
    wrong = []
    version = {0x0800: 4, 0x86DD: 6}.get(struct.unpack_from("!H", frame, 12)[0])
    if version == 4:
        end = 14 + struct.unpack_from("!H", frame, 16)[0]
        pseudo, body = frame[26:34], frame[34:end]
        if folded(frame[14:34]) != 0xFFFF:
            wrong.append("IP checksum")
    elif version == 6:
        end = 54 + struct.unpack_from("!H", frame, 18)[0]
        pseudo, body = frame[22:54], frame[54:end]
    else:
        end, body = 42, None
    if body is not None:
        pseudo = b"" if kind == ICMP else pseudo + struct.pack("!II", len(body), kind)
        if folded(pseudo + body) != 0xFFFF:
            wrong.append("checksum")
    # Only a frame that is shorter than its answer grows, by the headers before the quote.
    grown = {ICMP: 28, ICMP6: 48}.get(kind, end - len(sent)) if len(sent) < end else 0
    if len(frame) != len(sent) + grown:
        wrong.append("%d bytes for %d, of which %d count" % (len(frame), len(sent), end))
    own = sent[end - grown:].ljust(len(frame), b"\0")
    if any(byte not in (0, mine) for byte, mine in zip(frame[end:], own)):
        wrong.append("foreign bytes behind the end")
    flags, _, _, _, start, offset = header
    if flags & NEEDS_CSUM and start + offset + 2 > len(frame):
        wrong.append("the note %d:%d is outside" % (start, offset))
    return wrong


def send(card, frame, note, merged=(0, 0, 0)):
    start, offset = (int(number) for number in note.split(":")) if note else (0, 0)
    os.write(card, HEADER.pack(NEEDS_CSUM if note else 0, *merged, start, offset) + frame)


def main():
    card = tap(sys.argv[1])
    print("ready", flush=True)
    sys.stdin.readline()
    refused = 0
    for name, frame, kind, notes in CASES:
        for note in notes:
            text = "%s, %s" % (name, "checksum open at " + note if note else "checksums finished")
            try:
                send(card, frame, note)
            except OSError as error:
                if error.errno != errno.EINVAL:
                    raise
                print("skip", text, "the kernel does not take it")
                continue
            refused += name.startswith("a refused")
            got = answer(card, kind, frame)
            wrong = judge(frame, *got, kind) if got else ["no answer"]
            print("bad" if wrong else "ok", text + (": " + ", ".join(wrong) if wrong else ""), flush=True)
    for name, build, kind, note, how, headers in MERGED:
        frame = build(DATA * 8)
        send(card, frame, note, (how, headers, 1400))
        got = answer(card, kind, frame)
        print("bad" if got else "ok", name, "that is refused and merged from three gets no answer", flush=True)
        # Merged as well, but no longer than one full packet: nobody can tell.
        frame = build(DATA)
        send(card, frame, note, (how, headers, 100))
        got = answer(card, kind, frame)
        wrong = judge(frame, *got, kind) if got else ["no answer"]
        text = "%s that is refused and merged from five small ones" % name
        print("bad" if wrong else "ok", text + (": " + ", ".join(wrong) if wrong else ""), flush=True)
    # Too big for the tunnel, which counts them elsewhere.
    frame = far(TCP, syn(9, data=DATA * 8))
    send(card, frame, "34:16", (GSO_TCPV4, 54, 1448))
    text = "a segment too big for the tunnel that is merged from three gets no answer"
    print("bad" if answer(card, ICMP, frame) else "ok", text, flush=True)
    print("refused", refused + 2 * len(MERGED), flush=True)
    print("done", flush=True)
    sys.stdin.readline()


main()
