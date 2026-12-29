#!/usr/bin/env python3
"""Tunnel frames with a checksum left open, for `overlay_checksums` in run.sh.

    checksum-probe.py CARD PORT CARD_MAC PORT_MAC[,PORT_MAC...] [OTHER...]

Makes the taps CARD, PORT and each OTHER and prints "ready". For each line on
standard input, `SOURCE NOTE [OTHER]`, it sends one frame per PORT_MAC into CARD, as
a peer with the address SOURCE would, with a VLAN tag for VLAN 10, or into OTHER
without a tag. NOTE says what is noted about
the checksum: `none`, or START:OFFSET, counted from the start of the frame. A
negative START counts from its end. Then it prints what PORT was given:
`frames N outside M sent K`, where M are those whose note points outside the frame
and K the frames that the kernel took. It refuses some notes there.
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
TUN_F_CSUM = 1
HEADER = struct.Struct("=BBHHHH")
NEEDS_CSUM = 1
OWN = "10.20.0.1"


def tap(name):
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", name.encode(), IFF_TAP | IFF_NO_PI | IFF_VNET_HDR))
    # Whoever reads fills the checksums in: the device behind a virtio card does.
    fcntl.ioctl(fd, TUNSETOFFLOAD, TUN_F_CSUM)
    return fd


def mac(text):
    return bytes.fromhex(text.replace(":", ""))


def folded(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def ipv4(source, target, body):
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), 0, 0, 64, 17, 0)
    head += socket.inet_aton(source) + socket.inet_aton(target)
    return head[:10] + struct.pack("!H", ~folded(head) & 0xFFFF) + head[12:] + body


def udp(sport, dport, body):
    return struct.pack("!HHHH", sport, dport, 8 + len(body), 0) + body


def tunnel_frame(source, card, port, tagged):
    inner = mac(port) + mac("02:00:00:00:0b:02") + b"\x08\x00"
    inner += ipv4("192.168.100.2", "192.168.100.1", udp(7001, 7000, b"m" * 200))
    outer = udp(40000, 4789, struct.pack("!II", 0x08000000, 5000 << 8) + inner)
    tag = struct.pack("!HH", 0x8100, 10) if tagged else b""
    head = mac(card) + mac("02:00:00:00:00:02") + tag + b"\x08\x00"
    return head + ipv4(source, OWN, outer)


def noted(note, length):
    if note == "none":
        return HEADER.pack(0, 0, 0, 0, 0, 0)
    start, offset = (int(number) for number in note.split(":"))
    return HEADER.pack(NEEDS_CSUM, 0, 0, 0, start if start >= 0 else length + start, offset)


def received(port, seconds):
    frames = outside = 0
    end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        if not select.select([port], [], [], left)[0]:
            break
        data = os.read(port, 65536)
        flags, _, _, _, start, offset = HEADER.unpack_from(data)
        length = len(data) - HEADER.size
        # The host sends of its own as well.
        if b"m" * 200 not in data:
            continue
        frames += 1
        outside += bool(flags & NEEDS_CSUM and start + offset + 2 > length)
    return frames, outside


def main():
    card, port = tap(sys.argv[1]), tap(sys.argv[2])
    others = {name: tap(name) for name in sys.argv[5:]}
    print("ready", flush=True)
    for line in sys.stdin:
        source, note, *other = line.split()
        into = others[other[0]] if other else card
        received(port, 0.1)
        sent = 0
        for target in sys.argv[4].split(","):
            frame = tunnel_frame(source, sys.argv[3], target, not other)
            try:
                os.write(into, noted(note, len(frame)) + frame)
                sent += 1
            except OSError as error:
                if error.errno != errno.EINVAL:
                    raise
        print("frames %d outside %d sent %d" % (*received(port, 0.5), sent), flush=True)


main()
