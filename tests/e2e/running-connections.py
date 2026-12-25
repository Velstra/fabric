#!/usr/bin/env python3
"""Connections that stay open while the agent restarts or reloads, for run.sh.

    running-connections.py FLOW...

FLOW is NAME,PROTO,CLIENT-NS,SERVER-NS,ADDRESS,PORT. PROTO is tcp, udp, or bulk:
a TCP connection on which both sides send without a pause. All are opened at the
start. Then each line on standard input asks for one line of answer: the names of
the connections that still carry data both ways.
"""

import ctypes
import os
import socket
import sys
import threading
import time

NEWNET = 0x40000000


def enter(name):
    """Move this thread into the network namespace `name`."""
    with open(f"/run/netns/{name}", "rb") as handle:
        if ctypes.CDLL(None, use_errno=True).setns(handle.fileno(), NEWNET):
            raise OSError(ctypes.get_errno(), name)


def echo(sock, bulk):
    """Return what comes in; with `bulk`, send on top of it all the time."""
    if bulk:
        threading.Thread(target=pump, args=(sock,), daemon=True).start()
    while True:
        try:
            if sock.type == socket.SOCK_DGRAM:
                data, peer = sock.recvfrom(65536)
                sock.sendto(data, peer)
            else:
                data = sock.recv(65536)
                if not data:
                    return
                if not bulk:
                    sock.sendall(data)
        except OSError:
            return


def pump(sock):
    while True:
        try:
            sock.sendall(b"x" * 1000)
        except OSError:
            return
        time.sleep(0.0005)


class Flow:
    def __init__(self, text):
        self.name, self.proto, client, server, address, port = text.split(",")
        self.client, self.server = client, server
        self.address, self.port = address, int(port)
        self.family = socket.AF_INET6 if ":" in address else socket.AF_INET
        self.kind = socket.SOCK_DGRAM if self.proto == "udp" else socket.SOCK_STREAM
        self.sock = None
        self.count = 0
        self.received = 0
        self.alive = False
        self.ready = threading.Event()

    def serve(self):
        enter(self.server)
        sock = socket.socket(self.family, self.kind)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if self.family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind(("", self.port))
        if self.kind == socket.SOCK_DGRAM:
            self.ready.set()
            echo(sock, False)
            return
        sock.listen()
        self.ready.set()
        echo(sock.accept()[0], self.proto == "bulk")

    def open(self):
        enter(self.client)
        self.sock = socket.socket(self.family, self.kind)
        self.sock.settimeout(5)
        try:
            self.sock.connect((self.address, self.port))
        except OSError as error:
            print(f"{self.name}: {error}", file=sys.stderr)
            # The kernel would go on trying, and succeed once the rules allow it.
            self.sock.close()
            return
        if self.proto == "bulk":
            threading.Thread(target=pump, args=(self.sock,), daemon=True).start()
            threading.Thread(target=self.drain, daemon=True).start()

    def drain(self):
        self.sock.settimeout(None)
        while True:
            try:
                self.received += len(self.sock.recv(65536))
            except OSError:
                return

    def check(self):
        self.alive = self.progress() if self.proto == "bulk" else self.answered()

    def progress(self):
        before = self.received
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            time.sleep(0.1)
            if self.received - before > 100_000:
                return True
        return False

    def answered(self):
        self.count += 1
        message = f"{self.name}-{self.count};".encode()
        data, deadline = b"", time.monotonic() + 5
        try:
            if self.proto == "tcp":
                self.sock.sendall(message)
            while time.monotonic() < deadline:
                if self.proto == "udp":
                    self.sock.send(message)
                self.sock.settimeout(0.2)
                try:
                    data += self.sock.recv(65536)
                except socket.timeout:
                    continue
                if message in data:
                    return True
        except OSError:
            pass
        return False


def everywhere(flows, step):
    threads = [threading.Thread(target=step, args=(flow,)) for flow in flows]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


def main():
    flows = [Flow(text) for text in sys.argv[1:]]
    # The two ends of a bulk connection really do send at the same time only from
    # processes of their own. Fork before there is any thread.
    for flow in flows:
        if flow.proto == "bulk":
            parent = os.getpid()
            if os.fork() == 0:
                threading.Thread(target=flow.serve, daemon=True).start()
                while os.getppid() == parent:
                    time.sleep(0.5)
                os._exit(0)
    time.sleep(1)
    for flow in flows:
        if flow.proto != "bulk":
            threading.Thread(target=flow.serve, daemon=True).start()
            flow.ready.wait(5)
    everywhere(flows, Flow.open)
    for _ in sys.stdin:
        everywhere(flows, Flow.check)
        print(" ".join(flow.name for flow in flows if flow.alive), flush=True)


main()
