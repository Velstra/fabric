#!/usr/bin/env python3
"""What happened when while `hold` in enforcement.sh watched a guest.

  timeline.py pauses               until SIGTERM, then print "<time> <ms>" for each time
                                   this program could not run for a tenth of a second
  timeline.py lines DIRECTORY      print "<time> <line>" for each line that comes to a log
                                   of an agent there
  timeline.py report DIRECTORY     put both and the output of `ping -D` together
"""

import glob
import os
import re
import signal
import sys
import time

STEP, PAUSE = 0.01, 0.1
COUNTER = re.compile(r"^ +[a-z0-9_]+ +[0-9]+$")


def pauses():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit())
    last = time.time()
    while True:
        time.sleep(STEP)
        now = time.time()
        if now - last > PAUSE:
            print(last, round((now - last) * 1000), flush=True)
        last = now


def lines(directory):
    def logs():
        return set(glob.glob(f"{directory}/*agent-*.log"))

    # Of those that are there only what is new, of later ones everything.
    known = {path: os.path.getsize(path) for path in logs()}
    while True:
        for path in logs():
            with open(path, "rb") as log:
                log.seek(known.get(path, 0))
                while (line := log.readline()).endswith(b"\n"):
                    known[path] = log.tell()
                    text = line.decode(errors="replace").rstrip()
                    if not COUNTER.match(text):
                        print(time.time(), text, flush=True)
        time.sleep(STEP)


def split(path):
    with open(path, errors="replace") as text:
        for line in text:
            head, _, rest = line.rstrip().partition(" ")
            yield float(head), rest


def report(directory):
    start, end = (at for at, _ in split(f"{directory}/hold.txt"))
    with open(f"{directory}/allowed.txt", errors="replace") as text:
        ping = text.read()
    sent = re.search(r"(\d+) packets transmitted", ping)
    answers = [float(at) for at in re.findall(r"^\[([\d.]+)\].*time=", ping, re.M)]
    span = end - start
    got = "no answer"
    if answers:
        got = f"answers from {answers[0] - start:+.1f} s to {answers[-1] - start:+.1f} s"
    print(f"{sent[1] if sent else '?'} sent in {span:.1f} s, 100 a second at best; {got}")
    stops = [(at - start, int(ms)) for at, ms in split(f"{directory}/pauses.txt")]
    longest = sorted(stops, key=lambda stop: -stop[1])[:5]
    where = ", ".join(f"{ms} ms at {at:+.1f} s" for at, ms in sorted(longest))
    print(f"a program that does nothing was stopped {len(stops)} times {where}".rstrip())
    for at, line in split(f"{directory}/agent.txt"):
        print(f"{at - start:+.2f} s {line[:200]}")


{"pauses": pauses, "lines": lines, "report": report}[sys.argv[1]](*sys.argv[2:])
