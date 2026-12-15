#!/usr/bin/env python3
"""Fail if the built eBPF object does arithmetic the verifier refuses on a
packet pointer it got from the program context.

LLVM promotes a `&XdpContext` argument of a function it does not inline
into the two words the callee reads through it, `data` and `data_end`, when
the call still fits five registers (LLVM 22 and 23 alike): the caller loads
them from the context and passes them in registers. BPF passes a 32-bit
argument with undefined upper bits, so the callee zero-extends it,
`r2 <<= 32; r2 >>= 32`. On a register the verifier knows is `pkt_end` that
is pointer arithmetic, and the kernel refuses the whole program ("R2
pointer arithmetic on pkt_end prohibited", Velstra/fabric#8). The build
does not notice; only a load does, and that needs root.

This follows, without root, where the context and the packet pointers read
from it go: from each program's `r1`, through register copies, 8-byte stack
spills and BPF-to-BPF call arguments, into every callee. It fails on what
the verifier refuses, or cannot use, whatever the bounds:

  * any ALU operation on `pkt_end` or on the context pointer, except
    subtracting another pointer (a scalar distance);
  * on `data`/`data_meta`, anything but 64-bit `+=`/`-=` (no shift, mask,
    byte swap, negation or 32-bit operation), and pointer + pointer;
  * a 32-bit or sign-extending copy of such a pointer, or a spill of one
    narrower than 8 bytes;
  * a packet-pointer field of the context read with a width other than 4;
  * a load or store through `pkt_end`;
  * a 32-bit comparison of a packet pointer, from which the verifier learns
    no packet bounds.

It is path-insensitive (a register holds every type any path gives it), so
it can only be stricter than the verifier, never more lenient on the shapes
it knows. It does not judge bounds, stack depth or complexity.

Usage: tests/check-bpf-ctx-args.py [--list] [target-dir | object]
       tests/check-bpf-ctx-args.py --selftest
Reads $LLVM_OBJDUMP if set, else `llvm-objdump` from PATH.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

OBJECT_PATH = "aya-build/target/velstra-ebpf/bpfel-unknown-none/release/velstra"

PKT, PKT_END, PKT_META = "pkt", "pkt_end", "pkt_meta"
CTX_XDP, CTX_SKB, CTX = "ctx(xdp_md)", "ctx(__sk_buff)", "ctx"
CTXS = frozenset({CTX_XDP, CTX_SKB, CTX})
DATA = frozenset({PKT, PKT_META})
POINTERS = CTXS | DATA | {PKT_END}
NONE = frozenset()

# The context words that hold packet pointers, per context type.
PACKET_FIELDS = {
    CTX_XDP: {0: PKT, 4: PKT_END, 8: PKT_META},  # struct xdp_md
    CTX_SKB: {76: PKT, 80: PKT_END, 140: PKT_META},  # struct __sk_buff
}

# BPF opcode fields (include/uapi/linux/bpf_common.h, bpf.h).
LD, LDX, ST, STX, ALU, JMP, JMP32, ALU64 = range(8)
ADD, SUB, NEG, MOV, END = 0x00, 0x10, 0x80, 0xB0, 0xD0
ALU_NAMES = {0x00: "+=", 0x10: "-=", 0x20: "*=", 0x30: "/=", 0x40: "|=", 0x50: "&=",
             0x60: "<<=", 0x70: ">>=", 0x80: "neg", 0x90: "%=", 0xA0: "^=",
             0xB0: "mov", 0xC0: "s>>=", 0xD0: "bswap"}
SIZES = {0x00: 4, 0x08: 2, 0x10: 1, 0x18: 8}
MEM, ATOMIC = 0x60, 0xC0
JA, CALL, EXIT = 0x00, 0x80, 0x90
FETCH, CMPXCHG = 0x01, 0xF1

FUNCTION = re.compile(r"^([0-9a-f]+) <(.+)>:$")
SECTION = re.compile(r"^Disassembly of section (.+):$")
INSN = re.compile(r"^\s*(\d+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*)\s*\t(.*)$")
RELOC = re.compile(r"^\s+([0-9a-f]+):\s+(R_BPF_\w+)\s+(\S+)")


def entry_context(section):
    if section == "xdp" or section.startswith("xdp/") or section.startswith("xdp."):
        return CTX_XDP
    if section in ("classifier", "tc", "action") or section.startswith(("tc/", "tcx/", "classifier/")):
        return CTX_SKB
    return CTX


class Insn:
    __slots__ = ("idx", "op", "dst", "src", "off", "imm", "size", "text", "reloc")

    def __init__(self, idx, raw, text):
        b = bytes(int(x, 16) for x in raw.split())
        self.idx = idx
        self.op = b[0]
        self.dst = b[1] & 0x0F
        self.src = b[1] >> 4
        self.off = int.from_bytes(b[2:4], "little", signed=True)
        self.imm = int.from_bytes(b[4:8], "little", signed=True)
        self.size = len(b) // 8
        self.text = text.strip()
        self.reloc = None


class Function:
    def __init__(self, section, name, start):
        self.section, self.name, self.start = section, name, start
        self.insns = {}
        self.order = []


def parse(listing):
    functions, current, section, last = [], None, None, None
    for line in listing.splitlines():
        m = SECTION.match(line)
        if m:
            section, current = m.group(1), None
            continue
        m = FUNCTION.match(line)
        if m and section is not None:
            current = Function(section, m.group(2), int(m.group(1), 16) // 8)
            functions.append(current)
            continue
        m = INSN.match(line)
        if m and current is not None:
            last = Insn(int(m.group(1)), m.group(2), m.group(3))
            current.insns[last.idx] = last
            current.order.append(last.idx)
            continue
        m = RELOC.match(line)
        if m and last is not None and int(m.group(1), 16) // 8 == last.idx:
            last.reloc = m.group(3)
    return functions


class State:
    """May-types of r0..r10 and of 8-byte stack slots (by r10 offset)."""

    __slots__ = ("regs", "stack")

    def __init__(self, regs=None, stack=None):
        self.regs = list(regs) if regs is not None else [NONE] * 11
        self.stack = dict(stack) if stack is not None else {}

    def copy(self):
        return State(self.regs, self.stack)

    def join(self, other):
        """Merge `other` in; True if anything was added."""
        changed = False
        for i, types in enumerate(other.regs):
            if not types <= self.regs[i]:
                self.regs[i] = self.regs[i] | types
                changed = True
        for off, types in other.stack.items():
            mine = self.stack.get(off, NONE)
            if not types <= mine:
                self.stack[off] = mine | types
                changed = True
        return changed


def show(types):
    return "|".join(sorted(types)) if types else "scalar"


class Analysis:
    def __init__(self, functions):
        self.functions = functions
        self.by_start = {(f.section, f.start): f for f in functions}
        self.by_name = {f.name: f for f in functions}
        self.entries = {}
        self.issues = []
        self.unresolved = []

    def call_target(self, fn, insn):
        if insn.reloc is None:
            return self.by_start.get((fn.section, insn.idx + 1 + insn.imm))
        if insn.reloc in self.by_name:
            return self.by_name[insn.reloc]
        # Against a section symbol: the immediate is the target slot minus one.
        return self.by_start.get((insn.reloc, insn.imm + 1))

    def run(self):
        for fn in self.functions:
            if fn.section != ".text":
                entry = State()
                entry.regs[1] = frozenset({entry_context(fn.section)})
                self.entries[fn.name] = entry
        while True:
            changed = False
            for fn in self.functions:
                for target, args in self.walk(fn, report=False):
                    entry = self.entries.setdefault(target.name, State())
                    changed |= entry.join(args)
            if not changed:
                break
        for fn in self.functions:
            for _ in self.walk(fn, report=True):
                pass

    def issue(self, report, fn, insn, why):
        if report:
            self.issues.append(f"{fn.name}+{insn.idx - fn.start} ({fn.section} {insn.idx}: {insn.text}): {why}")

    def walk(self, fn, report):
        """Forward may-analysis over `fn`; yields (callee, argument state)."""
        entry = self.entries.get(fn.name, State())
        states = {fn.order[0]: entry.copy()} if fn.order else {}
        work = list(states)
        while work:
            idx = work.pop()
            insn = fn.insns[idx]
            state = states[idx].copy()
            successors, call = self.step(fn, insn, state, False)
            if call is not None:
                yield call
            for nxt in successors:
                if nxt not in fn.insns:
                    continue
                if nxt not in states:
                    states[nxt] = state.copy()
                    work.append(nxt)
                elif states[nxt].join(state):
                    work.append(nxt)
        if report:
            for idx in fn.order:
                if idx in states:
                    self.step(fn, fn.insns[idx], states[idx].copy(), True)

    def step(self, fn, insn, s, report):
        """Apply `insn` to `s`; return (successors, call or None)."""
        cls, code = insn.op & 0x07, insn.op & 0xF0
        nxt = insn.idx + insn.size
        regs = s.regs

        if cls in (ALU, ALU64):
            wide = cls == ALU64
            d = regs[insn.dst]
            # For END the 0x08 bit picks the byte order, not a source register.
            src = regs[insn.src] if insn.op & 0x08 and code not in (NEG, END) else NONE
            name = ALU_NAMES.get(code, hex(code))
            width = "" if wide else "32-bit "
            if code == MOV:
                if src & POINTERS and not (wide and insn.off == 0):
                    self.issue(report, fn, insn, f"{width}partial copy of {show(src & POINTERS)}")
                    regs[insn.dst] = NONE
                else:
                    regs[insn.dst] = src if wide and insn.off == 0 else NONE
                return [nxt], None
            result = NONE
            if d & POINTERS and src & POINTERS and wide and code == SUB:
                pass  # pointer - pointer: a scalar distance, allowed
            elif d & POINTERS:
                if d & ({PKT_END} | CTXS):
                    self.issue(report, fn, insn, f"{width}`{name}` on {show(d & POINTERS)}")
                elif not wide or code not in (ADD, SUB) or (code == ADD and src & POINTERS):
                    self.issue(report, fn, insn, f"{width}`{name}` on {show(d & POINTERS)}")
                elif not src & POINTERS:
                    result = d & DATA
            elif src & POINTERS:
                if wide and code == ADD and src <= DATA:
                    result = src
                else:
                    self.issue(report, fn, insn, f"{width}`{name}` with {show(src & POINTERS)} as operand")
            regs[insn.dst] = result
            return [nxt], None

        if cls == LDX:
            mode, size = insn.op & 0xE0, SIZES[insn.op & 0x18]
            base = regs[insn.src]
            loaded = NONE
            if insn.src == 10:
                if size == 8 and mode == MEM:
                    loaded = s.stack.get(insn.off, NONE)
            if PKT_END in base:
                self.issue(report, fn, insn, "load through pkt_end")
            for ctx in base & CTXS:
                for field_off, kind in PACKET_FIELDS.get(ctx, {}).items():
                    if insn.off == field_off and size == 4 and mode == MEM:
                        loaded = loaded | {kind}
                    elif insn.off < field_off + 4 and field_off < insn.off + size:
                        self.issue(report, fn, insn, f"{size}-byte read of the {kind} field of {ctx}")
            regs[insn.dst] = loaded
            return [nxt], None

        if cls in (ST, STX):
            mode, size = insn.op & 0xE0, SIZES[insn.op & 0x18]
            if cls == STX and mode == ATOMIC:
                if insn.imm == CMPXCHG:
                    regs[0] = NONE
                elif insn.imm & FETCH:
                    regs[insn.src] = NONE
                return [nxt], None
            value = regs[insn.src] if cls == STX else NONE
            if PKT_END in regs[insn.dst]:
                self.issue(report, fn, insn, "store through pkt_end")
            if insn.dst == 10:
                for off in [o for o in s.stack if o < insn.off + size and insn.off < o + 8]:
                    del s.stack[off]
                if size == 8:
                    if value:
                        s.stack[insn.off] = value
                elif value & POINTERS:
                    self.issue(report, fn, insn, f"{size}-byte spill of {show(value & POINTERS)}")
            return [nxt], None

        if cls == LD:
            if insn.op == 0x18:
                regs[insn.dst] = NONE
            else:  # legacy packet access: result in r0, r1..r5 clobbered
                for r in range(6):
                    regs[r] = NONE
            return [nxt], None

        # JMP / JMP32
        if code == EXIT:
            return [], None
        if code == CALL:
            call = None
            if insn.src == 1:
                target = self.call_target(fn, insn)
                if target is None:
                    if report:
                        self.unresolved.append(f"{fn.name} ({fn.section} {insn.idx}: {insn.text})")
                else:
                    args = State()
                    for r in range(1, 6):
                        args.regs[r] = regs[r]
                    call = (target, args)
            for r in range(6):
                regs[r] = NONE
            return [nxt], call
        if code == JA:
            return [insn.idx + 1 + (insn.off if cls == JMP else insn.imm)], None
        operands = regs[insn.dst] | (regs[insn.src] if insn.op & 0x08 else NONE)
        if cls == JMP32 and operands & (DATA | {PKT_END}):
            self.issue(report, fn, insn, f"32-bit comparison of {show(operands & POINTERS)} (no packet bounds)")
        return [nxt, insn.idx + 1 + insn.off], None


def pointer_params(analysis):
    rows = []
    for fn in analysis.functions:
        if fn.section != ".text":
            continue
        entry = analysis.entries.get(fn.name)
        if entry is None:
            continue
        params = [f"r{r}={show(entry.regs[r] & POINTERS)}" for r in range(1, 6) if entry.regs[r] & POINTERS]
        if params:
            rows.append(f"  {fn.name}({', '.join(params)})")
    return rows


def check(listing, list_params=False):
    """Return (issues, unresolved calls, parameter table)."""
    analysis = Analysis(parse(listing))
    analysis.run()
    return analysis.issues, analysis.unresolved, pointer_params(analysis) if list_params else []


def find_object(target):
    path = Path(target)
    if path.is_file():
        return path
    found = [p for p in path.rglob("velstra") if p.is_file() and str(p).endswith(OBJECT_PATH)]
    return max(found, key=lambda p: p.stat().st_mtime) if found else None


# --- selftest: the shape CI's load check refused, and the shape it accepts --

def _insn(idx, op, dst=0, src=0, off=0, imm=0, text=""):
    raw = bytes([op, (src << 4) | dst]) + off.to_bytes(2, "little", signed=True) + imm.to_bytes(4, "little", signed=True)
    return f"{idx:8d}:\t{' '.join(f'{b:02x}' for b in raw)}\t{text}"


def _listing(callee):
    program = [
        _insn(0, 0xBF, 6, 1, text="r6 = r1"),
        _insn(1, 0x7B, 10, 6, -96, text="*(u64 *)(r10 - 0x60) = r6"),
        _insn(2, 0x79, 1, 10, -96, text="r1 = *(u64 *)(r10 - 0x60)"),
        _insn(3, 0x61, 2, 1, 4, text="w2 = *(u32 *)(r1 + 0x4)"),
        _insn(4, 0x61, 1, 1, 0, text="w1 = *(u32 *)(r1 + 0x0)"),
        _insn(5, 0x85, 0, 1, 0, -1, text="call -0x1"),
        "\t\t0000000000000028:  R_BPF_64_32\t.text",
        _insn(6, 0xB7, 0, 0, 0, 2, text="r0 = 0x2"),
        _insn(7, 0x95, text="exit"),
    ]
    return "\n".join(
        ["", "Disassembly of section .text:", "", "0000000000000000 <note_first_xdp>:"] + callee
        + ["", "Disassembly of section xdp:", "", "0000000000000000 <velstra_forward>:"] + program
    )


def selftest():
    zext = [  # LLVM 23: data/data_end promoted to u32 arguments, zero-extended
        _insn(0, 0x67, 2, 0, 0, 32, "r2 <<= 0x20"),
        _insn(1, 0x77, 2, 0, 0, 32, "r2 >>= 0x20"),
        _insn(2, 0x67, 1, 0, 0, 32, "r1 <<= 0x20"),
        _insn(3, 0x77, 1, 0, 0, 32, "r1 >>= 0x20"),
        _insn(4, 0xBF, 0, 1, text="r0 = r1"),
        _insn(5, 0x07, 0, 0, 0, 22, "r0 += 0x16"),
        _insn(6, 0x2D, 0, 2, 1, text="if r0 > r2 goto +0x1"),
        _insn(7, 0x71, 3, 1, 20, text="w3 = *(u8 *)(r1 + 0x14)"),
        _insn(8, 0x95, text="exit"),
    ]
    clean = [zext[i] for i in (4, 5, 6, 7, 8)]
    issues, _, params = check(_listing(zext), list_params=True)
    assert len(issues) == 2, issues
    assert "`<<=` on pkt_end" in issues[0], issues
    assert "r1=pkt" in params[0] and "r2=pkt_end" in params[0], params
    issues, unresolved, _ = check(_listing(clean))
    assert not issues and not unresolved, (issues, unresolved)
    print("selftest: the promoted-ctx zero-extension is flagged, plain packet arithmetic is not")


def main(argv):
    args = [a for a in argv if not a.startswith("--")]
    if "--selftest" in argv:
        selftest()
        return 0
    target = args[0] if args else "target"
    obj = find_object(target)
    if obj is None:
        print(f"no eBPF object under {target}; build the agent first", file=sys.stderr)
        return 1
    objdump = os.environ.get("LLVM_OBJDUMP", "llvm-objdump")
    try:
        listing = subprocess.run([objdump, "-d", "-r", str(obj)], check=True, capture_output=True, text=True).stdout
    except (OSError, subprocess.CalledProcessError) as err:
        print(f"cannot disassemble {obj} with {objdump}: {err}", file=sys.stderr)
        return 1
    if not re.search(r"^\s*\d+:\t[0-9a-f]{2} ", listing, re.M):
        print(f"{objdump} printed no instructions for {obj}", file=sys.stderr)
        return 1
    issues, unresolved, params = check(listing, list_params="--list" in argv)
    if params:
        print("subprograms that receive context or packet pointers:")
        print("\n".join(params))
    if unresolved:
        print(f"{obj}: BPF-to-BPF calls this check cannot follow:", file=sys.stderr)
        print("\n".join(f"  {u}" for u in unresolved), file=sys.stderr)
        return 1
    if issues:
        print(f"{obj}: pointer arithmetic the kernel verifier refuses:", file=sys.stderr)
        print("\n".join(f"  {i}" for i in issues), file=sys.stderr)
        print("A non-inlined function probably receives ctx fields as arguments; see Velstra/fabric#8.", file=sys.stderr)
        return 1
    print(f"{obj}: no arithmetic on context or packet-end pointers")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
