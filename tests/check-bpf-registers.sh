#!/usr/bin/env bash
# Fail if the built eBPF object uses a register the BPF instruction set does
# not have.
#
# LLVM 23 passes a sixth and later argument of a BPF-to-BPF call on the stack
# through `r11`, and the kernel refuses the whole program ("R11 is invalid",
# Velstra/fabric#8). The build does not notice; only a load does, and that
# needs root. Disassembling the object says it without root.
#
# Usage: tests/check-bpf-registers.sh [target-dir]   (default: target)
# Reads $LLVM_OBJDUMP if set, else `llvm-objdump` from PATH.
set -euo pipefail

target_dir=${1:-target}
objdump=${LLVM_OBJDUMP:-llvm-objdump}

# The newest object, so a stale one left in a cached target dir is not judged.
object=$(find "$target_dir" -type f \
  -path '*/aya-build/target/velstra-ebpf/bpfel-unknown-none/release/velstra' \
  -printf '%T@ %p\n' | sort -nr | head -n 1 | cut -d' ' -f2-)
if [ -z "$object" ]; then
  echo "no eBPF object under $target_dir; build the agent first" >&2
  exit 1
fi

listing=$("$objdump" -d --no-show-raw-insn "$object")
instructions=$(grep -cE '^ +[0-9]+:' <<<"$listing" || true)
if [ "$instructions" -eq 0 ]; then
  echo "$objdump printed no instructions for $object" >&2
  exit 1
fi

bad=$(awk '/^[0-9a-f]+ <.*>:$/ { fn = $2; sub(/:$/, "", fn) } /\<[rw]11\>/ { print fn ": " $0 }' <<<"$listing")
if [ -n "$bad" ]; then
  echo "$object uses r11, which the kernel verifier refuses:" >&2
  echo "$bad" >&2
  echo "A BPF-to-BPF call has more than five arguments; see Velstra/fabric#8." >&2
  exit 1
fi
echo "$object: $instructions instructions, no r11"
