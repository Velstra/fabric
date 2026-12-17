#!/usr/bin/env bash
# Run Velstra Sentinel's kernel-verifier check over this tree's data plane:
# the eBPF object built the way the appliance builds it, loaded in a VM.
#
# The `loadcheck` job verifies the object that this repository's own pinned
# toolchain produces. Sentinel compiles the same source with a different
# toolchain: its own pinned nightly frontend and its nixpkgs bpf-linker, on
# another LLVM. Register allocation differs between the two, and the
# verifier judges registers. Commit a222fa3 built a velstra_forward that
# loaded from this repository's toolchain and was refused, "R3 !read_ok",
# from Sentinel's, on 6.12 and 6.18. Only Sentinel's check saw it, when its
# fabric pin moved.
#
# This builds Sentinel's flake with its `fabric` input replaced by this tree
# and runs `checks.x86_64-linux.ebpf-verifier-<kernel>`. The eBPF object is a
# fixed-output derivation, so the script first learns its hash for this tree
# and writes it into a scratch clone of Sentinel. Nothing here is pushed.
#
# Usage: tests/appliance-verifier.sh [6-12|6-18]   (default: 6-12)
# Needs Nix with flakes and a usable /dev/kvm. 6-18 is the appliance's own
# kernel, which the public binary cache does not hold: expect a kernel build.
# SENTINEL_URL and SENTINEL_REF choose the Sentinel revision (default: main).
# VERIFIER_OUT is where the receipt and log go (default: a temporary dir).
set -euo pipefail

kernel=${1:-6-12}
case $kernel in
  6-12 | 6-18) ;;
  *)
    echo "unknown kernel '$kernel'; use 6-12 or 6-18" >&2
    exit 2
    ;;
esac

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
sentinel_url=${SENTINEL_URL:-https://github.com/Velstra/sentinel.git}
sentinel_ref=${SENTINEL_REF:-main}
out=${VERIFIER_OUT:-$(mktemp -d)}
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# Git-tracked files only, uncommitted edits included: a cargo target dir in the
# tree is not copied into the store.
fabric="git+file://$root"
# CI checks out one commit; Nix refuses a shallow repository unless told.
if [ "$(git -C "$root" rev-parse --is-shallow-repository)" = true ]; then
  fabric="$fabric?shallow=1"
fi
nix_args=(--no-write-lock-file --override-input fabric "$fabric")

git clone --quiet --depth 1 --branch "$sentinel_ref" "$sentinel_url" "$work/sentinel"
echo "sentinel $(git -C "$work/sentinel" rev-parse HEAD)" | tee "$out/revisions"
echo "fabric $(git -C "$root" rev-parse HEAD)$(git -C "$root" diff --quiet HEAD || echo ' (with uncommitted changes)')" \
  | tee -a "$out/revisions"

flake=$work/sentinel/flake.nix
hash_line='^( *ebpfHash = )"sha256-[A-Za-z0-9+/=]+";$'
if [ "$(grep -cE "$hash_line" "$flake")" -ne 1 ]; then
  echo "expected exactly one ebpfHash line in Sentinel's flake.nix" >&2
  exit 1
fi
set_hash() {
  sed -E -i "s|$hash_line|\\1\"$1\";|" "$flake"
}

# A hash no build can produce, so Nix reports the one this tree's object has.
set_hash "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
if nix build "$work/sentinel#velstra-ebpf" "${nix_args[@]}" --no-link \
  >"$out/object-hash.log" 2>&1; then
  echo "the eBPF object built against a placeholder hash" >&2
  exit 1
fi
hash=$(sed -nE 's/^ *got: *(sha256-[A-Za-z0-9+/=]+)$/\1/p' "$out/object-hash.log" | tail -n 1)
if [ -z "$hash" ]; then
  echo "the eBPF object did not build; see $out/object-hash.log:" >&2
  tail -n 40 "$out/object-hash.log" >&2
  exit 1
fi
echo "eBPF object $hash"
set_hash "$hash"

status=0
nix build -L "$work/sentinel#checks.x86_64-linux.ebpf-verifier-$kernel" "${nix_args[@]}" \
  --out-link "$work/result" >"$out/verifier.log" 2>&1 || status=$?
if [ -e "$work/result/verifier.json" ]; then
  cp "$work/result/verifier.json" "$out/verifier.json"
fi
# The check prints its receipt whether or not the load passed.
grep -o 'VERIFIER_RECEIPT=.*' "$out/verifier.log" | tail -n 1 \
  | sed -E 's/"verifier_output": ".*$/.../' || true
grep -E '^vm-test-run.*(verifying [a-z_0-9]+:|!read_ok)' "$out/verifier.log" \
  | grep -v VERIFIER_RECEIPT | head -n 20 || true
if [ "$status" -ne 0 ]; then
  echo "Sentinel's ebpf-verifier-$kernel check refused this tree; full log: $out/verifier.log" >&2
  exit "$status"
fi
echo "Sentinel's ebpf-verifier-$kernel check accepted this tree (receipt: $out/verifier.json)"
