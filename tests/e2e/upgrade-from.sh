#!/usr/bin/env bash
# Replace the agent of an earlier release with this one under load: build the
# old agent from its tag and hand it to port-state.sh.
#
#   sudo ./tests/e2e/upgrade-from.sh v0.6.0
#
# The build stays in target/upgrade/TAG, so a second run only tests.
set -euo pipefail

tag="${1:?usage: upgrade-from.sh TAG}"
root="$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"
out="$root/target/upgrade/$tag"

if [ ! -x "$out/release/velstra" ]; then
  mkdir -p "$out"
  src="$(mktemp -d)"
  trap 'rm -rf "$src"' EXIT
  git -C "$root" archive "$tag" | tar -x -C "$src"
  env -C "$src" CARGO_TARGET_DIR="$out" cargo build --release --locked -p velstra
fi
OLD_BIN="$out/release/velstra" bash "$root/tests/e2e/port-state.sh"
