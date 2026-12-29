#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run from the checkout root, with a fresh output directory.
set -euo pipefail
umask 077
mkdir "${1:?specify a new output directory outside the source tree}"
out=$(realpath "$1")
host=$(rustc -vV | sed -n 's/^host: //p')
tools=$(rustc --print sysroot)/lib/rustlib/$host/bin
"$tools/llvm-cov" --version >"$out/llvm.txt"
export CARGO_TARGET_DIR="$out/target" CARGO_BUILD_JOBS=2
mkdir "$out/profiles"
export RUSTFLAGS="-C instrument-coverage -C llvm-args=-runtime-counter-relocation"
export DTN_CONTINUOUS_PROFILE="$out/profiles/service-%c%m-%p.profraw"
LLVM_PROFILE_FILE="$out/profiles/%m-%p.profraw" \
    cargo test --offline --locked --target "$host" --workspace --all-targets \
    --features epp,ltp,spp,pq --no-fail-fast >"$out/test.log" 2>&1
here=$(cd "$(dirname "$0")" && pwd)
cargo build --offline --locked --target "$host" --features epp,ltp,spp,pq \
    --example full_endpoint --example stcp_chain >"$out/build.log" 2>&1
LLVM_PROFILE_FILE="$out/profiles/app-%c%m-%p.profraw" bash "$here/apps.sh" \
    "$out/target/$host/debug/examples" "$out" >"$out/apps.log" 2>&1
test "$(find "$out/profiles" -name 'service-*.profraw' -size +0c | wc -l)" -ge 4
test "$(find "$out/profiles" -name 'app-*.profraw' -size +0c | wc -l)" -ge 9
if grep -Ei 'LLVM Profile (Error|Warning)' "$out/test.log" "$out/apps.log"; then exit 1; fi
"$tools/llvm-profdata" merge -sparse --failure-mode=any "$out/profiles" -o "$out/all.profdata"
objects=()
while IFS= read -r exe; do
    test -x "$exe"
    objects+=(-object "$exe")
done < <(sed -nE 's/^ +Running [^(]+\(([^)]+)\)$/\1/p' "$out/test.log" | sort -u)
test "${#objects[@]}" -gt 0
# The CLI driver runs normal executables, in addition to Cargo test harnesses.
for bin in lunar_node custody_node examples/full_endpoint examples/stcp_chain; do
    path="$out/target/$host/debug/$bin"
    test -x "$path"
    objects+=(-object "$path")
done
"$tools/llvm-cov" export "${objects[@]}" -instr-profile="$out/all.profdata" \
    -format=lcov -skip-functions >"$out/lines.info" 2>"$out/export.log"
test ! -s "$out/export.log" || { cat "$out/export.log"; exit 1; }
"$tools/llvm-cov" export "${objects[@]}" -instr-profile="$out/all.profdata" \
    -summary-only >"$out/summary.json"
