#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Reproduce the inherited single-thread setting on the identical workspace.
set -euo pipefail
umask 077
out=$(realpath "${1:?qualification directory}")
here=$(cd "$(dirname "$0")" && pwd)
cd "$out/rust"
test -s "$out/summary/tests.csv"
test ! -e "$out/serial.log"
export CARGO_TARGET_DIR="$out/cargo" CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true
export RUST_TEST_THREADS=1
cargo test --offline --locked --workspace --features epp,ltp,spp,pq --all-targets \
    --no-fail-fast >"$out/serial.log" 2>&1
python3 -B "$here/serial_results.py" "$out"
