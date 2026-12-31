#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise the same protected-chain executable serially without changing its test settings.
set -euo pipefail
out=$(realpath "${1:?qualification output directory}")
here=$(dirname "$(realpath "$0")")
cd "$out/rust"
mkdir "$out/stress"
export RUST_TEST_THREADS=1 CARGO_TARGET_DIR="$out/cargo" CARGO_NET_OFFLINE=true
for run in {1..25}; do
    file="$out/stress/$run.log"
    cargo test --offline --locked --workspace --features epp,ltp,spp,pq --example cfs_bpnode_app \
        -- --exact secure_epp::tests::protected_chain >"$file" 2>&1 || \
        grep -q '^test result: FAILED' "$file"
done
python3 -B "$here/incident.py" "$out" >"$out/attempts.json"
