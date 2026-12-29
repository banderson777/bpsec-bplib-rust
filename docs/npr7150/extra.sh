#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise a second CLI configuration and compile isolated contact features.
set -euo pipefail
out=$(realpath "${1:?provide a completed results directory}")
export CARGO_TARGET_DIR="$out/cargo" CARGO_BUILD_JOBS=2
flags=(--locked --offline --no-default-features)
for mode in stcp tcpcl epp ltp; do
    cargo check "${flags[@]}" --features "software,$mode" --example cfs_bpnode_app >"$out/check-$mode.log" 2>&1
    if grep -q '^warning:' "$out/check-$mode.log"; then
        echo "Review warnings in $out/check-$mode.log" >&2
        exit 1
    fi
done
cargo test "${flags[@]}" --features software,stcp --test standalone >"$out/standalone-plain.log" 2>&1
grep -q 'test result: ok. 3 passed; 0 failed; 0 ignored;' "$out/standalone-plain.log"
(cd "$out"; sha256sum check-{stcp,tcpcl,epp,ltp}.log standalone-plain.log >summary/extra.sha256)
