#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Keep the targeted control in its own build and event file.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
out=$(realpath "${1:?qualified workspace}")
work=$(realpath -m "${2:?new directory}")
mkdir "$work"
cp -r "$out/probe" "$work/probe"
cd "$work/probe"
cat "$here/handoff.rs" >>examples/support/egress.rs
export CARGO_TARGET_DIR="$work/target" CARGO_BUILD_JOBS=2
export RUSTFLAGS="-A unused-parens"
for n in 1 2 3;do
    DECISION_FILE="$work/events$n" cargo test --offline --locked --example cfs_bpnode_app \
        --features epp,ltp,spp,pq -- --exact egress::staged_handoff_pacing_boundary \
        >"$work/test$n.log" 2>&1
    grep -F 'test egress::staged_handoff_pacing_boundary ... ok' "$work/test$n.log"
    grep '^602,' "$work/events$n"
done
cd "$work"
sha256sum test?.log events? >logs.sha256
