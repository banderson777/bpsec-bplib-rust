#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Re-run the older supplemental procedure using the fixed elapsed-work input.
# It never writes to the primary or repeat observation streams.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath "${1:?qualification directory}")
work=$out/handoff
mkdir "$work"
cp -r "$out/probe" "$work/probe"
cd "$work/probe"
control="$here/../flight-57/handoff.rs"
test "$(grep -Fc 'Instant::now()' "$control")" = 1
sed 's/Instant::now()/|| Duration::ZERO/' "$control" >>examples/support/egress.rs
export CARGO_TARGET_DIR="$work/target" CARGO_BUILD_JOBS=2 RUSTFLAGS="-A unused-parens"
for n in 1 2 3; do
    DECISION_FILE="$work/events$n" cargo test --offline --locked --example cfs_bpnode_app \
        --features epp,ltp,spp,pq -- --exact egress::staged_handoff_pacing_boundary \
        >"$work/test$n.log" 2>&1
    grep -F 'test egress::staged_handoff_pacing_boundary ... ok' "$work/test$n.log"
    grep '^602,' "$work/events$n"
done
cd "$work"
sha256sum test?.log events? >logs.sha256
