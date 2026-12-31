#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Reuse the same probed executables but start new processes and a private event file.
set -euo pipefail
umask 077
out=$(realpath "${1:?completed primary workspace}")
run=$out/repeat
tools=$out/rust/docs/npr7150
cd "$out"
sha256sum -c summary/decision.sha256
mkdir "$run" "$run/summary" "$run/apps"
cp sites.csv test1.log "$run/"
export CARGO_TARGET_DIR="$out/probe-target" CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true
export DECISION_FILE="$run/staging" RUSTFLAGS="-A unused-parens"
unset RUST_TEST_THREADS
cd "$out/probe"
cargo test --offline --locked --features epp,ltp,spp,pq --workspace --all-targets --no-fail-fast \
    >"$run/probe.log" 2>&1
bash "$tools/apps.sh" "$CARGO_TARGET_DIR/debug/examples" "$run/apps"
cmp "$out/summary/endpoint.csv" "$run/apps/endpoint.csv"
unset DECISION_FILE
cd "$out/rust"
install -m 0400 "$run/staging" "$run/observations.log"
python3 -B "$tools/decisions.py" "$run"
cd "$run"
cmp staging observations.log
sha256sum probe.log sites.csv observations.log apps/chain.csv >summary/decision.sha256
gzip -nc observations.log >summary/observations.gz
cd "$out"
sha256sum -c summary/decision.sha256
