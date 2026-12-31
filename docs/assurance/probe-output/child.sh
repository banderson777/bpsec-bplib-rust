#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise the clean-environment subprocess with the very same reduced target.
set -euo pipefail
umask 077
out=$(realpath "${1:?probe directory}")
test ! -e "$out/child.csv"
# Record the reduced-build digest before reusing its instrumented executable.
(cd "$out"; sha256sum reduced/events >summary/reduced-before.sha256)
cd "$out/probe"
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$out/reduced/target" RUSTFLAGS='-A unused-parens'
export DECISION_FILE="$out/child.csv"
cargo test --locked --offline --no-default-features --features software,stcp,handoff-batching \
  --example cfs_bpnode_app -- --exact missing_cla_rejects_both_workers >"$out/child.log" 2>&1
test "$(grep -c '^test missing_cla_rejects_both_workers \.\.\. ok$' "$out/child.log")" -eq 4
(cd "$out"; sha256sum -c summary/reduced-before.sha256; sha256sum -c summary/decision.sha256)
test -s "$out/child.csv"
gzip -nc "$out/child.csv" >"$out/summary/child.gz"
(cd "$out"; sha256sum child.log child.csv >summary/child.sha256)
