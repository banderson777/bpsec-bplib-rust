#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run from the archived Rust root after extra.sh. Keep separate private logs.
set -euo pipefail
umask 077
out=$(realpath "${1:?qualification directory}")
export CARGO_TARGET_DIR="$out/cargo" CARGO_BUILD_JOBS=2
mkdir "$out/cli-repeats"
test -s "$out/summary/extra.sha256"
for run in {1..10}; do
    log="$out/cli-repeats/pass$run.log"
    cargo test --offline --locked --no-default-features --features software,stcp \
        --test standalone custody_cli_replays_and_drains_to_durable_sink -- --exact >"$log" 2>&1
    grep -q '^test custody_cli_replays_and_drains_to_durable_sink \.\.\. ok$' "$log"
    grep -q '^test result: ok. 1 passed; 0 failed; 0 ignored;' "$log"
done
(cd "$out"; sha256sum cli-repeats/pass{1..10}.log >cli-repeats.sha256)
