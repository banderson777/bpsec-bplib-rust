#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Recheck selected modules including the controlled LTP callback.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
lab=$(realpath -m "${1:?new test output directory}")
mkdir "$lab"
python3 "$here/prepare.py" "$lab/rust" --controls
cd "$lab/rust"
export CARGO_TARGET_DIR="$lab/target" CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=2 RUSTFLAGS='-A unused-parens -A unused-braces'
export UC_LOG="$lab/inputs.csv"
cargo test --offline --locked --features epp,ltp,spp,pq --lib --example cfs_bpnode_app --example cfs_stcp_app --no-fail-fast >"$lab/test.log" 2>&1
cd "$lab"
grep '^test .*uc74_.* \.\.\. ok$' test.log >directed.txt
test "$(wc -l <directed.txt)" = 7
grep '^test result:' test.log >counts.txt
sha256sum test.log inputs.csv rust/sources.csv >witness.sha256
gzip -nc inputs.csv >inputs.gz
cat counts.txt
