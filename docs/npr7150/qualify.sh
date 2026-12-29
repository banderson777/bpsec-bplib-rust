#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# From a clean checkout or an extracted archive on AlmaLinux.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath -m "${1:?provide an empty or new external results directory}")
mkdir -p "$out"
test ! -e "$out/cargo" && test ! -e "$out/summary" || exit 1
test -f Cargo.lock
set -C  # never overwrite existing log files
export CARGO_TARGET_DIR="$out/cargo" CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true
( rustc -Vv; cargo -V; cargo clippy --version; uname -rm; cat /etc/almalinux-release
  getenforce; cat /proc/sys/crypto/fips_enabled; openssl version; sha256sum Cargo.lock ) >"$out/toolchain.txt"
args=(--offline --locked --workspace --features epp,ltp,spp,pq)
cargo metadata --locked --offline --format-version 1 --features epp,ltp,spp,pq >"$out/meta.json"
for i in 1 2; do
    cargo test "${args[@]}" --all-targets --no-fail-fast >"$out/test$i.log" 2>&1
done
cargo clippy "${args[@]}" --all-targets --message-format=json -- -D warnings >"$out/clippy.jsonl" 2>"$out/clippy.log"
cargo test "${args[@]}" --doc >"$out/doc.log" 2>&1
cargo test --locked --offline --no-default-features --lib >"$out/minimal.log" 2>&1
python3 "$here/collect.py" "$out" "$out/summary"
cargo test --offline --locked --features epp,ltp,spp,pq --lib --example cfs_bpnode_app \
    mcdc_ -- --nocapture --test-threads=1 >"$out/mcdc.log" 2>&1
python3 "$here/mcdc.py" "$out"
bash "$here/extra.sh" "$out"
bash "$here/analyze.sh" "$out"
python3 "$here/faults.py" "$out"
cargo build --offline --locked --features epp,ltp,spp,pq --example full_endpoint --example stcp_chain >"$out/endpoint-build.log" 2>&1
bash "$here/apps.sh" "$out/cargo/debug/examples" "$out" >"$out/endpoint.log" 2>&1
cmp "$out/endpoint.csv" "$out/instrumented/endpoint.csv"
cp "$out/endpoint.csv" "$out/summary/"
bash "$here/probe.sh" "$out" >"$out/decisions.log" 2>&1
(cd "$out"; sha256sum probe.log sites.csv observations.log chain.csv instrumented/chain.csv probe/chain.csv >summary/decision.sha256)
