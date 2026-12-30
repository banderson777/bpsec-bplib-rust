#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run after gpu.sh from the same qualification archive, with an NVIDIA device.
set -euo pipefail
out=$(realpath "$1")
cd "$out/probe"
export CARGO_BUILD_JOBS=3 DECISION_FILE="$out/accelerator.log" RUSTFLAGS="-A unused-parens" CARGO_TARGET_DIR="$out/target"
test ! -e "$DECISION_FILE"
flags=(--offline --locked --release --features epp,ltp,spp,pq,gpu,gpu-gcm)
cargo test "${flags[@]}" --lib bundle::batch:: -- --test-threads=1 >"$out/crc-tests.log" 2>&1
cargo test "${flags[@]}" --lib incomplete_device_group_is_rejected -- --ignored --test-threads=1 >"$out/short-device.log" 2>&1
grep -q '^test .*incomplete_device_group_is_rejected ... ok$' "$out/short-device.log"
cargo test "${flags[@]}" --test gpu_gcm -- --ignored --test-threads=1 >"$out/device-interop.log" 2>&1
cargo build "${flags[@]}" --bin lunar_node
mkdir "$out/flight"
cd "$out/flight"
bin="$out/target/release/lunar_node"
printf 'frame' >input
mkdir src
if "$bin" inject-x25-batch src 1 1 2 >empty.log 2>&1; then exit 1; fi
grep -q 'expected 1 to 4096 files' empty.log
files=()
for i in {1..4097};do files+=(input);done
if "$bin" inject-x25-batch src 1 1 2 "${files[@]}" >many.log 2>&1; then exit 1; fi
grep -q 'expected 1 to 4096 files' many.log
test ! -e src/store.db
# An ADU can fit while the encoded frame plus its ID exceeds MAX_FRAME.
truncate -s $((16 * 1024 * 1024 - 16)) input
if "$bin" inject-x25-batch src 1 1 2 input >limit.log 2>&1; then exit 1; fi
grep -q 'encoded frame exceeds host limit' limit.log
test ! -e src/store.db
truncate -s 1048576 input
"$bin" inject-x25-batch src 1 1 2 input input >two.log
grep -q 'stored 2 bundles using CUDA CRC-16' two.log
grep '^test .* ok$' "$out/crc-tests.log" "$out/device-interop.log" "$out/short-device.log" -h > "$out/accelerator.txt"
echo 'oversize encoded frame rejected before storage' >>"$out/accelerator.txt"
cat two.log >>"$out/accelerator.txt"
(cd "$out"; sha256sum sites.csv accelerator.log >>accelerator.txt; gzip -nc accelerator.log >accelerator.gz)
cat "$out/accelerator.txt"
