#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run at the tested Rust source root with an NVIDIA GPU. Store results outside it.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath -m "${1:?use a new output directory}")
mkdir "$out"
bash "$here/probe.sh" "$out" --prepare-only
cmp "$out/sites.csv" <(cut -d, -f1-8 "$here/decisions.csv")
export CARGO_BUILD_JOBS=3 DECISION_FILE="$out/events" RUSTFLAGS="-A unused-parens" CARGO_TARGET_DIR="$out/target"
flags=(--offline --locked --release --features epp,ltp,spp,pq,gpu-gcm --example full_endpoint)
(
    cd "$out/probe"
    cargo build "${flags[@]}"
    cargo test "${flags[@]}" qualification::gpu_ -- --test-threads=1 >"$out/device-tests.log" 2>&1
)
grep -q '^test result: ok. 3 passed; 0 failed;' "$out/device-tests.log"
{
    rustc -V
    "${CUDA_CLANG:-clang++}" --version | head -1
    nvidia-smi --query-gpu=name,driver_version --format=csv
    sha256sum Cargo.lock
    (cd "$out"; sha256sum sites.csv)
    grep '^test qualification::gpu_' "$out/device-tests.log"
} >"$out/cuda_host.txt"
python3 "$here/gpu.py" "$out"
(cd "$out"; sha256sum events >>cuda_host.txt; cat cuda.csv)
