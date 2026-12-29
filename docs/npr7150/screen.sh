#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath "${1:?provide the results directory}")
export CARGO_TARGET_DIR="$out/tool"
args=(--manifest-path "$here/complexity/Cargo.toml" --locked --offline)
cargo test "${args[@]}"
cargo clippy "${args[@]}" --all-targets -- -D warnings
mapfile -t files < <(find src examples crypto/src bpsec-kem/src cuda-gcm -name '*.rs' \
    -not -path '*/target/*' -type f | LC_ALL=C sort)
cargo run "${args[@]}" -- "${files[@]}" >"$out/screen.csv"
python3 "$here/measure.py" "$out"
