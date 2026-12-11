#!/usr/bin/env bash
# Run from a Linux checkout. Use the compiler's source dependency list, so
# removing symbols at link time cannot mask an accidentally compiled protocol.
set -euo pipefail
cd "$(dirname "$0")/.."
for mode in minimal default; do
    flags=()
    if [[ $mode == minimal ]]; then flags=(--no-default-features); fi
    cargo build --locked --lib --target-dir target "${flags[@]}"
    deps=target/debug/libbpsec_bplib_rust.d
    test -s "$deps"
    compiled=0
    if grep -Fq '/src/pause.rs' "$deps"; then compiled=1; fi
    if [[ $mode == minimal && $compiled != 0 || $mode == default && $compiled != 1 ]]; then
        echo "Unexpected Pause source inclusion for $mode" >&2
        exit 1
    fi
    cargo test --locked --all-targets --target-dir target "${flags[@]}"
done
