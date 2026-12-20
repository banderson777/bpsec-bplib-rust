#!/usr/bin/env bash
# Check compiler inputs, not just symbols retained after linking. Test the original
# transport/Pause combinations plus LTP and EPP separately, together and with default features.
set -euo pipefail
cd "$(dirname "$0")/.."
for mode in default stcp,tcpcl stcp stcp,pause tcpcl tcpcl,pause none pause ltp stcp,tcpcl,pause,ltp epp epp,ltp stcp,tcpcl,pause,ltp,epp aos aos,ltp; do
    echo "Testing features: $mode"
    flags=()
    selected=$mode
    if [[ $mode == default ]]; then
        selected=stcp,tcpcl,pause
    else
        flags=(--no-default-features)
        if [[ $mode != none ]]; then flags+=(--features "$mode"); fi
    fi
    cargo build --locked --lib --target-dir target "${flags[@]}"
    deps=target/debug/libbpsec_bplib_rust.d
    test -s "$deps"
    # AOS uses the EPP packet codec but must never be pulled in by EPP alone.
    if [[ ,$selected, == *,aos,* ]]; then selected+=,epp; fi
    for module in pause stcp tcpcl tcpcl_tls ltp epp aos; do
        feature=${module%_tls}
        compiled=0
        expected=0
        if grep -Fq "/src/$module.rs" "$deps"; then compiled=1; fi
        if [[ ,$selected, == *,$feature,* ]]; then expected=1; fi
        if [[ $compiled != "$expected" ]]; then
            echo "Unexpected $module source selection for $mode" >&2
            exit 1
        fi
    done
    cargo test --locked --all-targets --target-dir target "${flags[@]}"
done
