#!/usr/bin/env bash
# Run one legacy BPNode relay between two Rust TCPCLv4 contacts.
set -euo pipefail
if [[ $# != 3 && $# != 5 ]]; then
    printf 'Usage: %s LEGACY_CHECKOUT LEGACY_NATIVE_BUILD PORT_BASE [CORE CFE_FLAGS]\n' "$0" >&2
    exit 2
fi
legacy=$(realpath -e -- "$1")
build=$(realpath -e -- "$2")
port=$3
if [[ $# == 5 ]]; then
    core=$(realpath -e -- "$4")
    flags=$(realpath -e -- "$5")
fi
cd -- "$(dirname -- "$0")/.."
stage=$(mktemp -d "${TMPDIR:-/tmp}/bpnode-relay-check.XXXXXX")
printf 'Evidence directory: %s\n' "$stage"

if [[ $# == 5 ]]; then
    make -f examples/Makefile.cfs CFE_FLAGS="$flags" RUST_TARGET_DIR="$stage/target"
    mkdir -p "$stage/rust-cfe/cf"
    cp -- "$core" "$stage/rust-cfe/core-cpu1"
    cp -- "$stage/target/rust_stcp_app.so" "$stage/rust-cfe/cf/"
    cp -- examples/cfs_stcp_app.scr "$stage/rust-cfe/cf/cfe_es_startup.scr"
else
    cargo build --locked --example tcpcl_relay --target-dir "$stage/target"
fi
python3 "$legacy/demo/five_node.py" prepare-stream --build-dir "$build" --run-dir "$stage/run"
timeout --kill-after=2s 20s python3 "$legacy/demo/five_node.py" node \
    --run-dir "$stage/run" --node 2 --port-base "$port" >"$stage/node2.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
if [[ $# == 5 ]]; then
    status=0
    (cd "$stage/rust-cfe" && RUST_TCPCL_RELAY_PORT_BASE="$port" \
        timeout --kill-after=2s 12s ./core-cpu1) >"$stage/probe.log" 2>&1 || status=$?
    [[ "$status" == 0 || "$status" == 124 ]]
    grep -F 'TCPCLv4 relay check passed on cFE application task' "$stage/probe.log"
    grep -F ': Exit Application RUST_STCP_APP Success.' "$stage/probe.log"
else
    "$stage/target/debug/examples/tcpcl_relay" "$port" | tee "$stage/probe.log"
fi
