#!/usr/bin/env bash
# Run one legacy BPNode relay between two Rust TCPCLv4 contacts.
set -euo pipefail
if [[ $# != 3 ]]; then
    printf 'Usage: %s LEGACY_CHECKOUT LEGACY_NATIVE_BUILD PORT_BASE\n' "$0" >&2
    exit 2
fi
legacy=$(realpath -e -- "$1")
build=$(realpath -e -- "$2")
port=$3
cd -- "$(dirname -- "$0")/.."
stage=$(mktemp -d "${TMPDIR:-/tmp}/bpnode-relay-check.XXXXXX")
printf 'Evidence directory: %s\n' "$stage"

cargo build --locked --example tcpcl_relay --target-dir "$stage/target"
python3 "$legacy/demo/five_node.py" prepare-stream --build-dir "$build" --run-dir "$stage/run"
timeout --kill-after=2s 20s python3 "$legacy/demo/five_node.py" node \
    --run-dir "$stage/run" --node 2 --port-base "$port" >"$stage/node2.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
"$stage/target/debug/examples/tcpcl_relay" "$port" | tee "$stage/probe.log"
