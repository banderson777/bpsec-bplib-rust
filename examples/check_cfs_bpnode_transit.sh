#!/usr/bin/env bash
# Exercise a Rust TCPCL source, native Rust cFS relay, and native C BPNode sink.
set -euo pipefail
if [[ $# != 4 || ! "$3" =~ ^[1-9][0-9]{3,4}$ ]] || (( $3 < 1024 || $3 > 65530 )); then
    echo "Usage: bash $0 LEGACY_CHECKOUT NATIVE_BUILD PORT_BASE BPNODE_FLAGS_MAKE" >&2
    exit 2
fi
legacy=$(realpath -e "$1")
build=$(realpath -e "$2")
base=$3
flags=$(realpath -e "$4")
cd -- "$(dirname -- "$0")/.."
stage=$(mktemp -d)
echo "Evidence directory: $stage"
mkdir "$stage/cf"
python3 "$legacy/demo/five_node.py" prepare-stream --build-dir "$build" --run-dir "$stage/legacy"
make -f examples/Makefile.cfs cfs_bpnode_app CFE_FLAGS="$flags" \
    BPNODE_FLAGS="-DRUST_BPNODE_SOURCE=20 -DRUST_BPNODE_DEST=50 -DRUST_BPNODE_DELIVERY_MID=0x19F1"
cargo build --locked --example tcpcl_probe --example legacy_sink_bundle
cp "$build/install/cpu1/core-cpu1" "$stage/"
cp target/rust_bpnode_app.so "$stage/cf/"
cp examples/cfs_bpnode_app.scr "$stage/cf/cfe_es_startup.scr"
printf 'Plain application bytes via native Rust cFS relay\n' >"$stage/expected.ts"
target/debug/examples/legacy_sink_bundle "$stage/legacy/node5/session" "$stage/expected.ts" "$stage/source.cbor"
start_relay() {
    (cd "$stage" && exec env RUST_BPNODE_LISTEN="127.0.0.1:$((base + 2))" \
        RUST_BPNODE_PEER="127.0.0.1:$((base + 5))" RUST_BPNODE_RELAY_NODE=50 \
        RUST_BPNODE_TCPCL_LOCAL_EID=ipn:20.0 RUST_BPNODE_TCPCL_PEER_EID=ipn:50.0 \
        RUST_BPNODE_TCPCL_IN_PEER_EID=ipn:10.0 CFE_RAM_MOUNT=/ram2 \
        timeout --kill-after=2s 22s ./core-cpu1 >>relay.log 2>&1) &
    relay_pid=$!
}
start_relay
sink_pid=
cleanup() {
    kill "$relay_pid" ${sink_pid:+"$sink_pid"} 2>/dev/null || true
    wait "$relay_pid" ${sink_pid:+"$sink_pid"} 2>/dev/null || true
}
trap cleanup EXIT
for ((attempt = 0; attempt < 50; attempt++)); do
    if target/debug/examples/tcpcl_probe "127.0.0.1:$((base + 2))" ipn:20.0 "$stage/source.cbor" >"$stage/source.log" 2>&1; then
        break
    fi
    sleep 0.1
done
grep -F 'transfer 1 acknowledged' "$stage/source.log"
# Check both durable stores while the relay hands off the acknowledged bundle.
check_queues() {
    python3 - "$stage" "$1" "${2:-1}" "${3:-source.cbor}" <<'PYCODE'
from pathlib import Path
import sqlite3
import sys
import time

directory = Path(sys.argv[1])
pending = int(sys.argv[2])
identities = int(sys.argv[3])
expected_wire = (directory / sys.argv[4]).read_bytes()
deadline = time.monotonic() + 4

while True:
    counts = []
    for filename in ("rust-bpnode-in.db", "rust-bpnode.db"):
        with sqlite3.connect((directory / filename).as_uri() + "?mode=ro", uri=True) as db:
            counts.append(db.execute("SELECT COUNT(*), COUNT(frame) FROM records").fetchone())
            if filename == "rust-bpnode.db" and counts[-1] == (identities, 1):
                (frame,) = db.execute("SELECT frame FROM records WHERE frame IS NOT NULL").fetchone()
                if frame[16:] != expected_wire:
                    raise SystemExit("The queued transit wire changed")
    if counts == [(identities, 0), (identities, pending)]:
        break
    if time.monotonic() >= deadline:
        raise SystemExit(f"Unexpected inbox/outbox counts {counts}, expected pending={pending}")
    time.sleep(0.05)
PYCODE
}

check_queues 1
# Stop the first core before starting a second core against the same stores.
kill "$relay_pid"
wait "$relay_pid" || true
start_relay
replay_bundle() {
    local log=$1
    local fixture=${2:-"$stage/source.cbor"}
    for ((attempt = 0; attempt < 50; attempt++)); do
        if target/debug/examples/tcpcl_probe "127.0.0.1:$((base + 2))" ipn:20.0 "$fixture" >"$log" 2>&1; then
            break
        fi
        kill -0 "$relay_pid" 2>/dev/null || break
        sleep 0.1
    done
    grep -F 'transfer 1 acknowledged' "$log"
}
replay_bundle "$stage/replay.log"
check_queues 1
start_sink() {
    BPNODE_DEMO_PLAIN_SINK=1 timeout --kill-after=2s 15s python3 "$legacy/demo/five_node.py" node \
        --run-dir "$stage/legacy" --node 5 --port-base "$base" >>"$stage/sink.log" 2>&1 &
    sink_pid=$!
}
start_sink
for ((attempt = 0; attempt < 100; attempt++)); do
    [[ -f "$stage/legacy/node5/output/ground-000000.ts" ]] && break
    sleep 0.05
done
cmp "$stage/expected.ts" "$stage/legacy/node5/output/ground-000000.ts"
check_queues 0
# Keep the sink offline so an incorrectly resurrected payload cannot drain unnoticed.
kill "$sink_pid"
wait "$sink_pid" || true
sink_pid=
replay_bundle "$stage/post-delivery-replay.log"
check_queues 0

# Verify that a new relay process also honors the released replay identities.
kill "$relay_pid"
wait "$relay_pid" || true
start_relay
replay_bundle "$stage/post-delivery-restart-replay.log"
check_queues 0
cmp "$stage/expected.ts" "$stage/legacy/node5/output/ground-000000.ts"
echo "Verified native relay replays after delivery and restart did not requeue the payload"

# A different bundle must still pass admission and reach the restarted C sink.
printf 'New application bytes after relay replay and restart\n' >"$stage/next.ts"
target/debug/examples/legacy_sink_bundle "$stage/legacy/node5/session" "$stage/next.ts" "$stage/next.cbor" 1
replay_bundle "$stage/new-transfer.log" "$stage/next.cbor"
check_queues 1 2 next.cbor
start_sink
for ((attempt = 0; attempt < 120; attempt++)); do
    [[ -f "$stage/legacy/node5/output/ground-000001.ts" ]] && break
    kill -0 "$sink_pid" 2>/dev/null || break
    sleep 0.05
done
cmp "$stage/next.ts" "$stage/legacy/node5/output/ground-000001.ts"
cmp "$stage/expected.ts" "$stage/legacy/node5/output/ground-000000.ts"
check_queues 0 2
echo "Verified new transit delivery after replay with both replay identities retained"
