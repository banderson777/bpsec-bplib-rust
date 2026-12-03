#!/usr/bin/env bash
# Verify TCPCL transport from a native Rust cFS app to a separate C BPNode.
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
mkdir -p "$stage/cf"
python3 "$legacy/demo/five_node.py" prepare-stream --build-dir "$build" --run-dir "$stage/legacy"
make -f examples/Makefile.cfs cfs_bpnode_app CFE_FLAGS="$flags" RUST_TARGET_DIR="$stage/target" \
    BPNODE_FLAGS="-DRUST_BPNODE_SMOKE -DRUST_BPNODE_ADU_MID=0x19F0 -DRUST_BPNODE_SOURCE=10 -DRUST_BPNODE_DEST=50"
cp "$build/install/cpu1/core-cpu1" "$stage/"
cp "$stage/target/rust_bpnode_app.so" "$stage/cf/"
cp "$stage/target/rust_bpnode_app.so" "$stage/cf/bp_smoke.so"
cp examples/cfs_bpnode_app.scr "$stage/cf/cfe_es_startup.scr"
echo 'CFE_APP, bp_smoke, RustBp_SmokeMain, BP_SMOKE, 60, 65536, 0x0, 0;' >> "$stage/cf/cfe_es_startup.scr"
cargo build --locked --example legacy_sink_bundle --bin custody_node --target-dir "$stage/target"
printf 'Protected Rust cFS interoperability fixture\n' >"$stage/expected.ts"
"$stage/target/debug/examples/legacy_sink_bundle" "$stage/legacy/node5/session" \
    "$stage/expected.ts" "$stage/fixture.cbor"
"$stage/target/debug/custody_node" enqueue "$stage/rust-bpnode.db" \
    00000000000000000000000000000001 "$stage/fixture.cbor"
timeout --kill-after=2s 18s python3 "$legacy/demo/five_node.py" node \
    --run-dir "$stage/legacy" --node 5 --port-base "$base" >"$stage/legacy.log" 2>&1 &
legacy_pid=$!
trap 'kill "$legacy_pid" 2>/dev/null || true; wait "$legacy_pid" 2>/dev/null || true' EXIT
(cd "$stage" && RUST_BPNODE_PEER="127.0.0.1:$((base + 5))" \
    RUST_BPNODE_TCPCL_BCB_KEY_FILE="$stage/legacy/node5/video.key" \
    RUST_BPNODE_TCPCL_LOCAL_EID=ipn:10.0 RUST_BPNODE_TCPCL_PEER_EID=ipn:50.0 \
    timeout --kill-after=2s 12s ./core-cpu1 >core.log 2>&1) || test "$?" = 124
grep -F 'RUST_BPNODE: Software Bus housekeeping smoke passed' "$stage/core.log"
python3 - "$stage/rust-bpnode.db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    if db.execute("SELECT COUNT(*), COUNT(frame) FROM records").fetchone() != (2, 0):
        raise SystemExit("C BPNode did not acknowledge the queued TCPCL transfer")
print("C BPNode acknowledged the Rust cFS node's TCPCL transfer")
PY
cmp "$stage/expected.ts" "$stage/legacy/node5/output/ground-000000.ts"
echo "C BPNode published the exact Rust-protected fixture payload"
