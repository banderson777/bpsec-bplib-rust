#!/usr/bin/env bash
# Verify protected application delivery from a live C BPNode into Rust cFS.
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
make -f examples/Makefile.cfs cfs_bpnode_app CFE_FLAGS="$flags" \
    BPNODE_FLAGS="-DRUST_BPNODE_SMOKE -DRUST_BPNODE_ADU_MID=0x19F0 -DRUST_BPNODE_SOURCE=50 -DRUST_BPNODE_DEST=10 -DRUST_BPNODE_DELIVERY_MID=0x19F1"
cp "$build/install/cpu1/core-cpu1" "$stage/"
cp target/rust_bpnode_app.so "$stage/cf/"
cp target/rust_bpnode_app.so "$stage/cf/bp_smoke.so"
cp examples/cfs_bpnode_app.scr "$stage/cf/cfe_es_startup.scr"
echo 'CFE_APP, bp_smoke, RustBp_SmokeMain, BP_SMOKE, 60, 65536, 0x0, 0;' >> "$stage/cf/cfe_es_startup.scr"
rejection_env=()
if [[ ${RUST_BPNODE_SMOKE_REJECTION:-0} == 1 ]]; then
    cargo build --quiet --example tcpcl_probe
    rejection_env=(RUST_BPNODE_SMOKE_REJECTION=1)
fi
(cd "$stage" && exec env "${rejection_env[@]}" RUST_BPNODE_LISTEN="127.0.0.1:$((base + 2))" \
    RUST_BPNODE_TCPCL_LOCAL_EID=ipn:50.0 RUST_BPNODE_TCPCL_PEER_EID=ipn:10.0 \
    RUST_BPNODE_TCPCL_IN_BCB_KEY_FILE="$stage/legacy/node1/video.key" \
    RUST_BPNODE_ACCEPT_LOCAL_CUSTODY=1 RUST_BPNODE_TRANSIT_DUPLEX_CCS=1 RUST_BPNODE_SMOKE_LEGACY_SOURCE=1 timeout --kill-after=2s 14s ./core-cpu1 >core.log 2>&1) &
rust_pid=$!
legacy_pid=
cleanup() {
    kill "$rust_pid" ${legacy_pid:+"$legacy_pid"} 2>/dev/null || true
    wait "$rust_pid" ${legacy_pid:+"$legacy_pid"} 2>/dev/null || true
}
trap cleanup EXIT
# Stop waiting promptly if the native core exits and show its failure log.
wait_for_core_log() {
    local marker=$1
    local attempts=$2
    for ((check = 0; check < attempts; check++)); do
        if grep -Fq "$marker" "$stage/core.log"; then
            return 0
        fi
        kill -0 "$rust_pid" 2>/dev/null || break
        sleep 0.05
    done
    echo "Did not observe '$marker'. See $stage/core.log and $stage/legacy.log" >&2
    return 1
}

# A rejected transfer creates no row. A delivered transfer retains only its replay identity.
check_inbox() {
    python3 - "$stage/rust-bpnode-in.db" "$1" <<'PYCODE'
from pathlib import Path
import sqlite3
import sys

database = Path(sys.argv[1]).resolve().as_uri()
expected = (int(sys.argv[2]), 0)
with sqlite3.connect(database + "?mode=ro", uri=True) as connection:
    actual = connection.execute("SELECT COUNT(*), COUNT(frame) FROM records").fetchone()
if actual != expected:
    raise SystemExit(f"Expected inbox identity and pending counts {expected}, got {actual}")
PYCODE
}

wait_for_core_log 'Software Bus housekeeping smoke passed' 100
if (( ${#rejection_env[@]} )); then
    # Offer a complete non-BP wire image on each session.
    # Multiple refusals keep integer bundles/second observable over the startup interval.
    printf 'invalid bundle fixture' >"$stage/rejected.bundle"
    for ((attempt = 0; attempt < 8; attempt++)); do
        if target/debug/examples/tcpcl_probe "127.0.0.1:$((base + 2))" ipn:50.0 \
            "$stage/rejected.bundle" >"$stage/rejection.log" 2>&1; then
            echo "Unexpected acknowledgment for the rejected fixture" >&2
            exit 1
        fi
        grep -Fq 'TCPCLv4 established with ipn:50.0' "$stage/rejection.log"
    done
    wait_for_core_log 'TCPCL rejection telemetry passed' 80
    check_inbox 0
    echo "TCPCL rejection telemetry passed and the inbox stayed empty"
    exit 0
fi
for ((attempt = 0; attempt < 80; attempt++)); do
    [[ -s "$stage/legacy-fixture.adu" ]] && break
    kill -0 "$rust_pid" 2>/dev/null || break
    sleep 0.05
done
if [[ ! -s "$stage/legacy-fixture.adu" ]]; then
    echo "The Rust smoke task did not publish an ADU fixture. See $stage/core.log" >&2
    exit 1
fi
cp "$stage/legacy-fixture.adu" "$stage/legacy/node1/input/00000000.adu"
touch "$stage/legacy/node1/input/eof"
timeout --kill-after=2s 12s python3 "$legacy/demo/five_node.py" node \
    --run-dir "$stage/legacy" --node 1 --port-base "$base" >"$stage/legacy.log" 2>&1 &
legacy_pid=$!
wait_for_core_log 'Software Bus delivery smoke passed' 180
check_inbox 1
# The source must receive a CCS, not just a TCPCL transfer ACK.
python3 - "$stage/legacy/node1/bplib-storage.db" <<'PYCODE'
import sqlite3
import sys
import time
from pathlib import Path

with sqlite3.connect(Path(sys.argv[1]).resolve().as_uri() + "?mode=ro", uri=True) as db:
    for _ in range(100):
        if db.execute("SELECT count(*) FROM bundle_data WHERE is_custodial=1").fetchone() == (0,):
            break
        time.sleep(0.05)
    else:
        raise SystemExit("C source retained custody after direct delivery")
PYCODE
echo "C BPNode protected the exact packet delivered to Rust cFS and the inbox retained its replay identity"
