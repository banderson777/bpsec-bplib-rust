#!/usr/bin/env bash
# Run two cFE instances and deliver a report for a bundle that expired offline.
set -euo pipefail
if [[ $# != 2 ]]; then
    echo "Usage: bash $0 CORE_CPU1 BPNODE_FLAGS_MAKE" >&2
    exit 2
fi
core=$(realpath -e "$1")
flags=$(realpath -e "$2")
cd -- "$(dirname -- "$0")/.."
stage=$(mktemp -d)
echo "Evidence directory: $stage"
make -f examples/Makefile.cfs cfs_bpnode_app CFE_FLAGS="$flags" \
    BPNODE_FLAGS="-DRUST_BPNODE_SMOKE -DRUST_BPNODE_ADU_MID=0x19F0 -DRUST_BPNODE_SOURCE=10 -DRUST_BPNODE_DEST=50 -DRUST_BPNODE_DELIVERY_MID=0x19F1"
for end in sender collector; do
    mkdir -p "$stage/$end/cf"
    cp "$core" "$stage/$end/core-cpu1"
    cp target/rust_bpnode_app.so "$stage/$end/cf/"
    cp examples/cfs_bpnode_app.scr "$stage/$end/cf/cfe_es_startup.scr"
done
cp target/rust_bpnode_app.so "$stage/sender/cf/bp_smoke.so"
echo 'CFE_APP, bp_smoke, RustBp_SmokeMain, BP_SMOKE, 60, 65536, 0x0, 0;' >> "$stage/sender/cf/cfe_es_startup.scr"
python3 - "$stage" <<'PYCODE'
import gzip
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import time

stage = Path(sys.argv[1])
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    address = f"127.0.0.1:{sock.getsockname()[1]}"

def launch(role, **settings):
    with (stage / role / "core.log").open("wb") as log:
        return subprocess.Popen(["./core-cpu1"], cwd=stage / role,
                                env=dict(os.environ, **settings),
                                stdout=log, stderr=subprocess.STDOUT)

def wait_for(check, *processes):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if any(process.poll() is not None for process in processes):
            raise RuntimeError("cFE exited early")
        result = check()
        if result:
            return result
        time.sleep(0.05)
    raise RuntimeError("timed out waiting for expiration report")

database = stage / "sender/rust-bpnode.db"

def records():
    if not database.exists():
        return []
    with sqlite3.connect(database, timeout=1) as connection:
        try:
            return connection.execute("SELECT frame FROM records ORDER BY sequence").fetchall()
        except sqlite3.OperationalError as error:
            if "no such table" not in str(error):
                raise
            return []

sender = launch("sender", RUST_BPNODE_PEER=address, RUST_BPNODE_TCPCL_LOCAL_EID="ipn:10.0",
                RUST_BPNODE_TCPCL_PEER_EID="ipn:20.0", RUST_BPNODE_ADU_LIFETIME_MS="100",
                RUST_BPNODE_EXPIRATION_REPORT_NODE="20", CFE_RAM_MOUNT="/ram1")
collector = None
try:
    def queued_report():
        rows = records()
        if len(rows) == 2 and rows[0] == (None,) and rows[1][0]:
            return rows[1][0][16:]

    expected = wait_for(queued_report, sender)
    archive = stage / "collector/reports"
    collector = launch("collector", RUST_BPNODE_LISTEN=address,
                       RUST_BPNODE_TCPCL_LOCAL_EID="ipn:20.0",
                       RUST_BPNODE_TCPCL_PEER_EID="ipn:10.0",
                       RUST_BPNODE_REPORT_ARCHIVE_NODE="20",
                       RUST_BPSEC_REPORT_DIR=str(archive), CFE_RAM_MOUNT="/ram2")
    wait_for(lambda: records() == [(None,), (None,)], sender, collector)
    report, = archive.glob("*.gz")
    if gzip.decompress(report.read_bytes()) != expected:
        raise RuntimeError("archived wire differs from the queued report")
    print("Verified two-node cFS expiration reporting and exact archived wire")
finally:
    for process in (collector, sender):
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
PYCODE
