#!/usr/bin/env bash
# Run two cFE instances and deliver a report for a bundle that expired offline.
set -euo pipefail
if [[ $# != 2 && !( $# == 3 && "$3" == inbound ) ]]; then
    echo "Usage: bash $0 CORE_CPU1 BPNODE_FLAGS_MAKE [inbound]" >&2
    exit 2
fi
core=$(realpath -e "$1")
flags=$(realpath -e "$2")
cd -- "$(dirname -- "$0")/.."
stage=$(mktemp -d)
echo "Evidence directory: $stage"
local_node=10
if [[ ${3:-outbound} == inbound ]]; then local_node=50; fi
make -f examples/Makefile.cfs cfs_bpnode_app CFE_FLAGS="$flags" \
    BPNODE_FLAGS="-DRUST_BPNODE_SMOKE -DRUST_BPNODE_ADU_MID=0x19F0 -DRUST_BPNODE_SOURCE=$local_node -DRUST_BPNODE_DEST=50 -DRUST_BPNODE_DELIVERY_MID=0x19F1"
for end in sender collector; do
    mkdir -p "$stage/$end/cf"
    cp "$core" "$stage/$end/core-cpu1"
    cp target/rust_bpnode_app.so "$stage/$end/cf/"
    cp examples/cfs_bpnode_app.scr "$stage/$end/cf/cfe_es_startup.scr"
done
cp target/rust_bpnode_app.so "$stage/sender/cf/bp_smoke.so"
echo 'CFE_APP, bp_smoke, RustBp_SmokeMain, BP_SMOKE, 60, 65536, 0x0, 0;' >> "$stage/sender/cf/cfe_es_startup.scr"
mode=${3:-outbound}
probe=
if [[ "$mode" == inbound ]]; then
    cargo build --locked --example tcpcl_probe
    probe=$(realpath target/debug/examples/tcpcl_probe)
fi
python3 - "$stage" "$mode" "$probe" <<'PYCODE'
import gzip
import hashlib
import os
from pathlib import Path
import socket
import sqlite3
import struct
import subprocess
import sys
import time

stage = Path(sys.argv[1])
def available_address():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return f"127.0.0.1:{sock.getsockname()[1]}"

address = available_address()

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

def stop(process):
    if process and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

def crc16_block(prefix):
    crc = 0xFFFF
    for byte in prefix + bytes(2):
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x8408 if crc & 1 else 0)
    return prefix + struct.pack(">H", crc ^ 0xFFFF)

def verify_inbound():
    inbound = available_address()
    archive = stage / "collector/reports"
    collector = launch("collector", RUST_BPNODE_LISTEN=address,
                       RUST_BPNODE_TCPCL_LOCAL_EID="ipn:10.0",
                       RUST_BPNODE_TCPCL_PEER_EID="ipn:50.0",
                       RUST_BPNODE_REPORT_ARCHIVE_NODE="10",
                       RUST_BPSEC_REPORT_DIR=str(archive), CFE_RAM_MOUNT="/ram2")
    receiver = None
    try:
        # Reuse the same binary and open only its application, without synthetic ADU injection.
        startup = stage / "sender/cf/cfe_es_startup.scr"
        startup.write_text(startup.read_text().splitlines()[0] + "\n")
        route = stage / "sender"
        receiver = launch("sender", RUST_BPNODE_LISTEN=inbound, RUST_BPNODE_PEER=address,
                          RUST_BPNODE_TCPCL_LOCAL_EID="ipn:50.0",
                          RUST_BPNODE_TCPCL_PEER_EID="ipn:10.0",
                          RUST_BPNODE_IN_EXPIRATION_SOURCE_NODE="10",
                          RUST_BPNODE_EXPIRATION_REPORT_NODE="10", CFE_RAM_MOUNT="/ram1")
        # BPv7 deletion and status-time flags, source ipn:10.1 and destination ipn:50.1,
        # report-to ipn:10.0, creation time 1 ms, lifetime 1 ms.
        primary = crc16_block(bytes.fromhex("89071a00040040018202821832018202820a018202820a008201010142"))
        payload = crc16_block(bytes.fromhex("86010100014361647542"))
        fixture = route / "expired.cbor"
        fixture.write_bytes(b"\x9f" + primary + payload + b"\xff")
        def inject():
            result = subprocess.run([sys.argv[3], inbound, "ipn:50.0", fixture],
                                    capture_output=True, text=True, timeout=5)
            return result.returncode == 0
        wait_for(inject, receiver, collector)
        wait_for(lambda: records() == [(None,)], receiver, collector)
        report, = archive.glob("*.gz")
        wire = gzip.decompress(report.read_bytes())
        digest = hashlib.sha256(wire).digest()
        with sqlite3.connect(database) as connection:
            if connection.execute("SELECT id, digest FROM records").fetchone() != (
                digest[:16], hashlib.sha256(digest[:16] + wire).digest()
            ):
                raise RuntimeError("archived wire does not match the released report")
        with sqlite3.connect(route / "rust-bpnode-in.db") as connection:
            if connection.execute("SELECT frame FROM records").fetchall() != [(None,)]:
                raise RuntimeError("expired inbound subject was not retired")
            if connection.execute("SELECT COUNT(*) FROM report_handoff").fetchone() != (0,):
                raise RuntimeError("report handoff did not drain")
        print("Verified live inbound expiry, durable handoff, and exact archived report")
    finally:
        stop(receiver)
        stop(collector)

if sys.argv[2] == "inbound":
    verify_inbound()
    sys.exit(0)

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
    stop(collector)
    stop(sender)
PYCODE
