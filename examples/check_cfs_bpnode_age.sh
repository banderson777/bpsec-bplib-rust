#!/usr/bin/env bash
# Check the outgoing Bundle Age on a native cFS TCPCL connection.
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
make -f examples/Makefile.cfs cfs_bpnode_app CFE_FLAGS="$flags"
cargo build --locked --bin custody_node
mkdir "$stage/cf"
cp "$core" "$stage/core-cpu1"
cp target/rust_bpnode_app.so "$stage/cf/"
cp examples/cfs_bpnode_app.scr "$stage/cf/cfe_es_startup.scr"
python3 - "$stage" "$(realpath target/debug/custody_node)" <<'PYCODE'
import os
from pathlib import Path
import socket
import sqlite3
import struct
import subprocess
import sys
import time

stage, custody = map(Path, sys.argv[1:])

def with_crc16(block_prefix):
    crc = 0xFFFF
    for byte in block_prefix + b"\x00\x00":
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x8408 if crc & 1 else 0)
    return block_prefix + struct.pack(">H", crc ^ 0xFFFF)

# Primary block ipn:10.1 -> ipn:20.1, creation time zero, 60 s lifetime.
primary = with_crc16(bytes.fromhex("8907000182028214018202820a01820282000082000119ea6042"))
age = with_crc16(bytes.fromhex("8607020001410442"))
payload = with_crc16(bytes.fromhex("86010100014361647542"))
fixture = stage / "subject.cbor"
fixture.write_bytes(b"\x9f" + primary + age + payload + b"\xff")
database = stage / "rust-bpnode.db"
subprocess.run([custody, "enqueue", database, "00000000000000000000000000000001", fixture], check=True)
time.sleep(0.15)

contact = b"dtn!\x04\x00"
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)
    address = f"127.0.0.1:{listener.getsockname()[1]}"
    with (stage / "core.log").open("wb") as log:
        app = subprocess.Popen(["./core-cpu1"], cwd=stage, stdout=log, stderr=subprocess.STDOUT,
                               env=dict(os.environ, RUST_BPNODE_PEER=address,
                                        RUST_BPNODE_TCPCL_LOCAL_EID="ipn:10.0",
                                        RUST_BPNODE_TCPCL_PEER_EID="ipn:20.0"))
        try:
            connection, _ = listener.accept()
            with connection, connection.makefile("rb") as incoming:
                connection.settimeout(5)
                assert incoming.read(6) == contact
                connection.sendall(contact)
                kind, _, _, _, eid_len = struct.unpack(">BHQQH", incoming.read(21))
                assert kind == 7 and incoming.read(eid_len) == b"ipn:10.0"
                assert incoming.read(4) == bytes(4)
                eid = b"ipn:20.0"
                connection.sendall(struct.pack(">BHQQH", 7, 0, 4096, 65536, len(eid)) + eid + bytes(4))
                kind, flags, transfer, extensions, length = struct.unpack(">BBQIQ", incoming.read(22))
                assert (kind, flags, extensions) == (1, 3, 0)
                wire = incoming.read(length)
                assert wire.startswith(b"\x9f" + primary) and wire.endswith(payload + b"\xff")
                block = wire[1 + len(primary):-len(payload) - 1]
                assert block[:5] == bytes.fromhex("8607020001")
                age_field = block[6:6 + (block[5] - 0x40)]
                if age_field[0] < 24:
                    actual = age_field[0]
                else:
                    assert age_field[0] in (24, 25, 26, 27)
                    actual = int.from_bytes(age_field[1:], "big")
                assert 150 <= actual < 60_000, actual
                assert with_crc16(block[:-2]) == block
                with sqlite3.connect(database) as db:
                    stored, = db.execute("SELECT frame FROM records").fetchone()
                    assert stored[16:] == fixture.read_bytes()
                connection.sendall(struct.pack(">BBQQ", 2, 3, transfer, length))
            deadline = time.monotonic() + 3
            with sqlite3.connect(database) as db:
                while db.execute("SELECT frame FROM records").fetchone() != (None,):
                    if time.monotonic() >= deadline:
                        raise RuntimeError("sender did not release the acknowledged frame")
                    time.sleep(0.05)
            print(f"Native cFS forwarded Bundle Age {actual} ms, up from 4 ms, and released on ACK")
        finally:
            app.terminate()
            try:
                app.wait(timeout=3)
            except subprocess.TimeoutExpired:
                app.kill()
                app.wait()
PYCODE
