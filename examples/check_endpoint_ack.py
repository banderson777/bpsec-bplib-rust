"""Exercise lost ACK replay on Linux with a release build of full_endpoint."""

import argparse
from contextlib import contextmanager, closing
import os
from pathlib import Path
import socket
import sqlite3
import struct
import subprocess
import tempfile
import time


@contextmanager
def endpoint(binary, directory, role, port):
    """Run one endpoint and ensure it exits even when an assertion fails."""
    proc = subprocess.Popen(
        [binary, role, f"127.0.0.1:{port}", "2"], cwd=directory,
        stderr=subprocess.PIPE, text=True,
    )
    try:
        yield proc
    finally:
        proc.terminate()
        proc.wait(timeout=5)
        proc.stderr.close()


def wait_for(path, proc):
    """Bound polling and report the child's original error on early exit."""
    deadline = time.monotonic() + 5
    while not path.exists():
        if proc.poll() is not None:
            raise RuntimeError(proc.stderr.read())
        if time.monotonic() > deadline:
            raise TimeoutError(path)
        time.sleep(0.01)


def read_exact(conn, size):
    """Read a complete field even when a timed socket splits it across reads."""
    data = bytearray()
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise EOFError("connection closed before frame was complete")
        data.extend(chunk)
    return bytes(data)


def check(binary, root, port):
    """Capture an encrypted record, reset the ACK connection, then replay."""
    source, sink = (root / "runtime" / name for name in ("source", "sink"))
    (source / "input").mkdir(parents=True)
    (sink / "output").mkdir(parents=True)
    key = os.urandom(32)
    (root / "integrity.key").write_bytes(os.urandom(64))
    for node in source, sink:
        (node / "video.key").write_bytes(key)
    payload = os.urandom(4096)
    record = b"BPD1" + os.urandom(16) + struct.pack("!5I", 0, 0, 1, 1, len(payload)) + payload
    (source / "input/00000000.adu").write_bytes(record)
    (source / "input/release").touch()
    with socket.socket() as peer:
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        peer.bind(("127.0.0.1", port + 1))
        peer.listen()
        peer.settimeout(5)
        with endpoint(binary, source, "source", port + 1):
            conn, _ = peer.accept()
            with conn:
                conn.settimeout(5)
                header = read_exact(conn, 4)
                size, = struct.unpack("!I", header)
                frame = read_exact(conn, size)

    address = ("127.0.0.1", port)
    with endpoint(binary, sink, "sink", port) as proc:
        wait_for(sink / "ready", proc)
        # Neither a truncated envelope nor failed authentication may consume the ID.
        for rejected in (frame[:8], frame[:-2] + bytes([frame[-2] ^ 1]) + frame[-1:]):
            with socket.create_connection(address, timeout=5) as conn:
                conn.sendall(struct.pack("!I", len(rejected)) + rejected)
                assert conn.recv(1) == b""
        assert not list((sink / "output").iterdir())
        with closing(sqlite3.connect((sink / "store.db").as_uri() + "?mode=ro", uri=True)) as db:
            assert db.execute("SELECT count(*) FROM records").fetchone() == (0,)
        with socket.create_connection(address, timeout=5) as conn:
            conn.sendall(header + frame)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        output = sink / "output/ground-000000.ts"
        wait_for(output, proc)
        inode = output.stat().st_ino
        with socket.create_connection(address, timeout=5) as conn:
            conn.sendall(header + frame)
            ack = read_exact(conn, 24)
            assert ack == struct.pack("!I", 20) + b"ACK1" + frame[:16]
        assert output.stat().st_ino == inode and output.read_bytes() == payload
        with closing(sqlite3.connect((sink / "store.db").as_uri() + "?mode=ro", uri=True)) as db:
            assert db.execute("SELECT count(*) FROM records").fetchone() == (1,)
        proc.terminate()
        proc.wait(timeout=5)
        assert "Custody ACK lost for sequence 0" in proc.stderr.read()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--port", type=int, default=30981)
    parser.add_argument("--confined", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.home()) as directory:
        if args.confined:
            subprocess.run(["chcon", "-t", "bpnode_lab_data_t", directory], check=True)
        check(args.binary.resolve(), Path(directory), args.port)
    print("PASS lost ACK, matching replay, one durable record and one publication")
