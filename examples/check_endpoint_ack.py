"""Exercise lost ACK replay with full_endpoint on Linux and Windows."""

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
def endpoint(binary, directory, role, port, pq=False, *, reset_first_ack=False):
    """Run one endpoint and ensure it exits even when an assertion fails."""
    env = os.environ.copy()
    env.pop("BPNODE_DEMO_PQ", None)
    env.pop("BPNODE_TEST_RESET_FIRST_ACK", None)
    if reset_first_ack:
        env["BPNODE_TEST_RESET_FIRST_ACK"] = "1"
    if pq:
        env["BPNODE_DEMO_PQ"] = "1"
    proc = subprocess.Popen(
        [binary, role, f"127.0.0.1:{port}", "2"], cwd=directory,
        stderr=subprocess.PIPE, text=True, env=env,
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

    if os.environ.get("BPNODE_STCP_PIPELINE") == "1":
        group_sink = root / "runtime/group-sink"
        group_sink.mkdir()
        (group_sink / "video.key").write_bytes(key)
        check_group_rejection(binary, group_sink, port + 4, header, frame)
        recovery = root / "runtime/recovery-sink"
        recovery.mkdir()
        (recovery / "video.key").write_bytes(key)
        check_publication_failure(binary, recovery, port + 4, header, frame, record)
    address = ("127.0.0.1", port)
    with endpoint(binary, sink, "sink", port, reset_first_ack=True) as proc:
        wait_for(sink / "ready", proc)
        # No malformed contact may kill the sink, be acknowledged or reserve
        # an ID that prevents the authenticated transfer below from succeeding.
        for candidate in (frame[:8], frame[:20], frame[:-1] + bytes([frame[-1] ^ 1]),
                          bytes([frame[0] ^ 1]) + frame[1:]):
            with socket.create_connection(address, timeout=5) as conn:
                conn.sendall(struct.pack("!I", len(candidate)) + candidate)
                assert conn.recv(1) == b""
        with closing(sqlite3.connect((sink / "store.db").as_uri() + "?mode=ro", uri=True)) as db:
            assert db.execute("SELECT count(*) FROM records").fetchone() == (0,)
        assert not list((sink / "output").iterdir())
        output = sink / "output/ground-000000.ts"
        with socket.create_connection(address, timeout=5) as conn:
            conn.sendall(header + frame)
            # sendall only queues bytes. An earlier RST can discard unread data.
            # Wait until publication finishes. Windows can expose the output
            # name while the write-through move still holds the file.
            wait_for(sink / "reset-ready", proc)
            assert output.read_bytes() == payload
            inode = output.stat().st_ino
            linger = struct.pack("HH" if os.name == "nt" else "ii", 1, 0)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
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


def check_publication_failure(binary, sink, port, header, frame, record):
    """Fail after archive commit, then retry the same frame across a real sink restart."""
    address = ("127.0.0.1", port)
    output = sink / "output/ground-000000.ts"
    receipt = sink / "receipts/000000-00000.adu"
    obstruction = sink / "output/partial-0"
    obstruction.mkdir(parents=True)
    with endpoint(binary, sink, "sink", port) as proc:
        wait_for(sink / "ready", proc)
        with socket.create_connection(address, timeout=5) as conn:
            conn.sendall(header + frame)
            try:
                assert conn.recv(1) == b"", "premature ACK after failed staging"
            except ConnectionResetError:
                pass
        assert proc.wait(timeout=5) != 0
    with closing(sqlite3.connect((sink / "store.db").as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("SELECT frame FROM records").fetchall() == [(frame,)]
    assert not receipt.exists() and not output.exists()
    assert not (sink / "output/complete").exists()
    obstruction.rmdir()
    (sink / "ready").unlink()
    with endpoint(binary, sink, "sink", port) as proc:
        wait_for(sink / "ready", proc)
        for _ in range(2):
            with socket.create_connection(address, timeout=5) as conn:
                conn.sendall(header + frame)
                assert read_exact(conn, 24) == struct.pack("!I", 20) + b"ACK1" + frame[:16]
            assert receipt.read_bytes() == record
            assert output.read_bytes() == record[40:]
            assert not (sink / "output/complete").exists()
    with closing(sqlite3.connect((sink / "store.db").as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("SELECT frame FROM records").fetchall() == [(frame,)]
    print("PASS no ACK after staging failure, restart and exact replay from one committed frame")


def check_group_rejection(binary, sink, port, header, frame):
    """A bad second record must leave even the valid first record uncommitted."""
    address = ("127.0.0.1", port)
    with endpoint(binary, sink, "sink", port) as proc:
        wait_for(sink / "ready", proc)
        for candidate in (frame[:-1] + bytes([frame[-1] ^ 1]), bytes([frame[0] ^ 1]) + frame[1:]):
            # Queue the second connection before releasing the first frame.
            with socket.create_connection(address, timeout=5) as first, \
                    socket.create_connection(address, timeout=5) as second:
                second.sendall(header + candidate)
                first.sendall(header + frame)
                assert first.recv(1) == second.recv(1) == b""
            with closing(sqlite3.connect((sink / "store.db").as_uri() + "?mode=ro", uri=True)) as db:
                assert db.execute("SELECT count(*) FROM records").fetchone() == (0,)
            assert not list((sink / "output").iterdir())
            assert not list((sink / "receipts").iterdir())
        # Stop the writer before admission. Read-ahead must never acknowledge
        # uncommitted data. The next short contact can still be discarded.
        with closing(sqlite3.connect(sink / "store.db")) as lock, \
                socket.create_connection(address, timeout=5) as conn:
            lock.execute("BEGIN IMMEDIATE")
            conn.sendall(header + frame)
            conn.settimeout(0.2)
            try:
                conn.recv(1)
                raise AssertionError("early ACK or lost connection while admission blocked")
            except socket.timeout:
                pass
            with socket.create_connection(address, timeout=3) as short:
                short.sendall(struct.pack("!I", 8) + frame[:8])
                assert short.recv(1) == b""
            assert not list((sink / "output").iterdir())
            assert lock.execute("SELECT count(*) FROM records").fetchone() == (0,)
            lock.rollback()
            conn.settimeout(5)
            assert read_exact(conn, 24) == struct.pack("!I", 20) + b"ACK1" + frame[:16]
    print("PASS read-ahead while admission blocked, ACK only after commit")
    print("PASS invalid group rejected without committing, publishing or acknowledging its valid prefix")


def check_cache_rejection(binary, source, port):
    """No cached key, timestamp or package may change before source recovery."""
    cache = source / "pq.source"
    original = cache.read_bytes()
    ready = source / "ready"
    ready.unlink()

    def rejected():
        with endpoint(binary, source, "source", port, True) as proc:
            assert proc.wait(timeout=5) != 0
            assert "BPK1" in proc.stderr.read()
            assert not ready.exists()

    try:
        for offset in (0, 4485, 4485 + 32, 4485 + 96, -1):
            changed = bytearray(original)
            changed[offset] ^= 1
            cache.write_bytes(changed)
            rejected()
        cache.write_bytes(original[:4485 + 104])  # unsigned legacy cache
        rejected()
        cache.write_bytes(original)
        cache.chmod(0o640)
        rejected()
        cache.chmod(0o600)
        # Validate the package binding even when the cache signature is valid.
        with closing(sqlite3.connect(source / "store.db")) as db:
            digest, = db.execute("SELECT digest FROM records ORDER BY sequence LIMIT 1").fetchone()
            db.execute("UPDATE records SET digest=zeroblob(32) WHERE sequence=(SELECT min(sequence) FROM records)")
            db.commit()
            rejected()
            db.execute("UPDATE records SET digest=? WHERE sequence=(SELECT min(sequence) FROM records)", (digest,))
            db.commit()
        cache.unlink()
        rejected()
    finally:
        if not cache.exists():
            cache.touch(mode=0o600)
        cache.write_bytes(original)


def check_completion(binary, root, port, pq):
    """Deliver one segment plus EOF and require durable source drain on loopback.

    Each role receives only its own private key and its peer's public key.
    The optional PQ case requires an OpenSSL provider supporting both algorithms.
    """
    source, sink = (root / "runtime" / name for name in ("source", "sink"))
    (source / "input").mkdir(parents=True)
    (sink / "output").mkdir(parents=True)
    session = os.urandom(16)
    if pq:
        for node in (source, sink):
            (node / "session").write_bytes(session)
        for owner, peer, algorithm, stem in (
                (source, sink, "ML-DSA-65", "sign"), (sink, source, "ML-KEM-768", "kem")):
            private = owner / (stem + ".pem")
            subprocess.run(["openssl", "genpkey", "-algorithm", algorithm, "-out", private], check=True)
            subprocess.run(["openssl", "pkey", "-in", private, "-pubout",
                            "-out", peer / (stem + ".pub")], check=True)
    else:
        key = os.urandom(32)
        (root / "integrity.key").write_bytes(os.urandom(64))
        for node in (source, sink):
            (node / "video.key").write_bytes(key)
    payload = os.urandom(4096)
    record = b"BPD1" + session + struct.pack("!5I", 0, 0, 1, 1, len(payload)) + payload
    eof = b"BPE1" + session + struct.pack("!5I", 1, 0, 0, 1, 0)
    (source / "input/00000000.adu").write_bytes(record)
    (source / "input/release").touch()
    with endpoint(binary, sink, "sink", port, pq) as receiver:
        wait_for(sink / "ready", receiver)
        if pq:
            # Interrupt after one committed segment. The restarted source must
            # reuse the recorded ciphertext and continue with the missing EOF.
            with endpoint(binary, source, "source", port, True) as sender:
                wait_for(source / "ready", sender)
                wait_for(sink / "output/ground-000000.ts", receiver)
            check_cache_rejection(binary, source, port)
        (source / "input/00000001.adu").write_bytes(eof)
        with endpoint(binary, source, "source", port, pq) as sender:
            wait_for(source / "ready", sender)
            wait_for(sink / "output/complete", receiver)
            deadline = time.monotonic() + 5
            with closing(sqlite3.connect((source / "store.db").as_uri() + "?mode=ro", uri=True)) as db:
                while db.execute("SELECT count(*), count(frame) FROM records").fetchone() != (2 + int(pq), 0):
                    if time.monotonic() > deadline:
                        raise TimeoutError("source custody failed to drain")
                    time.sleep(0.01)
            # The final ACK confirms publication has finished on the sink.
            assert (sink / "output/complete").read_bytes() == eof
            assert (sink / "output/ground-000000.ts").read_bytes() == payload
            if pq:
                assert (source / "pq.source").stat().st_mode & 0o077 == 0
                assert (source / "pq.source").read_bytes()[:4485] == (sink / "pq.package").read_bytes()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--port", type=int, default=30981)
    parser.add_argument("--confined", action="store_true")
    parser.add_argument("--pq", action="store_true", help="also exercise BPK1 with an all-features binary")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.home()) as directory:
        if args.confined:
            subprocess.run(["chcon", "-t", "bpnode_lab_data_t", directory], check=True)
        root = Path(directory)
        check(args.binary.resolve(), root, args.port)
        check_completion(args.binary.resolve(), root / "completion", args.port + 2, False)
        if args.pq:
            check_completion(args.binary.resolve(), root / "bpk1", args.port + 3, True)
        print("PASS byte-exact output, EOF and source drain", "including BPK1" if args.pq else "")
    print("PASS invalid contacts rejected, lost ACK, matching replay, one durable record and one publication")
