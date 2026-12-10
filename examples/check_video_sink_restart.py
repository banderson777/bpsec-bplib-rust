#!/usr/bin/env python3
"""Restart the native Rust video sink immediately after an acknowledged C-protected part."""

import argparse
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from check_c_source_combined import stop
from check_combined_delivery import plaintext, seal_c
from check_plain_cfs import exchange, read_exact
from check_unknown_extensions import connect


def main():
    """Send two parts across a crash and verify final-ACK replay on a third contact."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("library", type=Path)
    parser.add_argument("--port", type=int, default=48505)
    args = parser.parse_args()
    session, integrity, encryption = os.urandom(16), os.urandom(64), os.urandom(32)
    with tempfile.TemporaryDirectory(prefix="video-restart-") as scratch:
        root = Path(scratch)
        output = root / "video"
        for name, data in (("session", session), ("int", integrity), ("enc", encryption)):
            (root / name).write_bytes(data)
        env = dict(os.environ, RUST_BPSEC_COMBINED_VIDEO_SESSION=str(root / "session"),
                   RUST_BPSEC_COMBINED_SINK_OUTPUT=str(output), RUST_BPSEC_PROTECTED_DEST_ALLOCATOR="7",
                   RUST_BPSEC_COMBINED_SINK_PORT=str(args.port), RUST_BPSEC_BIB_KEY_FILE=str(root / "int"),
                   RUST_BPSEC_BCB_KEY_FILE=str(root / "enc"))
        def wire(tag, fields, data):
            """Seal one video record for the native combined-security profile."""
            record = tag + session + struct.pack(">IIIII", *fields, len(data)) + data
            return seal_c(args.library.resolve(), plaintext(record, True, 7), encryption, integrity, 7)
        first = wire(b"BPD1", (0, 0, 2, 1), b"abc")
        second = wire(b"BPD1", (0, 1, 2, 1), b"def")
        end = wire(b"BPE1", (1, 0, 0, 1), b"")
        for attempt, frames in enumerate(((first,), (second, end), (end,))):
            with tempfile.TemporaryFile() as log:
                proc = subprocess.Popen(["./core-cpu1"], cwd=args.stage, env=env, stdout=log, stderr=subprocess.STDOUT)
                try:
                    with connect(args.port) as peer:
                        # The connection retry timeout covers startup. Each data ACK
                        # also waits for the native sink to commit its SQLite record.
                        peer.settimeout(8)
                        exchange(peer, 40, True, 50)
                        for number, frame in enumerate(frames, 1):
                            peer.sendall(struct.pack(">BBQIQ", 1, 3, number, 0, len(frame)) + frame)
                            assert read_exact(peer, 18) == struct.pack(">BBQQ", 2, 3, number, len(frame))
                        if attempt == 0:
                            assert not output.exists()
                            proc.kill()
                            proc.wait(5)
                        else:
                            assert output.read_bytes() == b"abcdef"
                except Exception:
                    log.seek(0)
                    print(log.read().decode(errors="replace"))
                    raise
                finally:
                    stop(proc)
    print("PASS: native video sink recovered the acknowledged part and accepted final-record replay")


if __name__ == "__main__":
    main()
