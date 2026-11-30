#!/usr/bin/env python3
"""Verify CRC-free BPv7 application delivery across mixed native relays."""

import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

from check_plain_cfs import exchange, read_exact
from check_unknown_extensions import bundle, connect


def main():
    """Stage both implementations and verify delivery in the selected direction."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust_stage", type=Path)
    parser.add_argument("legacy_checkout", type=Path)
    parser.add_argument("legacy_build", type=Path)
    parser.add_argument("--reverse", action="store_true", help="send through Rust relay into C BPNode 5")
    parser.add_argument("--port-base", type=int, default=44200)
    args = parser.parse_args()
    sys.path.insert(0, str(args.legacy_checkout.resolve() / "demo"))
    from five_node import initialize_run, node_command

    with tempfile.TemporaryDirectory(prefix="bp-plain-delivery-") as scratch:
        root = Path(scratch)
        run = root / "run"
        build = args.legacy_build.resolve()
        initialize_run(run, build)
        (run / "manifest.json").write_text(json.dumps({"build": str(build)}))
        node = 5 if args.reverse else 4
        command, env = node_command(run, node, args.port_base - int(args.reverse))
        output = root / "delivered"
        rust_env = dict(os.environ, RUST_BPSEC_PLAIN_SINK_PORT=str(args.port_base + 5),
                        RUST_BPSEC_PLAIN_SINK_OUTPUT=str(output))
        if args.reverse:
            env["BPNODE_DEMO_PLAIN_SINK"] = "1"
            rust_env = dict(os.environ, RUST_BPSEC_PORT_BASE=str(args.port_base),
                            RUST_BPSEC_RELAY_COUNT="1", RUST_BPSEC_PLAIN_FORWARDING="1",
                            RUST_BPSEC_PLAIN_NEXT_NODE="50", RUST_BPSEC_RELAY_STORE=str(root / "unused"))
        processes = []
        with tempfile.TemporaryFile() as rust_log, tempfile.TemporaryFile() as c_log:
            try:
                processes.append(subprocess.Popen(["./core-cpu1"], cwd=args.rust_stage,
                                                  env=rust_env, stdout=rust_log, stderr=subprocess.STDOUT))
                processes.append(subprocess.Popen(command, cwd=run / f"node{node}", env=env,
                                                  stdout=c_log, stderr=subprocess.STDOUT))
                wire, extension = bundle(50, 0, 0)
                # Reuse the independent primary, then append a CRC-free payload block.
                primary = wire.split(extension, 1)[0]
                payload = b"DTN"
                if args.reverse:
                    payload = (b"BPD1" + (run / "node5/session").read_bytes()
                               + struct.pack(">IIIII", 0, 0, 1, 1, 3) + payload)
                length = bytes([0x40 + len(payload)]) if len(payload) < 24 else bytes([0x58, len(payload)])
                wire = primary + bytes.fromhex("8501010000") + length + payload + b"\xff"
                with connect(args.port_base + (3 if args.reverse else 4)) as source:
                    if args.reverse:
                        exchange(source, 20, True, 30)
                    else:
                        exchange(source, 30, True, 40)
                    source.sendall(struct.pack(">BBQIQ", 1, 3, 1, 0, len(wire)) + wire)
                    assert read_exact(source, 18) == struct.pack(">BBQQ", 2, 3, 1, len(wire))
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    rust_log.seek(0)
                    if b"Exit Application RUST_STCP_APP Success" in rust_log.read():
                        if args.reverse:
                            receipt = run / "node5/receipts/000000-00000.adu"
                            if not receipt.is_file():
                                time.sleep(0.05)
                                continue
                            assert receipt.read_bytes() == payload
                            print("PASS: Rust cFE forwarded the CRC-free payload to the C BPNode application")
                            return
                        assert output.read_bytes() == b"DTN"
                        print("PASS: C BPNode forwarded the CRC-free payload to the Rust cFE application")
                        return
                    time.sleep(0.05)
                raise AssertionError("Rust cFE did not complete application delivery")
            except Exception:
                for log in (rust_log, c_log):
                    log.seek(0)
                    print(log.read().decode(errors="replace"), file=sys.stderr)
                raise
            finally:
                for process in processes:
                    process.terminate()
                for process in processes:
                    try:
                        process.wait(5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


if __name__ == "__main__":
    main()
