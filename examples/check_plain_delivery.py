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

import cbor2

from check_plain_cfs import checksum, exchange, read_exact
from check_unknown_extensions import bundle, connect


def main():
    """Stage both implementations and verify delivery in the selected direction."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust_stage", type=Path)
    parser.add_argument("legacy_checkout", type=Path)
    parser.add_argument("legacy_build", type=Path)
    direction = parser.add_mutually_exclusive_group()
    direction.add_argument("--c-route-allocator", type=int, metavar="NUMBER",
                           help="send through C node 4 to C plain sink 5 using this destination allocator")
    direction.add_argument("--reverse", action="store_true", help="send through Rust relay into C BPNode 5")
    parser.add_argument("--explicit-ipn", action="store_true", help="send three-element primary EIDs")
    parser.add_argument("--port-base", type=int, default=44200)
    args = parser.parse_args()
    c_route = args.c_route_allocator is not None
    if c_route and not 0 <= args.c_route_allocator <= 0xffffffff:
        parser.error("allocator must fit in 32 bits")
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
        if c_route:
            env["BPNODE_DEMO_PLAIN_DEST_ALLOCATOR"] = str(args.c_route_allocator)
            sink_command, sink_env = node_command(run, 5, args.port_base)
            sink_env.update(BPNODE_DEMO_PLAIN_SINK="1",
                            BPNODE_DEMO_PLAIN_DEST_ALLOCATOR=str(args.c_route_allocator))
        processes = []
        with tempfile.TemporaryFile() as rust_log, tempfile.TemporaryFile() as c_log:
            try:
                if c_route:
                    processes.append(subprocess.Popen(sink_command, cwd=run / "node5", env=sink_env,
                                                      stdout=rust_log, stderr=subprocess.STDOUT))
                else:
                    processes.append(subprocess.Popen(["./core-cpu1"], cwd=args.rust_stage,
                                                      env=rust_env, stdout=rust_log, stderr=subprocess.STDOUT))
                processes.append(subprocess.Popen(command, cwd=run / f"node{node}", env=env,
                                                  stdout=c_log, stderr=subprocess.STDOUT))
                wire, extension = bundle(50, 0, 0)
                # Reuse the independent primary, then append a CRC-free payload block.
                primary = wire.split(extension, 1)[0]
                if args.explicit_ipn or c_route:
                    fields = cbor2.loads(primary[1:])
                    for index, eid in enumerate(fields[3:6]):
                        allocator = args.c_route_allocator if c_route and index == 0 else 0
                        if args.explicit_ipn:
                            eid[1].insert(0, allocator)
                        else:
                            eid[1][0] |= allocator << 32
                    fields[-1] = bytes(2)
                    primary = b"\x9f" + checksum(cbor2.dumps(fields), 2, 0x8408)
                payload = b"DTN"
                if args.reverse or c_route:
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
                    if c_route:
                        receipt = run / "node5/receipts/000000-00000.adu"
                        if receipt.is_file():
                            assert receipt.read_bytes() == payload
                            print(f"PASS: C node 4 forwarded to C application ipn:{args.c_route_allocator}.50.1")
                            return
                    elif b"Exit Application RUST_STCP_APP Success" in rust_log.read():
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
                raise AssertionError("native application delivery timed out")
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
