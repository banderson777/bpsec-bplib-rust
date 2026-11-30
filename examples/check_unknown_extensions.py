#!/usr/bin/env python3
"""Compare C BPNode and Rust cFE forwarding with independent wire fixtures."""

import argparse
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

import cbor2

from check_plain_cfs import checksum, exchange, read_exact


def bundle(destination, flags, crc):
    """Build equivalent fixtures for the two relays' configured IPN routes."""
    stamp = int(time.time() * 1000) - 946684800000
    primary = (bytes.fromhex("8907000182028218") + bytes([destination])
               + bytes.fromhex("0182028214018202821401821b")
               + struct.pack(">Q", stamp) + bytes.fromhex("0119ea60420000"))
    block = bytes([0x85 + bool(crc), 0x18, 192, 2, flags, crc, 0x41, 0])
    if crc == 1:
        block = checksum(block + bytes.fromhex("420000"), 2, 0x8408)
    elif crc == 2:
        block = checksum(block + bytes.fromhex("4400000000"), 4, 0x82F63B78)
    payload = checksum(bytes.fromhex("86010100014344544e420000"), 2, 0x8408)
    return b"\x9f" + checksum(primary, 2, 0x8408) + block + payload + b"\xff", block


def connect(port):
    """Wait briefly for cFE to bring up the ingress contact."""
    until = time.monotonic() + 8
    while True:
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=2)
        except ConnectionRefusedError:
            if time.monotonic() >= until:
                raise
            time.sleep(0.05)


def outbound(peer):
    """Read one lab transfer and acknowledge the completed wire bundle."""
    kind, flags, transfer, extensions, size = struct.unpack(">BBQIQ", read_exact(peer, 22))
    assert (kind, flags, extensions) == (1, 3, 0) and 0 < size <= 17000
    wire = read_exact(peer, size)
    peer.sendall(struct.pack(">BBQQ", 2, 3, transfer, size))
    return wire


def case(command, runtime, env, base, rust, crc, flags):
    """Measure downstream disposition and upstream receipt on isolated contacts."""
    node, up, down = (30, 20, 40) if rust else (40, 30, 50)
    wire, block = bundle(down, flags, crc)
    outcome = "no egress observed"
    env = dict(env)
    env["RUST_BPSEC_PORT_BASE" if rust else "BPNODE_DEMO_PORT_BASE"] = str(base)
    with socket.create_server(("127.0.0.1", base + node // 10 + 1)) as listener, tempfile.TemporaryFile() as log:
        listener.settimeout(4)
        proc = subprocess.Popen(command, cwd=runtime, env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            if not rust:
                source = connect(base + node // 10)
                exchange(source, up, True, node)
                source.sendall(struct.pack(">BBQIQ", 1, 3, 1, 0, len(wire)) + wire)
            try:
                sink = listener.accept()[0]
            except TimeoutError:
                if rust:
                    raise
            else:
                with sink:
                    sink.settimeout(3)
                    exchange(sink, down, False, node)
                    if rust:
                        source = connect(base + node // 10)
                        exchange(source, up, True, node)
                        source.sendall(struct.pack(">BBQIQ", 1, 3, 1, 0, len(wire)) + wire)
                    try:
                        forwarded = outbound(sink)
                    except (EOFError, TimeoutError):
                        pass
                    else:
                        # Other BPNode processing may change the primary or add extension blocks.
                        blocks = cbor2.loads(forwarded)[1:]
                        assert [item[4] for item in blocks if item[0] == 1] == [b"DTN"]
                        unknown = [item for item in blocks if item[0] == 192]
                        if unknown:
                            assert unknown == [cbor2.loads(block)] and block in forwarded
                        outcome = "retained" if unknown else "discarded block"
            with source:
                try:
                    receipt = read_exact(source, 18) == struct.pack(">BBQQ", 2, 3, 1, len(wire))
                except (EOFError, TimeoutError, ConnectionResetError):
                    receipt = False
            expected = {0: "retained", 16: "discarded block"}.get(flags, "no egress observed")
            assert (outcome, receipt) == (expected, not rust or flags in (0, 16))
            if rust and flags == 16:
                assert forwarded == wire.replace(block, b"", 1)
            return outcome, receipt
        except Exception:
            log.seek(0)
            print(log.read().decode(errors="replace"), file=sys.stderr)
            raise
        finally:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def main():
    """Run the CRC-by-flag matrix for both implementations."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust_stage", type=Path)
    parser.add_argument("legacy_checkout", type=Path)
    parser.add_argument("legacy_build", type=Path)
    parser.add_argument("--port-base", type=int, default=43500)
    args = parser.parse_args()
    sys.path.insert(0, str(args.legacy_checkout.resolve() / "demo"))
    from five_node import initialize_run, node_command

    rust = args.rust_stage.resolve()
    environment = dict(os.environ, RUST_BPSEC_RELAY_COUNT="1",
                       RUST_BPSEC_RELAY_STORE=str(rust / "unused"), RUST_BPSEC_PLAIN_FORWARDING="1")
    with tempfile.TemporaryDirectory(prefix="bp-extension-matrix-") as scratch:
        for idx, (crc, flags) in enumerate((c, f) for c in range(3) for f in (0, 16, 4, 20)):
            base = args.port_base + idx * 20
            outcome = case(["./core-cpu1"], rust, environment, base, True, crc, flags)
            print(f"Rust CRC={crc} flags={flags:#04x}: {outcome}", flush=True)
            run = Path(scratch) / str(idx)
            initialize_run(run, args.legacy_build.resolve())
            (run / "manifest.json").write_text(json.dumps({"build": str(args.legacy_build.resolve())}))
            command, env = node_command(run, 4, base + 10)
            outcome = case(command, run / "node4", env, base + 10, False, crc, flags)
            print(f"C    CRC={crc} flags={flags:#04x}: {outcome}", flush=True)


if __name__ == "__main__":
    main()
