#!/usr/bin/env python3
"""Exercise native cFE plain forwarding with independently encoded BPv7/TCPCL."""

import argparse
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time


def read_exact(peer, size):
    """Read a complete protocol field or fail on early disconnect."""
    data = bytearray()
    while len(data) < size:
        chunk = peer.recv(size - len(data))
        if not chunk:
            raise EOFError("peer closed mid-field")
        data.extend(chunk)
    return bytes(data)


def exchange(peer, node, active, expected_node=30):
    """Negotiate the bounded lab TCPCL contact as node 20 or 40."""
    header = b"dtn!\x04\0"
    name = f"ipn:{node}.0".encode()
    init = struct.pack(">BHQQH", 7, 0, 4096, 17000, len(name)) + name + bytes(4)
    if active:
        peer.sendall(header)
    assert read_exact(peer, 6) == header
    if not active:
        peer.sendall(header)
    if active:
        peer.sendall(init)
    kind, _, _, _, length = struct.unpack(">BHQQH", read_exact(peer, 21))
    assert kind == 7 and read_exact(peer, length) == f"ipn:{expected_node}.0".encode()
    assert read_exact(peer, 4) == bytes(4)
    if not active:
        peer.sendall(init)


def checksum(block, width, polynomial):
    """Fill the zero CRC trailer using a reflected CRC with all-ones XORs."""
    mask = (1 << (8 * width)) - 1
    value = mask
    for byte in block:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (polynomial if value & 1 else 0)
    return block[:-width] + (value ^ mask).to_bytes(width, "big")


def wire_bundle(age, hops, checksum_extensions=True, previous=False, allocator=0, explicit=False):
    """Encode a zero-time bundle with checksummed or CRC-free mutable blocks."""
    import cbor2
    destination = [allocator, 40, 1] if explicit else [(allocator << 32) | 40, 1]
    primary = checksum(cbor2.dumps([7, 0, 1, [2, destination], [2, [20, 1]],
                                    [2, [20, 1]], [0, 1], 10, bytes(2)]), 2, 0x8408)
    age_block = checksum(bytes.fromhex("860702000141") + bytes([age]) + b"\x42\0\0", 2, 0x8408)
    hop_block = checksum(bytes.fromhex("860a030002438202") + bytes([hops]) + b"\x44" + bytes(4), 4, 0x82F63B78)
    if not checksum_extensions:
        age_block = bytes.fromhex("850702000041") + bytes([age])
        hop_block = bytes.fromhex("850a030000438202") + bytes([hops])
    previous_node = b""
    if previous:
        data = bytes.fromhex("8202821400")
        previous_node = (checksum(bytes.fromhex("860604000145") + data + b"\x42\0\0", 2, 0x8408)
                         if checksum_extensions else bytes.fromhex("850604000045") + data)
    return b"\x9f" + primary + previous_node + age_block + hop_block + bytes.fromhex("85010100004344544eff")


def run_case(stage, base, age, hops, expected_error=None, checksum_extensions=True,
             route_allocator=0, allocator=0, explicit=False):
    """Check rewritten egress or require closure before either transfer or ACK."""
    env = dict(os.environ, RUST_BPSEC_PORT_BASE=str(base), RUST_BPSEC_RELAY_COUNT="1",
               RUST_BPSEC_PLAIN_DEST_ALLOCATOR=str(route_allocator),
               RUST_BPSEC_RELAY_STORE=str(stage / "unused"), RUST_BPSEC_PLAIN_FORWARDING="1")
    with socket.create_server(("127.0.0.1", base + 4)) as listener, tempfile.TemporaryFile() as log:
        listener.settimeout(10)
        proc = subprocess.Popen(["./core-cpu1"], cwd=stage, env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            with listener.accept()[0] as sink, socket.create_connection(("127.0.0.1", base + 3), timeout=8) as source:
                sink.settimeout(8)
                exchange(sink, 40, False)
                exchange(source, 20, True)
                wire = wire_bundle(age, hops, checksum_extensions, previous=True, allocator=allocator, explicit=explicit)
                source.sendall(struct.pack(">BBQIQ", 1, 3, 1, 0, len(wire)) + wire)
                if expected_error:
                    assert sink.recv(1) == b"", "rejected bundle reached downstream"
                    assert source.recv(1) == b"", "rejected bundle received an ACK"
                else:
                    kind, flags, transfer, ext, size = struct.unpack(">BBQIQ", read_exact(sink, 22))
                    assert (kind, flags, transfer, ext) == (1, 3, 1, 0)
                    forwarded = read_exact(sink, size)
                    assert forwarded in [wire_bundle(value, hops + 1, checksum_extensions, allocator=allocator, explicit=explicit) for value in range(age, 11)]
                    source.settimeout(0.15)
                    try:
                        source.recv(1)
                    except TimeoutError:
                        pass
                    else:
                        raise AssertionError("upstream contact responded before the downstream ACK")
                    source.settimeout(8)
                    sink.sendall(struct.pack(">BBQQ", 2, 3, 1, size))
                    assert read_exact(source, 18) == struct.pack(">BBQQ", 2, 3, 1, len(wire))
            marker = expected_error or "Exit Application RUST_STCP_APP Success"
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                log.seek(0)
                if marker.encode() in log.read():
                    return
                time.sleep(0.05)
            raise AssertionError(f"cFE log missing {marker!r}")
        except Exception:
            log.seek(0)
            print(log.read().decode(errors="replace"))
            raise
        finally:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def main():
    """Run isolated contacts against a staged native Rust cFE application."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("--port-base", type=int, default=43200)
    args = parser.parse_args()
    run_case(args.stage, args.port_base, 1, 1)
    print("PASS: Previous Node removed and mutable blocks rewritten before upstream ACK")
    run_case(args.stage, args.port_base + 10, 11, 1, "bundle lifetime expired")
    print("PASS: expired bundle rejected before forwarding and ACK")
    run_case(args.stage, args.port_base + 30, 1, 1, checksum_extensions=False)
    print("PASS: CRC-free age and hop count rewritten with CRC type zero")
    run_case(args.stage, args.port_base + 20, 1, 2, "bundle hop limit exceeded")
    print("PASS: hop-exhausted bundle rejected before forwarding and ACK")
    for index, explicit in enumerate((False, True)):
        run_case(args.stage, args.port_base + 40 + index * 10, 1, 1,
                 route_allocator=7, allocator=7, explicit=explicit)
    print("PASS: allocator 7 node 40 forwarded in packed and explicit form")
    run_case(args.stage, args.port_base + 60, 1, 1,
             "plain bundle has an invalid source or no downstream route",
             route_allocator=7, allocator=0, explicit=True)
    print("PASS: allocator 0 node 40 rejected on allocator 7 route before forwarding or ACK")


if __name__ == "__main__":
    main()
