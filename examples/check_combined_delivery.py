#!/usr/bin/env python3
"""Verify mixed C/Rust application delivery under combined BIB/BCB policy."""

import argparse
import ctypes
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

from check_plain_cfs import checksum, exchange, read_exact
from check_unknown_extensions import connect


def plaintext(payload):
    """Encode the two-block IPN fixture independently of both security bridges."""
    stamp = int(time.time() * 1000) - 946684800000
    primary = (bytes.fromhex("890700018202821832018202820a018202820a00821b")
               + struct.pack(">Q", stamp) + bytes.fromhex("0119ea60420000"))
    length = bytes([0x40 + len(payload)]) if len(payload) < 24 else bytes([0x58, len(payload)])
    block = bytes.fromhex("8601010001") + length + payload + b"\x42\0\0"
    return b"\x9f" + checksum(primary, 2, 0x8408) + checksum(block, 2, 0x8408) + b"\xff"


def seal_c(library, wire, enc, integ):
    """Protect fixture bytes using the same C bridge that native BPNode loads."""
    bridge = ctypes.CDLL(str(library))
    bridge.BPLib_BSL_SecurityInitWithIntegrity.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    bridge.BPLib_BSL_SecurityTransform.argtypes = [
        ctypes.c_bool, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
        ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
    ]
    if bridge.BPLib_BSL_SecurityInitWithIntegrity(enc, integ):
        raise RuntimeError("could not initialize the fixture sender")
    try:
        output = ctypes.create_string_buffer(17000)
        size = ctypes.c_size_t()
        if bridge.BPLib_BSL_SecurityTransform(True, wire, len(wire), output, len(output), ctypes.byref(size)):
            raise RuntimeError("C sender could not protect the fixture")
        return output.raw[:size.value]
    finally:
        bridge.BPLib_BSL_SecurityClose()


def check_case(args, initialize_run, node_command, base, rust_sink, wrong_key):
    """Observe application output or explicit security rejection on native tasks."""
    enc, integ = bytes([6]) * 32, bytes([5]) * 64
    sink_enc = bytes([7]) * 32 if wrong_key == "encryption" else enc
    sink_integ = bytes([4]) * 64 if wrong_key == "integrity" else integ
    with tempfile.TemporaryDirectory(prefix="bp-combined-delivery-") as scratch:
        root = Path(scratch)
        run = root / "run"
        build = args.legacy_build.resolve()
        initialize_run(run, build)
        (run / "manifest.json").write_text(json.dumps({"build": str(build)}))
        node = 4 if rust_sink else 5
        command, env = node_command(run, node, base)
        env.pop("BPNODE_DEMO_PLAIN_SINK", None)
        application_output = root / "delivered"
        payload = b"combined application payload"
        (root / "sink-enc").write_bytes(sink_enc)
        (root / "sink-int").write_bytes(sink_integ)
        if rust_sink:
            wire = seal_c(build / "integration/libbplib_bsl_security.so", plaintext(payload), enc, integ)
            rust_env = dict(os.environ, RUST_BPSEC_COMBINED_SINK_PORT=str(base + 5),
                            RUST_BPSEC_COMBINED_SINK_OUTPUT=str(application_output),
                            RUST_BPSEC_BIB_KEY_FILE=str(root / "sink-int"),
                            RUST_BPSEC_BCB_KEY_FILE=str(root / "sink-enc"))
        else:
            runtime = run / "node5"
            application_output = runtime / "receipts/000000-00000.adu"
            payload = (b"BPD1" + (runtime / "session").read_bytes()
                       + struct.pack(">IIIII", 0, 0, 1, 1, len(payload)) + payload)
            (runtime / "video.key").write_bytes(sink_enc)
            env["BPNODE_DEMO_BIB_KEY_FILE"] = str(root / "sink-int")
            (root / "enc").write_bytes(enc)
            (root / "int").write_bytes(integ)
            (root / "plain").write_bytes(plaintext(payload))
            subprocess.run([str(args.rust_codec.resolve()), "seal-combined", root / "enc",
                            root / "int", root / "plain", root / "protected"], check=True)
            wire = (root / "protected").read_bytes()
        processes = []
        with tempfile.TemporaryFile() as rust_log, tempfile.TemporaryFile() as c_log:
            try:
                if rust_sink:
                    processes.append(subprocess.Popen(["./core-cpu1"], cwd=args.rust_stage,
                                                      env=rust_env, stdout=rust_log, stderr=subprocess.STDOUT))
                processes.append(subprocess.Popen(command, cwd=run / f"node{node}", env=env,
                                                  stdout=c_log, stderr=subprocess.STDOUT))
                with connect(base + node) as source:
                    exchange(source, (node - 1) * 10, True, node * 10)
                    source.sendall(struct.pack(">BBQIQ", 1, 3, 1, 0, len(wire)) + wire)
                    assert read_exact(source, 18) == struct.pack(">BBQQ", 2, 3, 1, len(wire))
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    if application_output.is_file():
                        assert not wrong_key, "wrong key released application bytes"
                        assert application_output.read_bytes() == payload
                        return
                    if wrong_key:
                        log = rust_log if rust_sink else c_log
                        log.seek(0)
                        marker = (b"authentication failed" if rust_sink
                                  else b"DEMO security rejected bundle")
                        if marker in log.read():
                            assert not application_output.exists()
                            return
                    time.sleep(0.05)
                raise AssertionError("expected application output or explicit security rejection")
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


def main():
    """Run positive and wrong-key checks in both directions on isolated ports."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust_stage", type=Path)
    parser.add_argument("legacy_checkout", type=Path)
    parser.add_argument("legacy_build", type=Path)
    parser.add_argument("rust_codec", type=Path)
    parser.add_argument("--port-base", type=int, default=44500)
    args = parser.parse_args()
    sys.path.insert(0, str(args.legacy_checkout.resolve() / "demo"))
    from five_node import initialize_run, node_command

    for index, (rust_sink, wrong_key) in enumerate(
        (direction, wrong) for direction in (True, False) for wrong in (None, "integrity", "encryption")
    ):
        check_case(args, initialize_run, node_command, args.port_base + 10 * index, rust_sink, wrong_key)
        label = "C to Rust" if rust_sink else "Rust to C"
        outcome = f"wrong {wrong_key} key rejected without delivery" if wrong_key else "exact payload delivered"
        print(f"PASS: {label}, {outcome}", flush=True)


if __name__ == "__main__":
    main()
