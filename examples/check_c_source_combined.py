#!/usr/bin/env python3
"""Verify complete C video delivery at a Rust combined sink."""

import argparse
from contextlib import closing, ExitStack
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time


def stop(process):
    """Stop just the process started by this run."""
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def wait_marker(log, marker, process, timeout=12):
    """Wait for a native task milestone and include its log on failure."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        contents = log.read_text(errors="replace")
        if marker in contents:
            return
        if process.poll() is not None or "Rust cFE smoke application:" in contents:
            break
        time.sleep(0.05)
    raise RuntimeError(f"Missing {marker!r} in {log.name}\n{contents[-4500:]}")


def wait_custody(database, predicate):
    """Wait for the node's actual SQLite custody state, without writing to it."""
    deadline = time.monotonic() + 15
    count = None
    while time.monotonic() < deadline:
        try:
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
                count, = db.execute("SELECT count(*) FROM bundle_data WHERE is_custodial=1").fetchone()
            if predicate(count):
                return count
        except sqlite3.OperationalError:
            pass
        time.sleep(0.05)
    raise RuntimeError(f"custody checkpoint not reached in {database}, last count={count}")


def main():
    """Stage a two-segment run and launch the five nodes downstream first."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust_stage", type=Path)
    parser.add_argument("legacy_checkout", type=Path)
    parser.add_argument("legacy_build", type=Path)
    parser.add_argument("port_base", type=int)
    parser.add_argument("--restart-relay", action="store_true",
                        help="restart C node 3 after it persists custody with egress disabled")
    parser.add_argument("--rust-relay", action="store_true", help="use the native Rust relay for node 3")
    parser.add_argument("--keep-upstream-running", action="store_true",
                        help="leave C node 2 running while Rust node 3 restarts")
    args = parser.parse_args()
    if args.keep_upstream_running and not (args.rust_relay and args.restart_relay):
        parser.error("--keep-upstream-running requires --rust-relay and --restart-relay")
    stage, legacy, build = (path.resolve() for path in
                            (args.rust_stage, args.legacy_checkout, args.legacy_build))
    base = args.port_base
    sys.path.insert(0, str(legacy / "demo"))
    from five_node import prepare, node_command

    with tempfile.TemporaryDirectory(prefix="bp-c-source-") as scratch, ExitStack() as stack:
        root = Path(scratch)
        segments = root / "segments"
        segments.mkdir()
        parts = [bytes(range(256)) * 34, b"second segment " * 350]
        for number, part in enumerate(parts):
            (segments / f"segment-{number:06d}.ts").write_bytes(part)
        run = root / "run"
        prepare(run, build, segments, 4096)
        record_count = json.loads((run / "manifest.json").read_text())["records"]
        key = root / "integrity.key"
        key.write_bytes(os.urandom(64))
        expected = b"".join(parts)
        output = root / "delivered"

        def start(command, runtime, environment, name):
            """Log and register an isolated process for cleanup."""
            log = root / name
            with log.open("wb") as stream:
                process = subprocess.Popen(["stdbuf", "-oL", "-eL", *command], cwd=runtime, env=environment,
                                           stdout=stream, stderr=subprocess.STDOUT)
            stack.callback(stop, process)
            return process, log

        rust, rust_log = start(["./core-cpu1"], stage, dict(
            os.environ, RUST_BPSEC_COMBINED_SINK_PORT=str(base + 5),
            RUST_BPSEC_COMBINED_SINK_OUTPUT=str(output),
            RUST_BPSEC_COMBINED_VIDEO_SESSION=str(run / "node1/session"),
            RUST_BPSEC_BIB_KEY_FILE=str(key),
            RUST_BPSEC_BCB_KEY_FILE=str(run / "node5/video.key")), "rust.log")
        def start_node(node, pause=False, restarted=False):
            """Start a C node, optionally keeping its downstream contact offline."""
            command, environment = node_command(run, node, base)
            if node == 1:
                environment["BPNODE_DEMO_SECURITY_PROFILE"] = "experimental-combined"
                environment["BPNODE_DEMO_BIB_KEY_FILE"] = str(key)
            if pause:
                environment["BPNODE_DEMO_DISABLE_CONTACT"] = "1"
            name = f"node{node}{'-offline' if pause else '-restart' if restarted else ''}.log"
            process, log = start(command, run / f"node{node}", environment, name)
            if node != 1:
                marker = (f"DEMO node={node} contact=1 disabled" if pause
                          else f"DEMO node={node} contact=1 started")
                wait_marker(log, marker, process)
            return process

        def start_rust_relay(paused=False):
            """Start a keyless Rust relay with the same queue across restart."""
            runtime = root / ("rust-relay-gated" if paused else "rust-relay")
            shutil.copytree(stage / "cf", runtime / "cf")
            shutil.copy2(stage / "core-cpu1", runtime)
            environment = dict(os.environ, RUST_BPSEC_RELAY_STORE=str(root / "relay-store"),
                               RUST_BPSEC_PORT_BASE=str(base), RUST_BPSEC_RELAY_COUNT=str(record_count),
                               RUST_BPSEC_RELAY_RECONNECT="1")
            if paused:
                environment["RUST_BPSEC_RELAY_GATE"] = str(root / "never-release")
            process, log = start(["./core-cpu1"], runtime, environment, runtime.name + ".log")
            wait_marker(log, "Rust relay downstream contact ready", process)
            return process, log

        start_node(4)
        if args.rust_relay:
            relay, relay_log = start_rust_relay(args.restart_relay)
        else:
            relay = start_node(3, pause=args.restart_relay)
        upstream = start_node(2)
        start_node(1)
        relay_database = run / "node3/bplib-storage.db"
        if args.restart_relay and args.rust_relay:
            wait_marker(relay_log, "Rust relay persisted sequence 0 and sent upstream acceptance", relay)
            pending, = (root / "relay-store").glob("*.pending")
            held = pending.read_bytes()
            assert not output.exists()
            # Wait until C node 2 owns the records that Rust has yet to stage.
            # Restarting node 2 sooner can strand those records on node 1's old socket.
            wait_custody(run / "node2/bplib-storage.db", lambda count: count >= record_count - 1)
            # Reset the C upstream contact from its durable queue as well. Its
            # in-flight TCPCL exchange may otherwise outlive the killed relay.
            if not args.keep_upstream_running:
                stop(upstream)
            stop(relay)
            assert pending.read_bytes() == held
            relay, relay_log = start_rust_relay()
            if not args.keep_upstream_running:
                start_node(2, restarted=True)
            wait_marker(relay_log, "Rust relay recovered pending sequence 0", relay)
        elif args.restart_relay:
            retained = wait_custody(relay_database, lambda count: count == record_count)
            if output.exists():
                raise AssertionError("delivery completed with relay egress disabled")
            stop(relay)
            wait_custody(relay_database, lambda count: count == retained)
            start_node(3)
        try:
            wait_marker(rust_log, "Exit Application RUST_STCP_APP Success", rust, 140 if args.rust_relay else 12)
        except RuntimeError:
            for log in sorted(root.glob("*.log")):
                lines = log.read_text(errors="replace").splitlines()
                relevant = ("Rust relay", "smoke application", "custody", "TCPCL", "rejected", "RC =", "Error ")
                print(f"{log.name}:\n" + "\n".join(
                    line for line in lines if any(marker in line for marker in relevant)
                )[-3000:], file=sys.stderr)
            raise
        if output.read_bytes() != expected:
            raise AssertionError("assembled bytes differ from the staged C video segments")
        if args.rust_relay:
            wait_marker(relay_log, "Exit Application RUST_STCP_APP Success", relay)
            store = root / "relay-store"
            assert not list(store.glob("*.pending"))
            assert len(list(store.glob("*.accepted"))) == record_count
            if args.keep_upstream_running:
                if upstream.poll() is not None:
                    raise AssertionError("C node 2 did not stay running")
                print("PASS: C node 2 stayed running throughout the Rust restart")
            print(f"PASS: Rust relay recorded downstream custody acceptance for all {record_count} bundles")
        elif args.restart_relay:
            wait_custody(relay_database, lambda count: count == 0)
            print(f"PASS: node 3 recovered and released all {retained} retained bundles")
        print("PASS: C video traversed all five nodes and matched the native Rust output byte for byte")


if __name__ == "__main__":
    main()
