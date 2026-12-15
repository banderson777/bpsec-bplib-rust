#!/usr/bin/env python3
"""Exercise BSL and Rust BPSec together on five native direct-EPP nodes.

Requires a C integration checkout and its --epp native build. The harness
creates private, temporary mission files. It never changes an installed core.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

from check_cfs_epp import build, drained


def rust_host():
    """Locate the test-only file application built against the same native workers."""
    cmd = ["cargo", "test", "--locked", "--no-default-features", "--features", "epp",
           "--example", "cfs_bpnode_app", "--no-run", "--message-format=json"]
    output = subprocess.check_output(cmd, cwd=Path(__file__).resolve().parents[1], text=True)
    return next(row["executable"] for row in map(json.loads, output.splitlines())
                if row.get("executable") and row["target"]["name"] == "cfs_bpnode_app")


def run_case(args, mode, root):
    """Configure mission nodes 10–50 with reciprocal data and signed CCS directions."""
    from five_node import prepare, node_command, verify
    from test_five_node import custody_count

    runtime = root / "runtime"
    parts = root / "segments"
    parts.mkdir()
    for i, n in enumerate((64, 1024, 4096)):
        (parts / f"segment-{i:06d}.ts").write_bytes(bytes([i + 1]) * n)
    prepare(runtime, args.native, parts, 4096)
    rust = {"endpoints": {1: 0, 5: 2}, "relay": {4: 1}, "source": {1: 0}, "sink": {5: 2}}[mode]
    files = mode in ("source", "sink")
    host = rust_host() if files else None
    expected = [p.read_bytes() for p in sorted((runtime / "node1/input").glob("*.adu"))]
    if len(expected) != 4:
        raise RuntimeError("expected three segments and one end record")
    roles = ("source", "relay", "destination")
    for i in range(1, 5):
        (root / f"hop{i}").write_bytes(secrets.token_bytes(64))
    nodes = {i: runtime / f"node{i}" for i in range(1, 6)}
    for i, role in rust.items():
        if files:
            continue
        build(args, root, role, relay_node=40)
        cf = root / roles[role] / "cf"
        for file in cf.iterdir():
            shutil.copy2(file, nodes[i] / "cf" / file.name)

    def addr(offset):
        """Map the C mission port plan to a Rust managed channel."""
        return f"127.0.0.1:{args.base + offset}"

    def text(i):
        """Fetch line-buffered cFE output from this run only."""
        return (root / f"node{i}.log").read_text(errors="replace")

    def finished():
        """Check native endpoint delivery independently of custody drain."""
        if mode == "endpoints":
            return all("EPP test completed three messages" in text(i) for i in (1, 5))
        if mode == "sink":
            return all((nodes[5] / f"record-{j}.adu").exists() for j in range(len(expected)))
        return (nodes[5] / "output/complete").exists()

    def empty(i):
        """Require receipts and zero live obligations on both Rust stores or C custody."""
        if i not in rust:
            return custody_count(runtime, i) == 0
        counts = {0: (3, 0), 1: (4, 4), 2: (0, 3)}[rust[i]]
        if files:
            counts = (4, 0) if i == 1 else (0, 4)
        return all(drained(nodes[i] / name, count) for name, count in
                   zip(("rust-bpnode.db", "rust-bpnode-in.db"), counts))

    def wait(predicate, timeout=25):
        """Bound startup and delivery and detect early core exits."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and all(c.poll() is None for c in children):
            if predicate():
                return
            time.sleep(.1)
        raise RuntimeError(f"{mode} timeout or core exit in {root}")

    children = []
    try:
        for i in range(5, 0, -1):
            cmd, env = node_command(runtime, i, args.base)
            env = {k: v for k, v in env.items() if not k.startswith(("RUST_BPNODE_", "BPNODE_DEMO_"))}
            if i in rust:
                if files:
                    cmd = [host, "--ignored", "--exact", "secure_epp::tests::mixed_file_node", "--nocapture"]
                env.update(RUST_BPNODE_EPP="1", RUST_BPNODE_EPP_ROLE=roles[rust[i]],
                           RUST_BPNODE_EPP_RELAY_NODE="20" if i == 1 else "40",
                           RUST_BPNODE_LISTEN=addr(5 if i == 5 else 11+i),
                           RUST_BPNODE_PEER=addr(15 if i == 5 else 1+i))
                if i == 4:
                    env.update(RUST_BPNODE_EPP_UPSTREAM_NODE="30",
                               RUST_BPNODE_EPP_UPSTREAM_LISTEN=addr(4),
                               RUST_BPNODE_EPP_UPSTREAM_PEER=addr(14))
                else:
                    env["RUST_BPNODE_EPP_BCB_KEY_FILE"] = str(nodes[i] / "video.key")
                prefix = "RUST_BPNODE_EPP_"
            else:
                env.update(BPNODE_DEMO_NODE=str(i), BPNODE_DEMO_PORT_BASE=str(args.base),
                           BPNODE_DEMO_EPP="1")
                if i == 1 and args.append_tag:
                    env["BPNODE_DEMO_APPEND_AUTHTAG"] = "1"
                if i == 5 and args.drop_ccs:
                    env["BPNODE_DEMO_DROP_CCS"] = "1"
                prefix = "BPNODE_DEMO_EPP_"
            if i > 1:
                env[prefix+"UPSTREAM_BIB_KEY_FILE"] = str(root / f"hop{i-1}")
            if i < 5:
                env[prefix+"DOWNSTREAM_BIB_KEY_FILE"] = str(root / f"hop{i}")
            with (root / f"node{i}.log").open("wb") as log:
                children.append(subprocess.Popen(["stdbuf", "-oL", "-eL", *cmd], cwd=nodes[i],
                                                 env=env, stdout=log, stderr=subprocess.STDOUT))
            if files and i in rust:
                wait(lambda: (nodes[i] / "endpoint-ready").exists())
                continue
            wait(lambda: (("RUST_BPNODE: command pipe ready" in text(i) and
                           (i != 5 or "EPP test subscriber ready" in text(i))) if i in rust else
                          f"DEMO node={i} recovered " in text(i)))
        wait(lambda: finished() and all(empty(i) for i in nodes), args.timeout)
        if mode == "sink":
            if [p.read_bytes() for p in sorted(nodes[5].glob("record-*.adu"))] != expected:
                raise RuntimeError("Rust did not recover the exact C ADUs")
        if mode in ("relay", "source"):
            verify(runtime, 0)
        if args.drop_ccs and "DEMO fault injection: dropped one CCS" not in text(5):
            raise RuntimeError("requested custody drop never fired")
        if args.append_tag and "DEMO BCB source appended" not in text(1):
            raise RuntimeError("source never used appended tag")
        for i in nodes.keys() - rust.keys():
            if i > 1 and "DEMO EPP signed CCS" not in text(i):
                raise RuntimeError(f"missing C signing at {i}")
            if i < 5 and "DEMO EPP verified CCS" not in text(i):
                raise RuntimeError(f"missing C verification at {i}")
    except Exception:
        for i in nodes:
            if (root / f"node{i}.log").exists():
                print(i, text(i)[-1100:])
        raise
    finally:
        if files:
            for i in rust:
                (nodes[i] / "endpoint-stop").touch()
                if len(children) > 5-i:
                    try:
                        children[5-i].wait(3)
                    except subprocess.TimeoutExpired:
                        pass
        for c in children:
            c.terminate()
        for c in children:
            try:
                c.wait(4)
            except subprocess.TimeoutExpired:
                c.kill()
                c.wait()
    if files and any(children[5-i].returncode != 0 for i in rust):
        raise RuntimeError("Rust file endpoint failed or did not shut down cleanly")
    if not all(empty(i) for i in nodes):
        raise RuntimeError("outstanding custody after shutdown")
    print(f"PASS: Rust {mode} with C peers, signed custody, exact delivery and zero outstanding custody")


def main():
    """Select an isolated run directory and build matching native cFE modules."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("integration", type=Path)
    parser.add_argument("native", type=Path)
    parser.add_argument("--base", type=int, default=28600)
    parser.add_argument("--timeout", type=int, default=70)
    parser.add_argument("--case", choices=("endpoints", "relay", "source", "sink", "all"), default="all")
    parser.add_argument("--evidence", type=Path, help="fresh private directory containing keys and logs")
    parser.add_argument("--drop-ccs", action="store_true", help="withhold one C sink acknowledgment")
    parser.add_argument("--append-tag", action="store_true", help="use the second C BCB tag layout")
    args = parser.parse_args()
    # Restrict the generated key files even when the invoking shell uses 022.
    os.umask(0o077)
    if args.drop_ccs and args.case not in ("relay", "source"):
        parser.error("--drop-ccs requires a C sink")
    if args.append_tag and args.case not in ("relay", "sink"):
        parser.error("--append-tag requires a C source")
    if not 1024 <= args.base <= 65520 or args.timeout < 1:
        parser.error("invalid port base or timeout")
    sys.path.insert(0, str(args.integration.resolve() / "demo"))
    args.native = args.native.resolve()
    args.core = args.native / "install/cpu1/core-cpu1"
    args.flags = args.native / "cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) if not args.evidence else args.evidence.resolve()
        if args.evidence:
            root.mkdir(mode=0o700)
        for mode in ("endpoints", "relay", "source", "sink") if args.case == "all" else (args.case,):
            (root / mode).mkdir()
            run_case(args, mode, root / mode)


if __name__ == "__main__":
    main()
