# SPDX-License-Identifier: Apache-2.0
"""Exercise three independent BPNode workers on loopback with ephemeral test keys."""
import argparse
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile
import time


def build():
    """Select the Cargo test executable, excluding the ordinary application."""
    result = subprocess.run([
        "cargo", "test", "--locked", "--offline", "--no-run", "--message-format=json",
        "--features", "epp,ltp,spp,pq", "--example", "cfs_bpnode_app",
    ], capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(result.stderr + result.stdout[-2000:])
    rows = map(json.loads, result.stdout.splitlines())
    binary, = [r["executable"] for r in rows if r.get("executable")
               and r["target"]["name"] == "cfs_bpnode_app" and r["profile"]["test"]]
    return Path(binary)


def configure(root, nodes, i, base, payload, hops):
    """Build one worker's private configuration. No payload key is installed at the relay."""
    folder = root / str(nodes[i])
    folder.mkdir(mode=0o700)
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("RUST_BPNODE_", "BPNODE_", "TEST_"))}

    def address(offset):
        """Use a different socket on each side of the relay."""
        return f"127.0.0.1:{base + offset}"

    options = dict(SOURCE_NODE=nodes[0], DESTINATION_NODE=nodes[2],
                   LTP_RELAY_NODE=nodes[1], CUSTODY_RETRY_MS=1000,
                   LTP_ROLE=("source", "relay", "destination")[i],
                   LTP_ENGINE_ID=801+i, LTP_PEER_ID=(802, 803, 802)[i],
                   LTP_PEER_IP="127.0.0.1", LTP_CHECKPOINT_TIMEOUT_MS=1000,
                   LTP_REPORT_TIMEOUT_MS=1000, LTP_MAX_SEGMENT_BYTES=1024,
                   LISTEN=address((0, 2, 3)[i]), PEER=address((1, 3, 2)[i]))
    if i == 1:
        options.update(LTP_UPSTREAM_LISTEN=address(1), LTP_UPSTREAM_PEER=address(0),
                       LTP_UPSTREAM_PEER_ID=801)
    for label, key in (("BCB", payload if i != 1 else None),
                       ("UPSTREAM_BIB", hops[i-1] if i else None),
                       ("DOWNSTREAM_BIB", hops[i] if i < 2 else None)):
        if key:
            path = folder / label
            path.write_bytes(key)
            options["LTP_"+label+"_KEY_FILE"] = path
    env.update({"RUST_BPNODE_"+k: str(v) for k,v in options.items()})
    return folder, env


def drained(folders):
    """Require persisted history and no retained frames in the two forwarding outboxes."""
    for folder in folders:
        db = folder / "rust-bpnode.db"
        if not db.exists():
            return False
        con = sqlite3.connect(db.as_uri()+"?mode=ro", uri=True, timeout=2)
        try:
            saved, pending = con.execute("SELECT count(*), count(frame) FROM records").fetchone()
            if saved < 4 or pending:
                return False
        finally:
            con.close()
    return True


def trial(binary, root, nodes, base):
    """Start downstream first, verify each ADU byte for byte and await custody release."""
    key = secrets.token_bytes(32)
    hops = [secrets.token_bytes(64) for _ in range(2)]
    workers = [configure(root, nodes, i, base, key, hops) for i in range(3)]
    source, relay, sink = [w[0] for w in workers]
    (source/"input").mkdir()
    records = [b"BPD1" + bytes(16) + i.to_bytes(4, "big") + bytes(16) +
               secrets.token_bytes(4096) for i in range(4)]
    for i, data in enumerate(records):
        (source/f"input/{i:08}.adu").write_bytes(data)
    procs = []

    def wait_for(check):
        """Fail when any worker exits prematurely or the bounded trial times out."""
        deadline = time.monotonic() + 25
        while not check():
            if any(p.poll() is not None for p in procs) or time.monotonic() >= deadline:
                raise RuntimeError("Worker stopped or deadline expired")
            time.sleep(0.025)

    try:
        for folder, env in reversed(workers):
            with (folder/"worker.log").open("wb") as log:
                procs.append(subprocess.Popen(
                    [binary, "--ignored", "--exact", "secure_epp::tests::mixed_file_node", "--nocapture"],
                    cwd=folder, env=env, stdout=log, stderr=subprocess.STDOUT))
            wait_for(lambda: (folder/"endpoint-ready").exists())
        wait_for(lambda: all((sink/f"record-{i}.adu").exists() for i in range(4)))
        if any((sink/f"record-{i}.adu").read_bytes() != data for i, data in enumerate(records)):
            raise RuntimeError("Incorrect delivery")
        wait_for(lambda: drained([source, relay]))
        for folder, _ in workers:
            (folder/"endpoint-stop").touch()
        for p in procs:
            if p.wait(8):
                raise RuntimeError("Worker shutdown failed")
        print(*nodes, "4 records matched, source and relay outboxes drained")
    except Exception:
        for log in root.glob("*/worker.log"):
            print(log.parent.name, log.read_text(errors="replace")[-800:])
        raise
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
            p.wait()


def main():
    """Validate identities and ports before building or starting any test worker."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nodes", type=int, nargs=3, default=[101, 77, 4021],
                        metavar=("SOURCE", "RELAY", "DESTINATION"))
    parser.add_argument("--port", type=int, default=46100)
    parser.add_argument("--binary", type=Path, help="Existing cfs_bpnode_app test executable")
    args = parser.parse_args()
    if len(set(args.nodes)) != 3 or not all(0 < n < 2**32 for n in args.nodes):
        parser.error("Use three distinct positive 32-bit IDs")
    if not 1024 <= args.port <= 65532:
        parser.error("Reserve four consecutive unprivileged ports")
    os.umask(0o077)
    binary = args.binary.resolve() if args.binary else build()
    with tempfile.TemporaryDirectory() as tmp:
        trial(binary, Path(tmp), args.nodes, args.port)


if __name__ == "__main__":
    main()
