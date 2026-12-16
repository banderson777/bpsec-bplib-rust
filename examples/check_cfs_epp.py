#!/usr/bin/env python3
"""Boot three native Rust BPNode modules on isolated Linux cFE instances.

Supply core-cpu1 and the BPNode flags.make from a compatible mission build.
Only the application endpoints receive the AES key. Test credentials are
temporary. The supervisor never edits a live node database.
"""
import argparse
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def endpoints():
    """Select four distinct loopback socket addresses before cFE starts."""
    sockets = []
    try:
        for _ in range(4):
            sock = socket.socket(type=socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
        return [f"127.0.0.1:{s.getsockname()[1]}" for s in sockets]
    finally:
        for sock in sockets:
            sock.close()


def drained(path, expected):
    """Check actual native receipts and every outstanding custody obligation."""
    try:
        db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0.1)
    except sqlite3.OperationalError:
        return False
    try:
        row = db.execute("""SELECT COUNT(*), COUNT(frame),
            (SELECT count(*) FROM custody_retry),
            (SELECT count(*) FROM custody_offer_peers),
            (SELECT count(*) FROM custody_protected_wire),
            (SELECT count(*) FROM report_handoff),
            (SELECT count(*) FROM pending_acceptances) FROM records""").fetchone()
        return row == (expected, 0, 0, 0, 0, 0, 0)
    finally:
        db.close()


def build(args, work, index, relay_node=20):
    """Build one mission module with the correct route and Software Bus IDs."""
    role = ("source", "relay", "destination")[index]
    node = (10, relay_node, 50)[index]
    folder = work / role
    cf = folder / "cf"
    cf.mkdir(parents=True)
    shutil.copy2(args.core, folder / "core-cpu1")
    flags = f"-DRUST_BPNODE_SOURCE={node} -DRUST_BPNODE_DEST=50 -DRUST_BPNODE_DELIVERY_MID=0x19F0"
    if not index:
        flags += " -DRUST_BPNODE_ADU_MID=0x19F0"
    ltp = getattr(args, "ltp", None)
    make = ["make", "-f", "examples/Makefile.cfs", "cfs_bpnode_app",
            f"CFE_FLAGS={args.flags.resolve()}",
            f"BPNODE_EPP={int(ltp != 'udp')}", f"BPNODE_LTP={int(bool(ltp))}",
            "BPNODE_PAUSE=0", "BPNODE_STCP=0", "BPNODE_TCPCL=0",
            f"BPNODE_FLAGS={flags}", f"BPNODE_MODULE={cf}/rust_bpnode_app.so"]
    script = (ROOT / "examples/cfs_bpnode_app.scr").read_text()
    if index != 1:
        make += ["cfs_epp_bus_test", f"EPP_TEST_MODULE={cf}/epp_test.so"]
        script += "\nCFE_APP, epp_test, EppBusTest_Main, EPP_TEST, 60, 65536, 0x0, 0;\n"
    subprocess.run(make, cwd=ROOT, check=True)
    (cf / "cfe_es_startup.scr").write_text(script)


def boot(work, links, index, children, ltp=None, proxy=None):
    """Start a built core after its downstream neighbor is ready."""
    role = ("source", "relay", "destination")[index]
    folder = work / role
    env = {k: v for k, v in os.environ.items() if not k.startswith("RUST_BPNODE_")}
    env.update(CFE_RAM_MOUNT=f"/ram{index+1}", RUST_BPNODE_EPP="1",
               RUST_BPNODE_EPP_ROLE=role, RUST_BPNODE_EPP_RELAY_NODE="20",
               RUST_BPNODE_LISTEN=links[(0, 2, 3)[index]],
               RUST_BPNODE_PEER=links[(1, 3, 2)[index]])
    if index == 1:
        env.update(RUST_BPNODE_EPP_UPSTREAM_LISTEN=links[1], RUST_BPNODE_EPP_UPSTREAM_PEER=links[0])
    else:
        env["RUST_BPNODE_EPP_BCB_KEY_FILE"] = str(work / "payload")
    if index:
        env["RUST_BPNODE_EPP_UPSTREAM_BIB_KEY_FILE"] = str(work / f"hop{index}")
    if index != 2:
        env["RUST_BPNODE_EPP_DOWNSTREAM_BIB_KEY_FILE"] = str(work / f"hop{index+1}")
    if ltp:
        env = {k.replace("RUST_BPNODE_EPP_", "RUST_BPNODE_LTP_"): v for k, v in env.items()}
        if ltp == "udp":
            del env["RUST_BPNODE_EPP"]
        env.update(RUST_BPNODE_LTP_ENGINE_ID=str(100 + index),
                   RUST_BPNODE_LTP_PEER_ID=str((101, 102, 101)[index]),
                   RUST_BPNODE_LTP_PEER_IP="127.0.0.1",
                   RUST_BPNODE_LTP_MAX_SEGMENT_BYTES="256")
        if index == 1:
            env["RUST_BPNODE_LTP_UPSTREAM_PEER_ID"] = "100"
        if proxy and index < 2:
            env["RUST_BPNODE_PEER" if not index else "RUST_BPNODE_LTP_UPSTREAM_PEER"] = proxy.address(index)
            env.update(RUST_BPNODE_LTP_ONE_WAY_LIGHT_TIME_MS="1300",
                       RUST_BPNODE_LTP_PROCESSING_MARGIN_MS="500",
                       RUST_BPNODE_LTP_MAX_RETRIES="1",
                       RUST_BPNODE_CUSTODY_RETRY_MS="14000")
    with (folder / "core.log").open("wb") as log:
        children.append(subprocess.Popen(["./core-cpu1", "-C", str(index+1), "-N", role],
                                         env=env, cwd=folder, stdout=log, stderr=subprocess.STDOUT))
    wait(children, lambda: "RUST_BPNODE: command pipe ready" in log_text(folder) and
         (index != 2 or "EPP test subscriber ready" in log_text(folder)), work)


def log_text(folder):
    """Read cFE output without depending on the host console encoding."""
    return (folder / "core.log").read_text(errors="replace")


def wait(children, ready, work, timeout=30):
    """Bound each startup and the final drain. Fail on a stopped core."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and all(c.poll() is None for c in children):
        if ready():
            return
        time.sleep(0.1)
    for log in work.glob("*/core.log"):
        print(log, log_text(log.parent)[-1500:])
    raise RuntimeError("native EPP startup or delivery failed")


def main():
    """Require unique delivery and zero outstanding work on all six databases."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("flags", type=Path)
    parser.add_argument("--ltp", choices=("udp", "epp"),
                        help="Use segmented red LTP over UDP or EPI 1 instead of direct EPI 4")
    parser.add_argument("--disrupt", action="store_true",
                        help="Inject 1.3 s each way, data loss and invalid upstream signals")
    args = parser.parse_args()
    if args.disrupt and not args.ltp:
        parser.error("--disrupt requires --ltp")
    proxy = None
    children = []
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        for name, size in (("hop1", 64), ("hop2", 64), ("payload", 32)):
            (work / name).write_bytes(secrets.token_bytes(size))
        try:
            # Compile before starting the receiver deadline, including on cold builds.
            for index in range(3):
                build(args, work, index)
            links = endpoints()
            if args.disrupt:
                from ltp_first_hop import FirstHop
                proxy = FirstHop(links, args.ltp == "epp", 1.3)
            for index in (2, 1, 0):
                boot(work, links, index, children, args.ltp, proxy)
            if proxy:
                wait(children, lambda: proxy.retained(work, log_text), work)
            wait(children, lambda: all("EPP test completed three messages" in log_text(work / role)
                                       for role in ("source", "destination")) and
                 all(drained(work / role / file, count)
                     for role, counts in (("source", (3, 0)), ("relay", (3, 3)), ("destination", (0, 3)))
                     for file, count in zip(("rust-bpnode.db", "rust-bpnode-in.db"), counts)), work, timeout=65 if proxy else 30)
            print("PASS: three Software Bus messages delivered, six stores drained")
        finally:
            if proxy:
                proxy.stop.set()
            for child in children:
                child.terminate()
            for child in children:
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            if proxy:
                proxy.close()


if __name__ == "__main__":
    main()
