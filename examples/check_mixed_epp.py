#!/usr/bin/env python3
"""Exercise BSL and Rust BPSec together on direct EPP, raw LTP or encapsulated LTP.

Build the C integration mission with the selected --epp and/or --ltp options. The harness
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


def rust_host(ltp):
    """Locate the test-only file application built against the same native workers."""
    cmd = ["cargo", "test", "--locked", "--no-default-features", "--features", "software,epp,ltp" if ltp else "software,epp",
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
    host = rust_host(args.ltp) if files else None
    transport = "LTP" if args.ltp else "EPP"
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
            if proxy and proxy.error:
                raise proxy.error
            if predicate():
                return
            time.sleep(.1)
        raise RuntimeError(f"{mode} timeout or core exit in {root}")

    proxy = None
    frames = None
    if args.aos_library:
        from aos_link import Link
        frames = Link(args.aos_library, args.aos_peer, args.frame_bytes,
                      1 if args.ltp else 4, mode == "source", args.scid, args.vcid)
    if args.disrupt or frames:
        from ltp_first_hop import FirstHop
        # C sends to fixed ports. Move only the adjacent Rust listener,
        # then route both halves of that one contact through the adapter.
        source = mode == "source"
        endpoints = [addr(112), addr(2)] if source else [addr(15), addr(105)]
        ports = (0, args.base + 12) if source else (args.base + 5, 0)
        try:
            proxy = FirstHop(endpoints, args.ltp == "epp", 1.3 if args.disrupt else 0,
                             ports, frames=frames, direct=not args.ltp, disrupt=args.disrupt)
        except Exception:
            if frames:
                frames.close()
            raise

    def restart_file_endpoint():
        """Stop only our test child after delivery. Reopen its original WAL
        and keys without feeding the input again or changing the C neighbors."""
        i = 1 if mode == "source" else 5
        index = 5 - i
        children[index].kill()
        children[index].wait(5)
        marker = nodes[i] / "endpoint-ready"
        marker.unlink()
        with (root / f"node{i}.log").open("ab") as log:
            children[index] = subprocess.Popen(file_cmd, cwd=nodes[i], env=file_env,
                                               stdout=log, stderr=subprocess.STDOUT)
        wait(marker.exists)
        print(f"Restarted Rust {mode} with original databases and no new input")

    def retained():
        """Require receiver delivery, link progress and failed MAC validation
        before checking retention on the sending side of the mixed link."""
        if proxy.error:
            raise proxy.error
        if not (proxy.damaged and proxy.repaired and len(proxy.acked) >= 4 and finished()):
            return False
        if mode == "source":
            if "packet custody response:" not in text(1):
                return False
            proxy.check_source(nodes[1] / "rust-bpnode.db", len(expected))
        else:
            if "DEMO LTP rejected inbound CCS" not in text(4):
                return False
            n = custody_count(runtime, 4)
            if n is None:
                return False
            if n != len(expected):
                raise RuntimeError(f"C retained {n} of {len(expected)} after invalid MAC")
            print(f"C retained {n} after selective repair and rejected CCS")
        if args.restart:
            restart_file_endpoint()
        proxy.clean.set()
        return True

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
                if args.ltp:
                    # Match the C linear mission's engine numbers. The relay
                    # has a separate upstream listener and return outduct.
                    env = {k.replace(prefix, "RUST_BPNODE_LTP_"): v for k, v in env.items()}
                    prefix = "RUST_BPNODE_LTP_"
                    if args.ltp == "udp":
                        del env["RUST_BPNODE_EPP"]
                    engine = 2097152 + i
                    env.update(RUST_BPNODE_LTP_ENGINE_ID=str(engine),
                               RUST_BPNODE_LTP_PEER_ID=str(engine - 1 if i == 5 else engine + 1),
                               RUST_BPNODE_LTP_PEER_IP="127.0.0.1",
                               RUST_BPNODE_LTP_MAX_SEGMENT_BYTES="256")
                    if i == 4:
                        env["RUST_BPNODE_LTP_UPSTREAM_PEER_ID"] = str(engine - 1)
            else:
                env.update(BPNODE_DEMO_NODE=str(i), BPNODE_DEMO_PORT_BASE=str(args.base),
                           BPNODE_DEMO_EPP="1")
                if i == 1 and args.append_tag:
                    env["BPNODE_DEMO_APPEND_AUTHTAG"] = "1"
                if i == 5 and args.drop_ccs:
                    env["BPNODE_DEMO_DROP_CCS"] = "1"
                prefix = f"BPNODE_DEMO_{transport}_"
                if args.ltp:
                    if args.ltp == "udp":
                        del env["BPNODE_DEMO_EPP"]
                    env.update(BPNODE_DEMO_LTP="1", BPNODE_LTP_MAX_SEGMENT_BYTES="256")
            if proxy and i in rust:
                env.update(RUST_BPNODE_LISTEN=addr(112 if i == 1 else 105),
                           RUST_BPNODE_PEER=proxy.address(0 if i == 1 else 1))
            if args.disrupt and i in rust:
                env.update(RUST_BPNODE_LTP_ONE_WAY_LIGHT_TIME_MS="1300",
                           RUST_BPNODE_LTP_PROCESSING_MARGIN_MS="500",
                           RUST_BPNODE_LTP_MAX_RETRIES="1",
                           RUST_BPNODE_CUSTODY_RETRY_MS="18000")
            if args.disrupt and i == (2 if mode == "source" else 4):
                contact = 0 if i == 2 else 1
                env[f"BPNODE_LTP_ONE_WAY_LIGHT_TIME_MS_{contact}"] = "1300"
                env[f"BPNODE_LTP_PROCESSING_MARGIN_MS_{contact}"] = "500"
                env[f"BPNODE_LTP_MAX_RETRIES_{contact}"] = "1"
            if i > 1:
                env[prefix+"UPSTREAM_BIB_KEY_FILE"] = str(root / f"hop{i-1}")
            if i < 5:
                env[prefix+"DOWNSTREAM_BIB_KEY_FILE"] = str(root / f"hop{i}")
            if files and i in rust:
                file_cmd = ["stdbuf", "-oL", "-eL", *cmd]
                file_env = env.copy()
                file_env["TEST_MIXED_RESUME"] = "1"
                env.pop("TEST_MIXED_RESUME", None)
            with (root / f"node{i}.log").open("wb") as log:
                children.append(subprocess.Popen(["stdbuf", "-oL", "-eL", *cmd], cwd=nodes[i],
                                                 env=env, stdout=log, stderr=subprocess.STDOUT))
            if files and i in rust:
                wait(lambda: (nodes[i] / "endpoint-ready").exists())
                continue
            wait(lambda: (("RUST_BPNODE: command pipe ready" in text(i) and
                           (i != 5 or "EPP test subscriber ready" in text(i))) if i in rust else
                          f"DEMO node={i} recovered " in text(i)))
        if args.disrupt:
            wait(retained, 45)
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
            if f"DEMO {transport} authenticated custody enabled" not in text(i):
                raise RuntimeError(f"missing C custody policy at {i}")
            if args.ltp and (("DEMO EPP enabled for LTP segments" in text(i)) != (args.ltp == "epp")):
                raise RuntimeError(f"wrong C LTP framing at {i}")
            if i > 1 and f"DEMO {transport} signed CCS" not in text(i):
                raise RuntimeError(f"missing C signing at {i}")
            if i < 5 and f"DEMO {transport} verified CCS" not in text(i):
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
        if proxy:
            proxy.close()
    if frames:
        if not all(frames.packets) or frames.lost != int(args.disrupt):
            raise RuntimeError("missing AOS direction or requested frame loss")
        print(f"AOS EPI {1 if args.ltp else 4}, forward/return packets {frames.packets}, "
              f"frames generated {frames.frames}, frames lost {frames.lost}")
    if files and any(children[5-i].returncode != 0 for i in rust):
        raise RuntimeError("Rust file endpoint failed or did not shut down cleanly")
    if not all(empty(i) for i in nodes):
        raise RuntimeError("outstanding custody after shutdown")
    link = f"LTP/{args.ltp}" if args.ltp else "direct EPP"
    print(f"PASS: Rust {mode} with C peers, signed custody, exact delivery and zero outstanding custody ({link})")


def main():
    """Select an isolated run directory and build matching native cFE modules."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("integration", type=Path)
    parser.add_argument("native", type=Path)
    parser.add_argument("--ltp", choices=("udp", "epp"),
                        help="Use 256-byte red data segments, raw UDP or EPI 1")
    parser.add_argument("--base", type=int, default=28600)
    parser.add_argument("--timeout", type=int, default=70)
    parser.add_argument("--case", choices=("endpoints", "relay", "source", "sink", "all"), default="all")
    parser.add_argument("--evidence", type=Path, help="fresh private directory containing keys and logs")
    parser.add_argument("--aos-library", type=Path, help="path to the C AOS adapter shared library")
    parser.add_argument("--aos-peer", type=Path, help="path to the Rust aos_peer test binary")
    parser.add_argument("--frame-bytes", type=int, default=96, help="total fixed AOS frame size")
    parser.add_argument("--scid", type=int, default=42, help="laboratory spacecraft ID")
    parser.add_argument("--vcid", type=int, default=3, help="laboratory virtual channel")
    parser.add_argument("--restart", action="store_true",
                        help="With --disrupt, crash and restart the Rust file endpoint before recovery")
    parser.add_argument("--disrupt", action="store_true",
                        help="Delay the mixed hop 1300 ms each way, lose a segment and corrupt CCS HMACs")
    parser.add_argument("--drop-ccs", action="store_true", help="withhold one C sink acknowledgment")
    parser.add_argument("--append-tag", action="store_true", help="use the second C BCB tag layout")
    args = parser.parse_args()
    # Restrict the generated key files even when the invoking shell uses 022.
    os.umask(0o077)
    if bool(args.aos_library) != bool(args.aos_peer):
        parser.error("provide both AOS adapters")
    if args.aos_library:
        if args.ltp == "udp" or args.case not in ("source", "sink"):
            parser.error("AOS needs direct EPP or --ltp epp with a single Rust endpoint")
        if not (16 <= args.frame_bytes <= 2054 and 0 <= args.scid <= 255 and 0 <= args.vcid <= 62):
            parser.error("invalid AOS profile")
        if args.disrupt and args.frame_bytes > 128:
            parser.error("use 16..128 bytes so a data segment spans at least three frames")
    if args.restart and not args.disrupt:
        parser.error("--restart requires --disrupt")
    if args.disrupt and (not args.ltp or args.case not in ("source", "sink") or args.drop_ccs):
        parser.error("--disrupt requires --ltp and a single Rust endpoint without --drop-ccs")
    if (args.disrupt or args.aos_library) and args.base > 65423:
        parser.error("leave 112 ports above the disrupted case base")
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
