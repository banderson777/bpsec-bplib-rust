"""Audit a stopped mixed-node timeout without exposing payloads or keys.

Run from the Rust checkout with paths to the C checkout and the failed Rust
arm (the parent of runtime/). Use --lost-reply only for lost_reply.py.
A successful audit verifies the evidence. The custody test itself still failed.
"""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

import cbor2


def require(condition, message):
    """Keep evidence checks enabled even under optimized Python."""
    if not condition:
        raise ValueError(message)


def count(path, sql):
    """Check an existing database read-only and return one aggregate."""
    with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True) as db:
        require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "database integrity")
        return db.execute(sql).fetchone()[0]


def check_retries(folder, minimum=3):
    """Compare original bytes excluding exactly one encoded Bundle Age block."""
    seen = {}
    ages = {}
    arrivals = sorted(folder.glob("arrival-*.bin"), key=lambda f: f.stem.split("-")[-1])
    for path in arrivals:
        key = path.stem.split("-")[1]
        wire = path.read_bytes()
        age, = (block for block in cbor2.loads(wire)[1:] if block[0] == 7)
        encoded = cbor2.dumps(age)
        require(wire.count(encoded) == 1, "cannot isolate age in original wire image")
        fixed = wire.replace(encoded, b"", 1)
        require(seen.setdefault(key, fixed) == fixed, "changed bytes outside age block")
        ages.setdefault(key, []).append(cbor2.loads(age[4]))
    retries = next(iter(ages.values()), [])
    require(len(seen) == 2 and len(retries) >= minimum, "missing data, EOF or retries")
    require(all(x < y for x, y in zip(retries, retries[1:])), "non-increasing retry age")
    print("First transfer ages in milliseconds", retries)


def main():
    """Verify delivery independently of the failed custody drain criterion."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("integration", type=Path)
    parser.add_argument("arm", type=Path)
    parser.add_argument("--lost-reply", action="store_true")
    args = parser.parse_args()
    sys.path.insert(0, str(args.integration.resolve() / "demo"))
    from five_node import verify

    arm = args.arm
    root = arm / "runtime"
    evidence = json.loads((arm / "timeout.json").read_text())
    verify(root, 0)
    n = len(json.loads((root / "manifest.json").read_text())["segments"])
    for name, pattern, fmt in (("output", "ground-*.ts", "ground-{:06}.ts"),
                               ("receipts", "*.adu", "{:06}-00000.adu")):
        found = {p.name for p in (root / "node5" / name).glob(pattern)}
        require(found == {fmt.format(i) for i in range(n)}, "unexpected inventory")
    counts = [count(root / f"node{i}/bplib-storage.db",
                    "SELECT count(*) FROM bundle_data WHERE is_custodial=1")
              for i in (1, 2, 3, 5)]
    counts.insert(3, count(arm / "rust/rust-bpnode.db", "SELECT count(frame) FROM records"))
    require(counts == evidence["last_custody"], "live and stopped inventories differ")
    require(any(counts), "no retained custody at timeout")
    log = (arm / "rust/core.log").read_text(errors="replace")
    print("Outstanding by node", counts, "identity conflicts", log.count("ID reused for different data"),
          "C3 admin errors", (arm / "node3.log").read_text(errors="replace").count("RC = -149"))
    if args.lost_reply:
        require(log.count("LAB dropped first upstream CCS") == 1, "fault count")
        check_retries(arm / "rust")


if __name__ == "__main__":
    main()
