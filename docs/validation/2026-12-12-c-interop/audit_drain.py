"""Recheck every stopped C/Rust custody pair and export safe summary metrics.

Each directory must contain both successful arms from compare_native_relay.py.
Never copy the run directories, which contain test keys, into version control.
"""
import argparse
from contextlib import closing
import csv
import json
from pathlib import Path
import sqlite3
import sys

from audit_timeout import require


def database(path):
    """Open a stopped SQLite store read-only and require internal consistency."""
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
        db.close()
        raise ValueError(f"SQLite integrity failure at {path.name}")
    return closing(db)


def check_arm(root, result, verify):
    """Verify files, receipts, all five custody inventories and Rust side tables."""
    rust = result["relay"] == "rust"
    work = root / result["relay"]
    runtime = work / "runtime"
    require(not (work / "timeout.json").exists(), "timed out")
    n = result["segments"]
    verify(runtime, 0)
    for folder, pattern, fmt in (("output", "ground-*.ts", "ground-{:06}.ts"),
                                 ("receipts", "*.adu", "{:06}-00000.adu")):
        got = {f.name for f in (runtime / "node5" / folder).glob(pattern)}
        require(got == {fmt.format(i) for i in range(n)}, "unexpected inventory")
    for i in range(n):
        source = (root / "segments" / f"segment-{i:06}.ts").read_bytes()
        output = (runtime / "node5/output" / f"ground-{i:06}.ts").read_bytes()
        require(source == output, "file mismatch")
    require(result["final_custody"] == [0] * 5, "nonzero live custody")
    for node in range(1, 6):
        if node == 4 and rust:
            continue
        with database(runtime / f"node{node}/bplib-storage.db") as db:
            count = db.execute("SELECT count(*) FROM bundle_data WHERE is_custodial=1").fetchone()
            require(count == (0,), f"C{node} retained custody")
    if not rust:
        return None
    require("RC = -149" not in (work / "node3.log").read_text(errors="replace"),
            "C node 3 rejected an administrative record")
    log = (work / "rust/core.log").read_text(errors="replace")
    for error in ("ID reused for different data", "transit retry age decreased"):
        require(error not in log, error)
    for name in ("rust-bpnode.db", "rust-bpnode-in.db"):
        with database(work / "rust" / name) as db:
            counts = db.execute("SELECT count(*), count(frame) FROM records").fetchone()
            require(counts == (n + 1, 0), "missing identity or pending data")
            for table in ("custody_retry", "report_handoff", "custody_offer_peers",
                          "custody_protected_wire", "pending_acceptances"):
                require(db.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,), table)
            if name == "rust-bpnode-in.db":
                total, advanced = db.execute(
                    "SELECT count(*),sum(original != latest) FROM transit_retry_age"
                ).fetchone()
                require(total == n + 1, "missing retry history")
    return advanced


def main():
    """Write a summary only when all expected control and candidate arms pass."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("integration", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("pairs", nargs="+", type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.integration.resolve() / "demo"))
    from five_node import verify

    rows = []
    for pair in args.pairs:
        results = json.loads((pair / "results.json").read_text())
        require(sorted(x["relay"] for x in results) == ["c", "rust"], "incomplete pair")
        for result in results:
            advanced = check_arm(pair, result, verify)
            rows.append([pair.name, result["relay"], result["segments"], result["delivered_bytes"],
                         result["ccs_format"], result["rust_session_bundles"], result["trace_enabled"],
                         round(result["drain_seconds"], 4),
                         round(result["gate_to_publication_p95_seconds"], 4),
                         result["relay_cpu_seconds"], round(result["relay_peak_rss_bytes"] / 2**20, 3),
                         advanced, 0])
    with args.output.open("w", newline="") as output:
        writer = csv.writer(output, lineterminator="\n")
        writer.writerow("case relay files bytes ccs session_limit trace drain_s p95_s cpu_s peak_mib advanced_ages outstanding".split())
        writer.writerows(rows)
    print(f"Verified {len(rows)} arms, {sum(row[2] for row in rows)} files, zero outstanding custody")


if __name__ == "__main__":
    main()
