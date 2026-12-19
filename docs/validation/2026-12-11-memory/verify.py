"""Audit unique payloads, custody, transfer budgets and sampled resource use."""
import csv
import hashlib
import json
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path


def table(path, rows):
    """Include blank budget fields for uninstrumented baseline nodes."""
    fields = list(dict.fromkeys(key for row in rows for key in row))
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def check_payloads(root, result, count, payload_bytes=8192):
    """Recreate the input independently and require exactly the right MOC files."""
    assert payload_bytes in (1, 8192, 16384, 32768, 65536, 131072, 262144)
    manifest = {(r["source"], r["seq"]): r for r in result["deliveries"]}
    assert len(manifest) == len(result["deliveries"]) == 4 * count
    for i in range(4):
        src = 10 + i
        files = root / f"MOC{i+1}" / "received"
        assert {p.name for p in files.iterdir()} == {f"{src}-{k}.bin" for k in range(count)}
        for k in range(count):
            data = (files / f"{src}-{k}.bin").read_bytes()
            block = bytes((src + k + j) % 256 for j in range(16, 272))
            body = (block * (payload_bytes // len(block)))[:payload_bytes-16]
            expected = src.to_bytes(8, "big") + k.to_bytes(8, "big") + body
            if payload_bytes == 1:
                expected = bytes([(src + k) % 256])
            item = manifest[src, k]
            assert data == expected and item["dest"] == src + 40
            assert hashlib.sha256(data).hexdigest() == item["sha256"]


def audit(root, nodes, custody):
    """Reopen both databases at every node after shutdown, independent of the supervisor."""
    label = root.name
    version, volume = label.split("_")
    total = int(volume)
    budget = {"base": None, "limited": 393216, "pressure": 131072}[version]
    result = json.loads((root / "result.json").read_text())
    assert result["bundles"] == total and result["outstanding"] == 0
    assert result.get("memory_bytes") == budget and result["session_bundles"] == 32
    assert result["payload_bytes"] == 8192
    assert result["horizon_hours"] == (30 if version == "pressure" else 72)
    assert result["scale"] == (600 if total == 4096 else 1500)
    if version != "pressure":
        assert abs(json.loads((root / "phase.json").read_text())["phase_error_ms"]) <= 10
    check_payloads(root, result, total // 4)
    records = result["nodes"]
    assert len(records) == len({n["node"] for n in records}) == 20
    for n in records:
        name = n["node"]
        assert n["rejected"] == 0
        if budget:
            assert 0 < n["memory_peak_bytes"] <= budget and n["memory_current_bytes"] == 0
        nodes.append(dict(run=label, **n))
        for db in ("rust-bpnode-in.db", "rust-bpnode.db"):
            path = root / name / db
            with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as conn:
                row = conn.execute("""
                    SELECT count(frame), (SELECT count(*) FROM custody_retry),
                           (SELECT count(*) FROM report_handoff),
                           (SELECT count(*) FROM custody_offer_peers) FROM records
                """).fetchone()
            conn.close()
            assert row == (0, 0, 0, 0), (name, db, row)
            custody.append(dict(run=label, node=name, database=db, pending=row[0],
                                retries=row[1], handoffs=row[2], offers=row[3]))
    samples = defaultdict(dict)
    with (root / "samples.csv").open() as stream:
        for row in csv.DictReader(stream):
            samples[row["elapsed_s"]][row["node"]] = int(row["rss_bytes"])
    peak = max(sum(s.values()) for s in samples.values() if len(s) == 20)
    elapsed = result["elapsed_s"]
    cpu = round(sum(n["cpu_s"] for n in records), 2)
    return dict(run=label, delivered=total, per_moc=total // 4, drain_s=elapsed,
                bundles_s=round(total / elapsed, 3), cpu_s=cpu, mean_cores=round(cpu / elapsed, 3),
                peak_sum_rss_MiB=round(peak / 1048576, 2),
                peak_node_rss_MiB=max(n["rss_peak_MiB"] for n in records),
                limit_bytes=budget, peak_node_charge=max(n["memory_peak_bytes"] for n in records) if budget else None,
                denied=sum(n["memory_denied"] for n in records) if budget else None,
                outstanding=0)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization to enable assertions")
    scratch, out = map(Path, sys.argv[1:3])
    out.mkdir(parents=True, exist_ok=True)
    nodes, custody, results = [], [], []
    for label in sys.argv[3:]:
        row = audit(scratch / label, nodes, custody)
        print(row)
        results.append(row)
    table(out / "performance.csv", results)
    table(out / "nodes.csv", nodes)
    table(out / "custody.csv", custody)
