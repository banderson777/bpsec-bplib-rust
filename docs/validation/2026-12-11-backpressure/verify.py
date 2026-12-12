"""Audit paired scheduling trials. Run with assertions enabled on raw private directories."""
import csv
import json
import sqlite3
import statistics
import sys
import runpy
from collections import defaultdict
from pathlib import Path

# Keep the previous byte generator, file-set test and CSV format identical.
helpers = runpy.run_path(str(Path(__file__).resolve().parents[1] / "2026-12-11-memory" / "verify.py"))
check_payloads, table = helpers["check_payloads"], helpers["table"]


def audit(root, nodes, custody):
    """Verify one complete trial, including all four forms of durable retention."""
    variant, volume, *_ = root.name.split("_")
    total = int(volume)
    limit = 131072 if total == 128 else 393216
    result = json.loads((root / "result.json").read_text())
    assert result["bundles"] == total and result["outstanding"] == 0
    assert result["memory_bytes"] == limit and result["session_bundles"] == 32
    assert result["payload_bytes"] == 8192 and result["horizon_hours"] == 72
    assert result["db_max_pages"] == 32768 and result["replay_seconds"] == 604800
    assert result["scale"] == (600 if total == 4096 else 1500)
    assert abs(json.loads((root / "phase.json").read_text())["phase_error_ms"]) <= 10
    check_payloads(root, result, total // 4)
    records = result["nodes"]
    assert len(records) == len({n["node"] for n in records}) == 20
    assert {n["node"] for n in records} == {p.parent.name for p in root.glob("*/memory.csv")}
    for n in records:
        name = n["node"]
        assert n["rejected"] == 0
        assert 0 < n["memory_peak_bytes"] <= limit and n["memory_current_bytes"] == 0
        if variant == "after":
            assert n["memory_waits"] >= 0
        # Count repeated offer IDs independently of acknowledgments. A peer
        # can commit a frame whose final TCPCL ACK never reaches the sender.
        offers, accepted = defaultdict(int), set()
        n["refusal_logs"] = 0
        with (root / name / "host.log").open() as stream:
            for line in stream:
                if "peer refused transfer " in line and line.rstrip().endswith("reason 2"):
                    n["refusal_logs"] += 1
                if line.startswith("TCPCL_CUSTODY offer "):
                    offers[line.split()[2]] += 1
                if line.startswith("TCPCL_CUSTODY accepted "):
                    accepted.add(line.split()[2])
        repeated = {key for key, count in offers.items() if count > 1}
        n["repeated_offer_ids"] = len(repeated)
        n["repeated_ids_with_acceptance_log"] = len(repeated & accepted)
        nodes.append(dict(run=root.name, **n))
        for db in ("rust-bpnode-in.db", "rust-bpnode.db"):
            path = root / name / db
            conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            try:
                row = conn.execute("""
                    SELECT count(frame), (SELECT count(*) FROM custody_retry),
                           (SELECT count(*) FROM report_handoff),
                           (SELECT count(*) FROM custody_offer_peers) FROM records
                """).fetchone()
            finally:
                conn.close()
            assert row == (0, 0, 0, 0), (name, db, row)
            custody.append(dict(run=root.name, node=name, database=db, pending=row[0],
                                retries=row[1], handoffs=row[2], offers=row[3]))
    samples = defaultdict(dict)
    with (root / "samples.csv").open() as stream:
        for row in csv.DictReader(stream):
            samples[row["elapsed_s"]][row["node"]] = int(row["rss_bytes"])
    peak = max(sum(s.values()) for s in samples.values() if len(s) == 20)
    elapsed = result["elapsed_s"]
    cpu = round(sum(n["cpu_s"] for n in records), 2)
    ends = [max(r["seconds_since_start"] for r in result["deliveries"] if r["dest"] == dst)
            for dst in range(50, 54)]
    return dict(run=root.name, delivered=total, per_moc=total // 4, drain_s=elapsed,
                bundles_s=round(total / elapsed, 3), cpu_s=cpu, mean_cores=round(cpu / elapsed, 3),
                peak_sum_rss_MiB=round(peak / 1048576, 2),
                peak_node_rss_MiB=max(n["rss_peak_MiB"] for n in records),
                limit_bytes=limit, peak_node_charge=max(n["memory_peak_bytes"] for n in records),
                denied=sum(n["memory_denied"] for n in records),
                waits=sum(n["memory_waits"] for n in records) if variant == "after" else None,
                refusal_logs=sum(n["refusal_logs"] for n in records),
                **{f"moc{i+1}_s": v for i, v in enumerate(ends)},
                drain_tail_s=round(elapsed - max(ends), 3), outstanding=0)


def station_activity(root):
    """Locate the last sampled station arrivals relative to contact openings.

    Counts describe transfer batches. A sample can lag the wire transaction,
    particularly if a worker releases several counters together.
    """
    import bisect
    links = [line.split() for line in (root / "Wallops/routes").read_text().splitlines()
             if line.startswith("link ")]
    origin = min(int(link[3]) for link in links)
    records = []
    for station, src, dst in (("Wallops", 30, 41), ("Australia", 31, 42),
                              ("Japan", 30, 43), ("Alaska", 23, 40)):
        windows = sorted((int(link[3]), int(link[4])) for link in links
                         if link[1:3] == [str(src), str(dst)])
        starts = [w[0] for w in windows]
        counts = [0] * len(windows)
        last = 0
        with (root / station / "transfers.csv").open() as stream:
            for sample in csv.DictReader(stream):
                count = int(sample["in_count"])
                if count:
                    last = int(sample["dtn_ms"])
                    index = bisect.bisect_right(starts, last) - 1
                    assert index >= 0
                    counts[index] += count
        assert last and sum(counts) >= int(root.name.split("_")[1]) // 4
        records.append(dict(run=root.name, station=station, pass_number=index + 1,
                            window_start_s=(windows[index][0] - origin) / 1000,
                            window_end_s=(windows[index][1] - origin) / 1000,
                            last_sample_s=(last - origin) / 1000,
                            last_pass_rx=counts[index], total_rx=sum(counts)))
    return records


def main(scratch, out):
    """Require every volume in both builds. Compute pressure medians per metric."""
    out.mkdir(parents=True, exist_ok=True)
    nodes, custody, results, medians = [], [], [], []
    stations = []
    for variant in ("before", "after"):
        for suffix in ("128_1", "128_2", "128_3", "256", "1024", "4096"):
            root = scratch / f"{variant}_{suffix}"
            results.append(audit(root, nodes, custody))
            stations.extend(station_activity(root))
        pressure = results[-6:-3]
        medians.append(dict(build=variant, **{
            field: statistics.median(row[field] for row in pressure)
            for field in ("drain_s", "bundles_s", "cpu_s", "denied", "refusal_logs",
                          "peak_sum_rss_MiB", "peak_node_charge", "drain_tail_s")
        }))
    table(out / "performance.csv", results)
    table(out / "pressure-medians.csv", medians)
    table(out / "nodes.csv", nodes)
    table(out / "custody.csv", custody)
    table(out / "stations.csv", stations)
    print(f"Verified {sum(r['delivered'] for r in results)} payloads and {len(custody)} databases")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization to enable assertions")
    main(*map(Path, sys.argv[1:3]))
