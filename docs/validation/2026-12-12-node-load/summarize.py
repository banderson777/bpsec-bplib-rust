"""Produce anonymized per-node and trial records after the four inventory audits."""
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
sql = runpy.run_path(str(HERE.parent / "2026-12-12-sqlite" / "analyze.py"))
prior = sql["prior"]
names = prior["names"]
labels = ["before_4096_1", "after_4096_1", "after_4096_r1", "before_4096_r1"]


def signature(root, phase, deliveries):
    """Compare every directed schedule and payload digest across all builds.

    Omit the variable clock origin and dynamically allocated TCP port numbers.
    """
    routes = []
    for node in names.values():
        for row in (root / node / "routes").read_text().splitlines():
            fields = row.split()
            if fields[0] == "link":
                for index in (3, 4):
                    fields[index] = int(fields[index]) - phase["plan_dtn_ms"]
            elif fields[0].startswith("ipn:"):
                fields[1] = fields[1].split(":")[0]
            routes.append(fields)
    subjects = sorted((r["source"], r["dest"], r["seq"], r["sha256"]) for r in deliveries)
    assert len(set(subjects)) == len(subjects) == 4096
    assert Counter((s, dst) for s, dst, _, _ in subjects) == {(s, s+40): 1024 for s in range(10, 14)}
    return hashlib.sha256(json.dumps([routes, subjects]).encode()).hexdigest()


def phases(folder):
    """Reassemble interrupted trace lines before counting failures and p95."""
    values = {"egress_ack": [], "queue_select": []}
    failed = Counter()
    deferred = 0
    with (folder / "host.log").open() as log:
        for line in sql["rust_lines"](log):
            parts = line.split()
            if len(parts) == 4 and parts[0] == "TCPCL_TIME" and parts[1] in values:
                if parts[2] == "ok":
                    values[parts[1]].append(int(parts[3]))
                elif parts[1:3] == ["egress_ack", "deferred"]:
                    # The first write was blocked, so no ACK was expected.
                    deferred += 1
                else:
                    failed[parts[1]] += 1
    return dict(ack_p95_ms=prior["percentile"](values["egress_ack"]),
                acked=len(values["egress_ack"]), ack_errors=failed["egress_ack"],
                deferred_starts=deferred,
                queue_select_p95_ms=prior["percentile"](values["queue_select"]))


def summarize(work, trial_labels=labels):
    """Reject missing evidence or inconsistent workloads before exporting CSV."""
    out = work / "audit"
    inventory = list(csv.DictReader((out / "custody.csv").open()))
    assert len(inventory) == 160
    for row in inventory:
        assert row["quick_check"] == "ok"
        assert all(int(row[k]) == 0 for k in ("pending", "retries", "handoffs", "offers", "protected_frames"))
    records, trials = [], []
    assert len(trial_labels) == len(set(trial_labels)) == 4
    for label in trial_labels:
        root = work / label
        r = json.loads((root / "result.json").read_text())
        phase = json.loads((root / "phase.json").read_text())
        assert r["outstanding"] == 0 and r["routing"] == "coverage"
        expected = dict(memory_bytes=393216, db_max_pages=32768, replay_seconds=604800,
                        session_bundles=32, payload_bytes=8192, scale=600, horizon_hours=72)
        assert all(r[k] == v for k, v in expected.items())
        assert len(r["nodes"]) == 20 and {n["node"] for n in r["nodes"]} == set(names.values())
        for node in r["nodes"]:
            name = node["node"]
            assert {row["database"] for row in inventory if row["run"] == label and row["node"] == name} == {
                "rust-bpnode.db", "rust-bpnode-in.db"}
            assert node["memory_current_bytes"] == node["rejected"] == 0
            assert node["memory_peak_bytes"] <= r["memory_bytes"]
            node.update(phases(root / name))
            records.append(dict(run=label, **node,
                                cpu_pct_one_core=round(node["cpu_s"] * 100 / r["elapsed_s"], 3),
                                transfers_s=round((node["rx"] + node["tx"]) / r["elapsed_s"], 3)))
        version = label.split("_")[0]
        trials.append(dict(run=label, release_error_ms=round(phase["phase_error_ms"], 4),
                           load_1min=phase["load"][0],
                           available_kib=int((work / (label+".env")).read_text().splitlines()[2].split()[1]),
                           binary_sha256=(work / (version+".sha256")).read_text().strip(),
                           workload_sha256=signature(root, phase, r["deliveries"])))
    assert len({r["workload_sha256"] for r in trials}) == 1
    prior["table"](out / "nodes.csv", records)
    prior["table"](out / "conditions.csv", trials)
    print("Verified 80 node records, 160 stores and identical relative schedules and delivery hashes")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions for the evidence audit")
    summarize(Path(sys.argv[1]))
