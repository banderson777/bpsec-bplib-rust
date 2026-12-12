"""Audit worker-local timing coverage against the independently counted link spans."""
import csv
from pathlib import Path
import runpy
import sys

wall = runpy.run_path(str(Path(__file__).resolve().parents[1] / "2026-12-12-wallops/analyze.py"))
pct = wall["prior"]["percentile"]


def costs(stream):
    """Index successful and failed operations, retaining microseconds and call counts."""
    for line in wall["sql"]["rust_lines"](stream):
        if line.startswith("TX_COST "):
            _, phase, peer, ok, *values = line.split()
            assert ok in ("true", "false") and len(values) == 7
            data = tuple(map(int, values))
            assert all(n >= 0 for n in data)
            yield phase, peer, ok == "true", data


def report(root):
    """Reject missing timing records and report per-operation distributions."""
    rows = []
    with (root/"audit/lanes.csv").open() as f:
        lanes = list(csv.DictReader(f))
    for label in wall["LABELS"]:
        with (root/label/"LEO-0/host.log").open() as f:
            events = list(costs(f))
        for node, (peer, _) in wall["PEERS"].items():
            lane, = [r for r in lanes if r["run"] == label and r["peer"] == peer]
            for phase in ("arm", "ccs_apply"):
                calls = [(ok, v) for kind, eid, ok, v in events
                         if kind == phase and eid == f"ipn:{node}.0"]
                good = [v for ok, v in calls if ok]
                assert good and len(calls) == int(lane[phase+"_calls"])
                assert len(calls)-len(good) == int(lane[phase+"_errors"])
                row = dict(run=label, peer=peer, phase=phase, success=len(good),
                           errors=len(calls)-len(good))
                for i, key in enumerate(("operation", "writer", "commit", "checkpoint")):
                    values = [v[2*i] for v in good]
                    if i:
                        row[key+"_calls"] = sum(v[2*i-1] for v in good)
                    row[key+"_s"] = round(sum(values)/1e6, 6)
                    row[key+"_p95_ms"] = pct(values)
                assert row["commit_calls"] > 0
                rows.append(row)
    wall["prior"]["table"](root/"audit/costs.csv", rows)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    report(Path(sys.argv[1]))
