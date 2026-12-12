"""Aggregate verified worker runs without publishing fixture keys or raw logs."""
import csv
import json
from pathlib import Path
from statistics import median
import sys


def measure(directory):
    """Return one run summary and per-node selections across the full trace."""
    data = json.loads((directory / "result.json").read_text())
    phase = json.loads((directory / "phase.json").read_text())
    nodes = data["nodes"]
    assert data["bundles"] == 64 and data["outstanding"] == 0 and len(nodes) == 20
    assert data["db_max_pages"] == 8192 and data["replay_seconds"] == 604800
    cpu = sum(node["cpu_s"] for node in nodes)
    seconds = data["elapsed_s"]
    samples, counts = [], []
    for node in nodes:
        count = 0
        with (directory / node["node"] / "host.log").open() as log:
            for line in log:
                if not line.startswith("TCPCL_TIME "):
                    continue
                fields = line.split()
                count += fields[1] == "queue_select"
                if fields[1:3] == ["egress_ack", "ok"]:
                    samples.append(int(fields[3]) / 1000)
        counts.append(dict(run=directory.name, node=node["node"], selects=count))
    samples.sort()
    # Nearest-rank p95 across successful transfers, not an average of node p95s.
    result = dict(
        run=directory.name, cpu_s=round(cpu, 3), drain_s=seconds,
        cpu_rate=round(cpu / seconds, 4), bundles_per_s=round(data["bundles"] / seconds, 3),
        peak_node_MiB=max(n["rss_peak_MiB"] for n in nodes),
        dispatch_calls=sum(n["selects"] for n in counts),
        ack_p95_ms=samples[(95 * len(samples) - 1) // 100],
        phase_error_ms=round(phase["phase_error_ms"], 4),
    )
    return result, counts


def compare(root):
    """Write the six observations and print per-build medians after verification."""
    summary, detail = [], []
    for label in "base_1 event_1 event_2 base_2 base_3 event_3".split():
        result, counts = measure(root / label)
        summary.append(result)
        detail.extend(counts)
    for mode in ["base", "event"]:
        rows = [r for r in summary if r["run"].startswith(mode)]
        print(mode, {k: median(row[k] for row in rows) for k in rows[0] if k != "run"})
    for name, rows in [("performance", summary), ("dispatch", detail)]:
        with (root / "results" / (name + ".csv")).open("w", newline="") as f:
            writer = csv.DictWriter(f, rows[0].keys(), lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)


if __name__ == "__main__":
    compare(Path(sys.argv[1]))
