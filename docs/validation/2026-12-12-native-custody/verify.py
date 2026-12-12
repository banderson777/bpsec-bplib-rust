"""Check a downloaded comparison using public aggregates and the fixed lane map."""
import csv
import itertools
from pathlib import Path
import runpy
from statistics import mean
import sys

HERE = Path(__file__).resolve().parent
NODES = set(runpy.run_path(str(HERE.parents[2]/"examples/constellation/geometry.py"))["NAMES"].values())
ORDER = ["before_4096_1", "after_4096_1", "after_4096_2", "before_4096_2"]
FIELDS = ("pending", "retries", "offers", "handoffs", "protected_frames")


def read(folder):
    """Read only the tables used by this independent check."""
    result = {}
    for table in ("runs", "conditions", "custody", "nodes", "costs", "lanes"):
        with (folder / (table+".csv")).open(newline="") as f:
            result[table] = list(csv.DictReader(f))
    return result


def inventory(rows, columns, expected):
    """Require every expected key exactly once, including both queues per node."""
    keys = [tuple(r[c] for c in columns) for r in rows]
    if len(keys) != len(set(keys)) or set(keys) != set(expected):
        raise ValueError(f"Duplicate, missing or unexpected {columns}")


def check(tables):
    """Reject incomplete delivery, residual custody, timing gaps and mismatched arms."""
    runs = tables["runs"]
    conditions = tables["conditions"]
    for rows in (runs, conditions):
        if [r["run"] for r in rows] != ORDER:
            raise ValueError("Expected four trials in ABBA order")
    if len({r["workload_sha256"] for r in conditions}) != 1:
        raise ValueError("Workload mismatch")
    a, b, c, d = [r["binary_sha256"] for r in conditions]
    if a != d or b != c or a == b or any(len(h) != 64 for h in (a, b)):
        raise ValueError("Wrong build pairing")
    for row in runs:
        if (row["status"] != "drained" or int(row["verified"]) != 4096
                or any(int(row[f"moc{i}"]) != 1024 for i in range(1, 5))
                or any(int(row[k]) for k in FIELDS)):
            raise ValueError(f"Delivery or custody failed in {row['run']}")
    inventory(tables["nodes"], ("run", "node"), itertools.product(ORDER, NODES))
    for row in tables["nodes"]:
        if (int(row["memory_current_bytes"]) or int(row["rejected"])
                or not 0 < int(row["memory_peak_bytes"]) <= 393216):
            raise ValueError(f"Invalid worker totals at {row['node']}")
    inventory(tables["custody"], ("run", "node", "database"),
              itertools.product(ORDER, NODES, ("rust-bpnode.db", "rust-bpnode-in.db")))
    for row in tables["custody"]:
        if row["quick_check"] != "ok" or any(int(row[k]) for k in FIELDS):
            raise ValueError(f"Failed store check at {row['node']}")
    peers = ("Wallops", "Japan")
    inventory(tables["lanes"], ("run", "peer"), itertools.product(ORDER, peers))
    inventory(tables["costs"], ("run", "peer", "phase"),
              itertools.product(ORDER, peers, ("arm", "ccs_apply")))
    for record in tables["costs"]:
        lane, = [r for r in tables["lanes"] if r["peer"] == record["peer"]
                 and r["run"] == record["run"]]
        phase = record["phase"]
        if (int(record["errors"]) != int(lane[phase+"_errors"])
                or int(record["success"]) + int(record["errors"]) != int(lane[phase+"_calls"])
                or int(record["commit_calls"]) <= 0):
            raise ValueError("Incomplete worker trace")


def summarize(tables):
    """Compare arithmetic means within one runner without pooling host types."""
    for field in ("elapsed_s", "cpu_s"):
        a, b = [mean(float(r[field]) for r in tables["runs"] if r["run"].startswith(build))
                for build in ("before", "after")]
        print(f"{field} {a:.4f} -> {b:.4f} ({100*(b/a-1):+.2f}%)")
    print("Verified 16,384 deliveries, 80 nodes, 160 drained stores and 16 timing groups")


if __name__ == "__main__":
    data = read(Path(sys.argv[1]))
    check(data)
    summarize(data)
