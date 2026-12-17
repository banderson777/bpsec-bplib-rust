"""Check a downloaded comparison using public aggregates and the fixed lane map."""
import argparse
from collections import Counter
import csv
import itertools
from pathlib import Path
import runpy
from statistics import mean
import sys

HERE = Path(__file__).resolve().parent
GEOMETRY = runpy.run_path(str(HERE.parents[2]/"examples/constellation/geometry.py"))
NAMES = GEOMETRY["NAMES"]
NODES = set(NAMES.values())
ORDER = ["before_4096_1", "after_4096_1", "after_4096_2", "before_4096_2"]
FIELDS = ("pending", "retries", "offers", "handoffs", "protected_frames")
SQL_PHASES = ("writer", "busy", "commit", "sync", "checkpoint")
ADMISSION_TOTALS = ("ack_us", "admission_us", "residual_us") + tuple(
    f"{phase}_{unit}" for phase in SQL_PHASES for unit in ("calls", "admissions", "us"))


def read(folder):
    """Read only the tables used by this independent check."""
    result = {}
    for table in ("runs", "conditions", "custody", "nodes", "costs", "lanes", "links", "windows"):
        with (folder / (table+".csv")).open(newline="") as f:
            result[table] = list(csv.DictReader(f))
    if (folder / "admissions.csv").exists():
        for table in ("admissions", "sources"):
            with (folder / (table+".csv")).open(newline="") as f:
                result[table] = list(csv.DictReader(f))
    return result


def inventory(rows, columns, expected):
    """Require every expected key exactly once, including both queues per node."""
    keys = [tuple(r[c] for c in columns) for r in rows]
    if len(keys) != len(set(keys)) or set(keys) != set(expected):
        raise ValueError(f"Duplicate, missing or unexpected {columns}")


def check_contacts(tables, historical):
    """Reconcile successful starts by directed link, including the MOC return paths."""
    edges = {(NAMES[a], NAMES[b]) for lane in GEOMETRY["LANES"]
             for a, b in itertools.pairwise(lane)}
    edges.update((NAMES[lane[-1]], NAMES[lane[-2]]) for lane in GEOMETRY["LANES"])
    expected = {(run, a, b) for run in ORDER for a, b in edges}
    columns = ("run", "sender", "peer")
    inventory(tables["links"], columns, expected)
    inside = Counter()
    for row in tables["windows"]:
        key = tuple(row[c] for c in columns)
        count = int(row["acked"])
        if count < 0:
            raise ValueError(f"Negative window count at {key}")
        inside[key] += count
    if set(inside) != expected:
        raise ValueError("Missing or unexpected contact windows")
    for row in tables["links"]:
        key = tuple(row[c] for c in columns)
        outside = int(row["outside_window"])
        if outside < 0 or inside[key] + outside != int(row["acked"]):
            raise ValueError(f"Inconsistent contact counts at {key}")
        if outside:
            message = f"{outside} out-of-window transfer start(s) at {key}"
            if row["run"].startswith("after_") and not historical:
                raise ValueError(message)
            print(f"Warning: {message}", file=sys.stderr)


def check_admission_totals(totals):
    """Rebuild every rollup from the non-overlapping source/contact observations."""
    rollups = {}
    for (run, source, peer, contact), row in totals.items():
        if source == "pooled" or contact == "all":
            continue
        values = {field: int(row[field]) for field in ("paired", *ADMISSION_TOTALS)}
        for key in ((run, source, peer, "all"), (run, "pooled", "all", contact),
                    (run, "pooled", "all", "all")):
            rollups.setdefault(key, Counter()).update(values)
    for key, values in rollups.items():
        if any(int(totals[key][field]) != value for field, value in values.items()):
            raise ValueError(f"Inconsistent admission totals at {key}")


def check_admissions(tables):
    """Reconcile the raw join with independently generated ACK and contact counts."""
    peers = {NAMES[a]: NAMES[b] for a, b, *_ in GEOMETRY["LANES"]}
    peers["pooled"] = "all"
    inventory(tables["sources"], ("run", "source"), itertools.product(ORDER, peers))
    expected = {}
    for r in tables["sources"]:
        key = (r["run"], r["source"], peers[r["source"]], "all")
        expected[key] = int(r["acked"]), int(r["paired"])
    pooled = Counter()
    for table, contact, count in (("windows", "contact", "acked"), ("links", None, "outside_window")):
        for r in tables[table]:
            if r["sender"] in peers and int(r[count]):
                key = (r["run"], r["sender"], r["peer"], r[contact] if contact else "outside")
                expected[key] = int(r[count]), None
                pooled[r["run"], "pooled", "all", key[-1]] += int(r[count])
    expected.update({key: (n, None) for key, n in pooled.items()})
    columns = ("run", "source", "peer", "contact")
    inventory(tables["admissions"], (*columns, "cohort"),
              ((*key, cohort) for key in expected for cohort in ("all", "slowest_5pct")))
    totals = {tuple(r[c] for c in columns): r for r in tables["admissions"] if r["cohort"] == "all"}
    check_admission_totals(totals)
    for r in tables["sources"]:
        summary = totals[r["run"], r["source"], peers[r["source"]], "all"]
        if float(summary["admission_p95_ms"]) != float(r["commit_p95_ms"]):
            raise ValueError("Admission p95 disagrees with source trace")
    for row in tables["admissions"]:
        key = tuple(row[c] for c in columns)
        acked, paired = expected[key]
        n = int(row["paired"])
        size = n if row["cohort"] == "all" else (n+19)//20
        if (int(row["acked"]) != acked or not 0 <= n <= acked or int(row["samples"]) != size
                or n != int(totals[key]["paired"])
                or (paired is not None and n != paired)):
            raise ValueError(f"Inconsistent admission coverage at {key}")
        if any(not 0 <= int(row[k]) <= int(totals[key][k]) for k in ADMISSION_TOTALS):
            raise ValueError(f"Admission totals out of range at {key}")
        for phase in SQL_PHASES:
            calls, affected, us = (int(row[f"{phase}_{unit}"]) for unit in ("calls", "admissions", "us"))
            if (not 0 <= affected <= min(size, calls) or bool(calls) != bool(affected)
                    or (not calls and us)):
                raise ValueError(f"Invalid {phase} counters at {key}")
        if key[1] == "pooled" and key[3] == "all" and (
                n < 0.99*acked or not size or
                any(int(row[k+"_calls"]) <= 0 for k in ("writer", "commit", "sync"))):
            raise ValueError(f"Missing admission timing at {key}")
        if (int(row["ack_us"]) != int(row["admission_us"]) + int(row["residual_us"])
                or sum(int(row[k+"_us"]) for k in ("writer", "commit", "checkpoint")) >
                int(row["admission_us"]) + size
                or not 0 <= int(row["busy_us"]) <= int(row["writer_us"])
                or not 0 <= int(row["sync_us"]) <= int(row["commit_us"])):
            raise ValueError(f"Inconsistent admission timing at {key}")


def check(tables, historical=False, require_admissions=False):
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
    check_contacts(tables, historical)
    if require_admissions and "admissions" not in tables:
        raise ValueError("Missing admissions.csv")
    if "admissions" in tables:
        check_admissions(tables)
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--require-admissions", action="store_true",
                        help="reject artifacts without per-admission timing")
    parser.add_argument("--historical", action="store_true",
                        help="report pre-fix candidate contact violations as warnings")
    args = parser.parse_args()
    data = read(args.folder)
    check(data, historical=args.historical, require_admissions=args.require_admissions)
    summarize(data)
