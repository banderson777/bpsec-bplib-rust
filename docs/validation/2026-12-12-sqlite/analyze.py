"""Summarize successful SQLite calls, count errors and audit durable custody."""
from collections import defaultdict
import json
import re
import sqlite3
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent / "2026-12-11-source-ack" / "analyze.py"))


# SQLite writes each complete timing record atomically to the same file as
# Rust's formatted stderr. A record can appear between fields of a Rust line.
SQL = re.compile(r"SQL_TIME (writer|commit|checkpoint) (\d+) (\d+) (rust-bpnode(?:-in)?\.db(?:-wal)?)\n$")


def rust_lines(stream):
    """Strip complete C records and reassemble each split Rust line in order."""
    prefix = ""
    for line in stream:
        match = SQL.search(line)
        if match:
            prefix += line[:match.start()]
            continue
        assert "SQL_TIME" not in line, line
        yield prefix + line
        prefix = ""
    assert not prefix, "incomplete Rust record"


def database_times(root):
    """Pool per-call durations for both queues and keep per-node breakdowns."""
    times = defaultdict(list)
    errors = defaultdict(int)
    for node in prior["names"].values():
        with (root / node / "host.log").open() as stream:
            for line in stream:
                match = SQL.search(line)
                if not match:
                    continue
                phase, duration, rc, path = match.groups()
                queue = path.removesuffix("-wal")
                assert queue in ("rust-bpnode.db", "rust-bpnode-in.db"), queue
                for key in [(node, queue, phase), (node, "all", phase),
                            ("all", "all", phase)]:
                    if int(rc):
                        errors[key] += 1
                    else:
                        times[key].append(int(duration))
    percentile = prior["percentile"]
    for phase in ("checkpoint", "commit", "writer"):
        assert times["all", "all", phase], (root, phase)
    for key in sorted(set(times) | set(errors)):
        node, queue, phase = key
        values = times[key]
        yield dict(run=root.name, node=node, queue=queue, phase=phase,
                   success=len(values), errors=errors[key],
                   total_s=round(sum(values)/1e6, 6),
                   p50_ms=percentile(values, .5), p95_ms=percentile(values),
                   p99_ms=percentile(values, .99), max_ms=percentile(values, 1))


def main(scratch, output, labels):
    """Reuse the source trace checker and require zero ciphertext rows too."""
    runs, sources, windows, links, custody, times = [], [], [], [], [], []
    assert labels and len(labels) == len(set(labels))
    for label in labels:
        root = scratch / label
        run = prior["audit"](root, custody)
        previous = [r for r in custody if r["run"] == label]
        assert len(previous) == 40 and all(r["protected_frames"] is not None for r in previous)
        # Check closed database images including their WAL, without creating
        # any missing file. Keep the integrity result next to each inventory.
        for row in previous:
            path = (root / row["node"] / row["database"]).resolve()
            conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
            try:
                result = conn.execute("PRAGMA quick_check").fetchall()
                assert result == [("ok",)], (path, result)
                row["quick_check"] = "ok"
            finally:
                conn.close()
        trace = (scratch / (label+".log")).read_text().splitlines()
        run["clock_delta_s"] = round(max(float(s.split()[1]) for s in trace
                                         if s.startswith("max_clock_delta_s ")), 6)
        assert run["clock_delta_s"] <= 10
        if run["status"] == "drained":
            assert run["protected_frames"] == 0
            run["bundles_s"] = round(4096/run["elapsed_s"], 3)
            nodes = json.loads((root/"result.json").read_text())["nodes"]
            run["peak_node_db_KiB"] = max(n["sqlite_peak_KiB"] for n in nodes)
        prior["profile"](root, sources, windows, links, lines=rust_lines)
        times.extend(database_times(root))
        runs.append(run)
        print(label, run["status"], run["verified"], run["pending"], run["elapsed_s"])
    output.mkdir(parents=True, exist_ok=True)
    for name, rows in [("runs", runs), ("sources", sources), ("windows", windows),
                       ("links", links), ("custody", custody), ("sqlite", times)]:
        prior["table"](output/(name+".csv"), rows)
    assert all(r["status"] == "drained" for r in runs), "At least one trial timed out"


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Use Python with assertions enabled")
    main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:])
