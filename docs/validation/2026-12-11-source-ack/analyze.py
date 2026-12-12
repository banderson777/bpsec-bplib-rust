"""Audit 4,096-bundle trials, including runs stopped at the contact horizon."""
from collections import defaultdict
import csv
import json
import math
from pathlib import Path
import runpy
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent / "2026-12-11-backpressure/verify.py"))
names = runpy.run_path(str(HERE.parents[2] / "examples/constellation/geometry.py"))["NAMES"]
table = prior["table"]
EPOCH_US = 946684800000000


def percentile(values, q=0.95):
    """Nearest-rank duration in milliseconds. Empty series have no percentile."""
    return round(sorted(values)[math.ceil(q * len(values)) - 1] / 1000, 3) if values else None


def read_events(root, lines=iter):
    """Index sender ACK spans and peer durable admission by directed link and digest."""
    tx, rx, phases = defaultdict(list), defaultdict(list), defaultdict(list)
    for node, name in names.items():
        with (root / name / "host.log").open() as stream:
            for line in lines(stream):
                parts = line.split()
                if len(parts) == 4 and parts[0] == "TCPCL_TIME":
                    phases[node, parts[1], parts[2]].append(int(parts[3]))
                if len(parts) != 8 or parts[0] != "ACK_SPAN":
                    continue
                _, event, eid, digest, start, elapsed, size, ok = parts
                if ok != "true":
                    continue
                peer = int(eid.split(":")[1].split(".")[0])
                start = int(start) - EPOCH_US
                if event == "ack":
                    tx[node, peer].append((start, int(elapsed), int(size), digest))
                elif event == "commit":
                    rx[peer, node, digest].append((start, int(elapsed)))
    return tx, rx, phases


def summarize_source(root, node, spans, phases, rows):
    """Pool all four source measurements without averaging their percentiles."""
    ids = [node] if node else range(10, 14)

    def phase(key, status="ok"):
        return [t for n in ids for t in phases[n, key, status]]

    ack = [a for a, _ in spans]
    matched = [(a, c) for a, c in spans if c is not None]
    sessions = len(phase("egress_negotiate"))
    assert len(ack) == len(phase("egress_ack"))
    rows.append(dict(run=root.name, source=names.get(node, "pooled"), sessions=sessions,
                     acked=len(ack), per_session=round(len(ack)/max(1,sessions), 3),
                     failed_ack=len(phase("egress_ack","error")), paired=len(matched),
                     ack_p50_ms=percentile(ack, .5), ack_p95_ms=percentile(ack),
                     ack_p99_ms=percentile(ack,.99), commit_p95_ms=percentile([c for a,c in matched]),
                     residual_p95_ms=percentile([a-c for a,c in matched]),
                     commit_pct=round(100*sum(c for a,c in matched)/max(1,sum(a for a,c in matched)),2),
                     arm_p95_ms=percentile(phase("arm")), arm_max_ms=percentile(phase("arm"),1),
                     arm_errors=len(phase("arm","error")),
                     ccs_wait_p95_ms=percentile(phase("egress_wait_ccs")),
                     selection_p95_ms=percentile(phase("queue_select"))))


def profile(root, sources, windows, links, lines=iter):
    """Count transfers by start time. Clip ACK occupancy at contact closure."""
    tx, rx, phases = read_events(root, lines)
    plan = defaultdict(list)
    for line in (root / "LUN1/routes").read_text().splitlines():
        if line.startswith("link "):
            _, a, b, start, end, rate, _ = line.split()
            plan[int(a), int(b)].append((int(start)*1000, int(end)*1000, int(rate)))
    zero = json.loads((root/"phase.json").read_text())["plan_dtn_ms"] * 1000
    pooled = []
    # This fixed coverage plan has one first hop per source. A future
    # multipath plan must group source events before joining phase counters.
    for src in range(10, 14):
        assert sum(a == src for a,b in plan) == 1
        assert any(a == src and spans for (a,b),spans in tx.items())
    assert set(tx) <= set(plan)
    for (a, b), slots in sorted(plan.items()):
        events = tx[a,b]
        source = a in range(10,14)
        matched = []
        admission = {}
        for start, us, size, digest in sorted(events):
            if source:
                # A retransmission can have the same digest. Select the peer
                # operation contained in this ACK span, allowing 1 ms clock skew.
                matches = [t for s,t in rx[a,b,digest]
                           if start-1000 <= s and s+t <= start+us+1000 and t <= us]
                duration = matches[0] if len(matches)==1 else None
                matched.append((us, duration))
                if duration is not None:
                    admission[start] = duration
        if source:
            summarize_source(root,a,matched,phases,sources)
            pooled.extend(matched)
        used = 0
        rows = []
        for number,(start,end,rate) in enumerate(sorted(slots),1):
            samples = [(s,t,n) for s,t,n,_ in events if start<=s<end]
            if samples:
                used = number
            occupied = sum(min(t,end-s) for s,t,n in samples)
            volume = sum(n for s,t,n in samples)
            rows.append(dict(run=root.name,sender=names[a],peer=names[b],contact=number,
                             open_s=(start-zero)/1e6,close_s=(end-zero)/1e6,
                             acked=len(samples),wire_bytes=volume,ack_in_window_us=occupied,
                             ack_p95_ms=percentile([t for s,t,n in samples]),
                             source_commit_p95_ms=percentile([admission[s] for s,t,n in samples if s in admission]),
                             ack_occupancy_pct=round(100*occupied/(end-start),3),
                             modeled_volume_pct=round(800e6*volume/(rate*(end-start)),4)))
        windows.extend(rows)
        # Include empty openings before the last used contact. Do not
        # penalize early drain by counting the unused rest of a 72 h plan.
        assert sum(r["acked"] for r in rows) <= len(events)
        active = rows[:used]
        capacity = sum((r["close_s"]-r["open_s"]) for r in active)
        links.append(dict(run=root.name,sender=names[a],peer=names[b],last_used=used,
                          nonempty=sum(bool(r["acked"]) for r in active),acked=len(events),
                          last_ack_s=round((max(s+t for s,t,_,_ in events)-zero)/1e6,3) if events else None,
                          outside_window=len(events)-sum(r["acked"] for r in rows),
                          acked_per_pass=round(sum(r["acked"] for r in active)/used,2) if used else None,
                          ack_occupancy_pct=round(sum(r["ack_in_window_us"] for r in active)/1e4/capacity,2) if used else None))
    summarize_source(root, None, pooled, phases, sources)
    # Do not publish a receiver-time percentage based on sparse trace data.
    assert sources[-1]["paired"] >= 0.99 * len(pooled), (root, sources[-1])


def inventory(root, custody):
    """Audit timed-out directories without reclassifying them as drained."""
    for node in names.values():
        for db in ("rust-bpnode-in.db", "rust-bpnode.db"):
            conn = sqlite3.connect(f"file:{root/node/db}?mode=ro", uri=True)
            try:
                row = conn.execute("""SELECT count(frame), (SELECT count(*) FROM custody_retry),
                    (SELECT count(*) FROM report_handoff),
                    (SELECT count(*) FROM custody_offer_peers) FROM records""").fetchone()
            finally:
                conn.close()
            custody.append(dict(run=root.name,node=node,database=db,pending=row[0],
                                retries=row[1],handoffs=row[2],offers=row[3]))


def audit(root, custody):
    """Verify every present file, including missing-sequence and timeout cases."""
    counts = []
    phase = json.loads((root / "phase.json").read_text())
    assert abs(phase["phase_error_ms"]) <= 10
    extra = {f"moc{i+1}_last_s": None for i in range(4)}
    complete = (root/"result.json").is_file()
    for i in range(4):
        src = 10+i
        paths = list((root/f"MOC{i+1}"/"received").glob("*.bin"))
        for path in paths:
            seq = int(path.stem.split("-")[1])
            assert 0 <= seq < 1024 and path.name == f"{src}-{seq}.bin"
            block = bytes((src+seq+j)%256 for j in range(16,272))
            assert path.read_bytes() == src.to_bytes(8,"big")+seq.to_bytes(8,"big")+(block*32)[:8176]
        counts.append(len(paths))
    if complete:
        # Existing independent destination, digest, budget and custody checks.
        prior["audit"](root, [], custody)
        data = json.loads((root/"result.json").read_text())
        elapsed = data["elapsed_s"]
        cpu = round(sum(r["cpu_s"] for r in data["nodes"]),2)
        assert counts == [1024]*4
        for i in range(4):
            extra[f"moc{i+1}_last_s"] = max(r["seconds_since_start"] for r in data["deliveries"] if r["dest"] == 50+i)
        extra["peak_charge"] = max(n["memory_peak_bytes"] for n in data["nodes"])
        extra["denied"] = sum(n["memory_denied"] for n in data["nodes"])
        if all("memory_waits" in n for n in data["nodes"]):
            extra["memory_waits"] = sum(n["memory_waits"] for n in data["nodes"])
    else:
        with (root/"samples.csv").open() as stream:
            final = {r["node"]:r for r in csv.DictReader(stream)}
        elapsed = max(float(r["elapsed_s"]) for r in final.values())
        assert elapsed >= 443 and len(final)==20, "incomplete run, not a deadline timeout"
        cpu = round(sum(float(r["cpu_s"]) for r in final.values()),2)
        inventory(root, custody)
    rows = [r for r in custody if r["run"]==root.name]
    assert len(rows)==40
    for row in rows:
        path = root / row["node"] / row["database"]
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            exists = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='custody_protected_wire'").fetchone()
            if root.name.startswith("final_"):
                assert exists, path
            count = conn.execute("SELECT count(*) FROM custody_protected_wire").fetchone()[0] if exists else None
            if complete:
                assert count in (0,None), (path, count)
            row["protected_frames"] = count
        finally:
            conn.close()
    cached = [r["protected_frames"] for r in rows if r["protected_frames"] is not None]
    return dict(run=root.name,status="drained" if complete else "timeout",
                elapsed_s=elapsed,cpu_s=cpu,verified=sum(counts),protected_frames=sum(cached) if cached else None,
                **{f"moc{i+1}":n for i,n in enumerate(counts)}, **extra,
                **{col:sum(r[col] for r in rows) for col in ("pending","retries","handoffs","offers")})


def main(scratch, output, labels):
    """Write aggregate evidence only. Leave test keys and full logs private."""
    runs, sources, windows, links, custody = [], [], [], [], []
    assert labels and len(labels) == len(set(labels))
    output.mkdir(parents=True, exist_ok=True)
    for label in labels:
        root = scratch / label
        runs.append(audit(root,custody))
        profile(root,sources,windows,links)
        print(runs[-1])
    for name,rows in (("runs",runs),("sources",sources),("windows",windows),("links",links),("custody",custody)):
        table(output/(name+".csv"),rows)
    if any(r["status"]!="drained" for r in runs):
        raise SystemExit("Timeout recorded. Do not count this as a fully successful suite.")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Use Python without optimization for verification")
    main(Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3:])
