"""Join one-hop TCPCL spans to the exact scheduled Wallops and Japan passes.

Only aggregate measurements leave the private trial directory. All timestamps
are microseconds. Phase durations come from monotonic time, but placement on a
scheduled contact uses the recorded wall-clock start.
"""
from collections import defaultdict
import csv
from dataclasses import dataclass
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
common = runpy.run_path(str(HERE.parent / "2026-12-12-node-load/summarize.py"))
prior = common["prior"]
sql = common["sql"]
LABELS = ["before_4096_1", "after_4096_1", "after_4096_2", "before_4096_2"]
PEERS = {41: ("Wallops", 20), 43: ("Japan", 22)}
PHASES = ("arm", "egress_negotiate", "egress_wait_ccs", "ccs_apply", "ccs_transit")


@dataclass(frozen=True)
class Span:
    """A single call on the sender or receiving node, before window clipping."""

    start: int
    us: int
    digest: str
    ok: bool

    @property
    def end(self):
        """Estimate the wall-clock end from the monotonic elapsed duration."""
        return self.start + self.us


def read_node(folder):
    """Recover peer-specific records, rejecting malformed timing evidence."""
    records = defaultdict(list)
    with (folder / "host.log").open() as log:
        for line in sql["rust_lines"](log):
            if not line.startswith("ACK_SPAN "):
                continue
            _, phase, eid, digest, start, elapsed, size, ok = line.split()
            peer = int(eid.split(":")[1].split(".")[0])
            assert ok in ("true", "false") and int(elapsed) >= 0
            assert (int(size) == 0) == (phase in PHASES)
            records[peer, phase].append(Span(int(start) - prior["EPOCH_US"],
                                             int(elapsed), digest, ok == "true"))
    for items in records.values():
        items.sort(key=lambda span: span.start)
    return records


def match(acks, commits):
    """Join a unique unused peer admission to an ACK by digest and containment.

    A retry can repeat a digest. Leave ambiguous or skewed pairs unmatched
    instead of assigning a zero delay or reusing an earlier admission.
    """
    by_digest = defaultdict(list)
    for s in commits:
        if s.ok:
            by_digest[s.digest].append(s)
    result = {}
    for a in acks:
        candidates = [s for s in by_digest[a.digest] if a.start - 1000 <= s.start
                      and s.end <= a.end + 1000 and s.us <= a.us]
        if a.ok and len(candidates) == 1:
            result[a] = candidates[0]
            by_digest[a.digest].remove(candidates[0])
    return result


def partition(start, end, events):
    """Attribute each microsecond at most once, clipping both contact edges.

    A previous custody signal can be processed inside a later transport ACK.
    The receiver and the sender can work simultaneously. Keep their overlap
    explicit, and do not add nested custody work to the outer ACK or wait.
    """
    edges = [(start, "", 0), (end, "", 0)]
    for kind, spans in events.items():
        for span in spans:
            left, right = max(start, span.start), min(end, span.end)
            if left < right:
                edges.extend(((left, kind, 1), (right, kind, -1)))
    depth = defaultdict(int)
    totals = dict.fromkeys(("peer_only", "peer_and_ccs", "ccs_in_ack", "ack_other",
                            "arm", "wait", "negotiation", "other"), 0)
    last = start
    for stamp, name, change in sorted(edges):
        if depth["ack"]:
            if depth["peer"]:
                key = "peer_and_ccs" if depth["ccs"] else "peer_only"
            else:
                key = "ccs_in_ack" if depth["ccs"] else "ack_other"
        elif depth["arm"]:
            key = "arm"
        elif depth["egress_wait_ccs"]:
            key = "wait"
        elif depth["egress_negotiate"]:
            key = "negotiation"
        else:
            key = "other"
        totals[key] += stamp - last
        depth[name] += change
        last = stamp
    assert sum(totals.values()) == end-start and all(v >= 0 for v in totals.values())
    return totals


def trace(root, peer, sender, extended=True):
    """Report all windows through final use, including skipped opportunities."""
    name, upstream = PEERS[peer]
    receiver = read_node(root / name)
    ack = sender[peer, "ack"]
    good = [s for s in ack if s.ok]
    assert good
    pairs = match(good, receiver[30, "commit"])
    assert len(pairs) >= .98 * len(good), (root, peer, len(pairs), len(good))
    passes = []
    for row in (root / "LEO-0/routes").read_text().splitlines():
        parts = row.split()
        if parts[:3] == ["link", "30", str(peer)]:
            passes.append(tuple(int(v)*1000 for v in parts[3:5]))
    passes.sort()
    assert passes and all(a < b for a, b in passes)
    assert all(b <= c for (_, b), (c, _) in zip(passes, passes[1:]))
    epoch = json.loads((root/"phase.json").read_text())["plan_dtn_ms"] * 1000
    events = {k: sender[peer, k] for k in PHASES}
    if extended:
        assert all(events[k] for k in ("arm", "egress_negotiate", "ccs_apply"))
    events.update(ack=ack, peer=list(pairs.values()),
                  ccs=events["ccs_apply"] + events["ccs_transit"])
    arrivals = [s for s in sender[upstream, "commit"] if s.ok]
    assert arrivals
    rows = []
    percentile = prior["percentile"]
    for i, (start, end) in enumerate(passes, 1):
        if start > max(s.start for s in good):
            break
        selected = [a for a in good if start <= a.start < end]
        paired = [a for a in selected if a in pairs]
        total = partition(start, end, events)
        rec = dict(run=root.name, peer=name, contact=i, open_s=(start-epoch)/1e6,
                   duration_ms=(end-start)/1000,
                   ingress_starts_before_open=sum(a.start < start for a in arrivals),
                   ack_starts_before_open=sum(a.start < start for a in good),
                   acked=len(selected), matched=len(paired),
                   first_ack_start_ms=(selected[0].start-start)/1000 if selected else None,
                   ack_p95_ms=percentile([a.us for a in selected]),
                   admission_p95_ms=percentile([pairs[a].us for a in paired]),
                   residual_p95_ms=percentile([a.us-pairs[a].us for a in paired]),
                   **{k+"_ms": t/1000 for k,t in total.items()})
        for k in PHASES:
            items = [a for a in events[k] if start <= a.start < end]
            rec[k+"_calls"] = len(items)
            rec[k+"_errors"] = sum(not a.ok for a in items)
            rec[k+"_p95_ms"] = percentile([a.us for a in items if a.ok])
        if not extended:
            # The historical trace has no offer, negotiation or CCS clocks.
            for key in list(rec):
                if key.startswith(PHASES) or key in ("wait_ms", "negotiation_ms", "peer_and_ccs_ms", "ccs_in_ack_ms"):
                    rec[key] = None
        rows.append(rec)
    assert rows
    summary = dict(run=root.name, peer=name, passes=len(rows), acked=len(good),
                   outside=len(good)-sum(row["acked"] for row in rows),
                   ack_failures=len(ack)-len(good), matched=len(pairs),
                   ack_p95_ms=percentile([a.us for a in good]),
                   admission_p95_ms=percentile([a.us for a in pairs.values()]),
                   residual_p95_ms=percentile([a.us-pairs[a].us for a in pairs]),
                   admissions_s=round(sum(a.us for a in pairs.values())/1e6,6),
                   paired_ack_s=round(sum(a.us for a in pairs)/1e6,6),
                   first_21=sum(r["acked"] for r in rows[:21]),
                   last_ack_s=round((max(a.end for a in good)-epoch)/1e6,3))
    for k in PHASES:
        series = events[k]
        summary[k+"_calls"] = len(series) if extended else None
        summary[k+"_errors"] = sum(not s.ok for s in series) if extended else None
        summary[k+"_p95_ms"] = percentile([s.us for s in series if s.ok])
    for k in ["duration", *total]:
        key = k+"_ms"
        summary[key] = round(sum(r[key] for r in rows),3) if rows[0][key] is not None else None
    return rows, summary


def interval_summary(rows):
    """Compare equal opportunities 9–21 and account for any work outside them.

    Do not estimate time per row if a lane already drained before window 21.
    Use in-window successful starts as the denominator, including clipped
    spans. This describes window use, not individual operation latency.
    """
    summary = []
    for run in dict.fromkeys(r["run"] for r in rows):
        subset = [r for r in rows if r["run"] == run and r["peer"] == "Wallops"]
        for a, b in [(1, 8), (9, 21), (22, len(subset))]:
            part = subset[a-1:b]
            if not part:
                continue
            acked = sum(r["acked"] for r in part)
            total = sum(r["duration_ms"] for r in part)
            def amount(field):
                return round(sum(r[field] or 0 for r in part), 3)
            ack = round(sum(amount(key) for key in
                        ("peer_only_ms", "peer_and_ccs_ms", "ccs_in_ack_ms", "ack_other_ms")), 3)
            valid = len(part) == b-a+1 and acked > 0
            summary.append(dict(run=run, first=a, last=part[-1]["contact"], acked=acked,
                                duration_ms=total, ack_ms=ack, outside_ack_ms=round(total-ack, 3),
                                ack_per_start_ms=round(ack/acked, 3) if valid else None,
                                outside_per_start_ms=round((total-ack)/acked, 3) if valid else None,
                                arm_ms=amount("arm_ms") if part[0]["arm_ms"] is not None else None,
                                first_start_median_ms=prior["percentile"](
                                    [r["first_ack_start_ms"]*1000 for r in part
                                     if r["first_ack_start_ms"] is not None], .5)))
    return summary


def report(work, labels, extended=True):
    """Export comparable per-pass data and per-link aggregates without keys."""
    windows, links = [], []
    for label in labels:
        root = work/label
        sender = read_node(root/"LEO-0")
        for peer in PEERS:
            rows, summary = trace(root, peer, sender, extended)
            windows.extend(rows)
            links.append(summary)
    out = work/"audit"
    out.mkdir(exist_ok=True)
    prefix = "" if extended else "previous-"
    prior["table"](out/(prefix+"passes.csv"), windows)
    prior["table"](out/(prefix+"lanes.csv"), links)
    prior["table"](out/(prefix+"periods.csv"), interval_summary(windows))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions")
    directory = Path(sys.argv[1])
    if sys.argv[2:] == ["--historical"]:
        report(directory, LABELS[:2], False)
    elif len(sys.argv) == 2:
        common["summarize"](directory, LABELS)
        report(directory, LABELS)
    else:
        raise ValueError("Pass a private run directory and optionally --historical")
