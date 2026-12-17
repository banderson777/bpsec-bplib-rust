"""Join private receiver counters to individual first-hop ACKs before aggregation."""
from collections import defaultdict
from pathlib import Path
import sys

from costs import pct, wall

prior = wall["prior"]
names = prior["names"]
PHASES = ("writer", "commit", "checkpoint", "busy", "sync")


def read_costs(stream, source, commits):
    """Require exactly one worker snapshot for every admission, including failures."""
    records = {}
    for line in wall["sql"]["rust_lines"](stream):
        if not line.startswith("ADMIT_COST "):
            continue
        _, peer, digest, start, duration, ok, *fields = line.split()
        if peer != f"ipn:{source}.0":
            raise ValueError("Unexpected admission peer")
        span = wall["Span"](int(start) - prior["EPOCH_US"], int(duration), digest, ok == "true")
        if span in records or ok not in ("true", "false") or len(fields) != 10:
            raise ValueError("Duplicate or malformed admission")
        values = list(map(int, fields))
        phases = dict(zip(PHASES, zip(values[::2], values[1::2])))
        for calls, us in phases.values():
            if calls < 0 or us < 0 or (not calls and us):
                raise ValueError("Invalid admission counters")
        for inner, outer in (("busy", "writer"), ("sync", "commit")):
            if phases[inner][1] > phases[outer][1] or (phases[inner][0] and not phases[outer][0]):
                raise ValueError(f"Invalid nested {inner} time")
        if sum(phases[k][1] for k in ("writer", "commit", "checkpoint")) > span.us + 1:
            raise ValueError("SQLite time exceeds admission")
        records[span] = phases
    if len(records) != len(commits) or records.keys() != set(commits):
        raise ValueError("Admission coverage mismatch")
    return records


def contact(slots, start):
    """Use ACK start and half-open DTN windows, retaining baseline misses."""
    return next((i for i, (a, b) in enumerate(slots, 1) if a <= start < b), "outside")


def summarize(run, source, peer, window, samples):
    """Rank matched observations by ACK duration once, then slice all counters together."""
    paired = sorted((s for s in samples if s is not None), key=lambda s: -s[0])
    for cohort, group in (("all", paired), ("slowest_5pct", paired[:(len(paired)+19)//20])):
        row = dict(run=run, source=source, peer=peer, contact=window, cohort=cohort,
                   acked=len(samples), paired=len(paired), samples=len(group))
        durations = defaultdict(list)
        for ack, admission, phases in group:
            durations["ack"].append(ack)
            durations["admission"].append(admission)
            durations["residual"].append(ack-admission)
            for phase, (_, us) in phases.items():
                durations[phase].append(us)
        for phase in PHASES:
            counts = [p[phase][0] for _, _, p in group]
            row[phase+"_calls"] = sum(counts)
            row[phase+"_admissions"] = sum(n > 0 for n in counts)
        for phase in ("ack", "admission", "residual", *PHASES):
            row[phase+"_us"] = sum(durations[phase])
            row[phase+"_p95_ms"] = pct(durations[phase])
        yield row


def first_hops(root):
    """Share the directed join and exact admission identity with the writer study."""
    slots = defaultdict(list)
    for line in (root / "LUN1/routes").read_text().splitlines():
        if line.startswith("link "):
            _, a, b, start, end, _, _ = line.split()
            slots[int(a), int(b)].append((int(start)*1000, int(end)*1000))
    for src in range(10, 14):
        dst, = [b for a, b in slots if a == src]
        sender, peer = names[src], names[dst]
        windows = sorted(slots[src, dst])
        acks = wall["read_node"](root/sender)[dst, "ack"]
        commits = wall["read_node"](root/peer)[src, "commit"]
        with (root/peer/"host.log").open() as stream:
            costs = read_costs(stream, src, commits)
        matches = wall["match"](acks, commits)
        if len(set(acks)) != len(acks):
            raise ValueError("Duplicate ACK span")
        yield sender, peer, windows, acks, costs, matches


def trial(root):
    groups = defaultdict(list)
    for sender, peer, windows, acks, costs, matches in first_hops(root):
        for ack in acks:
            if not ack.ok:
                continue
            rx = matches.get(ack)
            sample = (ack.us, rx.us, costs[rx]) if rx else None
            number = contact(windows, ack.start)
            groups[sender, peer, number].append(sample)
            groups[sender, peer, "all"].append(sample)
            groups["pooled", "all", number].append(sample)
            groups["pooled", "all", "all"].append(sample)
    for key, samples in groups.items():
        yield from summarize(root.name, *key, samples)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    work = Path(sys.argv[1])
    rows = [row for label in wall["LABELS"] for row in trial(work/label)]
    prior["table"](work/"audit/admissions.csv", rows)
