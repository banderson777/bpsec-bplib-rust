"""Audit private writer trials and export aggregate timings only."""
from collections import Counter, defaultdict
from contextlib import closing
import json
import sqlite3

from admissions import contact, first_hops, names, prior, summarize, wall
from writer_overlap import Timeline, Trace
from writer_study import trials, EXTREMES


def verify_plan(root, epoch, gap, reverse):
    """Normalize the known offsets and check all twenty copies of the plan."""
    reference = None
    slots = defaultdict(list)
    for node in names.values():
        normalized = []
        seen = defaultdict(int)
        for line in (root/node/"routes").read_text().splitlines():
            if not line.startswith("link "):
                continue
            _, a, b, begin, end, rate, delay = line.split()
            a, b = int(a), int(b)
            if reference is None:
                slots[names[a], b].append((int(begin)*1000, int(end)*1000))
            seen[a, b] += 1
            offset = 0
            if a in range(10, 14) and seen[a, b] == 2:
                offset = gap * (13-a if reverse else a-10)
                if (int(begin)-epoch-offset, int(end)-epoch-offset) != (12575, 14950):
                    raise ValueError("Wrong second contact")
            normalized.append((a, b, int(begin)-epoch-offset, int(end)-epoch-offset, rate, delay))
        if not all(seen[a, a+10] >= 2 for a in range(10, 14)):
            raise ValueError("Missing source contact")
        if reference is not None and normalized != reference:
            raise ValueError("Inconsistent route plans")
        reference = normalized
    return reference, slots


def failed_starts(spans, slots):
    """Count failed attempts separately from the successful starts in profile()."""
    failed = [s for s in spans if not s.ok]
    return len(failed), sum(contact(slots, s.start) == "outside" for s in failed)


def check_source_acks(lines, expected):
    """Join protected source ACKs to durable dispositions by local subject ID."""
    events = {"acked": Counter(), "accepted": Counter()}
    for line in lines:
        if not line.startswith("TCPCL_CUSTODY "):
            continue
        _, event, subject, _ = line.split()
        if event in events:
            events[event][subject] += 1
    acks, accepted = events["acked"], events["accepted"]
    repeated = sum(acks.values()) - len(acks)
    if repeated or len(acks) != expected or acks != accepted:
        raise ValueError(f"Source custody mismatch: {len(acks)} unique ACKs, "
                         f"{repeated} repeated, {len(accepted)} accepted, {expected} expected")
    return len(acks)


def verify_trial(root, count, slots, payload_bytes):
    data = json.loads((root/"result.json").read_text())
    assert data["bundles"] == count and data["outstanding"] == 0
    assert data["scale"] == 600 and data["horizon_hours"] == 72
    assert data["payload_bytes"] == payload_bytes and data["session_bundles"] == 32
    assert data["db_max_pages"] == (262144 if payload_bytes in EXTREMES else 32768) and data["replay_seconds"] == 604800
    prior["prior"]["check_payloads"](root, data, count//4, payload_bytes)
    assert len(data["nodes"]) == 20 and {n["node"] for n in data["nodes"]} == set(names.values())
    failures = []
    failed_outside = 0
    for n in data["nodes"]:
        assert not n["rejected"] and not n["memory_current_bytes"]
        assert 0 < n["memory_peak_bytes"] <= data["memory_bytes"] == (8388608 if payload_bytes in EXTREMES else 131072 if count == 128 else 393216)
        # A send can hit a deadline and later drain. Keep failed attempts
        # visible, including downstream failures absent from the LUN join.
        folder = root/n["node"]
        errors = wall["common"]["phases"](folder)["ack_errors"]
        if errors:
            node_errors = 0
            for (peer, phase), spans in wall["read_node"](folder).items():
                if phase == "ack":
                    failed, outside = failed_starts(spans, slots[n["node"], peer])
                    failed_outside += outside
                    if failed:
                        failures.append(dict(run=root.name, sender=n["node"], peer=names[peer],
                                             failed_acks=failed))
                        node_errors += failed
            assert node_errors == errors, (folder, node_errors, errors)
        for db in ("rust-bpnode-in.db", "rust-bpnode.db"):
            path = root/n["node"]/db
            with closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True)) as conn:
                assert conn.execute("PRAGMA quick_check").fetchall() == [("ok",)], path
                counts = conn.execute("""SELECT count(frame), (SELECT count(*) FROM custody_retry),
                    (SELECT count(*) FROM report_handoff), (SELECT count(*) FROM custody_offer_peers),
                    (SELECT count(*) FROM custody_protected_wire) FROM records""").fetchone()
                assert counts == (0, 0, 0, 0, 0), (path, counts)
    sources, windows, links = [], [], []
    prior["profile"](root, sources, windows, links, lines=wall["sql"]["rust_lines"])
    outside = failed_outside + sum(r["outside_window"] for r in links)
    if root.name.startswith("after") and outside:
        raise ValueError("Candidate transfer outside contact")
    pooled, = [r for r in sources if r["source"] == "pooled"]
    if payload_bytes in EXTREMES:
        distinct = 0
        for node in range(10, 14):
            with (root/names[node]/"host.log").open() as log:
                distinct += check_source_acks(wall["sql"]["rust_lines"](log), count//4)
        if distinct != pooled["acked"] or distinct != pooled["paired"]:
            raise ValueError("ACK spans and distinct custody subjects disagree")
    assert pooled["failed_ack"] == sum(f["failed_acks"] for f in failures if f["sender"].startswith("LUN"))
    return dict(run=root.name, delivered=count, stores=40, elapsed_s=data["elapsed_s"],
                **({"unique_source_acks": distinct} if payload_bytes in EXTREMES else {}),
                outside=outside, acked=pooled["acked"], paired=pooled["paired"],
                source_errors=pooled["failed_ack"], ack_errors=sum(f["failed_acks"] for f in failures),
                arm_errors=pooled["arm_errors"]), failures


def groups(root, inventory):
    """Attribute lock occupancy locally and concurrent admission syncs across orbiters."""
    traces = {}
    for dst in range(20, 24):
        node = names[dst]
        with (root/node/"writers.log").open() as stream:
            traces[node] = Trace(stream)
        with (root/node/"host.log").open() as stream:
            records = (wall["sql"]["SQL"].search(line) for line in stream)
            commits = sum(1 for m in records if m and m[1] == "commit" and m[3] == "0"
                          and m[4] == "rust-bpnode-in.db-wal")
        inventory.extend(traces[node].inventory(root.name, node, commits))
    output = defaultdict(list)
    second_errors = 0
    for sender, peer, slots, acks, costs, matches in first_hops(root):
        trace = traces[peer]
        trace.validate(costs)
        others = [t for name, t in traces.items() if name != peer]
        syncs = Timeline((s for t in others for s in t.syncs), union=True)
        writers = Timeline((h for t in others for h in t.holds), union=True)
        for ack in acks:
            slot = contact(slots, ack.start)
            if not ack.ok:
                second_errors += slot == 2
                continue
            rx = matches.get(ack)
            sample = None
            if rx:
                sample = (ack.us, rx.us, costs[rx], trace.measure(rx, syncs, writers))
            for scope in (slot, "all"):
                output[sender, peer, scope].append(sample)
                output["pooled", "all", scope].append(sample)
    return output, second_errors


def aggregate(run, key, samples):
    """Use the same ACK-ranked cohort for all timing and overlap counters."""
    paired = sorted((s for s in samples if s), key=lambda s: -s[0])
    costs = [s[:3] if s else None for s in samples]
    for row in summarize(run, *key, costs):
        group = paired[:row["samples"]]
        if group:
            for field in group[0][3]:
                row[field] = sum(s[3][field] for s in group)
            row["handoff_miss_admissions"] = sum(s[3]["handoff_misses"] > 0 for s in group)
            row["peer_sync_admissions"] = sum(s[3]["peer_sync_us"] > 0 for s in group)
            assert row["peer_sync_us"] <= row["sync_us"]
            assert row["peer_sync_us"] <= row["peer_hold_us"] <= row["hold_us"]
            assert row["hold_us"] <= row["admission_us"] + len(group)
        yield row


def by_handoff(run, samples):
    """Compare matched second-contact ACKs within a trial, counting each once."""
    for conflict in (False, True):
        group = [s for s in samples if s and bool(s[3]["handoff_misses"]) == conflict]
        if group:
            row = next(aggregate(run, ("pooled", "all", 2), group))
            yield dict(**row, handoff_miss=int(conflict))


def by_overlap(run, samples):
    """Separate peer sync overlap from handoff misses on the same second-contact ACKs."""
    groups = defaultdict(list)
    for sample in samples:
        if sample:
            measures = sample[3]
            key = (int(measures["handoff_misses"] > 0), int(measures["peer_sync_us"] > 0))
            groups[key].append(sample)
    for (miss, sync), group in sorted(groups.items()):
        row = next(aggregate(run, ("pooled", "all", 2), group))
        yield dict(**row, handoff_miss=miss, peer_sync_overlap=sync)


def check_second_contact(label, grouped):
    """A trial-wide match rate can conceal missing admissions in a short window."""
    for n in range(10, 14):
        lane = grouped[names[n], names[n+10], 2]
        if not lane:
            raise ValueError(f"{label}: missing second-contact ACKs for {names[n]}. Increase --count.")
        if any(sample is None for sample in lane):
            raise ValueError(f"{label}: unmatched second-contact ACK for {names[n]}")


def audit(work, count, gap, payload_bytes=8192):
    totals, timing, failures, inventory = [], [], [], []
    handoff, intersections = [], []
    combined = defaultdict(list)
    plan = None
    for label, step, reverse in trials(count, gap, payload_bytes):
        root = work/label
        phase = json.loads((root/"phase.json").read_text())
        assert abs(phase["phase_error_ms"]) <= 10
        actual, slots = verify_plan(root, phase["plan_dtn_ms"], step, reverse)
        if plan is not None and actual != plan:
            raise ValueError("Trials differ beyond the requested stagger")
        plan = actual
        trial, errors = verify_trial(root, count, slots, payload_bytes)
        failures.extend(errors)
        grouped, second_errors = groups(root, inventory)
        for key, samples in grouped.items():
            timing.extend(aggregate(label, key, samples))
        all_acks = grouped["pooled", "all", "all"]
        assert (len(all_acks), sum(bool(s) for s in all_acks)) == (trial["acked"], trial["paired"])
        second = grouped["pooled", "all", 2]
        check_second_contact(label, grouped)
        combined[label.split("_")[0], step].extend(second)
        handoff.extend(by_handoff(label, second))
        intersections.extend(by_overlap(label, second))
        assert second_errors <= trial["source_errors"]
        totals.append(dict(**trial, payload_bytes=payload_bytes,
                           gap_ms=step, reversed_sources=reverse and bool(step),
                           contact2_acked=len(second), contact2_paired=sum(bool(s) for s in second),
                           contact2_failed=second_errors))
        print(totals[-1])
        for error in errors:
            print("Warning: failed transfer attempts", error)
    dest = work/("writer-audit" if payload_bytes == 8192 else f"writer-audit-{payload_bytes}")
    dest.mkdir(exist_ok=True)
    prior["table"](dest/"trials.csv", totals)
    prior["table"](dest/"writers.csv", inventory)
    prior["table"](dest/"overlap.csv", timing)
    prior["table"](dest/"handoff.csv", handoff)
    prior["table"](dest/"intersections.csv", intersections)
    prior["table"](dest/"contact2.csv", [
        dict(**row, gap_ms=step) for (arm, step), samples in combined.items()
        for row in aggregate(arm, ("pooled", "all", 2), samples)])
    if failures:
        prior["table"](dest/"failed-acks.csv", failures)
