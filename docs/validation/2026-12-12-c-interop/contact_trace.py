"""Join native custody events without exporting raw traces, keys or wire data.

Use only with the single clock, single source, data-plus-EOF experiment in
contact.md. Run audit_drain.py separately to verify delivery and persistence.
"""
import argparse
import json
from pathlib import Path
import re

from audit_timeout import require


def events(path, types):
    """Return the first monotonic time and sequence per kind and C bundle ID."""
    result = {name: {} for name in types}
    for line in path.read_text(errors="replace").splitlines():
        match = re.search(r"BPTRACE (\d+) (\w+) id=(\d+) .*?\bseq=(\d+)", line)
        if match and match[2] in result:
            result[match[2]].setdefault(int(match[3]), (int(match[1]), int(match[4])))
    return result


def analyze(pair):
    """Correlate upstream retention, sink signal order and Rust retry counts."""
    rows = json.loads((pair / "results.json").read_text())
    require(sorted(row["relay"] for row in rows) == ["c", "rust"], "incomplete pair")
    arm = next(row for row in rows if row["relay"] == "rust")
    n = arm["segments"]
    work = pair / "rust"
    c3 = events(work / "node3.log", ("accept", "signal_received", "release_committed"))
    sink = events(work / "node5.log", ("signal_queue",))["signal_queue"]
    start = c3["accept"]
    require(sorted(seq for _, seq in start.values()) == list(range(n + 1)), "missing source sequence")
    for table in (*c3.values(), sink):
        require(table.keys() == start.keys(), "incomplete or ambiguous trace")
    eof = next(key for key, (_, seq) in start.items() if seq == n)
    waits = {}
    for key, (timestamp, seq) in start.items():
        received = c3["signal_received"][key][0]
        require(timestamp <= received <= c3["release_committed"][key][0], "invalid event order")
        waits[seq] = (received - timestamp) / 1e9
    log = (work / "rust/core.log").read_text(errors="replace")
    contacts = [{"reason": reason, "accepted": int(count), "elapsed_us": int(duration)}
                for reason, count, duration in re.findall(r"TCPCL_INGRESS (\w+) (\d+) (\d+)", log)
                if int(count)]
    trace = arm["rust_tcpcl_trace"]
    require(trace["distinct_offered"] == n + 1, "missing Rust subjects")
    wait = trace["phases"].get("egress_wait_ccs", {})
    return dict(case=pair.name, files=n, upstream_encoding=arm["ccs_format"],
                ingress_target=arm.get("ingress_bundles", arm["rust_session_bundles"]),
                ingress_limit_ms=arm.get("ingress_timeout_ms", 5000),
                active_ingress_contacts=contacts,
                c3_max_accept_to_signal_s=round(max(waits.values()), 4),
                c3_waits_over_25s={k: round(v, 4) for k, v in sorted(waits.items()) if v > 25},
                c3_data_replies_after_eof=sum(t > c3["signal_received"][eof][0]
                                              for t, _ in c3["signal_received"].values()),
                c5_eof_transfer_sequence=sink[eof][1],
                c5_data_signals_queued_after_eof=sum(t > sink[eof][0] for t, _ in sink.values()),
                failed_ccs_waits=wait.get("error", {}).get("count", 0),
                repeat_offer_gaps_us=trace["repeat_offer_gaps_us"],
                dropped_signals=arm["dropped_sink_signals"])


def main():
    """Optionally fail a repeat run on unnecessary retries or a missing loss response."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="enforce combined-profile acceptance criteria")
    parser.add_argument("pairs", nargs="+", type=Path)
    args = parser.parse_args()
    results = [analyze(pair) for pair in args.pairs]
    if args.check:
        for row in results:
            if row["dropped_signals"]:
                require(any(gap >= 29_000_000 for gap in row["repeat_offer_gaps_us"]),
                        "dropped signal did not cause retry")
            else:
                require(not row["repeat_offer_gaps_us"] and not row["failed_ccs_waits"]
                        and not row["c3_waits_over_25s"], "unexpected custody stall")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
