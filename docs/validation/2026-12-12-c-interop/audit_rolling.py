"""Audit a normal, continuously available single-peer TCPCL comparison.

Use audit_drain.py for independent stopped-store and payload verification.
Fault injection permits repeat offers and is handled by contact_trace.py.
"""
import argparse
import json
from pathlib import Path
import re

from audit_timeout import require


def check_flight(lines, limit, expected):
    """Reconstruct outstanding custody from unique offers and matched acceptances."""
    active = set()
    seen = set()
    peak = 0
    for line in lines:
        event = re.fullmatch(r"TCPCL_CUSTODY (offer|accepted|refused) ([a-f0-9]{32}) [0-9]+", line.strip())
        if not event:
            continue
        kind, subject = event.groups()
        if kind == "offer":
            require(subject not in seen, "repeated subject")
            seen.add(subject)
            active.add(subject)
            peak = max(peak, len(active))
            require(peak <= limit, "rolling window exceeded")
        else:
            require(kind == "accepted" and subject in active, "unexpected custody disposition")
            active.remove(subject)
    require(len(seen) == expected and not active, "incomplete custody trace")
    return peak


def analyze(pair):
    """Require one negotiation and a transfer ACK and acceptance per subject."""
    rows = json.loads((pair / "results.json").read_text())
    require(sorted(r["relay"] for r in rows) == ["c", "rust"], "missing comparison arm")
    arm = next(r for r in rows if r["relay"] == "rust")
    n = arm["segments"] + 1
    limit = arm["rolling_window"]
    require(limit and n > limit and not arm["dropped_sink_signals"], "expected sustained normal traffic")
    phases = arm["rust_tcpcl_trace"]["phases"]
    for op, count in (("dial", 1), ("egress_negotiate", 1), ("egress_ack", n)):
        require(phases[op]["ok"]["count"] == count, f"unexpected {op} count")
    for op in ("dial", "egress_negotiate", "egress_ack", "egress_wait_ccs"):
        require("error" not in phases.get(op, {}), f"failed {op}")
    with (pair / "rust/rust/core.log").open(errors="replace") as log:
        peak = check_flight(log, limit, n)
    return dict(case=pair.name, offers=n, peak=peak, window=limit, sessions=1,
                accepted=n, transfer_acks=n, window_full_s=round(
                    phases.get("egress_window_full", {}).get("ok", {}).get("total_us", 0) / 1e6, 4))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pairs", nargs="+", type=Path)
    args = parser.parse_args()
    print(json.dumps([analyze(pair) for pair in args.pairs], indent=2))
