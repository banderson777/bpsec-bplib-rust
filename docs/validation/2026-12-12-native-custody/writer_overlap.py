"""Match private, monotonic SQLite events on one host. Times are microseconds."""
from bisect import bisect_right
from collections import defaultdict
from typing import NamedTuple

from admissions import prior

ROLES = ("other", "admit", "handoff", "cleanup")
PHASES = ("busy", "sync", "checkpoint")


class Interval(NamedTuple):
    start: int
    end: int
    role: str
    ticket: int
    size: int

    @property
    def us(self):
        return self.end - self.start


class Timeline:
    """Non-overlapping, half-open intervals. Use union for concurrent peer syncs."""

    def __init__(self, events, union=False):
        self.items = []
        for e in sorted(events):
            if not e.us:
                continue
            if self.items and e.start < self.items[-1].end:
                if not union:
                    raise ValueError("Overlapping exclusive writers")
                last = self.items[-1]
                self.items[-1] = last._replace(end=max(last.end, e.end))
            else:
                self.items.append(e)
        self.ends = [e.end for e in self.items]

    def overlaps(self, start, end):
        i = bisect_right(self.ends, start)
        while i < len(self.items) and self.items[i].start < end:
            e = self.items[i]
            yield e, min(end, e.end)-max(start, e.start)
            i += 1


class Trace:
    def __init__(self, stream):
        holds = []
        self.events = defaultdict(lambda: defaultdict(list))
        for line in stream:
            kind, role, ticket, start, end, size = line.split()
            if kind not in (*PHASES, "miss", "hold", "admit") or int(role) not in range(len(ROLES)):
                raise ValueError("Unexpected writer event")
            e = Interval(int(start), int(end), ROLES[int(role)], int(ticket), int(size))
            if (e.start < 0 or e.us < 0 or e.size < 0 or (kind != "hold" and e.size)
                    or (kind == "miss" and e.us) or (e.role == "admit") != (e.ticket > 0)):
                raise ValueError("Invalid writer event")
            if kind == "hold":
                holds.append(e)
            if e.role == "admit":
                self.events[e.ticket][kind].append(e)
            elif kind != "hold" or e.ticket:
                raise ValueError("Unexpected non-admission ticket")
        self.holds = holds
        self.writers = Timeline(holds)
        self.syncs = [s for event in self.events.values() for s in event["sync"]]

    def inventory(self, run, node, commits):
        """In this workload each WAL commit emits frames under one inbox lock."""
        if sum(h.size > 0 for h in self.holds) != commits:
            raise ValueError(f"Inbox commit / writer trace mismatch at {node}")
        for role in ROLES:
            events = [h for h in self.holds if h.role == role]
            if not events and role != "other":
                raise ValueError(f"Missing {role} writer at {node}")
            yield dict(run=run, node=node, owner=role, locks=len(events),
                       writing_locks=sum(h.size > 0 for h in events),
                       frame_bytes=sum(h.size for h in events),
                       hold_us=sum(h.us for h in events),
                       max_hold_us=max((h.us for h in events), default=0))

    def validate(self, costs):
        """Join by receiver and exact ACK_SPAN start. Reject missing or reused tickets."""
        tickets = {rx.start + prior["EPOCH_US"] for rx in costs}
        if len(tickets) != len(costs) or tickets != self.events.keys():
            raise ValueError("Missing or duplicate writer trace")
        for rx, phases in costs.items():
            events = self.events[rx.start + prior["EPOCH_US"]]
            outer, = events["admit"]
            if outer.us > rx.us + 1 or any(e.start < outer.start or e.end > outer.end
                                          for group in events.values() for e in group):
                raise ValueError("Writer event outside admission")
            for kind in PHASES:
                if (len(events[kind]), sum(e.us for e in events[kind])) != phases[kind]:
                    raise ValueError(f"Missing or inconsistent {kind} records")
            if phases["commit"][0] and not events["hold"]:
                raise ValueError("Committing admission without inbox lock")
            for sync in events["sync"]:
                if not any(h.start <= sync.start and sync.end <= h.end for h in events["hold"]):
                    raise ValueError("WAL sync outside writer interval")

    def measure(self, rx, peer_syncs, peer_writers):
        events = self.events[rx.start + prior["EPOCH_US"]]
        outer, = events["admit"]
        acquired = min((h.start for h in events["hold"]), default=outer.end)
        result = dict(locks=len(events["hold"]), hold_us=sum(e.us for e in events["hold"]),
                      frame_bytes=sum(e.size for e in events["hold"]),
                      misses=len(events["miss"]), prelock_us=acquired-outer.start)
        for role in ("handoff", "cleanup", "other", "admit"):
            result[role+"_prelock_us"] = 0
            result[role+"_busy_us"] = 0
            result[role+"_misses"] = 0
        for owner, us in self.writers.overlaps(outer.start, acquired):
            result[owner.role+"_prelock_us"] += us
        covered = 0
        for wait in events["busy"]:
            for owner, us in self.writers.overlaps(wait.start, wait.end):
                if owner.ticket != outer.ticket:
                    result[owner.role+"_busy_us"] += us
                    covered += us
        result["busy_uncovered_us"] = sum(e.us for e in events["busy"]) - covered
        result["unresolved_misses"] = 0
        for miss in events["miss"]:
            found = next(self.writers.overlaps(miss.start, miss.start+1), None)
            if found and found[0].ticket != outer.ticket:
                result[found[0].role+"_misses"] += 1
            else:
                result["unresolved_misses"] += 1
        result["peer_sync_us"] = sum(us for s in events["sync"]
                                     for _, us in peer_syncs.overlaps(s.start, s.end))
        result["peer_hold_us"] = sum(us for h in events["hold"]
                                     for _, us in peer_writers.overlaps(h.start, h.end))
        return result
