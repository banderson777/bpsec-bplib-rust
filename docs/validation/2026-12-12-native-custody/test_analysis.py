"""Exercise audit failures with mutated copies of the SQLite-only control tables."""
from hashlib import sha256
import io
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
import unittest

from admissions import contact, names, prior, read_costs, summarize, trial, wall
from costs import costs
from verify import ORDER, check, check_admissions, read
from writer_audit import aggregate, by_handoff, by_overlap, check_second_contact, check_source_acks, failed_starts
from writer_overlap import Timeline, Trace
from writer_study import separate_trace, stagger, trials


class AuditTests(unittest.TestCase):
    """Each test starts with independent, unmodified archived CSV evidence."""

    def setUp(self):
        """Validate the unmodified reference before testing each failure."""
        self.data = read(Path(__file__).resolve().parent / "control")
        check(self.data)

    def test_libtest_progress_uses_separate_stream(self):
        # libtest emits progress to stdout after 60 s. It must never splice
        # "test ... has been running" into a partially formatted ADMIT_COST.
        scenario = Path(__file__).resolve().parents[3]/"examples/constellation/scenario.py"
        code = separate_trace(scenario.read_text())
        compile(code, str(scenario), "exec")
        self.assertIn("stdout=None,stderr=logs[n]", code)
        with self.assertRaisesRegex(ValueError, "log wiring"):
            separate_trace(code)

    def test_large_subject_ack_identity(self):
        # A failed attempt may be re-offered. A second successful ACK for
        # the same frame must fail even if another frame is missing.
        def event(kind, n):
            return f"TCPCL_CUSTODY {kind} {n:032x} 10"
        lines = [event("offer", 1), event("offer", 1), event("acked", 1),
                 event("accepted", 1), event("accepted", 2), event("acked", 2)]
        self.assertEqual(check_source_acks(lines, 2), 2)
        with self.assertRaisesRegex(ValueError, "1 repeated"):
            check_source_acks(lines + [event("acked", 1)], 2)
        with self.assertRaisesRegex(ValueError, "1 repeated"):
            check_source_acks(lines[:-1] + [event("acked", 1)], 2)
        with self.assertRaisesRegex(ValueError, "mismatch"):
            check_source_acks(lines[:-1] + [event("acked", 3)], 2)

    def test_wrong_moc(self):
        """A correct aggregate cannot excuse two misallocated deliveries."""
        self.data["runs"][0].update(moc1="1023", moc2="1025")
        self.assertRaises(ValueError, check, self.data)

    def test_lun3_outside_contact(self):
        """Run #22 drained despite one successful start outside the LUN3 plan."""
        def lun3(row):
            return row["run"] == "after_4096_2" and row["sender"] == "LUN3"
        link, = filter(lun3, self.data["links"])
        window = next(r for r in self.data["windows"] if lun3(r) and int(r["acked"]))
        window["acked"] = str(int(window["acked"]) - 1)
        with self.assertRaisesRegex(ValueError, "Inconsistent contact counts"):
            check(self.data)
        link["outside_window"] = "1"
        with self.assertRaisesRegex(ValueError, "out-of-window.*LUN3.*Lunar-EQ-240"):
            check(self.data)

    def test_missing_link(self):
        """A missing summary cannot hide an out-of-window transfer."""
        self.data["links"].pop()
        self.assertRaises(ValueError, check, self.data)

    def test_deferred_start_is_not_an_ack_error(self):
        """Keep unstarted transfers out of ACK counts and latency samples."""
        summary = Path(__file__).resolve().parents[1] / "2026-12-12-node-load/summarize.py"
        phases = runpy.run_path(str(summary))["phases"]
        with TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "host.log").write_text(
                "TCPCL_TIME egress_ack ok 1500\n"
                "TCPCL_TIME egress_ack deferred 9000\n"
                "TCPCL_TIME egress_ack error 5000\n")
            row = phases(path)
        self.assertEqual(row["deferred_starts"], 1)
        self.assertEqual(row["acked"], 1)
        self.assertEqual(row["ack_errors"], 1)
        self.assertEqual(row["ack_p95_ms"], 1.5)

    def test_duplicate_store(self):
        """Preserve the row count while hiding one missing database."""
        self.data["custody"][0] = self.data["custody"][1]
        self.assertRaises(ValueError, check, self.data)

    def test_orphaned_offer(self):
        """Fail a nominal drain even when only a peer authorization remains."""
        self.data["custody"][-1]["offers"] = "1"
        self.assertRaises(ValueError, check, self.data)

    def test_same_build(self):
        """Detect accidental reuse of baseline artifacts in both arms."""
        for r in self.data["conditions"]:
            r["binary_sha256"] = self.data["conditions"][0]["binary_sha256"]
        self.assertRaises(ValueError, check, self.data)

    def test_missing_cost(self):
        """Reject a lost timing record even if all store checks pass."""
        self.data["costs"][0]["success"] = "0"
        self.assertRaises(ValueError, check, self.data)

    def test_archived_evidence(self):
        with self.assertRaisesRegex(ValueError, "Missing admissions"):
            check(self.data, require_admissions=True)

    def test_interrupted_trace(self):
        """An embedded atomic SQLite log line must not split the worker record."""
        stream = io.StringIO("TX_COST arm ipn:41.0 true 30 SQL_TIME commit 7 0 rust-bpnode.db-wal\n"
                             "2 4 1 7 0 0\n")
        self.assertEqual(list(costs(stream)), [("arm", "ipn:41.0", True, (30, 2, 4, 1, 7, 0, 0))])


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.commit = wall["Span"](1000, 90, "wire", True)
        self.line = ("ADMIT_COST ipn:10.0 wire 946684800001000 90 true "
                     "2 20 1 60 0 0 1 12 2 45\n")

    def test_worker_trace(self):
        line = self.line.replace("60", "6SQL_TIME writer 2 0 rust-bpnode.db\n0")
        phases = read_costs(io.StringIO(line), 10, [self.commit])[self.commit]
        self.assertEqual(phases["busy"], (1, 12))
        self.assertEqual(phases["sync"], (2, 45))
        self.assertEqual(phases["commit"], (1, 60))

    def test_bad_or_missing_trace(self):
        for text in ("", self.line*2, self.line.replace("10.0", "11.0"),
                     self.line.replace("true", "false"), self.line.replace("12", "21"),
                     self.line.replace("45", "61"), self.line.replace("45", "-1"),
                     self.line.replace(" 0 0 ", " 0 1 "), self.line.replace("60", "80")):
            with self.subTest(text=text), self.assertRaises(ValueError):
                read_costs(io.StringIO(text), 10, [self.commit])

    def test_retry_and_failed_admission(self):
        span = wall["Span"]
        failed = span(1000, 90, "wire", False)
        retry = span(6000, 50, "wire", True)
        acks = [span(s, 200, "wire", True) for s in (950, 980, 5950)]
        self.assertEqual(wall["match"](acks, [failed, retry]), {acks[2]: retry})
        self.assertEqual(wall["match"](acks, [self.commit, retry]),
                         {acks[0]: self.commit, acks[2]: retry})
        self.assertFalse(wall["match"](acks[:1], [self.commit, span(1020, 80, "wire", True)]))

    def test_half_open_contacts(self):
        slots = [(10, 20), (20, 30)]
        self.assertEqual([contact(slots, t) for t in (9, 10, 20, 30)], ["outside", 1, 2, "outside"])

    def test_tail_uses_ack_order(self):
        phases = read_costs(io.StringIO(self.line), 10, [self.commit])[self.commit]
        slow = dict(phases, sync=(1, 3))
        samples = [(100, 90, phases)]*19 + [None, (500, 85, slow)]
        all_rows, tail = summarize("run", "source", "peer", 2, samples)
        self.assertEqual((all_rows["acked"], all_rows["paired"]), (21, 20))
        self.assertEqual((tail["samples"], tail["sync_us"], tail["residual_us"]), (1, 3, 415))
        self.assertEqual(all_rows["sync_us"], 19*45+3)
        self.assertNotIn("wire", str(all_rows))

    def test_first_hop_audit(self):
        """Use the same digest on every lane to exercise the directed join."""
        data = dict(admissions=[], sources=[], windows=[], links=[])
        with TemporaryDirectory() as tmp:
            for run in ORDER:
                root = Path(tmp)/run
                routes = []
                for src in range(10, 14):
                    dst = src+10
                    sender, peer = names[src], names[dst]
                    routes.append(f"link {src} {dst} 0 1 1000 0\n")
                    for node in (sender, peer):
                        (root/node).mkdir(parents=True)
                    (root/sender/"host.log").write_text(
                        f"ACK_SPAN ack ipn:{dst}.0 wire 946684800000990 120 10 true\n")
                    (root/peer/"host.log").write_text(
                        f"ACK_SPAN commit ipn:{src}.0 wire 946684800001000 90 10 true\n"
                        + self.line.replace("ipn:10", f"ipn:{src}"))
                    data["windows"].append(dict(run=run, sender=sender, peer=peer, contact=1, acked=1))
                    data["sources"].append(dict(run=run, source=sender, acked=1, paired=1,
                                                commit_p95_ms=0.09))
                data["sources"].append(dict(run=run, source="pooled", acked=4, paired=4,
                                            commit_p95_ms=0.09))
                (root/"LUN1/routes").write_text("".join(routes))
                data["admissions"].extend(trial(root))
        check_admissions(data)
        tail = next(r for r in data["admissions"] if r["cohort"] == "slowest_5pct")
        for field, value in (("checkpoint_us", -1), ("sync_admissions", 2), ("sync_us", 46)):
            with self.subTest(field=field):
                original = tail[field]
                tail[field] = value
                self.assertRaises(ValueError, check_admissions, data)
                tail[field] = original
        pooled = next(r for r in data["admissions"] if r["source"] == "pooled"
                      and r["contact"] == 1 and r["cohort"] == "all")
        pooled["sync_us"] -= 1
        with self.assertRaisesRegex(ValueError, "Inconsistent admission totals"):
            check_admissions(data)
        pooled["sync_us"] += 1
        data["admissions"].pop()
        self.assertRaises(ValueError, check_admissions, data)


class WriterTests(unittest.TestCase):
    def setUp(self):
        self.rx = wall["Span"](1, 100, "private", True)
        self.phases = dict(writer=(1, 35), busy=(1, 25), commit=(1, 40),
                           sync=(1, 30), checkpoint=(1, 5))
        self.log = """hold 2 0 80 114 24
miss 1 946684800000001 105 105 0
busy 1 946684800000001 108 133 0
hold 3 0 116 120 0
miss 1 946684800000001 120 120 0
sync 1 946684800000001 145 175 0
hold 1 946684800000001 135 181 8240
checkpoint 1 946684800000001 182 187 0
admit 1 946684800000001 100 200 0
"""

    def test_lock_and_callback_intersections(self):
        trace = Trace(io.StringIO(self.log))
        trace.validate({self.rx: self.phases})
        # Simultaneous peer syncs must count only once.
        peers = Trace(io.StringIO("sync 1 1 140 160 0\nsync 1 2 150 170 0\n"))
        holds = Trace(io.StringIO("hold 2 0 140 176 0\n"))
        data = trace.measure(self.rx, Timeline(peers.syncs, union=True), holds.writers)
        self.assertEqual(data["peer_sync_us"], 25)
        self.assertEqual(data["peer_hold_us"], 36)
        self.assertEqual(data["handoff_prelock_us"], 14)
        self.assertEqual(data["handoff_busy_us"], 6)
        self.assertEqual(data["cleanup_busy_us"], 4)
        self.assertEqual(data["busy_uncovered_us"], 15)
        self.assertEqual(data["handoff_misses"], 1)
        self.assertEqual(data["unresolved_misses"], 1)
        self.assertEqual(data["hold_us"], 46)
        self.assertEqual(data["frame_bytes"], 8240)
        rows = list(aggregate("run", ("LUN1", "peer", 2),
                              [(105, 100, self.phases, data), None]))
        self.assertEqual(rows[0]["ack_us"], 105)
        self.assertEqual(rows[1]["handoff_miss_admissions"], 1)
        self.assertNotIn("946684800000001", str(rows))

    def test_handoff_groups_count_each_matched_ack_once(self):
        trace = Trace(io.StringIO(self.log))
        data = trace.measure(self.rx, Timeline([]), Timeline([]))
        samples = [(105, 100, self.phases, data),
                   (110, 100, self.phases, dict(data, handoff_misses=3)),
                   (101, 100, self.phases, dict(data, handoff_misses=0)), None]
        rows = list(by_handoff("run", samples))
        self.assertEqual([(r["handoff_miss"], r["samples"], r["ack_us"]) for r in rows],
                         [(0, 1, 101), (1, 2, 215)])
        self.assertEqual(list(by_handoff("run", samples[:2])), rows[1:])

    def test_bad_trace(self):
        for bad in ("", self.log*2, self.log.replace("116 120", "110 120"),
                    self.log.replace("135 181", "149 181"), self.log.replace("145 175", "145 155"),
                    self.log.replace("80 114", "114 80"), self.log.replace("hold 3", "hold 4"),
                    self.log.replace("182 187", "198 203"), self.log.replace("busy 1", "busy 0")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                Trace(io.StringIO(bad)).validate({self.rx: self.phases})

    def test_handoff_and_peer_sync_are_independent_groups(self):
        trace = Trace(io.StringIO(self.log))
        data = trace.measure(self.rx, Timeline([]), Timeline([]))
        samples = [(110, 100, self.phases, dict(data, handoff_misses=m,
                                                peer_sync_us=s, peer_hold_us=s))
                   for m in (0, 2) for s in (0, 7)]
        rows = list(by_overlap("run", samples + [samples[0], None]))
        self.assertEqual([(r["handoff_miss"], r["peer_sync_overlap"], r["samples"]) for r in rows],
                         [(0, 0, 2), (0, 1, 1), (1, 0, 1), (1, 1, 1)])
        self.assertEqual(sum(r["ack_us"] for r in rows), 550)

    def test_payload_sizes_have_disjoint_artifacts_and_exact_contents(self):
        labels = {label for size in (8192, 16384) for label, _, _ in trials(4096, 800, size)}
        self.assertEqual(len(labels), 16)
        self.assertIn("after_4096_800_2", labels)
        self.assertIn("after_4096_800_16384_2", labels)
        check = prior["prior"]["check_payloads"]
        with TemporaryDirectory() as path:
            root = Path(path)
            for size in (8192, 16384):
                manifest = []
                for src in range(10, 14):
                    folder = root/f"MOC{src-9}"/"received"
                    folder.mkdir(parents=True, exist_ok=True)
                    payload = src.to_bytes(8, "big") + bytes(8)
                    payload += bytes((src+i) % 256 for i in range(16, size))
                    target = folder/f"{src}-0.bin"
                    target.write_bytes(payload)
                    manifest.append(dict(source=src, seq=0, dest=src+40,
                                         sha256=sha256(payload).hexdigest()))
                result = dict(deliveries=manifest)
                check(root, result, 1, size)
                # A matching manifest alone cannot excuse truncated application data.
                target.write_bytes(payload[:-1])
                manifest[-1]["sha256"] = sha256(payload[:-1]).hexdigest()
                self.assertRaises(AssertionError, check, root, result, 1, size)

    def test_inbox_commits_require_matching_owners(self):
        trace = Trace(io.StringIO(self.log))
        records = {r["owner"]: r for r in trace.inventory("run", "node", 2)}
        self.assertEqual(records["handoff"]["writing_locks"], 1)
        self.assertEqual(records["cleanup"]["writing_locks"], 0)
        self.assertRaises(ValueError, list, trace.inventory("run", "node", 3))

    def test_failed_starts_use_actual_half_open_windows(self):
        spans = [wall["Span"](t, 10, "private", False) for t in (99, 100, 199, 200)]
        spans.append(wall["Span"](201, 10, "private", True))
        self.assertEqual(failed_starts(spans, [(100, 200)]), (4, 2))

    def test_second_contact_needs_complete_matches_on_each_lane(self):
        lanes = {(names[n], names[n+10], 2): [(105, 100, self.phases, {})]
                 for n in range(10, 14)}
        check_second_contact("run", lanes)
        lane = lanes[names[12], names[22], 2]
        lane.append(None)
        with self.assertRaisesRegex(ValueError, "unmatched.*LUN3"):
            check_second_contact("run", lanes)
        lane.clear()
        with self.assertRaisesRegex(ValueError, "missing.*LUN3"):
            check_second_contact("run", lanes)

    def test_balanced_second_windows(self):
        original = [(0, 1200, 1), (12575, 14950, 2), (26325, 28700, 1)]
        order = list(trials(512, 800))
        self.assertEqual(len({name for name, _, _ in order}), 8)
        self.assertEqual([s for _, s, _ in order], [0, 0, 800, 800, 800, 800, 0, 0])
        for reverse in (False, True):
            edges = {(n, n+10): original.copy() for n in range(10, 14)}
            edges[20, 30] = original.copy()
            stagger(edges, 800, reverse)
            self.assertEqual(edges[20, 30], original)
            for n in range(10, 14):
                first, second, third = edges[n, n+10]
                offset = (13-n if reverse else n-10) * 800
                self.assertEqual((first, third), (original[0], original[2]))
                self.assertEqual(second, (12575+offset, 14950+offset, 2))
        with self.assertRaises(ValueError):
            stagger({(n, n+10): original.copy() for n in range(10, 14)}, 4000, False)


if __name__ == "__main__":
    unittest.main()
