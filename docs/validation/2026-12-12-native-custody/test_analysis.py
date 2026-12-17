"""Exercise audit failures with mutated copies of the SQLite-only control tables."""
import io
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
import unittest

from admissions import contact, names, read_costs, summarize, trial, wall
from costs import costs
from verify import ORDER, check, check_admissions, read


class AuditTests(unittest.TestCase):
    """Each test starts with independent, unmodified archived CSV evidence."""

    def setUp(self):
        """Validate the unmodified reference before testing each failure."""
        self.data = read(Path(__file__).resolve().parent / "control")
        check(self.data)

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


if __name__ == "__main__":
    unittest.main()
