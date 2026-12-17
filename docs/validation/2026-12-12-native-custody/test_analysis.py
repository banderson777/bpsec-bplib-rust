"""Exercise audit failures with mutated copies of the SQLite-only control tables."""
import io
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
import unittest

from costs import costs
from verify import check, read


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

    def test_interrupted_trace(self):
        """An embedded atomic SQLite log line must not split the worker record."""
        stream = io.StringIO("TX_COST arm ipn:41.0 true 30 SQL_TIME commit 7 0 rust-bpnode.db-wal\n"
                             "2 4 1 7 0 0\n")
        self.assertEqual(list(costs(stream)), [("arm", "ipn:41.0", True, (30, 2, 4, 1, 7, 0, 0))])


if __name__ == "__main__":
    unittest.main()
