"""Offline regression cases for directed contact attribution and replay matching."""
from pathlib import Path
import tempfile
import unittest

from analyze import Span, interval_summary, match, partition, read_node, trace


class LinkTraceTests(unittest.TestCase):
    def test_repeated_digest_requires_unique_unused_admission(self):
        """Resolve two attempts by time and reject ambiguity, failure and reuse."""
        a = Span(0, 1000, "same", True)
        b = Span(8000, 1500, "same", True)
        x = Span(50, 900, "same", True)
        y = Span(8050, 1300, "same", True)
        self.assertEqual(match([a, b], [y, x]), {a: x, b: y})
        self.assertEqual(match([a], [x, x]), {})
        self.assertEqual(match([a, Span(1, 1000, "same", True)], [x]), {a: x})
        self.assertEqual(match([a], [Span(0, 10, "same", False)]), {})
        self.assertEqual(match([a], [Span(0, 1001, "same", True)]), {})
        self.assertEqual(match([a], [Span(0, 100, "different", True)]), {})

    def test_overlap_and_contact_boundaries(self):
        """Clip both ends and count simultaneous CCS, ACK and commit once."""
        windows = dict(arm=[Span(0, 25, "", True)],
                       ack=[Span(25, 50, "", True)],
                       peer=[Span(30, 30, "", True)],
                       ccs=[Span(45, 20, "", True), Span(86, 10, "", True)],
                       egress_wait_ccs=[Span(85, 40, "", True)])
        self.assertEqual(partition(10, 100, windows),
                         dict(arm=15, peer_only=15, peer_and_ccs=15, ccs_in_ack=5,
                              ack_other=15, wait=15, negotiation=0, other=10))

    def test_empty_and_overlapping_clock_spans(self):
        """Clock placement anomalies cannot inflate utilization past 100%."""
        events = dict(ack=[Span(0, 100, "", True), Span(10, 90, "", True)],
                      arm=[Span(50, 60, "", True)])
        self.assertEqual(partition(0, 100, events)["ack_other"], 100)
        self.assertEqual(partition(100, 120, {})["other"], 20)

    def test_probe_integrity_and_interleaving(self):
        """Recover a split Rust span without treating SQL output as link delay."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root/"host.log"
            log.write_text("ACK_SPAN arm ipn:41.0 SQL_TIME commit 120 0 rust-bpnode.db-wal\n"
                           "digest 946684800000041 15 0 true\n")
            self.assertEqual(read_node(root)[41, "arm"], [Span(41, 15, "digest", True)])
            log.write_text("ACK_SPAN ack ipn:41.0 digest 946684800000041 15 0 true\n")
            with self.assertRaises(AssertionError):
                read_node(root)

    def test_measurement_cannot_omit_sender_instrumentation(self):
        """Fail the directed replay when a peer has ACKs but no local phases."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"LEO-0").mkdir()
            (root/"Wallops").mkdir()
            (root/"phase.json").write_text('{"plan_dtn_ms": 0}')
            (root/"LEO-0/routes").write_text("link 30 41 0 1 100 1\n")
            (root/"LEO-0/host.log").write_text(
                "ACK_SPAN commit ipn:20.0 b 946684800000010 50 30 true\n"
                "ACK_SPAN ack ipn:41.0 b 946684800000100 150 30 true\n")
            (root/"Wallops/host.log").write_text(
                "ACK_SPAN commit ipn:30.0 b 946684800000110 90 30 true\n")
            with self.assertRaises(AssertionError):
                trace(root, 41, read_node(root/"LEO-0"))

    def test_incomplete_period_is_not_normalized(self):
        """A lane that finishes early must not appear to fill a full period."""
        part = dict(run="test", peer="Wallops", acked=2, duration_ms=1000,
                    peer_only_ms=300, peer_and_ccs_ms=100, ccs_in_ack_ms=50,
                    ack_other_ms=50, arm_ms=200, first_ack_start_ms=40)
        rows = [dict(part, contact=i) for i in range(1, 10)]
        first, second = interval_summary(rows)
        self.assertEqual(first["ack_ms"], 4000)
        self.assertEqual(first["outside_per_start_ms"], 250)
        self.assertIsNone(second["ack_per_start_ms"])

    def test_empty_pass_and_failed_ack(self):
        """An idle opening counts, a failed ACK does not, and overlaps stay bounded."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"LEO-0").mkdir()
            (root/"Wallops").mkdir()
            (root/"phase.json").write_text('{"plan_dtn_ms": 0}')
            (root/"LEO-0/routes").write_text(
                "link 30 41 0 1 100 1\nlink 30 41 2 3 100 1\nlink 30 41 4 5 100 1\n")
            (root/"LEO-0/host.log").write_text(
                "ACK_SPAN commit ipn:20.0 b 946684800000010 50 30 true\n"
                "ACK_SPAN ack ipn:41.0 b 946684800000100 100 30 false\n"
                "ACK_SPAN ack ipn:41.0 b 946684800002000 1200 30 true\n")
            (root/"Wallops/host.log").write_text(
                "ACK_SPAN commit ipn:30.0 b 946684800002010 990 30 true\n")
            rows, link = trace(root, 41, read_node(root/"LEO-0"), extended=False)
            self.assertEqual([r["acked"] for r in rows], [0, 1])
            self.assertEqual((link["ack_failures"], link["matched"], link["outside"]), (1, 1, 0))
            self.assertEqual(rows[1]["first_ack_start_ms"], 0)
            self.assertIsNone(rows[0]["arm_ms"])


if __name__ == "__main__":
    unittest.main()
