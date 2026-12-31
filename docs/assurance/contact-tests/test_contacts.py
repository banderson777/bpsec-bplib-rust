# SPDX-License-Identifier: Apache-2.0
"""Positive and negative controls for the serial and contact qualification."""
from copy import deepcopy
import unittest

from serial_results import read_serial
import verify_contacts as v


class SerialOutput(unittest.TestCase):
    """Challenge the collector with split lines, child summaries and incomplete runs."""

    LOG = """     Running unittests examples/peer.rs (target/debug/peer-a5a5)

running 3 tests
test accept ... ready
ok
test child ...\x20
running 1 test
test child ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.01s

ok
test external ... ignored, requires driver

test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.05s
"""

    def test_diagnostics_and_nested_outcomes(self):
        """Count the child's explicit result as well as the parent, and preserve ignores."""
        rows = read_serial(self.LOG)
        self.assertEqual({key[2:]: count for key, count in rows.items()},
                         {('accept', 'ok'): 1, ('child', 'ok'): 2, ('external', 'ignored'): 1})

    def test_reject_incomplete_or_failed_logs(self):
        """A well-formed final line cannot repair a failure or a missing child status."""
        for log in [self.LOG.replace('ready\nok', 'ready'), self.LOG.replace('ready', 'FAILED'),
                    self.LOG.replace('2 filtered', '1 filtered'), self.LOG.replace('2 passed', '3 passed'),
                    self.LOG.replace('test child ... ok', 'test other ... ok'),
                    self.LOG.replace('1 ignored', '0 ignored'), self.LOG.split('test result:')[0]]:
            with self.subTest(log=log), self.assertRaises(ValueError):
                read_serial(log)


class ContactEvidence(unittest.TestCase):
    """Reject changes to individual tests and conditions even when totals are preserved."""

    def test_package(self):
        """Replay all published evidence and check the manifest."""
        v.verify()

    def test_serial_drift(self):
        """Refuse a missing execution, a renamed test and a changed disposition."""
        for field, value in [('executions', '0'), ('result', 'failed'), ('name', 'other')]:
            serial = v.rows('serial')
            serial[0][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'serial parity'):
                v.parity(v.rows('tests'), serial, v.rows('challenge'))

    def test_deadlines_and_repetitions(self):
        """Reject early timeout, duplicate attempt and missing output-mode evidence."""
        checks = v.rows('challenge')
        short = deepcopy(checks)
        next(r for r in short if r['id'] == 'T604')['elapsed_ms'] = '11999'
        for changed in (short, checks[:-1], checks + [checks[0]]):
            with self.assertRaisesRegex(ValueError, 'challenge'):
                v.parity(v.rows('tests'), v.rows('serial'), changed)

    def test_decision_regression(self):
        """A lost listener effect must fail even if the aggregate total is unchanged."""
        before = v.rows('decisions')
        after = deepcopy(before)
        after[792]['witnesses'] = ''
        with self.assertRaisesRegex(ValueError, 'effect'):
            v.preserved(before, after)

    def test_listener_evidence_is_local(self):
        """The other copy of a shared fixture cannot supply the missing timeout."""
        raw = (row for row in v.events(v.RUN/'isolated.gz') if row[0] != 'T604')
        with self.assertRaisesRegex(ValueError, 'T604'):
            v.listener_paths(v.rows('sites'), raw, None)


if __name__ == '__main__':
    unittest.main()
