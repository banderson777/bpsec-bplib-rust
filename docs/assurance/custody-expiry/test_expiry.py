# SPDX-License-Identifier: Apache-2.0
"""Counterexamples for the age and structural coverage claims."""
import unittest

import verify as v
from effects import crosswalk, custody, procedures


class Evidence(unittest.TestCase):
    """Use copies of the checked-in observations. Never edit the measured data."""

    @classmethod
    def setUpClass(cls):
        """Read the archived code and complete CPU event boundaries once."""
        cls.src = v.sources()
        cls.sites = v.tables('decisions')
        cls.old = v.read(v.OLD/'decisions.csv')
        cls.trials = v.tables('trials')
        cls.log = list(v.events(v.RUN/'custody.gz'))

    def test_replay(self):
        """Recompute every published table and verify the package digest list."""
        v.verify()

    def test_stale_age(self):
        """A callback on the expired, same-tick path cannot be a positive result."""
        log = [row[:] for row in self.log]
        event = next(r for r in log if r[:3] == ['1', 'same', '864'])
        event[3:] = ['1', '0']
        with self.assertRaisesRegex(ValueError, 'final expiry'):
            custody(self.sites, self.trials, log, self.src)

    def test_boundary(self):
        """Reject an implementation that expires a frame exactly at its lifetime."""
        log = [row[:] for row in self.log]
        event = next(r for r in log if r[:3] == ['2', 'limit', '864'])
        event[3:] = ['2', '1']
        with self.assertRaisesRegex(ValueError, 'final expiry'):
            custody(self.sites, self.trials, log, self.src)

    def test_clock_error(self):
        """Missing a full scenario cannot count as a valid no-send observation."""
        with self.assertRaises(ValueError):
            custody(self.sites, self.trials, (r for r in self.log if r[1] != 'no-clock'), self.src)

    def test_distinct_execs(self):
        """Require all independent custody repeats to come from one executable."""
        trials = [dict(t) for t in self.trials]
        trials[0]['binary_sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'mixed executables'):
            custody(self.sites, trials, self.log, self.src)

    def test_selector_input(self):
        """A skipped direct input is known only from the reviewed caller tuple."""
        src = dict(self.src)
        key = 'examples/support/egress.rs'
        src[key] = src[key].replace(b'(true, false, true),', b'(true, true, true),')
        with self.assertRaisesRegex(ValueError, 'selector input'):
            custody(self.sites, self.trials, self.log, src)

    def test_no_invented_evaluation(self):
        """The OR must short-circuit on true even when its second input is known."""
        log = [row[:] for row in self.log]
        event = next(r for r in log if r[:4] == ['3', 'selection', '605', '2'])
        event[3] = '6'
        with self.assertRaises(ValueError):
            custody(self.sites, self.trials, log, self.src)

    def test_bad_site_mapping(self):
        """A matching number cannot substitute for an unchanged expression."""
        rows = [dict(r) for r in self.sites]
        rows[865]['expression_sha256'] = self.old[865]['expression_sha256']
        with self.assertRaisesRegex(ValueError, 'different expression'):
            crosswalk(self.old, rows)

    def test_unchanged_effect_lost(self):
        """An unchanged size check must keep its prior independence witness."""
        rows = [dict(r) for r in self.sites]
        rows[865]['witnesses'] = ''
        with self.assertRaisesRegex(ValueError, 'lost effect'):
            crosswalk(self.old, rows)

    def test_missing_size_rejection(self):
        """The oversized offer must be observed in its dedicated negative control."""
        stream = (r for r in v.events(v.RUN/'controls.gz') if r[0] != 'T452')
        with self.assertRaisesRegex(ValueError, 'missing rejection'):
            procedures(self.sites, v.events(v.RUN/'isolated.gz'), stream)

    def test_unattributed_dispatch(self):
        """The isolated signed chain must itself reach both dispatch branches."""
        stream = (r for r in v.events(v.RUN/'isolated.gz') if r[0] != 'T467')
        with self.assertRaisesRegex(ValueError, 'missing isolated path'):
            procedures(self.sites, stream, v.events(v.RUN/'controls.gz'))


if __name__ == '__main__':
    unittest.main()
