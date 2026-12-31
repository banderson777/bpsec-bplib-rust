# SPDX-License-Identifier: Apache-2.0
"""Regression and rejection cases for the primary gap register."""
import unittest

import verify_gaps as v
import disposition as d


class GapReview(unittest.TestCase):
    """Change only in-memory copies when challenging a published result."""

    @classmethod
    def setUpClass(cls):
        """Load the measured identity, prior gaps and relevant exact runs."""
        cls.source = v.sources()
        cls.rows = v.rows('decisions')
        cls.before = v.read(v.PRIOR/'run/decisions.csv')
        cls.original = v.read(v.PRIOR/'gaps.csv')
        cls.events = [(r[0], *v.vector(cls.rows, r[1:]))
                      for r in v.events(v.RUN/'isolated.gz')
                      if r[0] in ('T465','T649','T650','T651','T652')]

    def test_package(self):
        """Recompute all results before comparing the package manifest."""
        v.verify()

    def test_dropped_gap(self):
        """Omitting a condition from the audit must fail even if the score agrees."""
        with self.assertRaisesRegex(ValueError, 'original gaps'):
            d.delta(self.before, self.rows, self.original[1:])

    def test_pooled_device_credit(self):
        """A GPU-only pair cannot be relabelled as a primary CPU witness."""
        changed = [dict(r) for r in self.rows]
        changed[316]['witnesses'] = '1:0/1'
        with self.assertRaisesRegex(ValueError, 'unexpected primary delta'):
            d.delta(self.before, changed, self.original)

    def test_changed_decision(self):
        """Site numbering is insufficient if a decision changed underneath it."""
        changed = [dict(r) for r in self.rows]
        changed[76]['expression_sha256'] = self.rows[247]['expression_sha256']
        with self.assertRaisesRegex(ValueError, 'changed site'):
            d.delta(self.before, changed, self.original)

    def test_lost_effect(self):
        """Protect the earlier same-tick regression against offsetting coverage gains."""
        changed = [dict(r) for r in self.rows]
        changed[864]['witnesses'] = ''
        with self.assertRaisesRegex(ValueError, 'lost effect'):
            d.delta(self.before, changed, self.original)

    def test_retirement_race(self):
        """The retirement case must see the negative recheck inside T649."""
        data = (e for e in self.events if e[:3] != ('T649', 76, '0'))
        with self.assertRaisesRegex(ValueError, 'retirement order'):
            d.attribution(data, self.rows, self.source)

    def test_partial_start(self):
        """A first-worker refusal cannot substitute for partial generation rollback."""
        data = (e for e in self.events if e[:3] != ('T650', 248, '1'))
        with self.assertRaisesRegex(ValueError, 'second-worker rollback'):
            d.attribution(data, self.rows, self.source)

    def test_fixed_inputs(self):
        """A hidden prior state cannot be inferred from a skipped operand."""
        src = dict(self.source)
        file = 'examples/full_endpoint.rs'
        src[file] = src[file].replace(b'(true, 1, true, true),', b'(true, 1, false, true),')
        with self.assertRaisesRegex(ValueError, 'replay input binding'):
            d.attribution(self.events, self.rows, src)

    def test_prior_guard(self):
        """Require both invalid settings to stop before the redundant check."""
        with self.assertRaisesRegex(ValueError, 'upstream rejection proof'):
            d.attribution(self.events+[('T465', 240, '001-', 1)], self.rows, self.source)

    def test_declared_test_scope(self):
        """A production edit elsewhere in the workspace cannot pass as test-only."""
        src = dict(self.source)
        src['src/ltp.rs'] += b'\n'
        with self.assertRaisesRegex(ValueError, 'prior Rust tree'):
            v.production_scope(src)

    def test_old_id(self):
        """The PAUSE refusal moved from 699 to 700 and must match its expression."""
        row, = [r for r in self.original if r['site']=='700']
        with self.assertRaisesRegex(ValueError, 'old binding'):
            d.reference(row, self.rows[699])

    def test_build_exclusions(self):
        """Keep feature-specific cases open when either stream adapter is missing."""
        def status(site, stcp, tcpcl):
            """Resolve the action given exactly these two stream capabilities."""
            return d.register.disposition(
                dict(site=str(site), operand='1', file='examples/cfs_bpnode_app.rs'),
                dict(STCP=str(stcp), TCPCL=str(tcpcl)))
        self.assertEqual(status(243,1,1), 'constant-accept')
        self.assertEqual(status(243,1,0), 'target-test')
        self.assertEqual(status(243,0,1), 'target-test')
        self.assertEqual(status(243,0,0), 'constant-refuse')
        self.assertEqual(status(247,0,0), 'stream-gated')
        self.assertEqual(status(248,1,1), 'fault-test')


if __name__ == '__main__':
    unittest.main()
