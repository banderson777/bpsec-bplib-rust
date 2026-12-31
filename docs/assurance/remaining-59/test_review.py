# SPDX-License-Identifier: Apache-2.0
"""Challenge the new evidence checks with missing or conflicting observations."""
from collections import Counter
import json
from pathlib import Path
import tempfile
import unittest

import verify_review as v
from verify_review import review


class Review(unittest.TestCase):
    """Keep coverage, applicability and target acceptance separate."""

    def setUp(self):
        """Use private copies so a challenge never changes the recorded evidence."""
        self.src = v.sources()
        self.before = v.read(v.PRIOR/'run/decisions.csv')
        self.after = v.rows('decisions')
        self.markers = v.rows('exclusions')
        self.features = json.loads((v.RUN/'features.json').read_bytes())

    def test_package(self):
        """Rebuild every table from raw observations and check published digests."""
        v.verify()

    def test_lost_pair(self):
        """Do not balance a lost condition against a newly exercised one."""
        self.after[240]['witnesses'] = '1:0000/1--- 3:0000/001- 4:0000/0001'
        with self.assertRaisesRegex(ValueError, 'lost effect'):
            review.check_delta(self.before, self.after, self.src)

    def test_changed_preflight(self):
        """Reject a changed passive expression even with identical shape and outcomes."""
        self.src[review.APP] = self.src[review.APP].replace(b'DEFAULT_SESSION_BUNDLES', b'default_session_bundles')
        with self.assertRaisesRegex(ValueError, 'passive decision'):
            review.check_delta(self.before, self.after, self.src)

    def test_missing_marker(self):
        """A duplicated marker cannot substitute for a different omitted site."""
        self.markers[0] = self.markers[1]
        with self.assertRaisesRegex(ValueError, 'marker inventory'):
            review.check_gates(self.after, self.src, self.markers, self.features)

    def test_positive_control(self):
        """Never credit a compiler check that missed an active decision."""
        self.markers[-1]['diagnosed'] = '0'
        with self.assertRaisesRegex(ValueError, 'diagnostic'):
            review.check_gates(self.after, self.src, self.markers, self.features)

    def test_feature_change(self):
        """The PAUSE exclusion requires PAUSE in this workspace build."""
        self.features['bpsec-bplib-rust'].remove('pause')
        with self.assertRaisesRegex(ValueError, 'primary features'):
            review.check_gates(self.after, self.src, self.markers, self.features)

    def test_stream_selector(self):
        """Reopen the constant disposition if either stream mapping changes."""
        self.src[review.APP] = self.src[review.APP].replace(b'usize::from(tcpcl)', b'usize::from(false)')
        with self.assertRaisesRegex(ValueError, 'transport selector'):
            review.check_gates(self.after, self.src, self.markers, self.features)

    def test_isolated_public_case(self):
        """Other tests hitting the same branches do not prove T655 ran all five cases."""
        raw = (e for e in v.events(v.RUN/'isolated.gz') if e[0] != 'T655' or e[1] != '240')
        with tempfile.TemporaryDirectory() as tmp, self.assertRaisesRegex(ValueError, 'independent shared'):
            review.check_cases(v.rows('sites'), raw, Path(tmp))

    def test_missing_alternate(self):
        """A primary exclusion requires a fresh pair in its specified separate build."""
        prior = [r for r in v.read(v.contacts.PRIOR/'dispositions.csv') if r['primary']=='open']
        with tempfile.TemporaryDirectory() as tmp, self.assertRaisesRegex(ValueError, 'alternate evidence'):
            review.disposition(self.before, self.after, prior, {}, {}, Path(tmp))

    def test_flight_review(self):
        """Retire earlier-rejection rulings in every selection without granting approval."""
        rows = v.read(v.HERE/'flight.csv')
        self.assertEqual(len(rows), 59 * 186)
        self.assertTrue(all(r['approval']=='pending' and r['action']!='prior-guard' for r in rows))
        counts = Counter((r['condition'], r['action']) for r in rows if r['condition'].startswith('240.'))
        self.assertEqual(counts, {('240.1', 'target-test'):186, ('240.3', 'target-test'):186})
