# SPDX-License-Identifier: Apache-2.0
"""Negative and positive checks for the paired cFE campaign."""
import hashlib
from pathlib import Path
import tempfile
import unittest

import assess_starts as a
import verify_concurrent as v


def replace_log(row, log):
    """Update the exported hash too, so a test challenges the semantic checks."""
    return dict(row,log=log,published_sha256=hashlib.sha256(log.encode('latin1')).hexdigest())


class StartupEvidence(unittest.TestCase):
    """Challenge the public evidence without changing the measured records."""

    @classmethod
    def setUpClass(cls):
        """Select real positive and negative cases for controlled substitutions."""
        cls.rows=v.unpack(v.HERE/'journals.json.gz')
        cls.target=v.unpack(v.HERE/'reproductions.json.gz')
        cls.pairs=v.unpack(v.HERE/'pairs.json.gz')
        cls.images=v.unpack(v.HERE/'images.json.gz')
        cls.before=v.unpack(v.PRIOR/'images.json.gz')
        cls.ready=next(r for r in cls.rows if r['outcome']=='ready')

    def test_reference(self):
        """Recompute the matrix and the full regression and coverage ledgers."""
        v.verify()

    def test_core_alone(self):
        """A healthy core with no application outcome must not pass."""
        r=self.ready
        with self.assertRaisesRegex(ValueError,'application decision'):
            a.observation(replace_log(r,r['log'].replace(a.READY,'')),'ready')

    def test_conflict(self):
        """Reject contradictory app evidence even with a valid new digest."""
        r=self.ready
        with self.assertRaisesRegex(ValueError,'application decision'):
            a.observation(replace_log(r,r['log']+a.EXIT),'ready')

    def test_budget(self):
        """Reject a late decision even if the host delivers an eventual readiness message."""
        r=self.ready
        with self.assertRaisesRegex(ValueError,'application deadline'):
            a.observation(dict(r,decision_us=12000001,end_ns=r['start_ns']+13_000_000_000),'ready')

    def test_early_cutoff(self):
        """A short capture is insufficient evidence for a timeout."""
        r=self.pairs[-4]
        with self.assertRaisesRegex(ValueError,'timeout control'):
            a.observation(dict(r,end_ns=r['start_ns']+11_999_999_999),'inconclusive')

    def test_duplicate(self):
        """A second accepted case cannot substitute for a different startup."""
        with tempfile.TemporaryDirectory() as tmp,self.assertRaisesRegex(ValueError,'startup join'):
            a.matrix([self.rows[0],*self.rows[:-1]],self.images,Path(tmp))

    def test_load_error(self):
        """Never accept a loader failure followed by a readiness string."""
        r=self.ready
        with self.assertRaisesRegex(ValueError,'core state'):
            a.observation(replace_log(r,r['log']+'undefined symbol:'),'ready')

    def test_missing_pair(self):
        """Removing an adverse control must fail inventory verification."""
        with tempfile.TemporaryDirectory() as tmp,self.assertRaisesRegex(ValueError,'paired inventory'):
            a.pairs(self.pairs[:-2],self.images,self.before,Path(tmp))

    def test_no_overlap(self):
        """Serial execution is insufficient for the synchronized challenge."""
        rows=list(self.pairs)
        rows[0]=dict(rows[0],end_ns=rows[1]['start_ns'])
        with tempfile.TemporaryDirectory() as tmp,self.assertRaisesRegex(ValueError,'pair overlap'):
            a.pairs(rows,self.images,self.before,Path(tmp))

    def test_delay_substitution(self):
        """The control must actually delay sync calls."""
        r=self.pairs[-1]
        with self.assertRaisesRegex(ValueError,'sync outcomes'):
            a.syncs(dict(r,syscalls=r['syscalls'].replace('(DELAYED)','')))

    def test_sync_failure(self):
        """A failed sync must not count toward completed durable work."""
        r=self.pairs[0]
        with self.assertRaises(ValueError):
            a.syncs(dict(r,syscalls=r['syscalls'].replace(' = 0 ',' = -1 ',1)))

    def test_binary_swap(self):
        """Do not substitute a delivery wrapper for the measured default image."""
        rows=list(self.pairs)
        rows[0]=dict(rows[0],module=self.before[rows[0]['configuration']]['delivery']['sha256'])
        with tempfile.TemporaryDirectory() as tmp,self.assertRaisesRegex(ValueError,'module identity'):
            a.pairs(rows,self.images,self.before,Path(tmp))

    def test_targeted_missing(self):
        """Require every wrapper and each repetition for the two affected builds."""
        with tempfile.TemporaryDirectory() as tmp,self.assertRaisesRegex(ValueError,'paired inventory'):
            a.targeted(self.target[1:],self.images,Path(tmp))

    def test_targeted_warning(self):
        """A startup-sync warning cannot be hidden by eventual readiness."""
        r=self.target[0]
        rows=[replace_log(r,r['log']+'Startup Sync failed'),*self.target[1:]]
        with tempfile.TemporaryDirectory() as tmp,self.assertRaisesRegex(ValueError,'paired startup'):
            a.targeted(rows,self.images,Path(tmp))


if __name__=='__main__':
    unittest.main()
