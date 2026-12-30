# SPDX-License-Identifier: Apache-2.0
"""Regression and negative controls for same-executable unique-cause evidence."""
import gzip
from pathlib import Path
import tempfile
import unittest
import verify
from prepare import HERE, read, inventory
from score import analyze, check_event, decode, find_pair


class WitnessTests(unittest.TestCase):
    """Challenge the scorer independently of the measured totals."""

    @classmethod
    def setUpClass(cls):
        """Load the pinned decision map for the raw event checks."""
        cls.sites=inventory()

    def test_archive(self):
        """Verify the complete qualification, generated trees and every witness."""
        verify.main()

    def test_trace(self):
        """The independent fixture supplies true when the wrong engine skips liveness."""
        r=['1682','1','8','0','lib','ltp::uc74_cancel_liveness']
        self.assertEqual(check_event(r,self.sites,'controls')[1:4],('01','0','0-'))
        with self.assertRaises(ValueError):
            check_event(r[:-1]+['wrong_callback'],self.sites,'controls')

    def test_unsafe_skip(self):
        """A skipped callback outside the fixture must not acquire a synthetic value."""
        with self.assertRaises(ValueError):
            check_event(['1682','1','8','0','lib','ltp::uc74_cancel_liveness'],self.sites)

    def test_snapshot(self):
        """Reject disagreement between a measured argument and the actual predicate."""
        with self.assertRaises(ValueError):
            check_event(['1635','10','4','1','lib','test'],self.sites)

    def test_outcome(self):
        """Reject a result inconsistent with the actual short-circuit evaluation."""
        with self.assertRaises(ValueError):
            check_event(['1635','1','8','1','lib','test'],self.sites)

    def test_missing(self):
        """A possible completion of a missing bit does not establish a complete vector."""
        self.assertIsNone(find_pair({'0-':('0','0-'),'11':('1','11')},0))

    def test_coupled(self):
        """Opposite outcomes alone cannot compensate for two changed conditions."""
        self.assertIsNone(find_pair({'00':('0','0-'),'11':('1','11')},0))

    def test_unchanged_result(self):
        """A change masked by another operand leaves the decision unchanged."""
        self.assertIsNone(find_pair({'00':('0','0-'),'10':('0','10')},0))

    def test_width(self):
        """Reject truncated, overflowing or reserved encodings and missing mandatory inputs."""
        for value in [-1,3,16]:
            with self.assertRaises(ValueError):
                decode(value,2)
        with self.assertRaises(ValueError):
            check_event(['1635','1','0','0','lib','test'],self.sites)

    def test_separation(self):
        """Only an observed pair from a single executable and campaign earns credit."""
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            def trial(binary,split):
                """Vary only the run or image identity of the second event."""
                first='1635,1,8,0,one,test\n'
                second=f'1635,10,8,1,{binary},test\n'
                paths=[('survey',p/'a.gz'),('focus',p/'b.gz')]
                for (_,path),payload in zip(paths,[first,second] if split else [first+second,'']):
                    path.write_bytes(gzip.compress(payload.encode()))
                rows=analyze(paths,p)
                return next(row[5] for row in rows if row[0]=='1635.1')
            self.assertEqual(trial('two',False),'different-binaries')
            self.assertEqual(trial('one',True),'open')
            self.assertEqual(trial('one',False),'unique-cause')

    def test_scope(self):
        """Check all priority conditions and retain all historical unpaired gaps separately."""
        pairs=read(HERE/'pairs.csv')
        chosen=[p for p in pairs if p['scope']=='priority']
        self.assertEqual((len(chosen),sum(p['status']=='unique-cause' for p in chosen)),(268,221))
        self.assertEqual(len(read(HERE/'review.csv')),135)
        self.assertFalse({p['condition'] for p in pairs} &
                         {p['condition'] for p in read(verify.BASE/'register.csv')})


if __name__=='__main__':
    unittest.main()
