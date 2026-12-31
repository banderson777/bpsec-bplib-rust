# SPDX-License-Identifier: Apache-2.0
"""Fail-closed tests for the additional complete-input evidence."""
from pathlib import Path
import unittest
import tempfile

from verify_pairs import HERE, EVIDENCE, choose, event, inventory, main, read, supplemental


class PriorityTests(unittest.TestCase):
    """Check the accepted ledger and deliberate mutations of raw events and candidate twins."""

    @classmethod
    def setUpClass(cls):
        """Load the pinned decision map once for the single-event rejection cases."""
        cls.sites=inventory()

    def test_qualification(self):
        """Reconstruct the qualification and verify all checked-in observation artifacts."""
        main()

    def test_export_replay(self):
        """Replay the same export through the fresh-measurement entry point."""
        with tempfile.TemporaryDirectory() as tmp:
            supplemental(Path(tmp),EVIDENCE)
            for name in ('observations.csv','pairs.csv','remaining.csv'):
                self.assertEqual((Path(tmp)/name).read_bytes(),(HERE/name).read_bytes())

    def test_clock_pair(self):
        """The clock guard must be evaluated both ways with the age block absent."""
        rows=[(1,216,'01','0-','-1',0,'clock','baseline','a','same'),
              (2,216,'11','11','-1',1,'clock','baseline','a','same')]
        self.assertEqual(choose(rows,'216.1'),tuple(rows))

    def test_cross_build(self):
        """Matching binary filenames cannot bridge two different executable digests."""
        rows=[(1,216,'01','0-','-1',0,'clock','baseline','a','one'),
              (2,216,'11','11','-1',1,'clock','baseline','a','two')]
        self.assertIsNone(choose(rows,'216.1'))

    def test_missing_input(self):
        """A compatible but unseen input cannot be inferred from a short circuit."""
        rows=[(1,216,'0-','0-','--',0,'clock','baseline','a','same'),
              (2,216,'11','11','-1',1,'clock','baseline','a','same')]
        self.assertIsNone(choose(rows,'216.1'))

    def test_coupled(self):
        """Reject a simultaneous clock and age change even if the result toggles."""
        rows=[(1,216,'00','0-','-0',0,'clock','baseline','a','same'),
              (2,216,'11','11','-1',1,'clock','baseline','a','same')]
        self.assertIsNone(choose(rows,'216.1'))

    def test_wrong_path(self):
        """An AND cannot skip its second operand when its first is true."""
        with self.assertRaises(ValueError):
            event(['216','2','8','1','app','clock'],self.sites)

    def test_wrong_output(self):
        """The independent Boolean oracle rejects a flipped outcome."""
        with self.assertRaises(ValueError):
            event(['216','10','8','0','app','clock'],self.sites)

    def test_disagreeing_read(self):
        """An auxiliary age observation cannot override the production evaluation."""
        with self.assertRaises(ValueError):
            event(['216','10','4','1','app','clock'],self.sites)

    def test_skipped_transaction(self):
        """A closed contact stops staging. No auxiliary success bit is authorized."""
        raw=['881','1','0','1','app','burst']
        self.assertEqual(event(raw,self.sites)[1],'0-')
        raw[2]='8'
        with self.assertRaises(ValueError):
            event(raw,self.sites)

    def test_review_balance(self):
        """Cover every older pending identifier exactly once without changing other components."""
        ledger=read(HERE/'pairs.csv')
        remaining=read(HERE/'remaining.csv')
        self.assertEqual(len(ledger),47)
        self.assertEqual([r['condition'] for r in ledger if r['status']=='robustness'],['89.1'])
        self.assertEqual(sum(r['status']=='supplemental' for r in ledger),32)
        self.assertEqual(len(remaining),102)
        self.assertEqual({r['condition'] for r in ledger if r['status']=='open'},
                         {r['condition'] for r in remaining if r['scope']=='priority'})
