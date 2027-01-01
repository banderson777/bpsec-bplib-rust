# SPDX-License-Identifier: Apache-2.0
"""Negative controls for marker membership, evaluation order and pair credit."""
from collections import defaultdict
import unittest
from score_native import paths,pairs


class NativeScoring(unittest.TestCase):
    """Exercise the same path parser used by the native module ledger."""

    def challenge(self,events,enabled):
        """Pass a two-term AND through the native record interface."""
        seen=defaultdict(set)
        sites=[dict(shape='&xx')]
        paths(dict(events=events,count=len(events),raw='a'*64),sites,enabled,seen)
        return pairs(sites,seen)

    def test_independent_pairs(self):
        """All three reachable vectors are required. Omitting any one loses at least one pair."""
        vectors=['0,1,0','0,10,1','0,6,0']
        self.assertEqual(set(self.challenge(vectors,{0})),{(0,0),(0,1)})
        for remove in vectors:
            self.assertLess(len(self.challenge([v for v in vectors if v!=remove],{0})),2)

    def test_invalid_path(self):
        """Reject a skipped live term, evaluated dead term, spare bit and wrong result."""
        for vector in ('0,2,0','0,5,0','0,16,0','0,10,0','0,3,0'):
            with self.assertRaises((AssertionError,ValueError,RuntimeError)):
                self.challenge([vector],{0})

    def test_different_images(self):
        """Do not complete one image from another image's operands."""
        with self.assertRaises(ValueError):
            self.challenge(['0,1,0'],set())
        self.assertFalse(self.challenge(['0,1,0','0,6,0'],{0}))
        self.assertFalse(self.challenge(['0,10,1'],{0}))

    def test_duplicate_input(self):
        """Reject duplicate records in a stream declared to be a unique path set."""
        with self.assertRaises(ValueError):
            self.challenge(['0,1,0','0,1,0'],{0})


if __name__=='__main__':
    unittest.main()
