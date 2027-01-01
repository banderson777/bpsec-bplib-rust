# SPDX-License-Identifier: Apache-2.0
"""Negative tests for the supplemental native Rust evidence."""
from collections import defaultdict
import unittest
from gains import pairs, paths
from interfaces import require


class Controls(unittest.TestCase):
    """Exercise the same event validator and witness finder as the published replay."""

    @staticmethod
    def event(line):
        """Build a single synthetic event for a one-input decision."""
        return dict(raw='1'*64,count=1,events=[line])

    def test_path_provenance(self):
        """Stop when the candidate image lacks a marker, or its decision value is wrong."""
        for line in ['1,1,0','0,1,1','0,4,1']:
            with self.subTest(line=line), self.assertRaises(ValueError):
                paths(self.event(line),[dict(shape='x')],{0},defaultdict(set))

    def test_no_cross_image_pair(self):
        """Two distinct modules with one outcome each remain uncovered."""
        sites = [dict(shape='x')]
        for line in ('0,1,0','0,2,1'):
            seen = defaultdict(set)
            paths(self.event(line),sites,{0},seen)
            self.assertFalse(pairs(sites,seen))
        paths(self.event('0,1,0'),sites,{0},seen)
        self.assertIn((0,0),pairs(sites,seen))

    def test_optimized_python_oracle(self):
        """Production interface checks must still run with python -O."""
        with self.assertRaises(ValueError):
            require(False,'control')


if __name__=='__main__':
    unittest.main()
