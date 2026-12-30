# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the collection boundaries encountered on AlmaLinux."""
from pathlib import Path
import tempfile
import unittest

import check
from collect import read_tests
from measure import lcov


class SnapshotTests(unittest.TestCase):
    """Require complete test results and one physical line denominator."""

    def parse(self, line, target='tests/standalone.rs'):
        """Feed one announced success and its Cargo target to the real parser."""
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp)/'test.log'
            log.write_text(f'     Running {target} (bin/standalone-123)\n{line}\n'
                           'test result: ok. 1 passed; 0 failed; 0 ignored;\n')
            return read_tests(log)

    def test_interrupted_receive(self):
        """Keep the exact test identity when a receive diagnostic precedes it."""
        for prefix in ('receive: ', 'receive ', 'receive 7: ', 'receive 20: failed to fill '):
            with self.subTest(prefix=prefix):
                self.assertEqual(self.parse(prefix+'test m::case ... ok'),
                                 {('standalone','tests/standalone.rs','m::case','ok'):1})

    def test_unrecognized_or_incomplete(self):
        """Reject unrelated output, partial results and double-counted events."""
        for text in ('receive: unknown test m::case ... ok', 'receive: test m::case ... o',
                     'receive: test m::case ... FAILED', 'receive: test m::case ... ok extra',
                     'test m::case ... ok\ntest m::case ... ok'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.parse(text)
        with self.assertRaises(ValueError):
            self.parse('receive: test m::case ... ok', 'tests/other.rs')

    def test_aliased_paths(self):
        """Count a provider line once and credit execution via either build."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            file = root/'test.info'
            first = f'SF:{root}/lib.rs\nDA:1,1\nDA:2,0\nend_of_record\n'
            second = f'SF:{root}/crypto/../lib.rs\nDA:1,0\nDA:2,1\nend_of_record\n'
            for pair in (first+second, second+first):
                file.write_text(pair)
                self.assertEqual(lcov(file,root,{'lib.rs'}),{'lib.rs':{1:1,2:1}})
            for bad in (first+first, first.replace('DA:2,0','DA:1,0')):
                file.write_text(bad)
                with self.assertRaises(ValueError):
                    lcov(file,root,{'lib.rs'})

    def test_reject_changed_sites(self):
        """An unexpected expression replacement must force another review."""
        old = check.delta.load(check.BASE/'decisions.csv')
        new = check.rows('decisions.csv')
        new[1]['expression_sha256'] = '0'*64
        with self.assertRaises(ValueError):
            check.crosswalk(old,new)

    def test_snapshot(self):
        """Rebuild the evidence tables with no permission to rewrite them."""
        check.main()


if __name__ == '__main__':
    unittest.main()
