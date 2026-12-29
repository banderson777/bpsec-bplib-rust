# SPDX-License-Identifier: Apache-2.0
"""Check that an internally inconsistent ledger cannot be packaged."""
from contextlib import redirect_stdout
from io import StringIO
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import verify
from measure import ranges


class EvidenceTests(unittest.TestCase):
    def validate(self):
        with redirect_stdout(StringIO()):
            verify.verify(SimpleNamespace(appendix_c=None, software_class='A', output=None))

    def test_review_snapshot(self):
        self.validate()

    def test_ranges_include_ends(self):
        self.assertEqual(ranges({9,3,5,1,2,6}), '1-3 5-6 9')
        self.assertEqual(ranges(set()), '')

    def test_reject_bad_ledger(self):
        original = verify.rows
        for file, field, value in [
            ('traces','parent_requirement','unallocated'),
            ('traces','hazard_links','unreviewed'),
            ('traces','SWE_links','SWE-999'),
            ('traces','name','no_such_test'),
            ('traces','test_source','src/lib.rs:1'),
            ('traces','behavior',''),
            ('tests','result','ignored'),
            ('complexity','disposition','screened'),
            ('coverage','covered','999999'),
            ('matrix','approval_reference','self-certified'),
        ]:
            def change(name):
                rows = original(name)
                if name == file+'.csv':
                    rows[0][field] = value
                return rows
            with self.subTest(file=file, field=field), patch.object(verify,'rows',change):
                with self.assertRaises(ValueError):
                    self.validate()


if __name__ == '__main__':
    unittest.main()
