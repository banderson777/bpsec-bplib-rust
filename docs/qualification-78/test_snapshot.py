# SPDX-License-Identifier: Apache-2.0
"""Regression tests for cross-revision and per-configuration evidence checks."""
import unittest

import check


class SnapshotTests(unittest.TestCase):
    """Require pinned expressions, replay attribution and build separation."""

    def test_snapshot(self):
        """Regenerate the evidence from source and raw events without changing it."""
        check.main()

    def test_changed_expression(self):
        """Reject a new expression even at a previously reviewed location."""
        for site in (6, 41, 1384, 1201):
            with self.subTest(site=site):
                old = check.delta.load(check.BASE/'decisions.csv')
                new = check.rows('decisions.csv')
                new[site]['expression_sha256'] = '0'*64
                with self.assertRaisesRegex(ValueError, 'review'):
                    check.check_sites(old, new)

    def test_partial_replay(self):
        """An absent path cannot support a new pair, even if the opposite path ran."""
        row = 'site,operand,pair,primary\n6,1,0/-,gained\n'
        with self.assertRaisesRegex(ValueError,'unattributed'):
            check.attribution(row, check.rows('decisions.csv'))

    def test_configuration_isolation(self):
        """Keep both reduced application configurations outside primary results."""
        review = check.rows('review.csv')
        for site, mode in [('273','mode-stcp'), ('699','mode-tcpcl')]:
            item, = (r for r in review if r['site']==site)
            self.assertEqual((item['pair'], item['other_builds']),('',mode))
            supplemental, = (r for r in check.rows(mode+'.csv') if r['id']==site)
            self.assertEqual(supplemental['witnesses'],'1:0/1')

    def test_ownership_and_identity(self):
        """Confirm the specific procedure on the refusal side of critical guards."""
        table = {(r['site'],r['operand']):r for r in check.rows('gains.csv')}
        for site, operand, vector, case in [
            ('6','1','1','T631'), ('41','1','1','T632'), ('662','1','1','T529'),
            ('1201','1','1--','T628'), ('1201','2','01-','T628'),
            ('1288','1','1','T627'), ('1384','3','001','T390'), ('1612','1','0','T630'),
        ]:
            row = table[site, operand]
            sides = {row['vector_'+i]: row['runs_'+i].split() for i in 'ab'}
            self.assertIn(case, sides[vector])


if __name__ == '__main__':
    unittest.main()
