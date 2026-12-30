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
        for site in (285, 801, 802, 1331, 1294):
            with self.subTest(site=site):
                old = check.delta.load(check.BASE/'decisions.csv')
                new = check.rows('decisions.csv')
                new[site]['expression_sha256'] = '0'*64
                with self.assertRaisesRegex(ValueError, 'review'):
                    check.compare(old, new, {})

    def test_partial_replay(self):
        """An absent path cannot support a new pair, even if the opposite path ran."""
        row = 'site,operand,pair,primary\n1294,1,0/-,gained\n'
        with self.assertRaisesRegex(ValueError,'unattributed'):
            check.attribution(row, check.rows('decisions.csv'))

    def test_moved_predicates(self):
        """Reject swapped site identities even within the same source file."""
        old = check.delta.load(check.BASE/'decisions.csv')
        new = check.rows('decisions.csv')
        new[801], new[802] = new[802], new[801]
        with self.assertRaisesRegex(ValueError, 'changed site'):
            check.check_sites(old,new)

    def test_platform_evidence(self):
        """Windows pairs and fixed Cargo flags cannot close a primary gap."""
        rows = check.rows('review.csv')
        self.assertEqual({r['site'] for r in rows if r['other_builds']=='windows'
                          and not r['pair']}, {'1067','1068','1869','1870'})
        self.assertEqual({r['site'] for r in rows if not r['pair'] and not r['other_builds']},
                         {'604','1169','1479'})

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
            ('285','1','1---','T636'), ('584','1','0','T504'), ('758','1','1-','T563'),
            ('801','1','1','T559'), ('802','2','01','T560'), ('1122','1','1-','T468'),
            ('1237','2','11','T634'), ('1243','2','01','T588'), ('1249','2','11','T634'),
            ('1294','1','1','T635'), ('1331','2','10','T637'), ('1409','1','1','T589'),
        ]:
            row = table[site, operand]
            sides = {row['vector_'+i]: row['runs_'+i].split() for i in 'ab'}
            self.assertIn(case, sides[vector])


if __name__ == '__main__':
    unittest.main()
