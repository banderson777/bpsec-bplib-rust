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
        for site in (604, 815, 816, 1170, 1480, 1686, 1773, 1774):
            with self.subTest(site=site):
                old = check.delta.load(check.BASE/'decisions.csv')
                new = check.rows('decisions.csv')
                new[site]['expression_sha256'] = '0'*64
                with self.assertRaisesRegex(ValueError, 'review'):
                    check.check_sites(old,new)

    def test_partial_replay(self):
        """An absent path cannot support a new pair, even if the opposite path ran."""
        row = 'site,operand,pair,primary\n1170,1,0/-,gained\n'
        with self.assertRaisesRegex(ValueError,'unattributed'):
            check.attribution(row, check.rows('decisions.csv'))

    def test_moved_predicates(self):
        """Reject swapped site identities even within the same source file."""
        old = check.delta.load(check.BASE/'decisions.csv')
        new = check.rows('decisions.csv')
        new[815], new[816] = new[816], new[815]
        with self.assertRaisesRegex(ValueError, 'changed site'):
            check.check_sites(old,new)

    def test_platform_evidence(self):
        """Account for every remaining gap without borrowing a result from another binary."""
        rows = check.rows('review.csv')
        self.assertEqual({r['site'] for r in rows if r['other_builds']=='windows'
                          and not r['pair']}, {'1068','1069','1871','1872'})
        self.assertTrue(all(r['pair'] or r['other_builds'] for r in rows))
        self.assertEqual({(r['site'],r['operand']) for r in rows if not r['pair']},
                         {(r['site'],r['operand']) for r in check.rows('supplemental.csv')})

    def test_split_decisions(self):
        """Retain the full order of role, report, cancellation and extent operands."""
        rows = check.rows('delta.csv')
        for old,first,n,m in [(815,815,5,3),(1772,1773,3,4)]:
            matched = [r for r in rows if int(r['previous_site'])==old]
            self.assertEqual([int(r['previous_operand']) for r in matched],list(range(1,n+m+1)))
            self.assertEqual([int(r['site']) for r in matched],[first]*n+[first+1]*m)
            self.assertTrue(all(r['pair'] for r in matched))

    def test_prior_unpaired_conditions(self):
        """Every earlier gap lacking supplemental evidence now has a policy or runtime pair."""
        old = check.delta.load(check.BASE/'delta.csv')
        unpaired = {(r['site'],r['operand']) for r in old
                    if r['primary']=='open' and not r['other_builds']}
        self.assertEqual(len(unpaired),19)
        gains = {(r['previous_site'],r['previous_operand']) for r in check.rows('review.csv')
                 if r['primary']=='gained'}
        self.assertTrue(unpaired <= gains)
        primary = {r['site']:r for r in check.rows('review.csv') if r['component']=='outside'
                   and r['primary']=='gained'}
        for site,case in [('604','T638'),('1170','T640'),('1480','T639')]:
            self.assertIn(case,primary[site]['isolated_pairs'].split())
            self.assertEqual(primary[site]['other_builds'],'')

    def test_configuration_isolation(self):
        """Keep both reduced application configurations outside primary results."""
        review = check.rows('review.csv')
        for site, mode in [('273','mode-stcp'), ('699','mode-tcpcl')]:
            item, = (r for r in review if r['site']==site)
            self.assertEqual((item['pair'], item['other_builds']),('',mode))
            supplemental, = (r for r in check.rows(mode+'.csv') if r['id']==site)
            self.assertEqual(supplemental['witnesses'],'1:0/1')

    def test_isolated_gain_ownership(self):
        """Require each new effect in its named procedure without pooling procedures."""
        expected = {
            'T638':'604.1', 'T639':'1480.1', 'T640':'1170.1',
            'T641':'1639.1 1683.1 1684.1', 'T642':'1774.3', 'T439':'1686.1',
            'T643':'181.1 182.1 186.1 188.2 192.1 192.2', 'T382':'816.2',
            'T644':'838.1 842.2', 'T645':'306.2 306.3 306.4 409.1 409.2',
            'T646':'404.1 405.1 406.1',
        }
        table = {r['site']+'.'+r['operand']:r['isolated_pairs'].split()
                 for r in check.rows('review.csv') if r['primary']=='gained'}
        self.assertEqual(set(table),set(' '.join(expected.values()).split()))
        for procedure,keys in expected.items():
            for key in keys.split():
                self.assertIn(procedure,table[key],key)


if __name__ == '__main__':
    unittest.main()
