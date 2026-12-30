# SPDX-License-Identifier: Apache-2.0
"""Negative controls and independent acceptance tests for the review package."""
import unittest
import tempfile
from pathlib import Path
import review
import assess
import register
from oracle import audit, observed_pairs, read, truth, unique_cause


class AssessmentTests(unittest.TestCase):
    """Check the evidence as supplied and challenge the checker with invalid records."""

    @classmethod
    def setUpClass(cls):
        """Load the pinned sources and candidate coordinates for mutation tests."""
        _,cls.sources=assess.inputs()
        cls.sites=read(assess.RUN/'sites.csv')
        cls.report=read(assess.RUN/'decisions.csv')

    def test_package(self):
        """Rebuild all classifications, verify alternate evidence and replay both assessors."""
        assess.main()

    def test_oracle(self):
        """Compare against a hand-enumerated negated short-circuit truth table."""
        self.assertEqual(truth('&x!x'),{0:('0-',0),1:('0-',0),2:('10',1),3:('11',0)})
        pairs,direct=observed_pairs('&x!x',{('0-',0),('10',1),('11',0)})
        self.assertEqual(set(pairs),{1,2})
        self.assertEqual(direct,{2})

    def test_invalid_path(self):
        """Reject fabricated values on skipped leaves and an inverted result."""
        for rows in [{('01',0)},{('0-',1)},{('1-',0)}]:
            with self.subTest(rows=rows),self.assertRaises(ValueError):
                observed_pairs('&xx',rows)

    def test_malformed_events(self):
        """Reject unknown coordinates, overflow, missing values and invalid outcome fields."""
        for record in [(-1,1,0),(len(self.sites),1,0),(0,-1,0),(0,3,0),(0,5,0),
                       (0,1,2),(0,0,0),(0,1,0,0)]:
            with self.subTest(record=record),self.assertRaises(ValueError):
                audit(self.sites,[record],[],self.sources,'negative')

    def test_false_claim(self):
        """Do not accept a lost observation, an invented pair or an altered expression."""
        events=[(0,1,1),(0,2,0)]
        first=self.report[0]
        audit(self.sites,events,[first],self.sources,'positive')
        with self.assertRaises(ValueError):
            audit(self.sites,events[:1],[first],self.sources,'negative')
        for field,value in [('expression_sha256','0'*64),('witnesses','1:0/0'),
                            ('witnesses',''),('demonstrated','2'),('paths','0=0 1=1')]:
            with self.subTest(field=field),self.assertRaises(ValueError):
                audit(self.sites,events,[dict(first,**{field:value})],self.sources,'negative')

    def test_scope(self):
        """A candidate cannot disappear by being reclassified as a lab executable."""
        with self.assertRaisesRegex(ValueError,'changed measurement boundary'):
            audit(self.sites,[(0,1,1),(0,2,0)],[dict(self.report[0],scope='lab')],
                  self.sources,'negative')

    def test_ragged_table(self):
        """Cardinality alone cannot prove that a complete truth table was measured."""
        rows=[dict(decision='d',inputs=v,result='0') for v in ('00','01','10','111')]
        with self.assertRaisesRegex(ValueError,'incomplete truth table'):
            unique_cause(rows,[])

    def test_multiple_inputs(self):
        """Changing two inputs at once cannot prove a unique-cause effect."""
        vectors=[dict(decision='d',inputs=v,result=str(int(v=='11'))) for v in ('00','01','10','11')]
        claim=dict(decision='d',inputs_a='00',inputs_b='11',outcome_a='0',outcome_b='1')
        with self.assertRaises(ValueError):
            unique_cause(vectors,[claim])

    def test_feature_boundaries(self):
        """Require a distinct disposition for dual, single and absent streams."""
        key=dict(file='examples/cfs_bpnode_app.rs',site='243',operand='1')
        for a,b,code in [('1','1','constant-accept'),('0','0','constant-refuse'),
                         ('0','1','target-test'),('1','0','target-test')]:
            self.assertEqual(register.disposition(key,dict(STCP=a,TCPCL=b)),code)
        with self.assertRaises(ValueError):
            register.disposition(dict(key,site='9999'),dict(STCP='1',TCPCL='1'))

    def test_review_sheet(self):
        """Each class has a distinct template. Existing review work cannot be overwritten."""
        with tempfile.TemporaryDirectory() as tmp:
            for level in ('A','B'):
                path=Path(tmp)/(level+'.csv')
                review.issue('compact-010000',level,path)
                records=read(path)
                self.assertEqual(len(records),66)
                self.assertTrue(all(r['requested_class']==level and r['status']=='pending'
                                    and not r['approval_reference'] for r in records))
                with self.assertRaises(FileExistsError):
                    review.issue('compact-010000',level,path)

    def test_no_implicit_approval(self):
        """All proposed assignments need the designated project's review."""
        rows=read(assess.HERE/'dispositions.csv')
        self.assertEqual(len({(r['selection'],r['condition']) for r in rows}),12276)
        self.assertEqual({r['review'] for r in rows},{'pending'})


if __name__=='__main__':
    unittest.main()
