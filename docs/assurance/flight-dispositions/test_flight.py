# SPDX-License-Identifier: Apache-2.0
"""Check the complete disposition package and attempt false witness promotion."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from bounds import HERE,inventory,read,residual
from ruling import admitted,obligations,RULES,UNPAIRED
from verify_flight import EVIDENCE,LABELS,choose,event,main,supplemental


class DispositionTests(unittest.TestCase):
    """Apply independent controls to enumeration, trace binding and reporting."""

    @classmethod
    def setUpClass(cls):
        """Load source decision shapes once for the negative controls."""
        cls.sites=inventory()

    def test_primary(self):
        """Replay the new AlmaLinux qualification and require exact artifact identities."""
        main()

    def test_private_replay(self):
        """A clean export must reproduce every scoped row and no waiver."""
        with TemporaryDirectory() as work:
            root=Path(work)
            supplemental(root,EVIDENCE)
            for name in ('domain','build-scope','observations','witnesses','dispositions','remaining'):
                path=root/(name+'.csv')
                self.assertEqual(path.read_bytes(),(HERE/path.name).read_bytes())
            rows=read(root/'dispositions.csv')
            self.assertEqual({r['condition'] for r in rows},set(RULES))
            self.assertTrue(all(r['waiver']=='none' for r in rows))

    def test_required_vectors(self):
        """Check the unique Boolean solution for each changed operand separately."""
        expected={'54.1':'01/11','304.1':'00/10','373.1':'000/100','373.2':'000/010',
                  '390.1':'01/11','392.1':'00/10','408.1':'00/10','838.2':'1000/1100',
                  '846.1':'011/111','849.1':'01/11','865.1':'01/11','881.1':'01/11',
                  '1743.1':'01/11','1826.1':'01/11'}
        for r in residual():
            key=r['condition']
            k=int(key.split('.')[0])
            pair,allowed=obligations(key,self.sites[k])
            self.assertEqual('/'.join(pair),expected[key])
            self.assertEqual(allowed,key in {'304.1','865.1','881.1'})

    def test_domain_enumeration(self):
        """Independently cross out masked vectors and count surviving candidate pairs."""
        rows=read(HERE/'domain.csv')
        for key in RULES:
            site,operand=key.split('.')
            vectors={r['vector']:r for r in rows if r['site']==site}
            n=int(self.sites[int(site)]['conditions'])
            self.assertEqual(len(vectors),2**n)
            surviving=0
            for bits,r in vectors.items():
                i=int(operand)-1
                if bits[i]=='0' and r['survives_filter']=='1':
                    other=vectors[bits[:i]+'1'+bits[i+1:]]
                    if other['survives_filter']=='1' and r['result']!=other['result']:
                        surviving+=1
            self.assertEqual(surviving,int(site in ('304','865','881')))

    def test_contracts(self):
        """Null pointers paired with positive readable lengths violate each FFI domain."""
        for k,x in [(54,'11'),(846,'111'),(849,'11')]:
            self.assertFalse(admitted(k,x))
            self.assertTrue(admitted(k,'0'+x[1:]))

    def test_no_inference_from_skipped_subtraction(self):
        """Zero count has no measured subtraction. The guard remains unpaired."""
        self.assertEqual(event(['408','2','0','1','bin','test'],self.sites)[1],'1-')
        self.assertFalse(admitted(408,'10'))

    def test_no_fabricated_file_outcome(self):
        """The isolated expression cannot generate a witness at the actual PQ site."""
        with self.assertRaises(ValueError):
            event(['390','1','8','0','bin','test'],self.sites)

    def test_wrong_program(self):
        """A digest mismatch disqualifies matching vectors in different images."""
        a=(1,865,'01','0-','-1',0,'expiry','same','bin','one')
        b=(2,865,'11','11','-1',1,'expiry','later','bin','two')
        self.assertIsNone(choose([a,b],'865.1'))

    def test_missing_alternative(self):
        """A skipped database outcome may not be imputed from the other event."""
        a=(1,881,'0-','0-','--',1,'staging','closed','app','same')
        b=(2,881,'11','11','-1',0,'staging','open','app','same')
        self.assertIsNone(choose([a,b],'881.1'))

    def test_inconsistent_twin(self):
        """Reject a successful stage sample when the original attempt returned false."""
        with self.assertRaises(ValueError):
            event(['881','6','8','1','app','staging'],self.sites)

    def test_stable_age_is_not_a_pair(self):
        """A fixed baseline cannot substitute for the observed handoff case."""
        a=(1,865,'00','0-','-0',0,'expiry','stable','app','same')
        b=(2,865,'11','11','-1',1,'expiry','later','app','same')
        self.assertIsNone(choose([a,b],'865.1'))

    def test_scope_balance(self):
        """Every selection covers 14 entries, including six standalone-only checks."""
        builds=read(HERE/'build-scope.csv')
        self.assertEqual(len(builds),186)
        self.assertEqual(len(LABELS),8)
        self.assertEqual(set(LABELS)^set(RULES),UNPAIRED)
        for row in builds:
            self.assertEqual(set(row)-{'selection','configuration'},set(RULES))
            self.assertEqual(sum(v=='endpoint-only' for v in row.values()),6)
        self.assertEqual(len(read(HERE/'remaining.csv')),94)

    def test_worksheet(self):
        """An unsigned build sheet must never overwrite an existing project decision."""
        from worksheet import issue
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/'worksheet.csv'
            issue('compact-010000','A',path)
            rows=read(path)
            self.assertEqual(len(rows),14)
            self.assertTrue(all(not r['authority'] and not r['decision'] for r in rows))
            with self.assertRaises(FileExistsError):
                issue('compact-010000','B',path)

    def test_fault_limit(self):
        """A fault witness does not establish nominal reachability."""
        for k,bits in [(373,'100'),(373,'010'),(392,'10'),(1743,'01'),(1826,'01')]:
            self.assertFalse(admitted(k,bits))
        self.assertTrue(admitted(865,'01'))
