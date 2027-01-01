# SPDX-License-Identifier: Apache-2.0
"""Check the complete qualification record and challenge attribution to the pacing test."""
import json
import unittest
import verify_pacing as v


class Pacing(unittest.TestCase):
    """Exercise the offline scorer with the published files, without launching flight software."""

    def test_complete(self):
        """Replay all acquisition, regression, native and fault evidence from the pinned source."""
        v.verify()

    def test_missing_pass(self):
        """A missing isolated run must fail even if all remaining observations are paired."""
        rows = v.unpack(v.HERE/'pacing/observations.json.gz')
        with self.assertRaisesRegex(ValueError,'trial inventory'):
            v.pacing.score(rows[:-1])

    def test_no_cross_process_credit(self):
        """Complementary one-sided runs cannot be pooled into one passing procedure."""
        rows = v.unpack(v.HERE/'pacing/observations.json.gz')
        for row,event in zip(rows[:2],v.pacing.PAIR):
            row['events'] = row['events'].replace(event+'\n','')
        with self.assertRaisesRegex(ValueError,'boundary vector'):
            v.pacing.score(rows)

    def test_wrong_order(self):
        """Taking the short cadence for seven records must not pass on a set comparison."""
        with self.assertRaisesRegex(ValueError,'boundary vector'):
            v.pacing.check_boundary(['600,2,0','601,2,0',*reversed(v.pacing.PAIR)])

    def test_early_return(self):
        """The same two Boolean outcomes alone cannot establish automatic pacing with work."""
        with self.assertRaisesRegex(ValueError,'boundary vector'):
            v.pacing.check_boundary(['600,1,1','601,2,0',*v.pacing.PAIR])

    def test_no_live_credit(self):
        """The signed chain cannot replace a missing isolated test invocation."""
        rows = v.unpack(v.HERE/'pacing/observations.json.gz')
        rows[0]['test'] = v.pacing.CHAIN
        with self.assertRaisesRegex(ValueError,'trial inventory'):
            v.pacing.score(rows)

    def test_failing_test(self):
        """A runtime assertion failure overrides the recorded pair."""
        rows = v.unpack(v.HERE/'pacing/observations.json.gz')
        rows[0]['exit']=101
        with self.assertRaisesRegex(ValueError,'test result'):
            v.pacing.score(rows)

    def test_detected_for_right_reason(self):
        """A build failure or unrelated panic cannot count as detection of a pacing defect."""
        rows = json.loads((v.HERE/'mutations.json').read_text())
        rows[1]['assertion'] = None
        with self.assertRaisesRegex(ValueError,'pacing oracle'):
            v.mutations.verify(rows,v.sources())

    def test_mutated_source_identity(self):
        """Check the actual replacement bytes for a seven-record limit."""
        rows = json.loads((v.HERE/'mutations.json').read_text())
        rows[4]['source_sha256'] = rows[5]['source_sha256']
        with self.assertRaisesRegex(ValueError,'pacing oracle'):
            v.mutations.verify(rows,v.sources())

    def test_busy_retry_failure_is_visible(self):
        """A successful driver exit cannot conceal the real T462 child failure."""
        rows = v.read(v.HERE/'signals.csv')
        logs = v.unpack(v.HERE/'signal-logs.json.gz')
        results = v.signal_outcomes(rows,logs,rows[0]['binary_sha256'])
        self.assertEqual([(r['attempt'],r['scenario'],outcome) for r,outcome in
                          zip(rows,results) if outcome!='pass'], [('82','busy','FAIL-EOF')])
        rows[results.index('FAIL-EOF')]['exit']='0'
        with self.assertRaisesRegex(ValueError,'signal success'):
            v.signal_outcomes(rows,logs,rows[0]['binary_sha256'])

    def test_selector_binding(self):
        """Changing the skipped right operand must invalidate the input binding."""
        src = v.sources()['examples/support/egress.rs']
        old = b'fn packet_handoff_writer_selection() {'
        prefix,body = src.split(old)
        changed = prefix+old+body.replace(b'(true, false, true)',b'(true, true, true)',1)
        with self.assertRaisesRegex(ValueError,'selector input binding'):
            v.check_selection(changed,[])

    def test_selector_observations(self):
        """An intact pacing pair cannot replace the preceding selector observations."""
        with self.assertRaisesRegex(ValueError,'selector observations'):
            v.check_selection(v.sources()['examples/support/egress.rs'],
                              [e.split(',') for e in v.pacing.PAIR])

    def test_skipped_writer_conflict(self):
        """Preserve the original TCP13 failure mode even if the child reports success."""
        rows = v.unpack(v.HERE/'writer.json.gz')
        rows[0]['log'] = rows[0]['log'].replace('arm error','arm ok')
        with self.assertRaisesRegex(ValueError,'writer order'):
            v.busy.check(rows,rows[0]['binary'])

    def test_writer_connection_lost(self):
        """Both offers must be accepted on one negotiated connection."""
        rows = v.unpack(v.HERE/'writer.json.gz')
        rows[0]['log'] += 'TCPCL_TIME egress_negotiate ok 123\n'
        with self.assertRaisesRegex(ValueError,'writer order'):
            v.busy.check(rows,rows[0]['binary'])


if __name__=='__main__':
    unittest.main()
