# SPDX-License-Identifier: Apache-2.0
"""Check the recorded qualification and require the retry oracle to reject bad evidence."""
import re
import unittest
import tempfile
from pathlib import Path

import verify_retry as v
import sync_trials as sync


class PolicyEvidence(unittest.TestCase):
    """Verify source comparisons independently of the scheduling measurements."""

    def test_deadline_change(self):
        """A different exchange timeout policy must not validate against the baseline."""
        src=v.sources()
        path='examples/cfs_bpnode_app.rs'
        src[path]=src[path].replace(b'*end = now + timeout;',b'*end = now + timeout * 2;')
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError,'security boundary'):
                v.security(src,Path(temp))

    def test_release_policy_change(self):
        """A change to the queue's synchronization policy must fail the byte comparison."""
        src=v.sources()
        path='src/host_custody.rs'
        src[path]=src[path].replace(b'"synchronous", "FULL"',b'"synchronous", "NORMAL"')
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError,'changed source scope'):
                v.security(src,Path(temp))


class RetryEvidence(unittest.TestCase):
    """Replay the recorded trials without rerunning or discarding any child process."""

    def setUp(self):
        """Start each negative control with an unmodified set of acquired observations."""
        self.rows=v.unpack(v.HERE/'sync/observations.json.gz')
        self.after=self.rows[1]['binary']

    def example(self,build,delay):
        """Select one trace by build and actual fault setting."""
        return next(r for r in self.rows if (r['build'],r['delay'])==(build,delay))

    def test_complete(self):
        """Recompute the coverage, timing, mission and startup ledgers and entire manifest."""
        v.verify()

    def test_rebuilt_identity_scope(self):
        """The offline verifier always requires the archived baseline by default."""
        for row in self.rows:
            if row['build']=='before':
                row['binary']='a'*64
        with self.assertRaisesRegex(ValueError,'binary identity'):
            sync.score(self.rows,self.after)

    def test_missing_attempt(self):
        """Do not silently drop a late trial even if earlier controls passed."""
        with self.assertRaises(ValueError):
            sync.score(self.rows[:-1],self.after)

    def test_swapped_order(self):
        """The alternating pair order is part of the comparison."""
        self.rows[0],self.rows[1]=self.rows[1],self.rows[0]
        with self.assertRaisesRegex(ValueError,'trial inventory'):
            sync.score(self.rows,self.after)

    def test_wrong_binary(self):
        """Forbid using a baseline process for a revised trial."""
        self.rows[1]['binary']=sync.BEFORE
        with self.assertRaisesRegex(ValueError,'binary identity'):
            sync.score(self.rows,self.after)

    def test_missing_delay(self):
        """An ordinary run cannot count as a slow durable release."""
        r=self.example('after',685)
        r['trace']=r['trace'].replace('DELAYED','')
        with self.assertRaisesRegex(ValueError,'sync order'):
            sync.measure(r)

    def test_first_offer_refusal(self):
        """The refusal must identify the original transfer, never the retry."""
        r=self.example('after',0)
        original=r'\x03\x02'+r'\x00'*7+r'\x01'
        r['trace']=r['trace'].replace(original,original[:-4]+r'\x02')
        with self.assertRaisesRegex(ValueError,'refused transfer'):
            sync.measure(r)

    def test_missing_retry_ack(self):
        """A successful child status alone cannot stand in for a retry ACK."""
        r=self.example('after',0)
        r['trace']='\n'.join(line for line in r['trace'].splitlines()
                             if r'"\x02\x03' not in line)
        with self.assertRaises(ValueError):
            sync.measure(r)

    def test_wrong_ack_id(self):
        """Require the ACK for transfer two rather than a stale ACK for transfer one."""
        r=self.example('after',685)
        ack=r'\x02\x03'+r'\x00'*7+r'\x02'
        r['trace']=r['trace'].replace(ack,ack[:-4]+r'\x01')
        with self.assertRaises(ValueError):
            sync.measure(r)

    def test_pending_after_ack(self):
        """Check the reopened store, independently of the sender status."""
        r=self.example('after',0)
        r['log']=r['log'].replace('pending=false','pending=true')
        with self.assertRaisesRegex(ValueError,'durable custody'):
            sync.measure(r)

    def test_late_cause(self):
        """Do not count a different receiver error as proof of deadline enforcement."""
        r=self.example('after',800)
        r['log']=r['log'].replace('TimedOut','Interrupted')
        with self.assertRaisesRegex(ValueError,'late admission'):
            sync.measure(r)

    def test_clock_early(self):
        """A sender EOF without a demonstrably late commit cannot prove this control."""
        r=self.example('after',800)
        r['log']=re.sub(r'admission_us=Some\(\d+\)','admission_us=Some(749999)',r['log'])
        with self.assertRaises(ValueError):
            sync.measure(r)

    def test_release_mismatch(self):
        """Receiver admission must report the original custody signal length."""
        r=self.example('after',0)
        r['log']=r['log'].replace('receiver=Ok(58)','receiver=Ok(57)')
        with self.assertRaisesRegex(ValueError,'retry completion'):
            sync.measure(r)

    def test_process_failure(self):
        """A failing child overrides an otherwise successful wire trace."""
        r=self.example('after',0)
        r['exit']=101
        with self.assertRaisesRegex(ValueError,'unverified ACK'):
            sync.measure(r)

    def test_failure_at_82(self):
        """The ordinary three-series gate must catch the original driver failure."""
        rows=v.read(v.HERE/'signals.csv')
        attempt=next(r for r in rows if (r['attempt'],r['scenario'])==('82','busy'))
        attempt['exit']='101'
        with self.assertRaisesRegex(ValueError,'signal result'):
            v.signals(rows,self.after,v.HERE)


if __name__=='__main__':
    unittest.main()
