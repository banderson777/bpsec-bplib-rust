# SPDX-License-Identifier: Apache-2.0
"""Check the recovery evidence gate independently of live networking."""
import hashlib
import unittest

from qualify import recovery_ledger as audit


class Restart(unittest.TestCase):
    """Exercise one failure at a time in synthetic evidence, never in flight code."""

    def setUp(self):
        """Establish a valid durable three-node transfer before each negative control."""
        frame = 'ab'*32
        payload = hashlib.sha256(b'Flight interface record\x00'+bytes(range(256))*5).hexdigest()
        clear,history = [0]*7,[1]+[0]*6
        self.packet = {
            'prepare':dict(result=dict(era=1,frame=frame)),
            'source':dict(result=dict(era=2,frame=frame,published=[],rows=[history,clear])),
            'relay':dict(result=dict(era=1,published=[],rows=[history,history])),
            'sink':dict(result=dict(era=1,published=[payload,payload],rows=[clear,history]))
        }
        audit.validate('ltp',self.packet)

    def test_no_restart(self):
        """A source that never reopened cannot receive recovery credit."""
        self.packet['source']['result']['era'] = 1
        with self.assertRaises(ValueError):
            audit.validate('ltp',self.packet)

    def test_changed_record(self):
        """A fresh submission cannot stand in for the committed frame."""
        self.packet['source']['result']['frame'] = 'ac'*32
        with self.assertRaises(ValueError):
            audit.validate('spp',self.packet)

    def test_outstanding_custody(self):
        """A single surviving relay acceptance prevents credit."""
        self.packet['relay']['result']['rows'][0] = [1,0,0,0,0,0,1]
        with self.assertRaises(ValueError):
            audit.validate('epp',self.packet)

    def test_publication(self):
        """Require the deferred and accepted callbacks to see the same original bytes."""
        self.packet['sink']['result']['published'][0] = 'ae'*32
        with self.assertRaises(ValueError):
            audit.validate('ltp',self.packet)

    def test_stream(self):
        """A stream source must record one forward after recovery."""
        del self.packet['relay']
        for name in ['sink','source']:
            del self.packet[name]['result']['rows']
        self.packet['source']['result']['forwarded'] = 1
        audit.validate('tcpcl',self.packet)
        self.packet['source']['result']['forwarded'] = 2
        with self.assertRaises(ValueError):
            audit.validate('stcp',self.packet)

    def test_controls(self):
        """Reject a swapped module, omitted scenario or changed verdict before reading events."""
        name = 'compact-ltp-software'
        plan = audit.expected(name).copy()
        cases = dict(guard=dict(result=plan),ltp=self.packet)
        entry = dict(module='x',cases=cases)
        source = {name:dict(default=entry,delivery=entry)}
        def review(module):
            """Read an intentionally incomplete host evidence fragment."""
            audit.review(name,'delivery',module,[],set(),[('alma',source)],{},[])
        with self.assertRaises(ValueError):
            review('other')
        del cases['ltp']
        with self.assertRaises(ValueError):
            review('x')
        cases['ltp'] = self.packet
        plan['bad-listen'] = True
        with self.assertRaisesRegex(ValueError,'configuration drift'):
            review('x')


if __name__=='__main__':
    unittest.main()
