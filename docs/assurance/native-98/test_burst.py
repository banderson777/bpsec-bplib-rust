# SPDX-License-Identifier: Apache-2.0
"""Challenge evidence checks with isolated in-memory changes."""
import hashlib
import unittest

from qualify import burst_ledger as audit


class Forwarding(unittest.TestCase):
    """Begin each check with the expected two-hop group and one deferred callback."""

    def setUp(self):
        """Build independent digest, history, and outstanding-state observations."""
        digests = [hashlib.sha256(x).hexdigest() for x in
                   (b'\x00',bytes(range(256))*7,b'after\x00handoff'*19)]
        self.case = {}
        for role in ['source','relay','sink']:
            self.case[role] = dict(result=dict(mode='ltp',role=role,
                rows=[[3*int(role!='sink')]+[0]*6,[3*int(role!='source')]+[0]*6]))
        self.source = self.case['source']['result']
        self.sink = self.case['sink']['result']
        self.source.update(rollback=[0,0])
        self.sink.update(accepted=digests[::-1],deferred=[digests[0]])
        audit.validate('ltp',self.case)

    def test_partial(self):
        """Even a retired row without a frame invalidates rejected group admission."""
        self.source['rollback'] = [1,0]
        with self.assertRaises(ValueError):
            audit.validate('ltp',self.case)

    def test_release(self):
        """Any outstanding relay state must fail the release check."""
        self.case['relay']['result']['rows'][1][-1] = 1
        with self.assertRaises(ValueError):
            audit.validate('ltp',self.case)

    def test_duplicate(self):
        """The right record count cannot conceal duplicate publication."""
        self.sink['accepted'][0] = self.sink['accepted'][2]
        with self.assertRaises(ValueError):
            audit.validate('ltp',self.case)

    def test_deferred(self):
        """A deferred frame must also be one of the accepted originals."""
        self.sink['deferred'] = ['00'*32]
        with self.assertRaises(ValueError):
            audit.validate('ltp',self.case)

    def test_hop(self):
        """Only the direct EPP flow may omit a relay."""
        del self.case['relay']
        with self.assertRaises(ValueError):
            audit.validate('ltp',self.case)
        self.source['mode'] = self.sink['mode'] = 'epp'
        audit.validate('epp',self.case)

    def test_identity_and_plan(self):
        """Reject a changed image or missing decision before crediting any path."""
        name = 'compact-software-stcp'
        plan = audit.expected(name)
        for module,answers in [('bb'*32,plan),('aa'*32,{}),('aa'*32,{k:int(v) for k,v in plan.items()})]:
            sample = dict(module=module,cases={'guard':dict(result=answers)})
            data = {name:dict(default=sample,delivery=sample)}
            with self.assertRaises(ValueError):
                audit.review(name,'default','aa'*32,[],set(),[('alma',data)],{},[])


if __name__=='__main__':
    unittest.main()
