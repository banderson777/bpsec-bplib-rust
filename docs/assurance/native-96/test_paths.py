# SPDX-License-Identifier: Apache-2.0
"""Regression controls for the native forwarding harness and offline evidence verifier."""
import hashlib
from pathlib import Path
import tempfile
import unittest

import paths
from ledger import validate


class Controls(unittest.TestCase):
    """Reject role, payload or durable state drift before assigning coverage."""

    def test_custody(self):
        """Each pending column in either relay store must independently prevent completion."""
        state = [[1]+[0]*6 for _ in range(2)]
        item = dict(mode='epp', role='relay', era=1, published=[], refused=0, rows=state)
        validate(item,'relay','epp')
        for store in state:
            for k in range(7):
                store[k] ^= 1
                self.assertFalse(paths.released(state,'relay'))
                with self.assertRaises(ValueError):
                    validate(item,'relay','epp')
                store[k] ^= 1

    def test_publication(self):
        """Detect lost retries, extra publications and incorrect stream refusal counts."""
        sha = hashlib.sha256(paths.ADU).hexdigest()
        row = dict(mode='tcpcl',role='sink',era=1,published=[sha,sha],refused=1,rows=None)
        validate(row,'sink','tcpcl')
        for bad in [dict(published=[sha]),dict(published=[sha]*3),dict(published=[sha,'0'*64]),
                    dict(refused=0),dict(era=2),dict(mode='stcp'),dict(role='source')]:
            with self.assertRaises(ValueError):
                validate(row|bad,'sink','tcpcl')

    def test_role_settings(self):
        """Only endpoints receive a payload-key setting. Use distinct BIB files per hop."""
        for mode in ('ltp','epp','spp'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                links = [f'127.0.0.1:{18000+i}' for i in range(4)]
                cfg = {}
                for name in paths.roles(mode):
                    (root/name).mkdir()
                    cfg[name] = paths.settings(root,mode,name,links)
                prefix = 'LTP_' if mode=='ltp' else 'EPP_'
                self.assertNotIn(prefix+'BCB_KEY_FILE',cfg['relay'])
                self.assertEqual(cfg['source'][prefix+'BCB_KEY_FILE'],cfg['sink'][prefix+'BCB_KEY_FILE'])
                left,right = prefix+'UPSTREAM_BIB_KEY_FILE',prefix+'DOWNSTREAM_BIB_KEY_FILE'
                self.assertNotEqual(cfg['relay'][left],cfg['relay'][right])
                self.assertEqual(cfg['source'][right],cfg['relay'][left])
                self.assertEqual(cfg['sink'][left],cfg['relay'][right])
                self.assertTrue(all(row['CUSTODY_RETRY_MS']==1000 for row in cfg.values()))


if __name__=='__main__':
    unittest.main()
