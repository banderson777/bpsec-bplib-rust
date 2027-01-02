# SPDX-License-Identifier: Apache-2.0
"""Check isolation with a real WAL writer and fail-closed controls."""
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

import burst


class Isolation(unittest.TestCase):
    """Each test runs in a disposable node directory with no user data."""

    def setUp(self):
        """Match the native worker's relative database name without opening a real outbox."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(tmp.name)

    def test_visible_commit_not_partial_write(self):
        """Count retired rows too, and confirm snapshots never expose uncommitted admissions."""
        conn = sqlite3.connect('rust-bpnode.db')
        self.addCleanup(conn.close)
        self.assertEqual(conn.execute('PRAGMA journal_mode=WAL').fetchone(), ('wal',))
        conn.execute('CREATE TABLE records(frame BLOB)')
        conn.execute('BEGIN IMMEDIATE')
        conn.execute("INSERT INTO records VALUES (x'1234'), (NULL)")
        self.assertEqual(burst.external_counts(), [0, 0])
        conn.commit()
        self.assertEqual(burst.external_counts(), [2, 1])
        conn.execute('DELETE FROM records')
        self.assertEqual(burst.external_counts(), [2, 1])
        conn.rollback()
        self.assertEqual(conn.execute('PRAGMA integrity_check').fetchone(), ('ok',))

    def test_missing_store_fails(self):
        """A bad path must fail without creating a replacement empty store."""
        with self.assertRaisesRegex(ValueError, 'source observer'):
            burst.external_counts()
        self.assertFalse(Path('rust-bpnode.db').exists())

    def test_reject_bad_response(self):
        """Reject a mismatched process, malformed values and a failing observer."""
        for pid, values, code in [('0','[0,0]',0),('os.getpid()','[0,False]',0),
                                  ('os.getpid()','[-1,0]',0),('os.getpid()','[0]',0),
                                  ('os.getpid()','[0,0]',1)]:
            script = ("import json,os;print(json.dumps(dict(pid="+pid+",counts="+values+
                      ")));raise SystemExit("+str(code)+")")
            with self.subTest(pid=pid,values=values,code=code), patch.object(
                    burst,'reader_command',return_value=[sys.executable,'-c',script]):
                with self.assertRaises(ValueError):
                    burst.external_counts()

    def test_no_sqlite_inside_worker(self):
        """Fail if the existing worker ever attempts a direct Python SQLite connection."""
        def unsafe_open(*args):
            """Simulate regression to the original source-side database open."""
            return sqlite3.connect(':memory:')
        with patch.object(burst.forward,'worker',unsafe_open):
            with self.assertRaisesRegex(AssertionError, 'in-process SQLite'):
                burst.worker(None,'ltp','source')

    def test_both_snapshots_required(self):
        """Even an otherwise successful worker must provide both rollback observations."""
        with patch.object(burst.forward,'worker',return_value={}):
            with self.assertRaisesRegex(ValueError,'missing rejection snapshots'):
                burst.worker(None,'ltp','source')


if __name__=='__main__':
    unittest.main()
