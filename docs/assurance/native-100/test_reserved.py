# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the admission boundary around the unmodified T462 driver."""
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

import reserved


class Scheduling(unittest.TestCase):
    """Keep each test's lock and archive private, with no dependency on VM timing."""

    def setUp(self):
        """Provide a regular archive and a scratch directory on the same filesystem."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.archive = self.root/'sample'
        self.archive.write_bytes(b'a' * reserved.BLOCK)

    def test_run_once_with_original_arguments(self):
        """An unsuccessful process stays unsuccessful, with its exit and timeout intact."""
        events = []
        result = subprocess.CompletedProcess(['child'], 101)
        sync = os.fdatasync

        def child(*args, **kw):
            """Record exactly one unaltered subprocess request."""
            events.append((args, kw))
            return result

        def flush(fd):
            """Perform the real barrier and record where it appeared in the sequence."""
            events.append('flush')
            return sync(fd)

        with patch.object(subprocess, 'run', child), patch.object(os, 'fdatasync', flush), \
             reserved.scheduled(self.root, self.archive, 1):
            observed = reserved.sync_trials.subprocess.run(['child'], timeout=40)
        self.assertIs(observed, result)
        self.assertEqual(events, [((['child'],), {'timeout': 40}), 'flush'])
        row = json.loads((self.root/'windows.jsonl').read_text())
        self.assertLessEqual(row['end'], row['spans'][0][2])

    def test_exception_propagates(self):
        """A real supervisor timeout must not be silently retried or credited."""
        with patch.object(subprocess, 'run', side_effect=subprocess.TimeoutExpired('test', 40)) as call:
            with self.assertRaises(subprocess.TimeoutExpired), reserved.scheduled(self.root, self.archive, 1):
                reserved.sync_trials.subprocess.run(['test'], timeout=40)
            call.assert_called_once()

    def test_bounds(self):
        """Refuse zero slots and configurations that exceed the eight MiB queue limit."""
        for slots in (0, 33):
            with self.assertRaisesRegex(ValueError, 'slots'), reserved.scheduled(self.root, self.archive, slots):
                self.fail('unexpected admission')

    def test_short_write(self):
        """Do not claim that the competing work completed on a partial storage write."""
        stop = threading.Event()
        stop.set()
        batch = reserved.prefetch(io.BytesIO(b'abc'), 1, stop)
        with tempfile.TemporaryFile(dir=self.root) as f, patch.object(os, 'pwrite', return_value=1):
            with self.assertRaisesRegex(ValueError, 'short write'):
                reserved.flush(f.fileno(), batch)

    def test_changed_readback(self):
        """A corrupted staging copy must fail even when the barrier itself succeeded."""
        stop = threading.Event()
        stop.set()
        batch = reserved.prefetch(io.BytesIO(b'abc'), 1, stop)
        with tempfile.TemporaryFile(dir=self.root) as f, patch.object(os, 'pread', return_value=b'bad'):
            with self.assertRaisesRegex(ValueError, 'readback'):
                reserved.flush(f.fileno(), batch)


if __name__ == '__main__':
    unittest.main()
