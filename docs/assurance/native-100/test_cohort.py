# SPDX-License-Identifier: Apache-2.0
"""Exercise failure boundaries without sockets, sleeps, native libraries or production data."""
import fcntl
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import cohort
from contention import reservation


class Barrier(unittest.TestCase):
    """Use controlled time and status to check the supervisor independently of the worker."""

    def setUp(self):
        """Provide one empty private folder per endpoint with synthetic process handles."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.jobs = {}
        for role in ('source', 'relay', 'sink'):
            (self.root/role).mkdir()
            process = Mock()
            process.poll.return_value = None
            self.jobs[role] = process

    def test_requires_complete_set(self):
        """The source cannot publish to a missing listener, even when it started first."""
        seen = {}
        with patch.object(cohort.time, 'monotonic_ns', return_value=100):
            for name in ('source', 'relay', 'sink'):
                (self.root/name/'ready').touch()
                self.assertEqual(cohort.check_ready(self.jobs, self.root, 0, seen), name == 'sink')

    def test_early_exit_overrides_cached_readiness(self):
        """A stale flag is insufficient after a worker exits, including a clean early exit."""
        self.jobs['relay'].poll.return_value = 0
        with self.assertRaisesRegex(ValueError, 'startup exit'):
            cohort.check_ready(self.jobs, self.root, 0, dict.fromkeys(self.jobs, 1))

    def test_no_startup_grace(self):
        """A successful poll exactly on the original five-second boundary is already late."""
        with patch.object(cohort.time, 'monotonic_ns', return_value=5_000_000_000):
            with self.assertRaisesRegex(ValueError, 'startup'):
                cohort.check_ready(self.jobs, self.root, 0, dict.fromkeys(self.jobs, 1))

    def test_no_admission_on_missing_release(self):
        """Fail without calling the native sender when a parent dies during startup."""
        with patch.object(cohort, 'SEND') as send, patch.object(Path, 'is_file', return_value=False), \
             patch.object(cohort.time, 'monotonic', side_effect=[0, 5]):
            with self.assertRaisesRegex(ValueError, 'admission barrier'):
                cohort.admit(None, 'ltp')
            send.assert_not_called()

    def test_failed_launch_reaps_started_workers(self):
        """An exception while spawning the relay must not leave a live sink bound to its port."""
        sink = self.jobs['sink']
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(cohort.recovery, 'launch', side_effect=[sink, OSError('spawn')]):
            with self.assertRaisesRegex(OSError, 'spawn'):
                cohort.supervise(Path(tmp), None, 'ltp', 12001)
            sink.kill.assert_called_once()
            sink.wait.assert_called_once()
            self.assertFalse((Path(tmp)/'admit').exists())

    def test_bulk_exclusion_and_release(self):
        """Archive jobs can share the campaign lock, but cannot overlap a timing reservation."""
        with (self.root/'.qualification.lock').open('a') as other:
            with reservation(self.root):
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)
            with reservation(self.root, bulk=True):
                fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)


if __name__ == '__main__':
    unittest.main()
