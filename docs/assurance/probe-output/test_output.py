# SPDX-License-Identifier: Apache-2.0
"""Revalidate published observations and challenge the output isolation checks."""
import gzip
import os
import subprocess
from pathlib import Path
import tempfile
import unittest

import verify_output as v
import redirect


class Publication(unittest.TestCase):
    """Exercise the measured shell publisher in a private tree, with synthetic build inputs."""

    def setUp(self):
        """Stand in for Cargo and endpoint execution, retaining an alias of the writer inode."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / 'out'
        (self.out / 'summary').mkdir(parents=True)
        for directory in ('src', 'crypto/src', 'bpsec-kem/src', 'examples', 'tests', 'cuda-gcm'):
            (self.root / directory).mkdir(parents=True)
        for name in ('Cargo.toml', 'Cargo.lock', 'out/summary/endpoint.csv', 'decisions.py'):
            (self.root / name).touch()
        (self.root / 'probe.sh').write_bytes(v.sources()['docs/npr7150/probe.sh'])
        # Only the publication code is under test here. No real benchmark data is used.
        cargo = self.root / 'cargo'
        cargo.write_text('#!/bin/sh\nexit 0\n')
        cargo.chmod(0o700)
        (self.root / 'apps.sh').write_text(
            'set -eu\nprintf "792,6,0\\n" >"$DECISION_FILE"\n'
            'ln "$DECISION_FILE" "$2/retained"\ntouch "$2/endpoint.csv"\n')

    def publish(self):
        """Invoke the pinned probe script with a process-local tool search path."""
        return subprocess.run(['bash', 'probe.sh', self.out], cwd=self.root, timeout=20,
                              env=dict(os.environ, PATH=str(self.root)+os.pathsep+os.environ['PATH']),
                              capture_output=True)

    def test_late_writer(self):
        """Appending to the original inode after publication cannot change the snapshot."""
        self.publish().check_returncode()
        stale = self.out / 'probe/retained'
        published = self.out / 'observations.log'
        self.assertFalse(stale.samefile(published))
        with stale.open('ab') as stream:
            stream.write(b'791,1,1\n')
        self.assertEqual(stale.read_bytes(), b'792,6,0\n791,1,1\n')
        self.assertEqual(published.read_bytes(), b'792,6,0\n')
        self.assertEqual(published.stat().st_mode & 0o777, 0o400)

    def test_existing_snapshot(self):
        """A new attempt must refuse to overwrite an earlier result."""
        target = self.out / 'observations.log'
        target.write_bytes(b'original\n')
        self.assertNotEqual(self.publish().returncode, 0)
        self.assertEqual(target.read_bytes(), b'original\n')


class OutputReview(unittest.TestCase):
    """Mutate temporary streams only. Published data stays read-only."""

    def test_review(self):
        """Recompute the full report from the pinned archive and raw evidence."""
        v.verify()

    def test_extra_records(self):
        """Reject an appended event even if it adds no new coverage."""
        original = gzip.decompress((v.RUN / 'observations.gz').read_bytes())
        with self.assertRaisesRegex(ValueError, 'snapshot identity'):
            v.check_snapshot(original + original.splitlines(True)[0],
                             v.rows('snapshot'), v.sha(original))

    def test_changed_after_digest(self):
        """Matching counts alone cannot establish that the primary file stayed unchanged."""
        original = gzip.decompress((v.RUN / 'observations.gz').read_bytes())
        ledger = v.rows('snapshot')
        ledger[1]['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'snapshot changed'):
            v.check_snapshot(original, ledger, v.sha(original))

    def test_compromised_snapshot(self):
        """Reject a writable file, extra hard link or substitute symlink with identical bytes."""
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / 'summary').mkdir()
            path = out / 'observations.log'
            path.write_bytes(b'792,6,0\n')
            pin = v.sha(path.read_bytes())
            (out / 'summary/decision.sha256').write_text(f'{pin}  observations.log\n')
            path.chmod(0o600)
            with self.assertRaises(ValueError):
                redirect.snapshot(out)
            path.chmod(0o400)
            self.assertEqual(redirect.snapshot(out)[-1], pin)
            other = out / 'second'
            other.hardlink_to(path)
            with self.assertRaises(ValueError):
                redirect.snapshot(out)
            path.unlink()
            path.symlink_to(other)
            with self.assertRaises(ValueError):
                redirect.snapshot(out)

    def test_event_moved_between_runs(self):
        """Reject reassigned observations even if the aggregate multiset is unchanged."""
        raw = list(v.events(v.RUN / 'redirection.gz'))
        raw[0] = [raw[0][0], '2' if raw[0][1] == '1' else '1', *raw[0][2:]]
        with self.assertRaises(ValueError):
            v.check_replay(v.rows('sites'), v.rows('redirection'), raw)

    def test_mixed_streams(self):
        """A valid observation from a different binary cannot substitute for a timeout."""
        rows = v.rows('redirection')
        raw = list(v.events(v.RUN / 'redirection.gz'))
        altered = next(i for i,r in enumerate(raw) if r[:2] == ['T603', '1'])
        raw[altered] = ['T603', '1', '791', '1', '1']
        stream = b''.join((','.join(row[2:]) + '\n').encode('ascii')
                          for row in raw if row[:2] == ['T603', '1'])
        next(r for r in rows if r['test'] == 'T603' and r['run'] == '1')['sha256'] = v.sha(stream)
        with self.assertRaisesRegex(ValueError, 'T603'):
            v.check_replay(v.rows('sites'), rows, raw)

    def test_missing_run(self):
        """Require both runs of every affected procedure."""
        with self.assertRaisesRegex(ValueError, 'redirection inventory'):
            v.check_replay(v.rows('sites'), v.rows('redirection')[:-1],
                           v.events(v.RUN / 'redirection.gz'))


if __name__ == '__main__':
    unittest.main()
