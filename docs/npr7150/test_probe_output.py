# SPDX-License-Identifier: Apache-2.0
"""Compile the actual injected runtime once and exercise independent process destinations."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

RUNTIME = Path(__file__).resolve().parent / 'complexity/src/runtime.in'
FIXTURE = """
fn main() {
    let id = std::env::args().nth(1).unwrap().parse().unwrap();
    for _ in 0..2 {
        __decision_log::save(id, 6, false);
    }
    std::thread::spawn(move || __decision_log::save(id, 6, false)).join().unwrap();
}
"""


class ProbeOutput(unittest.TestCase):
    """Use a writable build-time decoy to detect any future return to static paths."""

    @classmethod
    def setUpClass(cls):
        """Provide a valid but forbidden destination to rustc, never to a test process."""
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        cls.exe = cls.root / ('fixture.exe' if os.name == 'nt' else 'fixture')
        cls.decoy = cls.root / 'build-time.csv'
        cls.decoy.write_bytes(b'unchanged\n')
        source = cls.root / 'fixture.rs'
        source.write_text(RUNTIME.read_text() + FIXTURE)
        subprocess.run(['rustc', '--edition=2021', source, '-o', cls.exe], check=True,
                       env=dict(os.environ, DECISION_FILE=str(cls.decoy)))

    def tearDown(self):
        """A later run must never append to the file named during compilation."""
        self.assertEqual(self.decoy.read_bytes(), b'unchanged\n')

    def invoke(self, target, site=792):
        """Run a new process without ever changing the test runner's own environment."""
        env = dict(os.environ)
        env.pop('DECISION_FILE', None)
        if target is not None:
            env['DECISION_FILE'] = str(target)
        return subprocess.run([self.exe, str(site)], cwd=self.root, env=env,
                              capture_output=True, timeout=10)

    def test_reuse_and_thread_deduplication(self):
        """Two invocations use different files, with one event per thread in each."""
        original, diagnostic = self.root / 'primary', self.root / 'diagnostic path'
        self.invoke(original).check_returncode()
        self.invoke(diagnostic, 551).check_returncode()
        self.assertEqual(original.read_bytes(), b'792,6,0\n' * 2)
        self.assertEqual(diagnostic.read_bytes(), b'551,6,0\n' * 2)

    def test_concurrent_destinations(self):
        """Eight uses of the same executable must not mix event streams."""
        paths = [self.root / f'case-{i}' for i in range(8)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            for i, result in enumerate(pool.map(self.invoke, paths, range(8))):
                result.check_returncode()
                self.assertEqual(paths[i].read_bytes(), f'{i},6,0\n'.encode() * 2)

    def test_shared_destination(self):
        """Concurrent processes in one acquisition may still append to one file."""
        target = self.root / 'shared'
        with ThreadPoolExecutor(max_workers=8) as pool:
            for result in pool.map(self.invoke, [target] * 8, range(8)):
                result.check_returncode()
        self.assertCountEqual(target.read_text().splitlines(), [f'{i},6,0' for i in range(8)] * 2)

    def test_invalid_destination(self):
        """A missing, empty, relative or unopenable path must fail with no fallback."""
        for value in (None, '', 'relative.csv', self.root):
            with self.subTest(value=value):
                result = self.invoke(value)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'DECISION_FILE', result.stderr)
        self.assertFalse((self.root / 'relative.csv').exists())


if __name__ == '__main__':
    unittest.main()
