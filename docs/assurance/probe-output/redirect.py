# SPDX-License-Identifier: Apache-2.0
"""Replay the seven original diagnostic cases on the measured binaries, without rebuilding."""
from concurrent.futures import ThreadPoolExecutor
import csv
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

HERE = Path(__file__).resolve().parent
CASES = ('T603', 'T604', 'T549', 'T550', 'T551', 'T653', 'T654')


def sha(data):
    """Hash the exact byte stream, without newline translation."""
    return hashlib.sha256(data).hexdigest()


def snapshot(out):
    """Require a sealed, nonempty primary file matching the acquisition digest."""
    path = out / 'observations.log'
    info = path.lstat()
    data = path.read_bytes()
    expected, = [line.split()[0] for line in (out / 'summary/decision.sha256').read_text().splitlines()
                 if line.endswith('  observations.log')]
    if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o400
            or info.st_nlink != 1 or not data or sha(data) != expected):
        raise ValueError('primary output changed or unsealed')
    return info.st_ino, info.st_mtime_ns, len(data), len(data.splitlines()), expected


def replay(out):
    """Run each case twice with different destinations, plus a missing-path negative control."""
    before = snapshot(out)
    work = out / 'redirection'
    work.mkdir()
    with (HERE / 'traces.csv').open() as stream:
        traces = {r['id']: r for r in csv.DictReader(stream)}
    paths = re.findall(r'^ +Running unittests (examples/\w+\.rs) \(([^\n]+)\)$',
                       (out / 'probe.log').read_text(), re.M)
    jobs = {}
    for case in CASES:
        target = traces[case]['target']
        exe, = [Path(p).resolve() for t, p in paths if t == target]
        if not exe.is_relative_to(out / 'probe-target/debug'):
            raise ValueError(target)
        jobs[case] = [exe, '--exact', traces[case]['name'], '--nocapture']

    def exercise(job):
        """Give one invocation its own file and require its named test to succeed."""
        case, run = job
        path = work / f'{case}-{run}.csv'
        env = dict(os.environ, RUST_TEST_THREADS='1', DECISION_FILE=str(path))
        result = subprocess.run(jobs[case], cwd=out / 'probe', env=env, timeout=35,
                                check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        data = path.read_bytes()
        if (not data or not data.endswith(b'\n') or
                f"test {traces[case]['name']} ... ok" not in result.stdout.decode().splitlines()
                or b'test result: ok. 1 passed; 0 failed; 0 ignored;' not in result.stdout):
            raise ValueError(job)
        return case, run, data

    # A missing runtime path must not default to the build environment.
    env = dict(os.environ, RUST_TEST_THREADS='1')
    env.pop('DECISION_FILE', None)
    failure = subprocess.run(jobs['T653'], cwd=out / 'probe', env=env, timeout=20,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if not failure.returncode or b'instrumented process requires DECISION_FILE at runtime' not in failure.stdout:
        raise ValueError('missing destination accepted or unrelated failure')
    (work / 'missing.log').write_bytes(failure.stdout)
    jobs_to_run = [(case, n) for n in (1, 2) for case in CASES]
    with ThreadPoolExecutor(max_workers=len(jobs_to_run)) as pool:
        results = list(pool.map(exercise, jobs_to_run))
    if snapshot(out) != before:
        raise ValueError('primary snapshot changed')
    summary = out / 'summary'
    payload = io.StringIO()
    events = csv.writer(payload, lineterminator='\n')
    with (summary / 'redirection.csv').open('x', newline='') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow('test run events sha256'.split())
        for case, run, data in results:
            if (work / f'{case}-{run}.csv').read_bytes() != data:
                raise ValueError('late event')
            for row in csv.reader(io.StringIO(data.decode('ascii'))):
                events.writerow((case, run, *row))
            writer.writerow((case, run, len(data.splitlines()), sha(data)))
    with (summary / 'redirection.gz').open('xb') as stream:
        stream.write(gzip.compress(payload.getvalue().encode('ascii'), mtime=0))
    with (summary / 'snapshot.csv').open('x', newline='') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow('phase bytes events sha256'.split())
        writer.writerow(('before', *before[2:]))
        writer.writerow(('after', *snapshot(out)[2:]))
    # Retain the failure reason only. The full local log can contain host paths.
    with (summary / 'missing-path.txt').open('x') as stream:
        stream.write('T653 rejected missing DECISION_FILE at runtime\n')
        stream.write(sha(failure.stdout) + '  missing.log\n')
    print(len(results), 'isolated destinations, unchanged primary', before[2:])


if __name__ == '__main__':
    replay(Path(sys.argv[1]).resolve())
