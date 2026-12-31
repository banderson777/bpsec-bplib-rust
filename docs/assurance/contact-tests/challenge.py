# SPDX-License-Identifier: Apache-2.0
"""Exercise the workspace listeners concurrently under inherited serial output."""
from concurrent.futures import ThreadPoolExecutor
import csv
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
# Keep the absent-contact checks running while the other contacts churn.
REPEATS = {'T603': 1, 'T604': 1, 'T549': 10, 'T550': 10, 'T551': 10, 'T653': 10, 'T654': 10}


def challenge(out):
    """Use the ordinary test binaries. Instrumented binaries have a fixed event file."""
    if (out / 'summary/challenge.csv').exists():
        raise FileExistsError('challenge ledger already exists')
    with (HERE / 'traces.csv').open() as stream:
        traces = {row['id']: row for row in csv.DictReader(stream)}
    log = (out / 'test1.log').read_text()
    paths = re.findall(r'^ +Running unittests (examples/\w+\.rs) \(([^\n]+)\)$', log, re.M)

    def exercise(key):
        """Require one explicitly named libtest success per invocation."""
        test = traces[key]
        binary, = [Path(p).resolve() for t, p in paths if t == test['target']]
        if not binary.is_relative_to(out / 'cargo/debug'):
            raise ValueError(test['target'])
        rows = []
        for n in range(1, REPEATS[key] + 1):
            env = dict(os.environ, RUST_TEST_THREADS='1')
            start = time.monotonic_ns()
            result = subprocess.run([binary, '--exact', test['name'], '--nocapture'],
                                    cwd=out / 'rust', env=env, timeout=35, check=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            elapsed = (time.monotonic_ns() - start) // 1_000_000
            lines = result.stdout.decode().splitlines()
            if (lines.count(f"test {test['name']} ... ok") != 1 or
                    not any(s.startswith('test result: ok. 1 passed; 0 failed; 0 ignored;')
                            for s in lines)):
                raise ValueError((key, n, lines))
            rows.append((key, n, 'ok', elapsed, hashlib.sha256(result.stdout).hexdigest()))
        return rows

    with ThreadPoolExecutor(max_workers=len(REPEATS)) as pool:
        results = list(pool.map(exercise, REPEATS))
    with (out / 'summary/challenge.csv').open('x', newline='') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow(['id', 'attempt', 'result', 'elapsed_ms', 'log_sha256'])
        for rows in results:
            writer.writerows(rows)


if __name__ == '__main__':
    challenge(Path(sys.argv[1]).resolve())
