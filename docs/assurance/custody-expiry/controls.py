# SPDX-License-Identifier: Apache-2.0
"""Associate eligibility, admin and image-size rejection with exact procedures."""
import csv
import gzip
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def controls(out):
    """Append only fresh test runs to the dedicated custody event file."""
    work = out / 'custody'
    with (work / 'trials.csv').open() as stream:
        trials = list(csv.DictReader(stream))
    binary, = [p for p in (work / 'target').rglob('cfs_bpnode_app-*')
               if p.is_file() and os.access(p, os.X_OK) and
               hashlib.sha256(p.read_bytes()).hexdigest() == trials[0]['binary_sha256']]
    with (HERE / 'traces.csv').open() as stream:
        names = {r['id']: r['name'] for r in csv.DictReader(stream)}
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('BPNODE_', 'RUST_BPNODE_', 'DTN_QUALIFY_'))}
    env['DECISION_FILE'] = str(work / 'events')
    data = io.StringIO()
    writer = csv.writer(data, lineterminator='\n')
    with (work / 'events').open() as stream:
        if sum(1 for _ in stream) != sum(int(t['events']) for t in trials):
            raise ValueError('unexpected event prefix')
        for key in ('T408', 'T452'):
            with tempfile.TemporaryDirectory(dir=work) as folder:
                result = subprocess.run([binary, '--exact', names[key], '--test-threads=1'],
                                        cwd=folder, env=env, timeout=30, check=True,
                                        stdout=subprocess.PIPE)
                if b'1 passed; 0 failed; 0 ignored;' not in result.stdout:
                    raise ValueError((key, result.stdout))
                writer.writerows([key, *event] for event in csv.reader(stream))
                print(key, 'passed')
    (work / 'controls.gz').write_bytes(gzip.compress(data.getvalue().encode('ascii'), mtime=0))


if __name__ == '__main__':
    controls(Path(sys.argv[1]).resolve())
