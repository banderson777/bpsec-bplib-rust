# SPDX-License-Identifier: Apache-2.0
"""Run the custody regressions independently on the same AlmaLinux CPU probe."""
import csv
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
LABELS = ('same', 'later', 'stable', 'limit', 'over', 'younger', 'no-clock',
          'direct', 'direct-limit', 'selection')


def collect(out):
    """Bind each fresh store and clock scenario to its own complete event stream."""
    work = out / 'custody'
    work.mkdir()
    # The probe uses env! at compile time. Build once with a dedicated sink
    # so none of these events enter the pooled or per-procedure observations.
    raw = work / 'events'
    raw.touch(exist_ok=False)
    build = subprocess.run(
        ['cargo', 'test', '--no-run', '--offline', '--locked', '--message-format=json',
         '--features', 'epp,ltp,spp,pq', '--example', 'cfs_bpnode_app'],
        cwd=out / 'probe', env=dict(os.environ, CARGO_TARGET_DIR=str(work / 'target'),
                                    CARGO_BUILD_JOBS='2', RUSTFLAGS='-A unused-parens',
                                    DECISION_FILE=str(raw)),
        check=True, stdout=subprocess.PIPE, text=True)
    binary, = [Path(item['executable']) for item in map(json.loads, build.stdout.splitlines())
               if item.get('executable') and item['profile']['test']]
    identity = hashlib.sha256(binary.read_bytes()).hexdigest()
    with (HERE / 'traces.csv').open() as stream:
        names = {r['id']: r['name'] for r in csv.DictReader(stream)}
    obs = io.StringIO()
    events = csv.writer(obs, lineterminator='\n')
    with (work / 'trials.csv').open('x') as summary, raw.open() as stream:
        trials = csv.writer(summary, lineterminator='\n')
        trials.writerow('repeat scenario test binary_sha256 stdout_sha256 events'.split())
        for repeat in range(1, 4):
            for label in LABELS:
                test = 'T648' if label == 'selection' else 'T647'
                with tempfile.TemporaryDirectory(dir=work) as folder:
                    env = {k: v for k, v in os.environ.items()
                           if not k.startswith(('BPNODE_', 'RUST_BPNODE_', 'DTN_QUALIFY_'))}
                    if test == 'T647':
                        env['DTN_QUALIFY_SCENARIO'] = label
                        if label.startswith('direct'):
                            env.update(RUST_BPNODE_EPP_ROLE='relay', RUST_BPNODE_EPP='1',
                                       RUST_BPNODE_EPP_RELAY_NODE='20')
                        else:
                            env.update(RUST_BPNODE_LTP_ROLE='relay', RUST_BPNODE_LTP_RELAY_NODE='20')
                    result = subprocess.run([binary, '--exact', names[test], '--test-threads=1'],
                                            cwd=folder, env=env, timeout=30, check=True,
                                            stdout=subprocess.PIPE)
                    if b'1 passed; 0 failed; 0 ignored;' not in result.stdout:
                        raise ValueError((label, result.stdout))
                    rows = list(csv.reader(stream))
                    if not rows:
                        raise ValueError(label)
                    events.writerows([repeat, label, *row] for row in rows)
                    trials.writerow([repeat, label, test, identity,
                                     hashlib.sha256(result.stdout).hexdigest(), len(rows)])
    (work / 'custody.gz').write_bytes(gzip.compress(obs.getvalue().encode('ascii'), mtime=0))


if __name__ == '__main__':
    collect(Path(sys.argv[1]).resolve())
