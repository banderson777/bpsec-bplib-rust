# SPDX-License-Identifier: Apache-2.0
"""Require the two formerly intermittent witnesses in each process, without pooling trials."""
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

TEST = 'egress::contact_checks::pressure_retry_and_graph_redial_preserve_source'
REQUIRED = {'632,1,1', '632,2,0', '635,2,1', '635,5,0'}


def sample(binary, trial):
    """Collect only this launch's event output, including the static and graph children."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/'events'
        result = subprocess.run([binary, '--exact', TEST], env=dict(os.environ, DECISION_FILE=str(path)),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True)
        if ('test '+TEST+' ... ok').encode() not in result.stdout:
            raise ValueError(result.stdout)
        raw = path.read_bytes()
        hits = Counter(line for line in raw.decode().splitlines() if line.startswith(('632,','635,')))
        if not REQUIRED.issubset(hits):
            raise ValueError((trial,hits))
        return dict(trial=trial, hits=hits, events=hashlib.sha256(raw).hexdigest())


def repeat(binary, dest):
    """Start fifty isolated launches followed by fifty in four lanes on the same executable."""
    sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    with gzip.open(dest, 'xt') as log:
        for start, workers in [(1,1),(51,4)]:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for row in pool.map(lambda n: sample(binary,n), range(start,start+50)):
                    print(json.dumps(dict(row,binary=sha,workers=workers),sort_keys=True),file=log,flush=True)
    if hashlib.sha256(binary.read_bytes()).hexdigest()!=sha:
        raise ValueError('test binary changed')


if __name__=='__main__':
    repeat(*(Path(p).resolve() for p in sys.argv[1:]))
