# SPDX-License-Identifier: Apache-2.0
"""Export cFE logs with local build account labels removed. Keep original hashes."""
import gzip
import hashlib
import json
from pathlib import Path
import re
import sys


def publish(rows, dest):
    """Normalize the build banner only. Never replace a marker or synthesize a result."""
    for row in rows:
        if hashlib.sha256(row['log'].encode('latin1')).hexdigest()!=row['startup']:
            raise ValueError('changed cFE output')
        row['log']=re.sub(r'(CFE_ES 92: Build \d+ by )[^,\n]+(, config )',
                          r'\1[builder]\2', row['log'])
        row['published_sha256']=hashlib.sha256(row['log'].encode('latin1')).hexdigest()
    with dest.open('xb') as out:
        out.write(gzip.compress(json.dumps(rows,separators=(',',':')).encode(),mtime=0))


def export(folder, dest):
    """Collect the four disjoint process logs and the separate, traced delay pairs."""
    rows=[]
    for n in range(1,5):
        path=folder/f'alma91p{n}.jsonl'
        rows.extend(dict(batch=n,**json.loads(line)) for line in path.read_text().splitlines())
    publish(rows,dest/'journals.json.gz')
    publish(json.loads(gzip.decompress((folder/'pairs.json.gz').read_bytes())),dest/'pairs.json.gz')


if __name__=='__main__':
    export(*(Path(p) for p in sys.argv[1:]))
