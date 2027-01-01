# SPDX-License-Identifier: Apache-2.0
"""Pack the per-configuration machine evidence for offline replay."""
import gzip
import json
from pathlib import Path
import sys


def pack(folder,target):
    """Require one measurement for every archive before publishing the campaign."""
    records={p.stem:json.loads(p.read_bytes()) for p in folder.glob('*.json')}
    if len(records)!=138:
        raise ValueError(len(records))
    data=json.dumps(records,separators=(',',':'),sort_keys=True).encode()
    target.write_bytes(gzip.compress(data,mtime=0))


if __name__=='__main__':
    pack(*map(Path,sys.argv[1:]))
