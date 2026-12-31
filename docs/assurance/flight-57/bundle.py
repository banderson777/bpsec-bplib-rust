# SPDX-License-Identifier: Apache-2.0
"""Compress per-artifact records without distributing executable or system files."""
import gzip
import json
from pathlib import Path
import sys


def bundle(folder,dest,expected):
    """Require one complete set and a stable serialization for the review."""
    records={p.stem:json.loads(p.read_bytes()) for p in sorted(folder.glob('*.json'))}
    if len(records)!=expected:
        raise ValueError((len(records),expected))
    blob=json.dumps(records,sort_keys=True,separators=(',',':')).encode()
    dest.write_bytes(gzip.compress(blob,mtime=0))


if __name__=='__main__':
    bundle(Path(sys.argv[1]),Path(sys.argv[2]),int(sys.argv[3]))
