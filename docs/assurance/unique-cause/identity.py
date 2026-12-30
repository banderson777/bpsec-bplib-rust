# SPDX-License-Identifier: Apache-2.0
"""Bind each recorded executable name to one retained image in the fresh target directory."""
from pathlib import Path
import csv
import hashlib
import sys
from prepare import require, write


def inventory(root,output):
    """Coalesce hard links. Reject basename ambiguity, missing images and conflicting hashes."""
    rows=[]
    for name in ('survey','focus','controls','settings'):
        folder=root/name
        with (folder/'inputs.csv').open() as f:
            names={row[4] for row in csv.reader(f)}
        images={n:set() for n in names}
        for p in (folder/'target/debug').rglob('*'):
            if p.name in images and p.is_file():
                images[p.name].add(hashlib.sha256(p.read_bytes()).hexdigest())
        for n,hashes in sorted(images.items()):
            require(len(hashes)==1,(name,n,hashes))
            rows.append((name,n,hashes.pop()))
    write(output,'campaign binary sha256',rows)


if __name__=='__main__':
    inventory(Path(sys.argv[1]),Path(sys.argv[2]))
