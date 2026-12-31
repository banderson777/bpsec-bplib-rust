# SPDX-License-Identifier: Apache-2.0
"""Report transient writer backpressure separately from terminal test outcomes."""
import csv
import hashlib
from pathlib import Path
import shutil
import sys


def collect(out):
    """Check every protected chain log and preserve the binary for the quieter comparison."""
    root = out/'stress'
    with (out/'pressure.csv').open('x') as stream:
        w = csv.writer(stream,lineterminator='\n')
        w.writerow(['attempt','exit','busy','backpressure','sha256'])
        binaries = set()
        for row in csv.DictReader((root/'results.csv').read_text().splitlines()):
            if row['test'] != 'secure_epp::tests::protected_chain':
                continue
            raw = (root/('protected_chain-'+row['attempt']+'.log')).read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if row['log_sha256']!=digest:
                raise ValueError(row)
            w.writerow([row['attempt'],row['exit'],raw.count(b'database is locked'),
                        raw.count(b'Rust BPNode forward: operation would block'),digest])
            binaries.add(row['binary_sha256'])
    binary, = binaries
    exe, = [p for p in (out/'cargo/debug').rglob('cfs_bpnode_app-*')
            if p.is_file() and not p.suffix and hashlib.sha256(p.read_bytes()).hexdigest()==binary]
    shutil.copy2(exe,out/'measured-app')


if __name__=='__main__':
    collect(Path(sys.argv[1]).resolve())
