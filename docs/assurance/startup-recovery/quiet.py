# SPDX-License-Identifier: Apache-2.0
"""Rerun both message paths after the concurrent qualification jobs finish."""
import csv
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(out):
    """Use the same executable, protocol settings and transfer deadlines."""
    exe = out/'measured-app'
    folder = out/'quiet'
    folder.mkdir()
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    with (out/'quiet.csv').open('x') as stream:
        rows = csv.writer(stream,lineterminator='\n')
        rows.writerow(['test','attempt','binary_sha256','exit','busy','backpressure','log_sha256'])
        for name,n in [('secure_epp::tests::protected_chain',50),
                       ('qualification::bounded_duplex_and_return_path',25)]:
            env = dict(os.environ,RUST_TEST_THREADS='1')
            if name.startswith('qualification'):
                env.update(DTN_QUALIFY_SCENARIO='downstream',RUST_BPNODE_ACCEPT_TRANSIT_CUSTODY='1',
                           RUST_BPNODE_ROUTING_TABLE='routes')
            for i in range(1,n+1):
                with tempfile.TemporaryDirectory(dir=folder) as tmp:
                    result = subprocess.run([exe,'--exact',name,'--test-threads=1'],cwd=tmp,
                        env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=150)
                    raw = result.stdout
                    (folder/(name.split('::')[-1]+'-'+str(i)+'.log')).write_bytes(raw)
                    if not result.returncode and b'1 passed; 0 failed; 0 ignored;' not in raw:
                        raise ValueError(i)
                    rows.writerow([name,i,digest,result.returncode,raw.count(b'database is locked'),
                                   raw.count(b'Rust BPNode forward: operation would block'),
                                   hashlib.sha256(raw).hexdigest()])
                    stream.flush()


if __name__=='__main__':
    run(Path(sys.argv[1]).resolve())
