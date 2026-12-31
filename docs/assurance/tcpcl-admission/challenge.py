# SPDX-License-Identifier: Apache-2.0
"""Exercise the contended release, no-op and deliberately expired TCPCL exchanges."""
import csv
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def run(out):
    """Run the recorded application test under each role in a fresh working directory."""
    folder = out/'signals'
    folder.mkdir()
    exe = out/'measured-app'
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    env = {k:v for k,v in os.environ.items() if not k.startswith(('BPNODE_', 'RUST_BPNODE_'))}
    env.update(RUST_BPNODE_ACCEPT_TRANSIT_CUSTODY='1', RUST_BPNODE_ROUTING_TABLE='routes')
    with (out/'signals.csv').open('x') as stream:
        rows = csv.writer(stream,lineterminator='\n')
        rows.writerow(['attempt','scenario','elapsed_ms','exit','binary_sha256','log_sha256'])
        for i in range(1,101):
            cases = ['busy']
            if i % 4 == 0:
                cases.append('signal')
            if i % 20 == 0:
                cases.append('late')
            for case in cases:
                with tempfile.TemporaryDirectory(dir=folder) as tmp:
                    env['DTN_QUALIFY_SCENARIO'] = case
                    start = time.monotonic_ns()
                    result = subprocess.run([exe,'--exact','qualification::bounded_duplex_and_return_path'],
                            cwd=tmp,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=30)
                    ms = (time.monotonic_ns()-start)//1_000_000
                    raw = result.stdout
                    (folder/f'{i}-{case}.log').write_bytes(raw)
                    if not result.returncode and b'1 passed; 0 failed; 0 ignored;' not in raw:
                        raise ValueError((i,case))
                    rows.writerow([i,case,ms,result.returncode,digest,hashlib.sha256(raw).hexdigest()])
                    stream.flush()


if __name__ == '__main__':
    run(Path(sys.argv[1]).resolve())
