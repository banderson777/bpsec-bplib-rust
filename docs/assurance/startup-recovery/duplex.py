# SPDX-License-Identifier: Apache-2.0
"""Record every attempt at the downstream TCPCL case that returned early EOF."""
import csv
import hashlib
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile


def check(out):
    """Run the unmodified case in 25 fresh directories with unchanged timeouts."""
    work = out / 'duplex'
    work.mkdir()
    binary, = re.findall(r'Running unittests examples/cfs_bpnode_app\.rs \(([^\n]+)\)',
                         (out/'aborted/test1.log').read_text())
    exe = Path(binary).resolve()
    if not exe.is_relative_to(out/'cargo') or not exe.name.startswith('cfs_bpnode_app-'):
        raise ValueError('review executable path')
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    name = 'qualification::bounded_duplex_and_return_path'
    with (work/'duplex.csv').open('x') as stream:
        rows = csv.writer(stream,lineterminator='\n')
        rows.writerow(['attempt','binary_sha256','exit','log_sha256'])
        for n in range(1,26):
            with tempfile.TemporaryDirectory(dir=work) as temp:
                result = subprocess.run([exe,'--exact',name],cwd=temp,
                    env=dict(os.environ,DTN_QUALIFY_SCENARIO='downstream',
                        RUST_BPNODE_ACCEPT_TRANSIT_CUSTODY='1',RUST_BPNODE_ROUTING_TABLE='routes'),
                    timeout=30,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
                data = result.stdout
                (work/(str(n)+'.log')).write_bytes(data)
                rows.writerow([n,digest,result.returncode,hashlib.sha256(data).hexdigest()])
                stream.flush()
                if not result.returncode and b'1 passed; 0 failed; 0 ignored;' not in data:
                    raise ValueError(n)


if __name__ == '__main__':
    check(Path(sys.argv[1]).resolve())
