# SPDX-License-Identifier: Apache-2.0
"""Check the effect of a reserved SQLite writer on the TCPCL downstream exchange."""
import csv
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import time


def run(out):
    """Alternate fresh outboxes with and without a writer, without changing the peer budget."""
    work = out/'deadline'
    work.mkdir()
    binary, = re.findall(r'Running unittests examples/cfs_bpnode_app\.rs \(([^\n]+)\)',
                         (out/'test1.log').read_text())
    exe = Path(binary).resolve()
    if not exe.is_relative_to(out/'cargo') or not exe.name.startswith('cfs_bpnode_app-'):
        raise ValueError('review executable path')
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    env = dict(os.environ,DTN_QUALIFY_SCENARIO='downstream',RUST_BPNODE_ACCEPT_TRANSIT_CUSTODY='1',
               RUST_BPNODE_ROUTING_TABLE='routes')
    with (work/'deadline.csv').open('x') as stream:
        rows = csv.writer(stream,lineterminator='\n')
        rows.writerow(['attempt','hold_ms','elapsed_ms','binary_sha256','exit','observed','log_sha256'])
        for n in range(10):
            with tempfile.TemporaryDirectory(dir=work) as temp:
                delay = 1200 if n%2 else 0
                db = sqlite3.connect(Path(temp)/'rust-bpnode.db')
                db.execute('BEGIN IMMEDIATE')
                start = time.monotonic_ns()
                try:
                    with subprocess.Popen([exe,'--exact','qualification::bounded_duplex_and_return_path'],
                            cwd=temp,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT) as proc:
                        time.sleep(delay/1000)
                        db.rollback()
                        data,_ = proc.communicate(timeout=30)
                finally:
                    db.close()
                elapsed = (time.monotonic_ns()-start)//1_000_000
                (work/(str(n)+'.log')).write_bytes(data)
                kind = ('pass' if proc.returncode==0 and b'1 passed; 0 failed;' in data else
                        'EOF after admission' if b'UnexpectedEof' in data and
                        b'cfs_bpnode_app.rs:8407:34' in data else 'other')
                rows.writerow([n+1,delay,elapsed,digest,proc.returncode,kind,hashlib.sha256(data).hexdigest()])
                stream.flush()


if __name__ == '__main__':
    run(Path(sys.argv[1]).resolve())
