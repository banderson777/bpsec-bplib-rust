# SPDX-License-Identifier: Apache-2.0
"""Repeat TCP13's actual child and retain the operation order for review."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

NAME = 'tests::rolling_relay_survives_a_busy_writer'


def phases(log):
    """Extract just the observable arm results, excluding custody identifiers."""
    return re.findall(r'^TCPCL_TIME arm (\w+) \d+$',log,re.M)


def check(records, binary):
    """Each contact must hit the real busy path before succeeding on its second offer."""
    if [r['attempt'] for r in records]!=list(range(1,51)):
        raise ValueError('writer inventory')
    for row in records:
        log = row['log']
        if (row['exit'] or row['binary']!=binary or phases(log)!=['ok','error','ok']
                or log.count('TCPCL_TIME egress_negotiate ok ')!=1
                or log.count('TCPCL_CUSTODY accepted ')!=2 or '1 passed; 0 failed;' not in log):
            raise ValueError(('writer order',row['attempt']))


def run(out):
    """Select the normal workspace executable and use fresh storage for each child."""
    name, = re.findall(r'Running unittests examples/cfs_bpnode_app\.rs \(([^\n]+)\)',
                       (out/'test1.log').read_text())
    exe = Path(name).resolve()
    if not exe.is_relative_to(out/'cargo') or not exe.name.startswith('cfs_bpnode_app-'):
        raise ValueError('example executable')
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    env = {k:v for k,v in os.environ.items() if not k.startswith(
        ('BPNODE_', 'RUST_BPNODE_', 'DTN_', 'RUST_TEST_', 'DECISION_FILE'))}
    env.update(BPNODE_WRITER_CHILD='1', RUST_BPNODE_RELAY_NODE='43', RUST_BPNODE_TCPCL_TRACE='1')
    records=[]
    for i in range(1,51):
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            result=subprocess.run([exe,'--exact',NAME,'--nocapture'],env=dict(env,TMPDIR=tmp),
                                  cwd=tmp,capture_output=True,timeout=30)
            records.append(dict(attempt=i,binary=digest,exit=result.returncode,
                                log=(result.stdout+result.stderr).decode()))
    path=out/'writer.json.gz'
    with path.open('xb') as stream:
        stream.write(gzip.compress(json.dumps(records).encode(),mtime=0))
    check(records,digest)
    print(len(records),'writer retries verified')


if __name__=='__main__':
    run(Path(sys.argv[1]).resolve())
