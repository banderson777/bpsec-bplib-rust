# SPDX-License-Identifier: Apache-2.0
"""Check the pacing test's oracles in disposable, uninstrumented Rust source copies."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from pacing import BOUNDARY

EGRESS = 'examples/support/egress.rs'
STORE = 'src/host_custody.rs'
CHANGE = 'let target = if limited {'
LIMIT = 'let limit: usize = if batch_ready { 8 } else { 1 };'
CASES = [
    ('control', EGRESS, CHANGE, CHANGE, None),
    ('always_short', EGRESS, CHANGE, 'let target = if true {', ['3ms','11ms']),
    ('always_long', EGRESS, CHANGE, 'let target = if false {', ['11ms','3ms']),
    ('no_elapsed', EGRESS, 'target.saturating_sub(elapsed())', 'target', ['12ms','11ms']),
    ('limit_seven', STORE, LIMIT, LIMIT.replace('8','7'), ['(true, true)','(true, false)']),
    ('limit_nine', STORE, LIMIT, LIMIT.replace('8','9'), ['(true, false)','(true, true)']),
    ('restored', EGRESS, CHANGE, CHANGE, None),
]


def variants(src):
    """Require a unique replacement against original bytes on every trial."""
    for name, path, old, new, expected in CASES:
        data = src[path]
        if data.count(old.encode()) != 1:
            raise ValueError((path,old))
        yield name, path, data.replace(old.encode(),new.encode()), expected


def verify(records, src):
    """Require the particular runtime assertion, never credit a build error as detection."""
    for row,(name,path,data,expected) in zip(records,variants(src),strict=True):
        if (row['case']!=name or row['file']!=path or
                row['source_sha256']!=hashlib.sha256(data).hexdigest() or
                not re.fullmatch('[a-f0-9]{64}',row['log_sha256']) or
                row['test']!=BOUNDARY or row['assertion']!=expected or
                row['exit']!=(101 if expected else 0) or
                row['result']!=('FAILED' if expected else 'ok')):
            raise ValueError(('pacing oracle',name))


def run(root, out):
    """Copy the pinned checkout once, restore each file, and use a private Cargo cache."""
    out.mkdir()
    copy = out/'rust'
    shutil.copytree(root,copy,ignore=shutil.ignore_patterns('.git','target','__pycache__'))
    src = {path:(copy/path).read_bytes() for path in [EGRESS,STORE]}
    env = {k:v for k,v in os.environ.items() if not k.startswith(
        ('DTN_', 'RUST_BPNODE_', 'BPNODE_', 'RUST_TEST_', 'DECISION_FILE'))}
    env.update(CARGO_TARGET_DIR=str(out/'target'), CARGO_BUILD_JOBS='3')
    command = ['cargo','test','--offline','--locked','--features','epp,ltp,spp,pq',
               '--example','cfs_bpnode_app','--','--exact',BOUNDARY,'--nocapture']
    records = []
    for name,path,data,expected in variants(src):
        trial = copy/path
        trial.write_bytes(data)
        try:
            result = subprocess.run(command,cwd=copy,env=env,stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT,timeout=450)
        finally:
            trial.write_bytes(src[path])
        log = result.stdout
        (out/(name+'.log')).write_bytes(log)
        text = log.decode()
        status, = re.findall(r'^test '+re.escape(BOUNDARY)+r' \.\.\. (ok|FAILED)$',text,re.M)
        pair = re.search(r'left: ([^\n]+)\n\s*right: ([^\n]+)',text)
        records.append(dict(case=name,file=path,source_sha256=hashlib.sha256(data).hexdigest(),
                            test=BOUNDARY,exit=result.returncode,result=status,
                            assertion=list(pair.groups()) if pair else None,
                            log_sha256=hashlib.sha256(log).hexdigest()))
        print(name,status,records[-1]['assertion'],flush=True)
    (out/'mutations.json').write_text(json.dumps(records,indent=2)+'\n')
    verify(records,src)


if __name__=='__main__':
    run(*(Path(arg).resolve() for arg in sys.argv[1:]))
