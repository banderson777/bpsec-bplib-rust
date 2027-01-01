# SPDX-License-Identifier: Apache-2.0
"""Exercise real cFE storage refusal, re-open and restart without changing any timeout."""
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from delay_pairs import NAMES
from observe_boot import boot, observe
from publish_native import publish


def exercise(core, module, name, stage):
    """Inject EIO at the fresh counter's WAL sync. Reuse the same files for two clean boots."""
    (stage/'cf').mkdir()
    os.link(module,stage/'cf/rust_bpnode_app.so')
    shutil.copy2(core,stage/'core-cpu1')
    shutil.copyfile('examples/cfs_bpnode_app.scr',stage/'cf/cfe_es_startup.scr')
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C','RUST_BPNODE_INGRESS_WORKERS':'1',
         'RUST_BPNODE_LISTEN':'127.0.0.1:0'}
    for step in range(3):
        trace=stage/f'sync{step}.log'
        command=['strace','--kill-on-exit','-f','-ttt','-T','-yy','-o',str(trace),
                 '-e','trace=fsync,fdatasync']
        if step==0:
            command+=['-e','inject=fsync:error=EIO:when=8']
        command+=['unshare','--user','--map-current-user','--ipc','stdbuf','-oL','-eL','./core-cpu1']
        row=dict(configuration=name,step=step,core=boot.digest(core),module=boot.digest(module))
        with subprocess.Popen(command,cwd=stage,env=env,stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as proc:
            try:
                observe(proc,stage,row)
            finally:
                if proc.poll() is None:
                    proc.kill()
        row['syscalls']=trace.read_text().replace(str(stage),'STAGE')
        db=sqlite3.connect((stage/'rust-bpnode.db').as_uri()+'?mode=ro',uri=True,timeout=0)
        try:
            row['integrity']=db.execute('PRAGMA integrity_check').fetchall()
            row['journal']=db.execute('PRAGMA journal_mode').fetchone()[0]
            row['reopened']=db.execute('SELECT id,value FROM node_boot_era').fetchall() if \
                db.execute("SELECT 1 FROM sqlite_master WHERE name='node_boot_era'").fetchone() else []
        finally:
            db.close()
        print(name,step,row['outcome'],row['reopened'],row['integrity'],flush=True)
        yield row


def run(core,folder,dest):
    """Keep configurations separate and preserve one three-step sequence per module."""
    rows=[]
    for i,name in enumerate(NAMES,2):
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            rows.extend(exercise(core,folder/str(i)/'default.so',name,Path(tmp)))
    publish(rows,dest)


if __name__=='__main__':
    run(*(Path(s).resolve() for s in sys.argv[1:]))
