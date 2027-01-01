# SPDX-License-Identifier: Apache-2.0
"""Run two actual cFE images concurrently with controlled delays on real syncs."""
from concurrent.futures import ThreadPoolExecutor
import gzip
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading

from observe_boot import boot, observe

NAMES = ('dev-epp-ltp-software-tcpcl', 'compact-epp-ltp-pause-software-spp-stcp')


def scenario(core, module, parent, name, pause, gate):
    """Start fresh, observe both independent processes and retain sync entry and result."""
    row = dict(configuration=name, module=boot.digest(module), core=boot.digest(core),
               delay_ms=pause, outcome='inconclusive')
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        stage=Path(tmp)
        (stage/'cf').mkdir()
        os.link(module,stage/'cf/rust_bpnode_app.so')
        shutil.copy2(core,stage/'core-cpu1')
        shutil.copyfile('examples/cfs_bpnode_app.scr',stage/'cf/cfe_es_startup.scr')
        env={'PATH':'/usr/bin:/bin','LC_ALL':'C','RUST_BPNODE_INGRESS_WORKERS':'1',
             'RUST_BPNODE_LISTEN':'127.0.0.1:0'}
        trace=stage/'sync.log'
        command=['strace','--kill-on-exit','-f','-ttt','-T','-yy','-o',str(trace),
                 '-e','trace=fsync,fdatasync']
        if pause:
            command+=['-e',f'inject=fsync:delay_enter={pause}ms']
        command+=['unshare','--user','--map-current-user','--ipc','stdbuf','-oL','-eL','./core-cpu1']
        gate.wait(timeout=15)
        with subprocess.Popen(command,cwd=stage,env=env,stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as proc:
            try:
                observe(proc, stage, row)
            except ValueError as error:
                row['error']=str(error)
            finally:
                if proc.poll() is None:
                    proc.kill()  # --kill-on-exit terminates the tracee on observer timeout.
        row['syscalls']=trace.read_text().replace(str(stage),'STAGE')
    return row


def plan():
    """Alternate build order. No extra attempt may replace a missed decision."""
    for pause, count in [(0,5),(40,2),(450,5)]:
        for i in range(1,count+1):
            for build in (['before','after'] if i%2 else ['after','before']):
                yield pause,i,build


def run(core, before, after, dest):
    """Use matching pairs of verified default modules on the same filesystem."""
    records=[]
    with ThreadPoolExecutor(2) as pool:
        for delay,trial,build in plan():
            gate=threading.Barrier(2)
            folder=before if build=='before' else after
            futures=[pool.submit(scenario,core,folder/str(idx)/'default.so',dest.parent,
                                 name,delay,gate) for idx,name in enumerate(NAMES,2)]
            for f in futures:
                r=f.result()
                records.append(dict(build=build,trial=trial,**r))
                print(build,trial,delay,r['configuration'],r['outcome'],r['decision_us'],
                      r['syscalls'].count('fsync('),flush=True)
    with dest.open('xb') as f:
        f.write(gzip.compress(json.dumps(records).encode(),mtime=0))


if __name__=='__main__':
    run(*(Path(arg).resolve() for arg in sys.argv[1:]))
