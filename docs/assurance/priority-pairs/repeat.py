# SPDX-License-Identifier: Apache-2.0
"""Repeat the exact immutable executables with fresh databases, files and loopback ports."""
import hashlib
from pathlib import Path
import subprocess
import sys

from campaign import read,require,write
from cases import cases


def repeat(lab,out):
    """Compare every repeated test with its first event sequence, including skipped bits."""
    out.mkdir()
    results=[]
    for mode in ('plain','probe'):
        folder=lab/mode
        binaries={}
        original=(folder/'inputs.csv').read_bytes().splitlines(keepends=True)
        schedule=read(folder/'cases.csv')
        for record in schedule:
            binary=record['executable']
            if binary not in binaries:
                path,=[p for p in (folder/'target').rglob(binary) if p.is_file()]
                require(hashlib.sha256(path.read_bytes()).hexdigest()==record['sha256'],binary)
                binaries[binary]=path.resolve()
        for trial in (2,3):
            for row,(case,label,fields,_) in zip(schedule,cases(),strict=True):
                work=out/f'{mode}-{trial}-{case}-{label}'
                work.mkdir()
                trace=work/'events.csv'
                trace.touch()
                settings={'RUST_BPNODE_'+k:str(v) for k,v in fields.items()}
                if label=='paced1':
                    settings['BPNODE_WORKER_SLEEP_MS']='1'
                result=subprocess.run([binaries[row['executable']],'--exact',row['test']],
                        env=dict(settings,UC_CASE=label,UC_LOG=str(trace.resolve())),
                        cwd=work,capture_output=True,timeout=30)
                log=result.stdout+result.stderr
                (work/'test.log').write_bytes(log)
                require(result.returncode==0 and b'1 passed; 0 failed' in log,(case,label,log))
                reference=b''.join(original[int(row['first'])-1:int(row['last'])])
                require(reference==trace.read_bytes(),('different observation',case,label))
                results.append((mode,trial,row['test'],label,row['sha256'],
                                hashlib.sha256(log).hexdigest(),hashlib.sha256(reference).hexdigest()))
    write(out/'repeat.csv','mode trial test case sha256 log_sha256 trace_sha256',results)


if __name__=='__main__':
    repeat(Path(sys.argv[1]),Path(sys.argv[2]))
