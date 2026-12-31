# SPDX-License-Identifier: Apache-2.0
"""Execute all controls in private directories, one test per process."""
import json
import os
import subprocess
import sys
from pathlib import Path
from bounds import build_tree, require, write, hashlib


def cases():
    """Yield each procedure, control, process settings and exact set of original sites."""
    yield 'single_guard','predicate',{},[]
    yield 'array_guards','predicate',dict(LTP_ROLE='source'),[]
    yield 'file_states','predicate',{},[]
    for label in ('matching','index'):
        yield 'restart',label,{},[304]
    for label in ('queued','gone','error'):
        yield 'stager',label,{},[373]
    for label in ('serial','pipeline'):
        yield 'publication',label,{},[392]
    for count in ('0','1','4294967296','4294967297'):
        yield 'count',count,{},[408]
    yield 'role','automatic',dict(LTP_ROLE='relay'),[838]
    yield 'role','disabled',dict(LTP_ROLE='relay',CUSTODY_RETRY_MS=500),[838]
    for label in ('same','later','stable'):
        yield 'expiry',label,dict(LTP_ROLE='relay',LTP_RELAY_NODE=20),[865]
    for label in ('closed','open'):
        yield 'staging',label,dict(LTP_ROLE='source'),[881]
    yield 'claim','stale',{},[1743]
    for label in ('complete','reset'):
        yield 'reset_slot',label,{},[1826]


def settings(case,label,fields):
    """Pass a minimal per-process environment to both runs and repetitions."""
    env={'RUST_BPNODE_'+k:str(v) for k,v in fields.items()}
    if case=='count':
        env['UC_COUNT']=label
    return dict(env,UC_CASE=label)


def execute(lab,probe):
    """Compile the three pinned test targets, then enforce exact test filters and site reach."""
    lab.mkdir()
    build_tree(lab/'rust',probe)
    raw=lab/'inputs.csv'
    raw.touch(exist_ok=False)
    env=dict(os.environ,CARGO_TARGET_DIR=str(lab/'target'),CARGO_INCREMENTAL='0',
             CARGO_BUILD_JOBS='2',RUSTFLAGS='-A unused-parens -A unused-braces')
    args=['cargo','test','--offline','--locked','--features','epp,ltp,spp,pq','--lib',
          '--example','cfs_bpnode_app','--example','full_endpoint','--no-run','--message-format=json']
    result=subprocess.run(args,env=env,cwd=lab/'rust',capture_output=True)
    (lab/'build.log').write_bytes(result.stdout+result.stderr)
    if result.returncode:
        print(result.stderr.decode()[-600:])
        for msg in map(json.loads,result.stdout.splitlines()):
            if msg.get('message',{}).get('level')=='error':
                print(msg['message']['rendered'])
        result.check_returncode()
    binaries=[Path(m['executable']) for m in map(json.loads,result.stdout.splitlines()) if m.get('executable')]
    tests={}
    for binary in binaries:
        output=subprocess.check_output([binary,'--list'],text=True,env={})
        for line in output.splitlines():
            if 'uc76_' in line and line.endswith(': test'):
                name=line[:-6]
                key=name.split('uc76_')[-1]
                require(key not in tests,'ambiguous test')
                tests[key]=binary,name,hashlib.sha256(binary.read_bytes()).hexdigest()
    rows=[]
    last=0
    for case,label,fields,expected in cases():
        program,test,digest=tests[case]
        work=lab/(case+'-'+label)
        work.mkdir()
        configs=settings(case,label,fields)
        run=subprocess.run([program,'--exact',test,'--nocapture'],env=dict(configs,UC_LOG=str(raw)),
                           cwd=work,timeout=30,capture_output=True)
        log=run.stdout+run.stderr
        (work/'test.log').write_bytes(log)
        require(run.returncode==0 and b'1 passed; 0 failed' in log,(test,label,log[-900:]))
        lines=raw.read_text().splitlines()
        count=len(lines)
        ids=sorted({int(line.split(',')[0]) for line in lines[last:]})
        require(ids==(expected if probe else []),('site reach',case,label,ids))
        rows.append((test,label,program.name,digest,last+1 if count>last else 0,count if count>last else 0,
                     hashlib.sha256(log).hexdigest()))
        last=count
        print(test,label,count,flush=True)
    write(lab/'cases.csv','test case executable sha256 first last log_sha256',rows)


if __name__=='__main__':
    out=Path(sys.argv[1]).resolve()
    out.mkdir()
    for mode in ('plain','probe'):
        execute(out/mode,mode=='probe')
