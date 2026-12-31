# SPDX-License-Identifier: Apache-2.0
"""Execute all controls in private directories, one test per process."""
import json
import os
import subprocess
import sys
from pathlib import Path
from campaign import build_tree, require, write, hashlib


def cases():
    """Define a closed list of independent input settings and expected probe sites."""
    for test,ids in [('clock',[74,216]),('contacts',[161]),('records',[327,331,401]),
                     ('sync_group',[371]),('ltp_recovery',[1743,1771,1785,1814,1826])]:
        yield test,'baseline',{},ids
    for label in ('pq','plain'):
        yield 'package',label,{},[332]
    for label in ('off','self','loop','transit','local','other','zero'):
        local=label in ('local','other','zero')
        fields=dict(ACCEPT_LOCAL_CUSTODY=1,TRANSIT_DUPLEX_CCS=1,ACCEPT_TRANSIT_CUSTODY=int(label!='off'))
        yield 'custody',label,fields,[216,223] if local else ([211] if label=='off' else [211,212])
    for label in ('downstream','equal','long'):
        yield 'tcpcl',label,dict(ACCEPT_TRANSIT_CUSTODY=1,TCPCL_LOCAL_EID='ipn:50.0',
                                 TCPCL_PEER_EID='ipn:10.0',RELAY_NODE=60),[203] if label=='downstream' else [203,205,216]
    yield 'window','window',{},[89]
    yield 'handoff','policy',dict(LTP_ROLE='relay'),[838]
    yield 'refresh','tick',dict(LTP_ROLE='source'),[865]
    yield 'burst','blackout',dict(LTP_ROLE='source'),[878,881]
    for label in ('admin','source','before','due','retired','closed'):
        yield 'burst',label,dict(LTP_ROLE='source'),[878] if label in ('admin','source') else [878,881,884]
    for label in ('source1','relay1','relay3','plain1','plain0','closed0','paced1'):
        fields=dict(LTP_ROLE='source')
        if label not in ('source1','paced1'):
            fields.update(LTP_ROLE='relay',LTP_RELAY_NODE=20)
        if not label.startswith('plain'):
            fields['SPP_CONTACTS']=1
        yield 'induct',label,fields,[945,947] if label=='closed0' else [945,947,950]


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
            if 'uc75_' in line and line.endswith(': test'):
                name=line[:-6]
                key=name.split('uc75_')[-1]
                require(key not in tests,'ambiguous test')
                tests[key]=binary,name,hashlib.sha256(binary.read_bytes()).hexdigest()
    rows=[]
    last=0
    for case,label,fields,expected in cases():
        program,test,digest=tests[case]
        work=lab/(case+'-'+label)
        work.mkdir()
        configs={'RUST_BPNODE_'+k:str(v) for k,v in fields.items()}
        if label=='paced1':
            configs['BPNODE_WORKER_SLEEP_MS']='1'
        run=subprocess.run([program,'--exact',test],env=dict(configs,UC_CASE=label,UC_LOG=str(raw)),
                           cwd=work,timeout=30,capture_output=True)
        log=run.stdout+run.stderr
        (work/'test.log').write_bytes(log)
        require(run.returncode==0 and b'1 passed; 0 failed' in log,(test,label,log[-900:]))
        lines=raw.read_text().splitlines()
        count=len(lines)
        ids=sorted({int(line.split(',')[0]) for line in lines[last:]})
        require(ids==(expected if probe else []),('site reach',case,label,ids))
        rows.append((test,label,program.name,digest,last+1 if probe else 0,count,
                     hashlib.sha256(log).hexdigest()))
        last=count
        print(test,label,count,flush=True)
    write(lab/'cases.csv','test case executable sha256 first last log_sha256',rows)


if __name__=='__main__':
    out=Path(sys.argv[1]).resolve()
    out.mkdir()
    for mode in ('plain','probe'):
        execute(out/mode,mode=='probe')
