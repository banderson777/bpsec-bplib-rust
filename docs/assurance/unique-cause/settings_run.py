# SPDX-License-Identifier: Apache-2.0
"""Build a fresh instrumented tree. Execute each control in a new process and directory."""
from pathlib import Path
import json
import os
import subprocess
import sys
from prepare import prepare, require, write, hashlib

ALT=dict(ALT_RELAY_NODE=30, ALT_NEXT_DESTINATION=30, ALT_PEER='127.0.0.1:5101',
         TCPCL_ALT_PEER_EID='ipn:30.0', TCPCL_LOCAL_EID='ipn:10.0',
         TCPCL_PEER_EID='ipn:20.0')


def cases():
    """Keep all launch inputs fixed except for the selected factor."""
    for name in ['reserved_number','pause_disabled','writer_wait','custody_origin']:
        yield name,'default',{}
    for kind,field in [('missing',{}),('duplicate',dict(RELAY_NODE=30)),
                       ('distinct',dict(RELAY_NODE=40))]:
        yield 'alternate',kind,dict(ALT,**field)
    for role in ('source','destination'):
        yield 'admission_role',role,dict(EPP_ROLE=role)
    for label,field in [('valid',{}),('ccs',dict(CCS_FORMAT='invalid')),
                        ('timeout',dict(TCPCL_TIMEOUT_MS=4294967296)),
                        ('retry',dict(CUSTODY_RETRY_MS=4294967296))]:
        yield 'pacing',label,field
        if label!='retry':
            yield 'ingress_policy',label,field


def execute(lab):
    """Retain per-case raw row ranges, executable identity, status and log digests."""
    raw=lab/'inputs.csv'
    raw.touch(exist_ok=False)
    env=dict(os.environ,CARGO_TARGET_DIR=str(lab/'target'),CARGO_INCREMENTAL='0',
             CARGO_BUILD_JOBS='2',UC_LOG=str(raw),RUSTFLAGS='-A unused-parens -A unused-braces')
    args=['cargo','test','--offline','--locked','--features','epp,ltp,spp,pq','--lib',
          '--example','cfs_bpnode_app','--no-run','--message-format=json']
    result=subprocess.run(args,env=env,cwd=lab/'rust',capture_output=True)
    (lab/'build.log').write_bytes(result.stdout+result.stderr)
    result.check_returncode()
    binaries=[Path(m['executable']) for m in map(json.loads,result.stdout.splitlines())
              if m.get('executable')]
    tests={}
    for binary in binaries:
        output=subprocess.check_output([binary,'--list'],text=True)
        for line in output.splitlines():
            if 'uc74_' in line and line.endswith(': test'):
                name=line[:-6]
                tests[name.split('uc74_')[-1]]=binary,name
    rows=[]
    last=0
    for case,label,fields in cases():
        program,test=tests[case]
        work=lab/(case+'-'+label)
        work.mkdir()
        configs={'RUST_BPNODE_'+k:str(v) for k,v in fields.items()}
        run=subprocess.run([program,'--exact',test],env=dict(configs,UC_CASE=label),
                           cwd=work,timeout=45,capture_output=True)
        log=run.stdout+run.stderr
        (work/'test.log').write_bytes(log)
        require(run.returncode==0 and b'1 passed; 0 failed' in log,(test,label,log[-500:]))
        count=len(raw.read_bytes().splitlines())
        require(count>last,('no events',case,label))
        if case=='ingress_policy':
            sites=[int(line.split(',')[0]) for line in raw.read_text().splitlines()[last:]]
            require(sites==([239] if label=='timeout' else [239,240]),('ingress order',label))
        rows.append((test,label,program.name,hashlib.sha256(program.read_bytes()).hexdigest(),
                    last+1,count,hashlib.sha256(log).hexdigest()))
        last=count
        print(test,label,count,flush=True)
    write(lab/'directed.csv','test case executable sha256 first last log_sha256',rows)


if __name__=='__main__':
    out=Path(sys.argv[1]).resolve()
    out.mkdir()
    prepare(out/'rust','settings')
    execute(out)
    with (out/'inputs.gz').open('wb') as f:
        subprocess.run(['gzip','-nc','inputs.csv'],cwd=out,check=True,stdout=f)
    with (out/'witness.sha256').open('wb') as f:
        subprocess.run(['sha256sum','inputs.csv','build.log','directed.csv','rust/sources.csv'],
                       cwd=out,stdout=f,check=True)
