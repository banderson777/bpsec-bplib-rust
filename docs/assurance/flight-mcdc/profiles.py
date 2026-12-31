#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run disposable, process-isolated tests for four combinations of stream capability."""
from pathlib import Path
import csv
import gzip
import json
import os
import shutil
import subprocess
import sys
from oracle import digest, require, save

BUILDS={'001000':'ltp','100000':'stcp','010000':'tcpcl','110001':'stcp,tcpcl,pause'}
CASES={
    'base':{},
    'identity':{'TCPCL_LOCAL_EID':'ipn:20.0','TCPCL_PEER_EID':'ipn:10.0'},
    'limits':{'TCPCL_SESSION_BUNDLES':'32','TCPCL_TIMEOUT_MS':'4294967295'},
    'count':{'TCPCL_SESSION_BUNDLES':'33'},
    'timeout':{'TCPCL_TIMEOUT_MS':'4294967296'},
    'tls':{'TCPCL_TLS_CA':'missing.pem'},
}


def run(src, out):
    """Use a distinct raw event log and a new working directory per execution."""
    out.mkdir()
    probe=out/'probe'
    shutil.copytree(src/'probe',probe,ignore=shutil.ignore_patterns('target','*.log','*.db*'))
    example=probe/'examples/cfs_bpnode_app.rs'
    with example.open('a') as f:
        f.write('\n'+Path(__file__).with_name('ingress.rs').read_text())
    records=[]
    for key,features in BUILDS.items():
        dest=out/('dev-'+key)
        dest.mkdir()
        raw=dest/'raw'
        raw.touch()
        env=dict(os.environ,CARGO_TARGET_DIR=str(out/'target'),CARGO_INCREMENTAL='0',
                 RUSTFLAGS='-A unused-parens',DECISION_FILE=str(raw),CARGO_BUILD_JOBS='1')
        cmd=['cargo','test','--offline','--locked','--no-default-features','--features',
             'software,'+features,'--example','cfs_bpnode_app','--no-run','--message-format=json']
        result=subprocess.run(cmd,env=env,cwd=probe,capture_output=True,timeout=360)
        (dest/'build.log').write_bytes(result.stdout+result.stderr)
        result.check_returncode()
        exe,=[Path(m['executable']) for m in map(json.loads,result.stdout.splitlines())
              if m.get('executable') and m['target']['name']=='cfs_bpnode_app']
        exe_sha=digest(exe)
        with raw.open() as stream:
            for name,settings in CASES.items():
                work=dest/name
                work.mkdir()
                fields={'RUST_BPNODE_'+k:v for k,v in settings.items()}
                test=subprocess.run([exe,'--exact','qualification_feature_boundary'],
                                    cwd=work,env=dict(fields,DTN_BUILD_TEST=name,DECISION_FILE=str(raw)),
                                    capture_output=True,text=True,timeout=15)
                (dest/(name+'.log')).write_text(test.stdout+test.stderr)
                print(key,name,test.returncode,flush=True)
                require(test.returncode==0 and '1 passed; 0 failed' in test.stdout and
                        not list(work.iterdir()),(key,name,test.stdout[-750:]))
                rows=list(csv.reader(stream))
                require(rows,'missing observations')
                records.extend([['dev-'+key,name,*r] for r in rows])
        print('completed',key,exe_sha,flush=True)
    save(out/'profile-events.csv','selection case site packed outcome',records)


if __name__=='__main__':
    run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
