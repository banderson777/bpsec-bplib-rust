# SPDX-License-Identifier: Apache-2.0
"""Challenge native cFE source inclusion in disposable, profile-matched trees."""
import csv
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.path.append(str(Path(__file__).resolve().parent.parent/'remaining-59'))
from exclusions import mark
from compile import plan


def lane(out, name, jobs, sites, excluded):
    """Test absence, then inject positive controls at both native startup sites."""
    tree = out/name
    tree.mkdir()
    for folder in ['src','crypto','examples','tests','bpsec-kem','cuda-gcm']:
        shutil.copytree(folder,tree/folder,ignore=shutil.ignore_patterns('target'))
    for file in ['Cargo.toml','Cargo.lock']:
        shutil.copyfile(file,tree/file)
    env = dict(os.environ,CARGO_INCREMENTAL='0',CARGO_BUILD_JOBS='2',CARGO_NET_OFFLINE='true',
               CARGO_TARGET_DIR=str(out/(name+'-target')))
    for key in ['RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','DECISION_FILE','RUST_TEST_THREADS']:
        env.pop(key,None)
    mark(tree,sites,sorted(excluded))
    for phase in ['absent','active']:
        if phase=='active':
            mark(tree,sites,[238,243])
        for config,item in jobs:
            command = ['cargo','check','--message-format=json','--offline',*item['command'][2:]]
            result = subprocess.run(command,cwd=tree,env=env,capture_output=True)
            (out/(config+'-'+phase+'.log')).write_bytes(result.stdout+result.stderr)
            diagnostics = []
            for line in result.stdout.splitlines():
                message = json.loads(line)
                if message.get('message',{}).get('level') != 'error':
                    continue
                error = message['message']
                match = re.fullmatch(r'probe-site-(\d+)',error['message'])
                if not match:
                    raise ValueError(error['message'])
                i = int(match[1])
                span, = [s for s in error['spans'] if s['is_primary']]
                if (span['file_name'] != sites[i]['file'] or
                        span['line_start'] != int(sites[i]['line'])):
                    raise ValueError((config,i,span))
                diagnostics.append(i)
            expected = [] if phase=='absent' else ([243] if 'tcpcl' in item['flags'] else [238,243])
            if (sorted(diagnostics)!=expected or result.returncode!=(101 if expected else 0) or
                    message != dict(reason='build-finished',success=not expected)):
                raise ValueError((config,phase,diagnostics,result.stderr[-180:]))
            row = dict(config=config,phase=phase,markers=sorted(excluded)+([238,243] if expected else []),
                       errors=sorted(diagnostics),exit=result.returncode,
                       digest=hashlib.sha256(result.stdout+result.stderr).hexdigest())
            (out/(config+'-'+phase+'.json')).write_text(json.dumps(row,sort_keys=True)+'\n')
            print(name,config,phase,flush=True)


def run(out):
    """Derive marker locations from the prior inventory, without reading its proposed actions."""
    base = Path('docs/assurance/remaining-59')
    with (base/'run/decisions.csv').open() as stream:
        sites=list(csv.DictReader(stream))
    gaps = {(int(r['id']),k) for r in sites if r['scope']=='candidate'
            for k in range(1,int(r['conditions'])+1)
            if str(k) not in {x.split(':')[0] for x in r['witnesses'].split()}}
    excluded = {i for i,k in gaps} - {238,243}
    if len(gaps)!=57 or len(excluded)!=44:
        raise ValueError('site inventory')
    out.mkdir()
    jobs = list(plan().items())
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(lane,out,profile,[(n,t) for n,t in jobs if t['profile']==profile],
                               sites,excluded) for profile in ('dev','release','compact')]
        for result in futures:
            result.result()


if __name__=='__main__':
    run(Path(sys.argv[1]).resolve())
