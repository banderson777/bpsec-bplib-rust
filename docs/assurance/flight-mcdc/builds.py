#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Enumerate the native cFE BPNode make target and type-check every unique build."""
import csv
import hashlib
import itertools
import json
from pathlib import Path
import os
import shlex
import subprocess
import sys

SWITCHES = ('STCP','TCPCL','LTP','EPP','SPP','PAUSE')
PROFILES = ('dev','release','compact')


def choices():
    """Return operator selections, effective features and a stable cargo configuration ID."""
    for profile in PROFILES:
        for bits in itertools.product('01',repeat=6):
            if '1' not in bits[:5]:
                continue
            settings = dict(zip(SWITCHES,bits))
            effective = {'software'} | {k.lower() for k,v in settings.items() if v=='1'}
            if 'spp' in effective:
                effective.add('epp')
            key = profile+'-'+'-'.join(sorted(effective))
            yield profile, settings, key, sorted(effective)


def resolve(src, profile, settings, expected):
    """Compare a dry run of the pinned makefile with the independent feature model."""
    call = ['make','-n','-f','examples/Makefile.cfs','cfs_bpnode_app','CFE_FLAGS=/dev/null',
            'CARGO=cargo','BPNODE_PROFILE='+profile]
    call += ['BPNODE_'+k+'='+v for k,v in settings.items()]
    result = subprocess.check_output(call,cwd=src,text=True)
    argv, = [shlex.split(line) for line in result.splitlines() if line.startswith('cargo build ')]
    features = {v for i,f in enumerate(argv) if f=='--features' for v in argv[i+1].split(',')}
    if (sorted(features)!=expected or '--no-default-features' not in argv or
            argv[argv.index('--example')+1]!='cfs_bpnode_app' or
            argv[argv.index('--profile')+1]!=profile or '--locked' not in argv):
        raise ValueError(argv)
    return argv[2:argv.index('--target-dir')]


def run(src, out):
    """Record Cargo's effective features and diagnostics separately from link or run claims."""
    out.mkdir()
    env = dict(os.environ,CARGO_BUILD_JOBS='1',CARGO_INCREMENTAL='0',
               CARGO_TARGET_DIR=str(out/'target'),CARGO_NET_OFFLINE='true')
    for name in ('RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','DECISION_FILE'):
        env.pop(name,None)
    records = {}
    with (out/'builds.csv').open('w') as f:
        writer = csv.writer(f,lineterminator='\n')
        writer.writerow(['selection','profile',*SWITCHES,'configuration','features','status','warnings','log_sha256'])
        for profile, settings, key, expected in choices():
            args = resolve(src,profile,settings,expected)
            if key not in records:
                process = subprocess.run(['cargo','check','--offline','--message-format=json',*args],
                                         env=env,cwd=src,capture_output=True,timeout=300)
                raw = process.stdout+process.stderr
                (out/(key+'.log')).write_bytes(raw)
                messages = [json.loads(line) for line in process.stdout.splitlines()]
                targets = [m for m in messages if m['reason']=='compiler-artifact'
                           and m['target']['name']=='cfs_bpnode_app']
                warnings = [m for m in messages if m['reason']=='compiler-message'
                            and m['message']['level']=='warning']
                ok = (process.returncode==0 and len(targets)==1 and
                      messages[-1].get('success') and
                      set(targets[0]['features'])==set(expected)|{'native-node'})
                records[key] = ('checked' if ok else 'investigate',len(warnings),
                                hashlib.sha256(raw).hexdigest())
                print(len(records),key,*records[key][:2],flush=True)
            writer.writerow([profile+'-'+''.join(settings.values()),profile,*settings.values(),key,
                             ' '.join(sorted(expected+['native-node'])),*records[key]])
            f.flush()
    if len(records)!=138 or any(s!='checked' for s,_,_ in records.values()):
        raise ValueError('review build log')


if __name__=='__main__':
    run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
