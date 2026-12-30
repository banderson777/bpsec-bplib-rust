# SPDX-License-Identifier: Apache-2.0
"""Measure the STCP-only configuration without mixing feature sets."""
import csv
import gzip
import io
import json
import os
from pathlib import Path
import subprocess
import sys

from collect import check
from decisions import render

CASES = {
    'base': {},
    'tls': {'TCPCL_TLS_CA': 'unused'},
    'count': {'TCPCL_SESSION_BUNDLES': '33'},
    'timeout': {'TCPCL_TIMEOUT_MS': '4294967296'},
    'identity': {'TCPCL_LOCAL_EID': 'ipn:20.0', 'TCPCL_PEER_EID': 'ipn:10.0'},
    'plain': {},
    'pq': {},
}


def ledger(sites, entries, sources):
    groups = {key: [] for key in CASES}
    for name, *event in entries:
        groups[name].append(event)
    check(all(groups.values()), 'missing reduced build scenario')
    table = render(sites, (event for group in groups.values() for event in group), sources)
    rows = list(csv.DictReader(io.StringIO(table)))
    result = io.StringIO()
    writer = csv.DictWriter(result, fieldnames=rows[0], lineterminator='\n')
    writer.writeheader()
    writer.writerows(row for row in rows if row['paths'])
    return result.getvalue()


def run(out):
    work = out/'reduced'
    work.mkdir()
    raw = work/'events'
    env = {k:v for k,v in os.environ.items() if not k.startswith(('RUST_BPNODE_', 'BPNODE_'))}
    env.update(DECISION_FILE=str(raw), CARGO_TARGET_DIR=str(work/'target'),
               CARGO_BUILD_JOBS='2', RUSTFLAGS='-A unused-parens')
    flags = ['--offline','--locked','--no-default-features','--features',
             'software,stcp,handoff-batching','--message-format=json']

    def build(*args):
        proc = subprocess.run(['cargo',*args,*flags], cwd=out/'probe', env=env, check=True,
                              stdout=subprocess.PIPE, text=True)
        path, = [obj['executable'] for obj in map(json.loads,proc.stdout.splitlines())
                 if obj.get('executable') and obj['target']['name']==args[-1]]
        return path

    test = build('test','--no-run','--example','cfs_bpnode_app')
    endpoint = build('build','--example','full_endpoint')
    data = io.StringIO()
    writer = csv.writer(data,lineterminator='\n')
    raw.touch(exist_ok=False)
    with raw.open() as stream:
        for name, fields in CASES.items():
            cwd = work/name
            cwd.mkdir()
            settings = dict(env, DTN_REDUCED_CASE=name)
            settings.update({'RUST_BPNODE_'+k:v for k,v in fields.items()})
            if name in ('plain','pq'):
                cmd = [endpoint,'sink','127.0.0.1:0','2']
                if name=='pq':
                    settings['BPNODE_DEMO_PQ']='1'
            else:
                cmd = [test,'--exact','reduced::stcp_only_policy_and_handoff']
            proc = subprocess.run(cmd, cwd=cwd, env=settings, timeout=15, text=True, capture_output=True)
            if name in ('plain','pq'):
                check(proc.returncode==1 and ('build with --features pq' in proc.stderr)==(name=='pq')
                      and not (cwd/'ready').exists(), (name,proc.stderr))
            else:
                check(proc.returncode==0 and '1 passed; 0 failed' in proc.stdout,
                      (name,proc.stdout,proc.stderr))
            for event in csv.reader(stream):
                writer.writerow([name,*event])
    with (out/'summary/decisions.csv').open() as f:
        sites=list(csv.DictReader(f))
    sources={r['file']:(out/'rust'/r['file']).read_bytes() for r in sites}
    result=ledger(sites,csv.reader(io.StringIO(data.getvalue())),sources)
    (work/'reduced.gz').write_bytes(gzip.compress(data.getvalue().encode('ascii'),mtime=0))
    (work/'reduced.csv').write_text(result)


if __name__=='__main__':
    run(Path(sys.argv[1]).resolve())
