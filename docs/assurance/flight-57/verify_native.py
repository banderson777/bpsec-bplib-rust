# SPDX-License-Identifier: Apache-2.0
"""Verify the acquired module evidence and replay the separate workspace qualification."""
import gzip
import hashlib
import json
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

import native_assessment as native
from native_assessment import check, hashed, read

HERE=Path(__file__).resolve().parent
BASE=HERE.parent/'remaining-59'
sys.path.insert(0,str(BASE))
import verify_review as workspace

REV='c0ff28a5b00ed68881ac862dee86612c4f46ef2a'
SHA='eafa528345253a54dc1844876706dea7571039ff37140290f71e3f070c9fd40b'


def source(temp):
    """Use a verified local Git archive or its exact offline counterpart."""
    file=HERE/'source.tar'
    if not file.is_file():
        file=temp/'source.tar'
        file.write_bytes(subprocess.check_output(['git','-C',str(HERE.parents[2]),'archive','--format=tar',REV]))
    check(workspace.digest(file)==SHA,'source pin')
    with tarfile.open(file) as tree:
        src={m.name:tree.extractfile(m).read() for m in tree if m.isfile() and
             (m.name.startswith(('src/','examples/','crypto/','bpsec-kem/','cuda-gcm/','tests/')) or
              m.name in ('Cargo.toml','Cargo.lock','docs/npr7150/probe.sh',
                         'docs/npr7150/complexity/src/runtime.in'))}
    return file,src


def incidents(folder):
    """Keep failed entries separate from the two clean default passes and the complete retry."""
    logs=json.loads((folder/'attempts.json').read_bytes())
    check([x['case'] for x in logs]==['first','serial']+[f'trial-{i}' for i in range(1,26)],'attempts')
    for r in logs:
        failed=int(r['case'] in ('first','trial-11'))
        n=1 if r['case'].startswith('trial-') else 658
        check(hashed(r['sha256']) and r['failed']==failed and r['passed']==n-failed,'attempt count')
        if failed:
            detail=' '.join(r['detail'])
            check('BPNode packet ingress: database is locked' in detail and
                  'secure_epp_tests.rs:57:5' in detail and 'RustBpNode_StartIngress()' in detail,
                  'protected startup failure')
        else:
            check(not r['detail'],'unexpected diagnostic')
    check(logs[1]['sha256']+'  serial.log' in (folder/'run/test-logs.sha256').read_text(),'serial digest')
    first=read(folder/'first-trials.csv')
    complete=read(folder/'run/trials.csv')
    check([r['scenario'] for r in first]==['same','later','stable','limit'] and
          complete[4]['scenario']=='over' and 'recheck_age_at_writer_turn' in
          (folder/'first-error.txt').read_text() and 'status 101' in (folder/'first-error.txt').read_text()
          and len({r['binary_sha256'] for r in first+complete})==1,'custody provenance')
    raw=gzip.decompress((folder/'first-events.gz').read_bytes())
    check(hashlib.sha256(raw).hexdigest()=='fa634d02f3779e8e52fc321c0ed74c818da8c4bbc58605c6710557dee28a829d' and
          workspace.digest(folder/'first-trials.csv')=='07167d8b1e94ff2a2adf0b7542f921318be935beb7cb05caa6609dfdc9ccfb90','excluded trace')
    trace=raw.decode().splitlines()[sum(int(r['events']) for r in first):]
    check(len(trace)==144 and '1084,2,1' in trace and '1085,1,0' in trace and
          not any(r.startswith('864,') for r in trace),'writer turn')
    check('undefined symbol: EC_GROUP_get_curve_GF2m' in (folder/'pilot.txt').read_text(),'ABI pilot')


def replay(src, dest):
    """Keep both full acquisitions separate and account for the lost condition exactly."""
    base, previous, suite = workspace.base, workspace.previous, workspace.suite
    RUN, PLATFORMS = HERE/'run',BASE/'platforms'
    workspace.RUN = base.RUN = suite.ROOT = RUN
    rows, events = workspace.rows, workspace.events
    require = check
    traces=read(BASE/'traces.csv')
    workspace.regressions(src,traces)
    sites=rows('sites')
    check(workspace.digest(RUN/'sites.csv')==workspace.MAP,'site identity')
    summaries=[]
    for stage,target in [('run',2266),('repeat',2267)]:
        folder=HERE/stage
        hashes={key:val for val,key in (r.split('  ') for r in
                  (folder/'decision.sha256').read_text().splitlines())}
        stream=folder/'observations.gz'
        check(hashes['sites.csv']==workspace.MAP and
              suite.digest(gzip.decompress(stream.read_bytes()))==hashes['observations.log'],stage)
        check(suite.decisions.render(sites,events(stream),src)==(folder/'decisions.csv').read_text(),stage)
        measured=read(folder/'decisions.csv')
        result=workspace.audit(sites,events(stream),measured,src,stage)
        check(result[3:5]==[2324,target],result)
        summaries.append(result)
    native.save(dest/'audit.csv','scope events sites conditions paired complete_inputs short_circuit',summaries)
    print('Separate audits',summaries)
    report=rows('decisions')
    workspace.isolated(sites,report,src,traces)
    workspace.contacts.listener_paths(sites,events(RUN/'isolated.gz'),dest)
    workspace.review.check_cases(sites,events(RUN/'isolated.gz'),dest)
    pin, = [line.split()[0] for line in (RUN / 'decision.sha256').read_text().splitlines()
            if line.endswith('  observations.log')]
    base.check_snapshot(gzip.decompress((RUN / 'observations.gz').read_bytes()), rows('snapshot'), pin)
    count = base.check_replay(sites, rows('redirection'), events(RUN / 'redirection.gz'))
    reason = (RUN / 'missing-path.txt').read_text().splitlines()
    require(len(reason) == 2 and reason[0] == 'T653 rejected missing DECISION_FILE at runtime'
            and re.fullmatch('[0-9a-f]{64}  missing.log', reason[1]), 'missing destination')
    print('Events in separate diagnostic files', count)
    base.check_tool(sites, src)
    base.check_child(sites)
    original = previous.RUN, previous.PLATFORMS, previous.MAP, suite.ROOT
    try:
        previous.RUN, previous.PLATFORMS = RUN, PLATFORMS
        previous.MAP, suite.ROOT = workspace.MAP, RUN
        pairs = previous.separate(sites, src)
    finally:
        previous.RUN, previous.PLATFORMS, previous.MAP, suite.ROOT = original
    workspace.review.check_gates(report, src, rows('exclusions'), json.loads((RUN/'features.json').read_bytes()))
    for g in read(BASE/'dispositions.csv'):
        if g['status']=='demonstrated':
            continue
        i,k=map(int,g['condition'].split('.'))
        check(tuple(sorted(g['alternate_pair'].split('/'))) in
              pairs[g['alternate_build'],i].get(k,[]),('separate pair',i,k))
    logs={k:v for v,k in (s.split('  ') for s in (HERE/'handoff/logs.sha256').read_text().splitlines())}
    for n in range(1,4):
        path=HERE/'handoff'/('events'+str(n))
        check(workspace.digest(path)==logs[path.name],'control digest')
        targets=[workspace.contacts.vector(sites,r) for r in
                 (s.split(',') for s in path.read_text().splitlines()) if r[0]=='602']
        check(targets==[(602,'0',0),(602,'1',1)],'handoff pacing pair')


def derive(dest):
    """Recompute build evidence before asking the existing workspace verifier to cross-check."""
    with tempfile.TemporaryDirectory() as tmp:
        file,src=source(Path(tmp))
        build=(HERE/'build-host.txt').read_text().splitlines()
        link=(HERE/'link-host.txt').read_text().splitlines()
        check(build[-3:]==link[-3:] and 'openssl-devel-3.5.10' in link[2] and
              all(hashlib.sha256(src[k]).hexdigest()+'  '+k in build for k in
                  ['Cargo.lock','examples/Makefile.cfs']),'build inputs')
        report=read(HERE/'run/decisions.csv')
        before=read(BASE/'run/decisions.csv')
        repeated=read(HERE/'repeat/decisions.csv')
        check(set(native.gaps(repeated))==set(native.gaps(before)),'repeat scope')
        check([(r['id'],r['paths']) for r,t in zip(report,repeated,strict=True)
               if r['scope']=='candidate' and
               workspace.review.operands(r)!=workspace.review.operands(t)]==[('602','0=0')],
              'primary delta')
        check(report[602]['expression_sha256']==before[602]['expression_sha256'] and
              before[602]['paths']==repeated[602]['paths']=='0=0 1=1','pacing identity')
        native.derive(HERE,dest,before,read(BASE/'flight.csv'),src)
        incidents(HERE)
        replay(src,dest)


def verify(write=False):
    """Recreate every derived table and verify the complete public manifest."""
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)
        derive(dest)
        for file in dest.iterdir():
            target=HERE/file.name
            if write:
                shutil.copyfile(file,target)
            check(file.read_bytes()==target.read_bytes(),target)
    files=sorted(p for p in HERE.rglob('*') if p.is_file() and '__pycache__' not in p.parts
                 and p.name not in ('source.tar','SHA256SUMS'))
    manifest=''.join(f'{workspace.digest(p)}  {p.relative_to(HERE)}\n' for p in files)
    if write:
        (HERE/'SHA256SUMS').write_text(manifest)
    check((HERE/'SHA256SUMS').read_text()==manifest,'manifest')
    print('Verified',len(files),'files')


if __name__=='__main__':
    if sys.argv[1:] not in ([],['--write']):
        raise SystemExit('usage: verify_native.py [--write]')
    verify(bool(sys.argv[1:]))
