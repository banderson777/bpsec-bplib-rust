# SPDX-License-Identifier: Apache-2.0
"""Verify all four acquisitions, the uninstrumented native matrix and the new probe matrix."""
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'boot-sync'))
import verify_sync as old
from verify_sync import baseline,check,save,hashed,unpack
from verify_concurrent import (MAP,workspace,read,previous,pacing,CASES,diagnostics,intervals,deadlines,
                               sync_evidence,busy)
import score_native


def effects(src,dest):
    """Audit individual original streams. Enforce the observed three-operand difference exactly."""
    run=HERE/'run'
    base,suite=workspace.base,workspace.suite
    workspace.RUN=base.RUN=suite.ROOT=run
    rows,events=workspace.rows,workspace.events
    traces=read(HERE/'traces.csv')
    workspace.regressions(src,traces)
    sites=rows('sites')
    check(workspace.digest(run/'sites.csv')==baseline.MAP,'site identity')
    reference=read(old.PRIOR/'run/decisions.csv')
    scores=[]
    changes=[]
    for stage in ('run','repeat','confirm1/summary','confirm2/summary'):
        folder=HERE/stage
        hashes={k:v for v,k in [s.split('  ') for s in (folder/'decision.sha256').read_text().splitlines()]}
        stream=folder/'observations.gz'
        check(hashes['sites.csv']==baseline.MAP and
              suite.digest(gzip.decompress(stream.read_bytes()))==hashes['observations.log'],stage)
        check(suite.decisions.render(sites,events(stream),src)==(folder/'decisions.csv').read_text(),stage)
        report=read(folder/'decisions.csv')
        result=workspace.audit(sites,events(stream),report,src,stage)
        expected=[2264,1600,664] if stage=='run' else [2267,1602,665]
        check(result[2:]==[2038,2324]+expected,stage)
        if stage!='run':
            check(set(baseline.native.gaps(report))==set(baseline.native.gaps(reference)),stage)
        scores.append(result)
        for a,b in zip(reference,report,strict=True):
            check(all(a[k]==b[k] for k in ('id','kind','file','shape','scope','conditions',
                                         'expression_sha256')),('predicate drift',b['id']))
            if b['scope']=='candidate' and workspace.review.operands(a)!=workspace.review.operands(b):
                changes.append([stage,b['id'],b['file'],b['line'],a['paths'],b['paths']])
    check([(r[0],r[1]) for r in changes]==[('run',i) for i in ['632','635','1182']],'drift')
    save(dest/'audit.csv','scope events sites conditions paired complete_inputs short_circuit',scores)
    save(dest/'changes.csv','scope id file line prior_paths new_paths',changes)
    print('Workspace effects',scores)
    # Preserve the independent snapshot, isolation, timing and fault gates from verify_concurrent.
    report = rows('decisions')
    with patch.object(previous,'HERE',HERE):
        previous.check_isolation(sites,report,src,traces)
    workspace.contacts.listener_paths(sites,events(run/'isolated.gz'),dest)
    workspace.review.check_cases(sites,events(run/'isolated.gz'),dest)
    # Site 238 is still gated by !tcpcl. Verify its relocated attribute
    # against the measured source without moving the historical baseline.
    with patch.dict(workspace.review.EXCLUDED, {238:(3100,'!tcpcl')}):
        workspace.review.check_gates(report,src,rows('exclusions'),json.loads((run/'features.json').read_bytes()))
    pin, = [s.split()[0] for s in (run/'decision.sha256').read_text().splitlines()
            if s.endswith('  observations.log')]
    base.check_snapshot(gzip.decompress((run/'observations.gz').read_bytes()),rows('snapshot'),pin)
    base.check_replay(sites,rows('redirection'),events(run/'redirection.gz'))
    reason = (run/'missing-path.txt').read_text().splitlines()
    check(len(reason)==2 and reason[0]=='T653 rejected missing DECISION_FILE at runtime'
          and re.fullmatch('[0-9a-f]{64}  missing.log',reason[1]),'missing destination')
    base.check_tool(sites,src)
    base.check_child(sites)
    for name,module in [('boundary',suite.injection),('reduced',suite.variant)]:
        check(module.ledger(sites,events(run/(name+'.gz')),src)==(run/(name+'.csv')).read_text(),name)
    check((run/'modes.sha256').read_text().splitlines()==[MAP+'  ../sites.csv']+
          [workspace.digest(run/name)+'  '+name for name in ('mode-stcp.gz','mode-tcpcl.gz')],'modes')
    plain = (run/'plain.txt').read_text()
    check(MAP+'  sites.csv' in plain and suite.digest(gzip.decompress(
          (run/'plain.gz').read_bytes()))+'  plain.log' in plain,'plain identity')
    for name in ('plain','mode-stcp','mode-tcpcl'):
        count = 0
        for event in events(run/(name+'.gz')):
            workspace.contacts.vector(sites,event[-3:])
            count += 1
        check(count>0,name)
    # Isolated attribution comes from the suite's own T648 procedure.
    procedure, = [r for r in rows('isolated') if r['trace']=='T648']
    check(procedure['procedure']==pacing.BOUNDARY and '602.1' in procedure['site_operands'].split(),
          'isolated procedure pairing')
    pacing.check_boundary([','.join(row[1:]) for row in events(run/'isolated.gz') if row[0]=='T648'])
    with patch.object(previous,'HERE',HERE):
        previous.review_pacing(src,sites,dest)
    binary, = {r['binary_sha256'] for r in read(HERE/'stress.csv') if r['test']==CASES[1][1]}
    quiet = read(HERE/'quiet.csv')
    check([(r['test'],r['attempt']) for r in quiet] ==
          [(test,str(i)) for test,n in [(CASES[1][1],50),
           ('qualification::bounded_duplex_and_return_path',25)] for i in range(1,n+1)]
          and all(r['exit']==r['busy']=='0' and r['binary_sha256']==binary
                  and hashed(r['log_sha256']) for r in quiet),'quieter comparison')
    diagnostics('quiet',quiet,'log_sha256')
    extra = (HERE/'admission/transcript.log').read_text()
    check('4 passed; 0 failed; 0 ignored' in extra and
          set(re.findall(r'^test (\w+) \.\.\. ok$',extra,re.M))=={
             'classify_existing_outbox','ordinary_errors_still_abort',
             'refuse_consumed_multi_segment_then_continue','release_is_atomic_across_groups'},
          'admission controls')
    identities = (HERE/'admission/linked.sha256').read_text().splitlines()
    check(len(identities)==3 and all(hashed(line.split()[0]) for line in identities)
          and identities[-1].endswith('  controls'),'linked libraries')
    timings = read(HERE/'timing.csv')
    check([r['trial'] for r in timings]==list(map(str,range(1,31))),'timing inventory')
    logs = unpack(HERE/'timing.json.gz')
    for row,log in zip(timings,logs,strict=True):
        raw = log.encode()
        values = [int(row[k]) for k in ['setup_syncs','setup_us','connect_to_first_us',
                                        'to_refusal_us','until_retry_us','to_ack_us']]
        check(values==intervals(raw) and row['binary_sha256']==binary and
              row['trace_sha256']==hashlib.sha256(raw).hexdigest() and
              values[0]==9 and 0<sum(values[2:])<750000 and
              sum(values[1:])<(int(row['elapsed_ms'])+1)*1000,'timing observation')
    for folder in [HERE,HERE/'early']:
        deadlines(read(folder/'deadline.csv'),binary,False,folder)
    with patch.object(previous,'HERE',HERE):
        previous.signal_evidence(binary,dest)
    sync_evidence(binary,dest)
    busy.check(unpack(HERE/'writer.json.gz'),binary)


def initial_timing():
    """Preserve the rejected series and identify the single short delay without rescoring it."""
    targeted=unpack(HERE/'first-reproductions.json.gz')
    bad=[r for r in targeted if 'trace' not in r]
    check(len(targeted)==160 and len(bad)==1 and bad[0]['trial']==9
          and bad[0]['case']=='stcp' and 'Text file busy' in bad[0]['log']
          and bad[0]['core_us'] is None and bad[0]['outcome']=='inconclusive','first launch')
    rows=unpack(HERE/'first-pairs.json.gz')
    images=unpack(HERE/'images.json.gz')
    old_images=unpack(old.PRIOR/'images.json.gz')
    misses=[]
    for row in rows:
        reference=images if row['build']=='after' else old_images
        check(row['module']==reference[row['configuration']]['default']['sha256'],'initial image')
        old.assess_sync.observation(row,'ready')
        try:
            old.assess_sync.syncs(row)
        except ValueError as error:
            check(str(error)=='injected duration','initial sync failure')
            misses.append((row['build'],row['trial'],row['delay_ms']))
            check('(DELAYED) <0.038901>' in row['syscalls'],'short trace')
    check(len(rows)==48 and misses==[('after',2,40)],'initial delay result')


def verify(write=False):
    """Check each flight build and every retained qualification gate before publication."""
    src=old.sources()
    initial_timing()
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)
        with patch.object(old,'HERE',HERE):
            old.scope(src,dest)
            old.gates(src['examples/cfs_bpnode_app.c'].decode(),dest)
            old.coverage_delta(src,dest)
        with patch.multiple(baseline,HERE=HERE,assess_starts=old.assess_sync), \
             patch.object(old.check_boot,'check_image',old.elf_sync.check_image), \
             patch.object(baseline.native,'check_image',old.elf_sync.check_image):
            baseline.boots(src,dest)
            effects(src,dest)
        # Apply the historical disposition checker to the three matching replays.
        # The first run's additional gaps remain explicit in changes.csv.
        with patch.object(old,'HERE',HERE):
            for stage in ('repeat','confirm1/summary','confirm2/summary'):
                def read_replay(path):
                    """Select a named replay while retaining the reference disposition ledger."""
                    if path==HERE/'run/decisions.csv':
                        path=HERE/stage/'decisions.csv'
                    return read(path)
                with patch.object(baseline,'read',read_replay):
                    old.coverage_scope(dest)
        score_native.score(HERE,dest)
        for file in dest.iterdir():
            target=HERE/file.name
            if write:
                shutil.copyfile(file,target)
            decode=gzip.decompress if file.suffix=='.gz' else bytes
            check(decode(target.read_bytes())==decode(file.read_bytes()),file.name)
    files=sorted(p for p in HERE.rglob('*') if p.is_file() and '__pycache__' not in p.parts
                 and p.name not in ('source.tar','SHA256SUMS'))
    manifest=''.join(f'{workspace.digest(p)}  {p.relative_to(HERE)}\n' for p in files)
    if write:
        (HERE/'SHA256SUMS').write_text(manifest)
    check((HERE/'SHA256SUMS').read_text()==manifest,'manifest')


if __name__=='__main__':
    verify(sys.argv[1:]==['--write'])
