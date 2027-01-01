# SPDX-License-Identifier: Apache-2.0
"""Check the pinned build, startup controls, four workspace streams and each ELF separately."""
import gzip
import hashlib
from pathlib import Path
import shutil
import sys
import tempfile
from unittest.mock import patch

from stage import check_evidence
import bind
import gains
import verify_sync as old
import assess_starts
import json
import re
from verify_concurrent import (MAP,workspace,read,previous,pacing,CASES,diagnostics,intervals,
                               deadlines,sync_evidence,busy)
from verify_sync import hashed
from verify_sync import baseline, check, save, unpack

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE.parent/'flight-mcdc-94'
REV = 'abb9d9ae26aafbe3eb9a86a049c6610cb90b1c95'
ARCHIVE = 'a785048decb7e6766e4f1fb2974e15a7f88f3e0b92beee4d0eb5e9bfdb80e14c'


def inputs():
    """Compare production sources and marker-control inputs to the exact public predecessor."""
    check_evidence(HERE,HERE.parents[2],REV,2790,0)
    with patch.multiple(baseline, HERE=HERE, REV=REV, SHA=ARCHIVE):
        src = baseline.sources()
    check(old.sources()==src,'application sources changed')
    for name in ('markers.json.gz','traces.csv'):
        check((HERE/name).read_bytes()==(PREVIOUS/name).read_bytes(),name)
    reference = unpack(PREVIOUS/'images.json.gz')
    for name,record in unpack(HERE/'images.json.gz').items():
        for field in ('sources','command','selections','script_sha256','flags','openssl_cfg','resolved'):
            check(record[field]==reference[name][field],(name,field))
    return src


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
        expected=[2264,1600,664] if stage=='repeat' else [2267,1602,665]
        check(result[2:]==[2038,2324]+expected,stage)
        if stage!='repeat':
            check(set(baseline.native.gaps(report))==set(baseline.native.gaps(reference)),stage)
        scores.append(result)
        for a,b in zip(reference,report,strict=True):
            check(all(a[k]==b[k] for k in ('id','kind','file','shape','scope','conditions',
                                         'expression_sha256')),('predicate drift',b['id']))
            if b['scope']=='candidate' and workspace.review.operands(a)!=workspace.review.operands(b):
                changes.append([stage,b['id'],b['file'],b['line'],a['paths'],b['paths']])
    check([(r[0],r[1]) for r in changes]==[('repeat',i) for i in ['632','635','1182']],'drift')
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


def loaded_controls(dest):
    """Preserve the complete competing-load series separately from the strict acceptance run."""
    import sync_trials
    loaded = unpack(HERE/'first-sync.json.gz')
    accepted = unpack(HERE/'sync/observations.json.gz')
    rows = []
    misses = []
    for observation, expected, case in zip(loaded, accepted, sync_trials.plan(), strict=True):
        build, delay, attempt = case
        check(tuple(observation[k] for k in ('build','delay','attempt')) == case
              and observation['binary'] == expected['binary'], ('loaded trial',case))
        data = sync_trials.measure(observation)
        if build == 'after' and delay == 685 and data[-1] == 'EOF':
            misses.append(attempt)
        else:
            check(data[-1] == ('ACK' if delay == 0 or (build == 'after' and delay < 750)
                               else 'EOF'), ('loaded outcome', case))
        rows.append([*case, *data])
    check(misses == [2,4,8], ('loaded misses', misses))
    save(dest/'loaded.csv','build delay_ms attempt writes connect_to_initial_us to_refusal_us '
         'until_retry_us retry_to_sync_us connect_to_ack_us refusal_us admission_us worker_us outcome',
         rows)


def observations():
    """Retain the entire interrupted wave and verify the two inconclusive observations."""
    rows=unpack(HERE/'first-boots.json.gz')
    missing=[r for r in rows if r['outcome']=='inconclusive']
    check(len(rows)==928 and len(missing)==2 and old.assess_sync.overlap(*missing)>0,'partial trial')
    for r in rows:
        check(hashlib.sha256(r['log'].encode('latin1')).hexdigest()==r['published_sha256'],'log digest')
    for r in missing:
        check(r['alive'] and r['core_us'] is not None and r['decision_us'] is None and
              r['end_ns']-r['start_ns']>=12_000_000_000 and
              'RUST_BPNODE __flush_workqueue' in r['samples'][-1][1], 'inconclusive start')


def check_pairs(records,current,prior,dest):
    """Compare the earlier C shim re-linked twice against this run's actual Rust archives."""
    controls = read(HERE/'controls.csv')
    expected = {(n,r) for n in old.assess_sync.NAMES for r in ('default','delivery')}
    check(len(controls)==4 and {(v['configuration'],v['role']) for v in controls}==expected,
          'old control inventory')
    actual = {}
    for v in controls:
        name,role = v['configuration'],v['role']
        check(v['old_source']==baseline.SHA and hashed(v['before']) and
              v['before']==v['relinked_before']!=v['after'] and v['archive']==current[name]['sha256']
              and v['after']==current[name][role]['sha256'],'re-linked paired control')
        if v['archive']==prior[name]['sha256']:
            check(v['before']==prior[name][role]['sha256'], 'historical control')
        actual.setdefault(name,{})[role] = dict(sha256=v['before'])
    return ORIGINAL_PAIRS(records,current,actual,dest)


ORIGINAL_PAIRS = old.assess_sync.pairs


def verify(write=False):
    """Fail closed on missing cases, altered clocks, configuration drift or cross-image credit."""
    src = inputs()
    observations()
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp)
        with patch.object(old,'HERE',HERE):
            old.gates(src['examples/cfs_bpnode_app.c'].decode(),dest)
            # Use both independent confirmations for the repeatable build dispositions.
            for stage in ('confirm1/summary','confirm2/summary'):
                def compare(path):
                    """Compare the primary against each independent confirmation."""
                    if path==HERE/'repeat/decisions.csv':
                        path=HERE/stage/'decisions.csv'
                    return read(path)
                with patch.object(baseline,'read',compare):
                    old.coverage_scope(dest)
            old.coverage_delta(src,dest)
        with patch.multiple(baseline,HERE=HERE,assess_starts=old.assess_sync), \
             patch.object(old.check_boot,'check_image',old.elf_sync.check_image), \
             patch.multiple(baseline.native,check_image=old.elf_sync.check_image,
                            CORE=bind.CORE,FLAGS=bind.FLAGS), \
             patch.object(assess_starts,'CORE',bind.CORE), \
             patch.multiple(old.assess_sync,CORE=bind.CORE,pairs=check_pairs):
            baseline.boots(src,dest)
            effects(src,dest)
        loaded_controls(dest)
        gains.replay(HERE,dest)
        for file in dest.iterdir():
            target = HERE/file.name
            if write:
                shutil.copyfile(file,target)
            decode = gzip.decompress if file.suffix=='.gz' else bytes
            check(decode(target.read_bytes())==decode(file.read_bytes()),file.name)
    files = sorted(p for p in HERE.rglob('*') if p.is_file() and '__pycache__' not in p.parts
                   and p.name not in ('source.tar','SHA256SUMS'))
    manifest = ''.join(f'{baseline.workspace.digest(p)}  {p.relative_to(HERE)}\n' for p in files)
    if write:
        (HERE/'SHA256SUMS').write_text(manifest)
    check((HERE/'SHA256SUMS').read_text()==manifest,'manifest')


if __name__ == '__main__':
    verify(sys.argv[1:]==['--write'])
