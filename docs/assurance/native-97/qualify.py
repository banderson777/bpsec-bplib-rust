# SPDX-License-Identifier: Apache-2.0
"""Check the pinned build, startup controls, four workspace streams and each ELF separately."""
import gzip
import hashlib
from pathlib import Path
import shutil
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'native-95'))
from stage import check_evidence
import bind
import gains
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'native-96'))
import ledger
import recovery_ledger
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
REV = '59330af71e73f119107f482f59dbc4e84deecc9b'
ARCHIVE = '52c7c73bcd5d16eeebb4f2caba7a88e78ace07c2d3a6626a5108257c8ca91989'


def inputs():
    """Compare production sources and marker-control inputs to the exact public predecessor."""
    check_evidence(HERE,HERE.parents[2],REV,2955,0)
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
    """Audit individual original streams. Retain all coverage deviations by run."""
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
        expected=[2265,1601,664] if stage=='confirm1/summary' else [2267,1602,665]
        check(result[2:]==[2038,2324]+expected,stage)
        if result[4]==2267:
            check(set(baseline.native.gaps(report))==set(baseline.native.gaps(reference)),stage)
        scores.append(result)
        for a,b in zip(reference,report,strict=True):
            check(all(a[k]==b[k] for k in ('id','kind','file','shape','scope','conditions',
                                         'expression_sha256')),('predicate drift',b['id']))
            if b['scope']=='candidate' and workspace.review.operands(a)!=workspace.review.operands(b):
                changes.append([stage,b['id'],b['file'],b['line'],a['paths'],b['paths']])
    check(changes==[
        ['confirm1/summary','632','examples/support/egress.rs','637','0=1 1=0','0=1'],
        ['confirm1/summary','635','examples/support/egress.rs','650','00=0 01=1 1-=1','00=0 01=1']],
        ('workspace drift',changes))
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
    initial_delays(binary,dest)
    busy.check(unpack(HERE/'writer.json.gz'),binary)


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


def initial_delays(binary,dest):
    """Retain every earlier retry under load, including the late 685 ms trial."""
    import sync_trials as timing
    records = unpack(HERE/'sync/initial.json.gz')
    rows = []
    failures = []
    for r,case in zip(records,timing.plan(),strict=True):
        build,delay,index = case
        check((r['build'],r['delay'],r['attempt'])==case and
              r['binary']==(binary if build=='after' else timing.BEFORE),'early timing identity')
        observations = timing.measure(r)
        if build=='after' and (observations[-1]=='ACK')!=(delay<750):
            failures.append((case,observations[-3]))
        if not delay:
            check(observations[-1]=='ACK','ordinary timing')
        rows.append([*case,*observations,timing.digest(r['trace'].encode()),timing.digest(r['log'].encode())])
    check(failures==[(('after',685,8),983143)],'first series anomaly')
    save(dest/'initial-timing.csv',(HERE/'sync/trials.csv').read_text().splitlines()[0].replace(',',' '),rows)


def interrupted_log():
    """Keep the unscorable TCPCL observation separate from the 160-case rerun."""
    records = unpack(HERE/'initial-pairs.json.gz')
    final = unpack(HERE/'reproductions.json.gz')
    def key(row):
        """Match the original process to its repeat without relying on thread order."""
        return tuple(row[k] for k in ('configuration','role','trial','case','module'))
    check(len(records)==160 and sorted(map(key,records))==sorted(map(key,final)), 'initial inventory')
    failures = []
    for row in records:
        name,role,trial,case,_ = key(row)
        try:
            baseline.native.check_case(case,row,role,set(name.split('-')[1:]))
        except ValueError as exc:
            check(str(exc)==str(('listener or store','delivery','tcpcl')),'unexpected startup anomaly')
            check('BPNode bound ingress ' in row['log'] and
                  re.search(r'BPNode bound ingress [^\n]+APPS_INIT state\n[^\n]+OPERATIONAL state\n127\.0\.0\.1:\d+\n', row['log'])
                  and row['outcome']=='ready' and row['eras']==[[1,1]],'missing interleaved line')
            failures.append((name,role,trial,case))
    check(failures==[('dev-epp-ltp-software-tcpcl','delivery',10,'tcpcl')],
          'unexpected incomplete observations')


def verify(write=False):
    """Fail closed on missing cases, altered clocks, configuration drift or cross-image credit."""
    interrupted_log()
    src = inputs()
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp)
        with patch.object(old,'HERE',HERE):
            old.gates(src['examples/cfs_bpnode_app.c'].decode(),dest)
            # Audit all four streams above. Use the two matching repeats for the 57 primary gaps.
            for stage in ('repeat','confirm2/summary'):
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
        # The legacy adapter assumes confirm1 is the matching repeat.
        # Use this campaign's actual repeat/ directly for the workspace
        # comparison column. No workspace event can contribute to an ELF.
        from score_native import score
        def compare_repeat(view,output):
            """Require identical module inputs before selecting this campaign's comparator."""
            for item in view.iterdir():
                if item.name!='repeat':
                    check(item.samefile(HERE/item.name),item.name)
            score(HERE,output)
        with patch.object(gains,'score',compare_repeat):
            gains.replay(HERE,dest)
        ledger.ledger(HERE,dest)
        recovery_ledger.ledger(HERE,dest)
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
