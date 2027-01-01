# SPDX-License-Identifier: Apache-2.0
"""Recompute boot, stress and qualification results from independently checked ledgers."""
from timing import intervals
import sync_trials
from collections import Counter, defaultdict
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
STARTUP = HERE.parent/'startup-recovery'
sys.path.insert(0, str(STARTUP))
PREVIOUS = HERE.parent/'egress-pacing'
sys.path.insert(0,str(PREVIOUS))
sys.path.insert(0,str(HERE.parent/'tcpcl-admission'))
import busy
import mutations
import pacing
from verify_admission import deadlines, signals
from stress import CASES
from verify_startup import challenge, trials
FLIGHT = HERE.parent/'flight-57'
BASE = HERE.parent/'remaining-59'
sys.path.insert(0, str(FLIGHT))
import native_assessment as native
from native_assessment import check, hashed, read, save, unpack
from verify_native import workspace
from check_boot import inspect

REV = 'd85a3a5b06c6ceb98890f53d70842d083aa14ff3'
SHA = 'ed60de1e8d77dbd08ef9ce20f171efcf6757c92ddb3b3f001f5702454a409461'
MAP = '1d5a2b774dd6cddde081eacc1f29a41c1893034fb201e61a4114b8d7baa201b0'


def sources():
    """Validate the exact source including replay tools, online or from the offline archive."""
    archive = HERE/'source.tar'
    raw = archive.read_bytes() if archive.is_file() else subprocess.check_output(
        ['git','-C',str(HERE.parents[2]),'archive','--format=tar',REV])
    check(hashlib.sha256(raw).hexdigest()==SHA,'source revision')
    import io
    with tarfile.open(fileobj=io.BytesIO(raw)) as tree:
        return {m.name:tree.extractfile(m).read() for m in tree if m.isfile() and
                (m.name.startswith(('src/','examples/','crypto/','bpsec-kem/','cuda-gcm/','tests/'))
                 or m.name in ('Cargo.toml','Cargo.lock','docs/npr7150/probe.sh',
                               'docs/npr7150/complexity/src/runtime.in','docs/qualification-91/replay.py'))}


def history(modules):
    """Check the complementary campaigns separately from the first boots."""
    module = modules[native.ANOMALY]['delivery']['sha256']
    challenge(unpack(HERE/'after-lock.json.gz'), module, 50, True, 0)
    challenge(unpack(HERE/'retry.json.gz'), module, 50, False, 0)
    final = read(HERE/'stress.csv')
    trials(final)
    pressure = read(HERE/'pressure.csv')
    expected = [(r['attempt'],r['exit'],r['log_sha256']) for r in final if r['test']==CASES[1][1]]
    check([(r['attempt'],r['exit'],r['sha256']) for r in pressure]==expected,'forwarding diagnostics')
    diagnostics('pressure',pressure,'sha256')


def diagnostics(stage,rows,digest):
    """Validate the original per-process logs, including recovered forwarding pressure."""
    for row,log in zip(rows,unpack(HERE/f'{stage}-logs.json.gz'),strict=True):
        check(row[digest]==hashlib.sha256(log.encode()).hexdigest() and row['exit']=='0'
              and '1 passed; 0 failed; 0 ignored;' in log and
              int(row['busy'])==log.count('database is locked')==0 and
              int(row['backpressure'])==log.count('Rust BPNode forward: operation would block'),
              (stage,row['attempt']))


def boots(src,dest):
    """Validate all module inputs, both native wrappers and the complete first-pass matrix."""
    build = (HERE/'build-host.txt').read_text().splitlines()
    link = (HERE/'link-host.txt').read_text().splitlines()
    check(build[-3:]==link[-3:] and 'openssl-devel-3.5.10' in link[2] and
          all(hashlib.sha256(src[k]).hexdigest()+'  '+k in build for k in
              ['Cargo.lock','examples/Makefile.cfs']), 'build inputs')
    inspect(HERE)
    modules = unpack(HERE/'images.json.gz')
    markers = unpack(HERE/'markers.json.gz')
    configs = native.configs()
    missing = native.gaps(read(BASE/'run/decisions.csv'))
    check(len(modules)==138 and len(markers)==276,'image inventory')
    aliases = read(HERE/'relinked.csv')
    check(len(aliases)==372 and {(r['selection'],r['wrapper'],r['configuration'],r['sha256'])
          for r in aliases}=={(s,role,k,modules[k][role]['sha256']) for k,v in configs.items()
          for s in v for role in native.ROLES},'alias relink')
    ledger,images = [],[]
    for name,selectors in sorted(configs.items()):
        item = modules[name]
        native.check_build(name,item,selectors,src,markers,missing)
        for role in native.ROLES:
            obj = item[role]
            result = native.check_image(name,role,obj)
            images.append([name,' '.join(selectors),role,item['sha256'],obj['sha256'],obj['size'],
                           len(result),sum(v=='ready' for v in result.values())])
            for case,outcome in sorted(result.items()):
                boot = obj['boots'][case]
                check('database is locked' not in '\n'.join(boot['trace']), 'boot lock')
                ledger.append([name,role,case,outcome,int(boot['inbox']),int(boot['boot']),boot['startup']])
    check(len({r[4] for r in images})==276 and
          Counter(r[3] for r in ledger)=={'ready':588,'refused':408},'native totals')
    save(dest/'modules.csv','configuration selections wrapper archive_sha256 module_sha256 bytes boots ready',images)
    save(dest/'boots.csv','configuration wrapper case outcome inbox boot_db trace_sha256',ledger)
    history(modules)
    interrupted(modules)

def interrupted(modules):
    """Account separately for the two stopped cFE batches, including partial results."""
    folder=HERE/'interrupted'
    prior=unpack(folder/'images.json.gz')
    check(len(prior)==86 and set(prior)<set(modules),'partial native inventory')
    counts=Counter()
    for name,item in prior.items():
        for role in native.ROLES:
            check(item[role]['sha256']==modules[name][role]['sha256'],'relinked identity')
            counts.update(native.check_image(name,role,item[role]).values())
    check(counts=={'ready':367,'refused':258},'partial boot outcomes')
    for n in (2,3):
        log=(folder/f'part{n}.txt').read_text()
        check('Startup Sync failed' in log and 'entering OPERATIONAL state' in log
              and 'command pipe ready' not in log and 'called CFE_ES_ExitApp' not in log,
              'incomplete native startup')
    print('Earlier interrupted batches: 625 complete checks and two unresolved startup observations')


def signal_evidence(binary,dest):
    """Verify the prior EOF and require every revised process to pass in its own series."""
    previous=read(PREVIOUS/'signals.csv')
    failed, = [r for r in previous if r['exit']!='0']
    log=unpack(PREVIOUS/'signal-logs.json.gz')[previous.index(failed)]
    check(failed['scenario']=='busy' and failed['attempt']=='82' and failed['exit']=='101'
          and failed['binary_sha256']==sync_trials.BEFORE
          and failed['log_sha256']==sync_trials.digest(log.encode())==
          'd3a43407aa873fc4299ca9733ba4d2be142575ce430aed1b1490e10e9f033426'
          and 'UnexpectedEof' in log and 'cfs_bpnode_app.rs:8508:34' in log,'trial 82')
    ledger=[]
    for stage,folder in [('early',HERE/'early'),('concurrent',HERE),('repeat',HERE/'recovery')]:
        rows=read(folder/'signals.csv')
        signals(rows,binary,folder)
        for row in rows:
            ledger.append([stage,row['attempt'],row['scenario'],row['elapsed_ms'],row['exit'],row['log_sha256']])
    check(len(ledger)==390 and all(r[4]=='0' for r in ledger),'T462 outcome')
    save(dest/'signal-outcomes.csv','series attempt scenario process_ms exit log_sha256',ledger)
    print('All 390 T462 process exits and transcripts verified')


def sync_evidence(binary,dest):
    """Recompute the timing and wire ledger, including each deliberately late outcome."""
    raw=unpack(HERE/'sync/observations.json.gz')
    check(sync_trials.score(raw,binary)==(HERE/'sync/trials.csv').read_text(),'sync trials')
    pilot=unpack(HERE/'sync/pilot.json.gz')
    check([(r['build'],r['delay']) for r in pilot]==[
          ('before',0),('after',0),('before',685),('after',685),('after',800)],'pilot cases')
    check([sync_trials.measure(r)[-1] for r in pilot]==['ACK','ACK','EOF','ACK','EOF']
          and all(r['binary']==(sync_trials.BEFORE if r['build']=='before' else binary) for r in pilot),
          'pilot identity and results')
    table=read(HERE/'sync/trials.csv')
    summary=[]
    for delay in ['0','685','800']:
        for build in ['before','after']:
            selected=[r for r in table if r['delay_ms']==delay and r['build']==build]
            if not selected:
                continue
            for field in ['connect_to_initial_us','retry_to_sync_us','connect_to_ack_us','admission_us']:
                values=[int(r[field]) for r in selected if r[field]]
                if values:
                    summary.append([build,delay,len(selected),sum(r['outcome']=='ACK' for r in selected),
                                    field,len(values),min(values),round(sum(values)/len(values),2),max(values)])
    save(dest/'timing-summary.csv','build delay_ms trials acknowledged metric samples minimum mean maximum',summary)


def check_selection(source, records):
    """Check T648's original immutable input triples and the new automatic pacing calls."""
    body = source.decode().split('fn packet_handoff_writer_selection() {',1)[1].split('\n    }',1)[0]
    # The direct input is short circuited on the last case. Verify it in the
    # test source and leave the recorded partial vector exactly as acquired.
    selector = ('for(ltp,direct,expected)in[(false,false,false),(false,true,true),'
                '(true,false,true),]{assert_eq!(coordinate_packet_handoff(ltp,direct),expected);}')
    check(''.join(body.split()).count(selector)==1, 'selector input binding')
    check([e for e in records if e[0]=='605']==[['605','5','0'],['605','9','1'],['605','2','1']],
          'selector observations')
    pacing.check_boundary([','.join(e) for e in records])


def check_isolation(sites,report,src,traces):
    """Recompute the procedure ledger and all 30 custody trials for the expanded T648."""
    import effects
    run = HERE/'run'
    rows, events = workspace.rows, workspace.events
    check(len(rows('isolated'))==265 and
          workspace.suite.replay.summarize(report,traces,events(run/'isolated.gz')) ==
          (run/'isolated.csv').read_text(),'isolated replay')
    effects.procedures(report,events(run/'isolated.gz'),events(run/'controls.gz'))
    trials = rows('trials')
    check([(r['repeat'],r['scenario']) for r in trials] ==
          [(str(i),label) for i in range(1,4) for label in effects.LABELS], 'trial inventory')
    check(len({r['binary_sha256'] for r in trials})==1,'mixed custody binaries')
    stream = iter(events(run/'custody.gz'))
    for trial in trials:
        label = trial['scenario']
        key = (trial['repeat'],label)
        check(trial['test']==('T648' if label=='selection' else 'T647') and
              hashed(trial['binary_sha256']) and hashed(trial['stdout_sha256']),key)
        paths = defaultdict(list)
        records = []
        for _ in range(int(trial['events'])):
            event = next(stream,None)
            check(event and tuple(event[:2])==key,('missing observation',key))
            records.append(list(event[2:]))
            i,vector,result = effects.vector(sites,event[2:])
            paths[i].append(f'{vector}={result}')
        if label=='selection':
            check_selection(src[effects.EGRESS],records)
            continue
        # Retain the same age and short-circuit checks as custody-expiry/effects.py.
        check(paths[862]==['0=0'],('first check',key))
        if label=='no-clock':
            check(not paths[864] and not paths[865],key)
            continue
        base = {'stable':70000,'limit':69013,'direct-limit':69013,
                'over':69012,'younger':69500}.get(label,68000)
        expired = int(13 + 70000 + int(label=='later') - base > 1000)
        check(paths[864]==[f'{expired}={expired}'] and paths[865]==([] if expired else ['0=0']),
              ('final expiry',key))
    check(next(stream,None) is None,'unclaimed custody events')


def recheck(src,dest):
    """Check the unchanged predicates and effects against both preceding acquisitions."""
    run = HERE/'run'
    base, suite = workspace.base, workspace.suite
    workspace.RUN = base.RUN = suite.ROOT = run
    rows,events = workspace.rows,workspace.events
    traces = read(HERE/'traces.csv')
    workspace.regressions(src,traces)
    sites = rows('sites')
    check(workspace.digest(run/'sites.csv')==MAP,'changed discovery map')
    reference = read(PREVIOUS/'run/decisions.csv')
    confirmed = read(PREVIOUS/'repeat/decisions.csv')
    check(reference[602]['paths']=='0=0 1=1' and confirmed[602]['paths']=='0=0 1=1',
          'historical pacing witnesses')
    scores,changes = [],[]
    for stage in ('run','repeat'):
        folder = HERE/stage
        hashes = {k:v for v,k in [s.split('  ') for s in (folder/'decision.sha256').read_text().splitlines()]}
        stream = folder/'observations.gz'
        check(hashes['sites.csv']==MAP and
              suite.digest(gzip.decompress(stream.read_bytes()))==hashes['observations.log'],stage)
        check(suite.decisions.render(sites,events(stream),src)==(folder/'decisions.csv').read_text(),stage)
        report = read(folder/'decisions.csv')
        result = workspace.audit(sites,events(stream),report,src,stage)
        check(result[2:]==[2038,2324,2267,1602,665] and
              set(native.gaps(report))==set(native.gaps(confirmed)),stage)
        boundary = report[602]
        check((boundary['file'],boundary['line'],boundary['shape'],boundary['expression_sha256'],
               boundary['paths'],boundary['witnesses'])==
              ('examples/support/egress.rs','340','x',
               '7b508dace774f8adc1b121c1812b740904be6dfd37e3b5e3579bc81fbf6f5553',
               '0=0 1=1','1:0/1'), 'pacing decision identity')
        scores.append(result)
        for a,b in zip(reference,report,strict=True):
            check(all(a[k]==b[k] for k in ('id','kind','file','shape','scope','conditions',
                                         'expression_sha256')),('predicate drift',b['id']))
            if b['scope']=='candidate' and workspace.review.operands(a)!=workspace.review.operands(b):
                changes.append([stage,b['id'],b['file'],b['line'],a['paths'],b['paths']])
    check(not changes,'coverage drift')
    save(dest/'audit.csv','scope events sites conditions paired complete_inputs short_circuit',scores)
    save(dest/'changes.csv','scope id file line prior_paths new_paths',changes)
    print('Independent acquisition scores',scores)
    report = rows('decisions')
    check_isolation(sites,report,src,traces)
    workspace.contacts.listener_paths(sites,events(run/'isolated.gz'),dest)
    workspace.review.check_cases(sites,events(run/'isolated.gz'),dest)
    # Site 238 is still gated by !tcpcl. Verify its relocated attribute
    # against the measured source without moving the historical baseline.
    from unittest.mock import patch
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
    review_pacing(src,sites,dest)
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
              values[0]==28 and 0<sum(values[2:])<750000 and
              sum(values[1:])<(int(row['elapsed_ms'])+1)*1000,'timing observation')
    for folder in [HERE,HERE/'early']:
        deadlines(read(folder/'deadline.csv'),binary,False,folder)
    signal_evidence(binary,dest)
    sync_evidence(binary,dest)
    busy.check(unpack(HERE/'writer.json.gz'),binary)


def review_pacing(src,sites,dest):
    """Verify the per-process records before summarizing any paired effects."""
    records = unpack(HERE/'pacing/observations.json.gz')
    check(pacing.score(records)==(HERE/'pacing/trials.csv').read_text(),'pacing ledger')
    for record in records:
        for event in record['events'].splitlines():
            workspace.contacts.vector(sites,event.split(','))
    logs = {k:h for h,k in (s.split('  ') for s in (HERE/'handoff/logs.sha256').read_text().splitlines())}
    for n in range(1,4):
        event_file = HERE/'handoff'/f'events{n}'
        check(workspace.digest(event_file)==logs[event_file.name] and hashed(logs[f'test{n}.log']),
              'supplemental control digest')
        pacing.check_boundary(event_file.read_text().splitlines())
    summary = []
    for mode in ['serial','parallel','chain']:
        cases = [row for row in read(HERE/'pacing/trials.csv') if row['mode']==mode]
        summary.append([mode,len(cases),sum(int(row['paired']) for row in cases),
                        sum(int(row['false_events'])>0 for row in cases),
                        sum(int(row['true_events'])>0 for row in cases)])
    save(dest/'pacing.csv','mode trials paired observed_false observed_true',summary)
    mutations.verify(json.loads((HERE/'mutations.json').read_text()),src)


def security(src,dest):
    """Compare security-sensitive source regions to the measured pre-fix archive."""
    import verify_pacing
    before=verify_pacing.sources()
    tcp='src/tcpcl.rs'
    app='examples/cfs_bpnode_app.rs'
    check(set(before)==set(src) and {p for p in src if before[p]!=src[p]}=={tcp,app},
          'changed source scope')
    sections=[]

    def compare(path,name,old,new):
        """Pin the entire named region, including every early return and validation call."""
        check(old and old==new,('security boundary',path,name))
        sections.append([path,name,len(old),hashlib.sha256(old).hexdigest()])

    for file in ['src/connection.rs','src/host_custody.rs','src/tcpcl_tls.rs',
                 'src/bpsec.rs','examples/support/transmission.rs','Cargo.lock']:
        compare(file,'whole file',before[file],src[file])
    for path,names in [(tcp,['exchange_contact','read_init','read_extensions','segment_size',
                             'check_segment_ack','read_transfer_id','reserve_segment','commit_error',
                             'read_segment']),
                       (app,['tcpcl_tls_context','passive_limits','transit_ccs_match','ingress_roles',
                             'release_tcpcl_signal','receive_tcpcl_with_limit','admit_tcpcl_wire'])]:
        for name in names:
            # Match these specific top-level and impl functions through their
            # same-indent closing brace, checking uniqueness in both archives.
            regions=[]
            for tree in [before,src]:
                pattern=r'^( *)(?:pub(?:\(crate\))? )?fn '+name+r'\(.*?^\1\}$'
                match,=re.finditer(pattern,tree[path].decode(),re.M|re.S)
                regions.append(match.group().encode())
            compare(path,name,*regions)
    save(dest/'security.csv','file section bytes unchanged_sha256',sections)


def verify(write=False):
    """Recreate every derived table and compare against the public evidence inventory."""
    src = sources()
    with tempfile.TemporaryDirectory() as temp:
        dest = Path(temp)
        security(src,dest)
        boots(src,dest)
        recheck(src,dest)
        for file in dest.iterdir():
            target = HERE/file.name
            if write:
                shutil.copyfile(file,target)
            check(file.read_bytes()==target.read_bytes(),file.name)
    files = sorted(p for p in HERE.rglob('*') if p.is_file() and '__pycache__' not in p.parts
                   and p.name not in ('source.tar','SHA256SUMS'))
    manifest = ''.join(f'{workspace.digest(p)}  {p.relative_to(HERE)}\n' for p in files)
    if write:
        (HERE/'SHA256SUMS').write_text(manifest)
    check((HERE/'SHA256SUMS').read_text()==manifest,'manifest')


if __name__=='__main__':
    verify(sys.argv[1:]==['--write'])
