# SPDX-License-Identifier: Apache-2.0
"""Recompute boot, stress and qualification results from independently checked ledgers."""
from collections import Counter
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
import assess_starts
PRIOR = HERE.parent/'tcpcl-retry'
sys.path.insert(0,str(PRIOR))
from timing import intervals
import sync_trials
import verify_retry as previous
from unittest.mock import patch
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

REV = '0f792f7b56a0909688a250193a2d96aadc034a02'
SHA = '0c146a20aa224faf9366b4a80fe9bbd6a38cb815366313dba27b4f7ca3cf3c4f'
MAP = '1a806dbad2d743b7d8a244200b241cbebada86f816367c21732945fa181e6c9b'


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
    assess_starts.verify(HERE,dest)

def sync_evidence(binary,dest):
    """Recompute the timing and wire ledger, including each deliberately late outcome."""
    raw=unpack(HERE/'sync/observations.json.gz')
    check(sync_trials.score(raw,binary)==(HERE/'sync/trials.csv').read_text(),'sync trials')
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
    reference = read(PRIOR/'run/decisions.csv')
    confirmed = read(PRIOR/'repeat/decisions.csv')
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


def storage(src,dest):
    """Pin both builds and compare every schema object and the saturating counter SQL."""
    before=previous.sources()
    host='src/host_custody.rs'
    check(set(before)==set(src) and {f for f in src if src[f]!=before[f]}=={host},'source scope')
    start='CREATE TABLE IF NOT EXISTS records ('
    schemas=[]
    era=[]
    for code in (before[host].decode(),src[host].decode()):
        check('const WRITE_TIMEOUT: Duration = Duration::from_secs(10);' in code,'writer limit')
        schema=code[code.index(start):].split('END;"',1)[0]+'END;'
        schemas.append(schema.encode())
        era.append(code[code.index('INSERT INTO node_boot_era'):].split('"',1)[0].encode())
    check(schemas[0]==schemas[1] and era[0]==era[1],'database statements')
    text=src[host].decode()
    check('db.pragma_update(None, "synchronous", "FULL")?;' in text and
          'enable_wal(&db, WRITE_TIMEOUT)?;' in text and
          'WRITE_TIMEOUT.checked_sub(start.elapsed()).ok_or(error)?' in text and
          'tx.execute_batch(SCHEMA)?;' in text and 'tx.commit()?;\n        Ok(era)' in text,
          'transaction and timing policy')
    totals=[]
    for name,data in [('queue schema',schemas[0]),('boot counter UPSERT',era[0])]:
        totals.append([name,len(data),hashlib.sha256(data).hexdigest()])
    for name in ['src/tcpcl.rs','src/tcpcl_tls.rs','src/bpsec.rs','src/connection.rs',
                 'examples/cfs_bpnode_app.c','examples/cfs_bpnode_app.rs','Cargo.lock']:
        totals.append([name,len(src[name]),hashlib.sha256(src[name]).hexdigest()])
    save(dest/'unchanged.csv','section bytes sha256',totals)


def diagnostic_inputs():
    """Preserve the failed staging attempts and bind the separate CLI control to its profile."""
    folder=HERE/'diagnostics'
    hashes={name:digest for digest,name in (s.split('  ') for s in
             (folder/'logs.sha256').read_text().splitlines())}
    check(len(hashes)==6 and all(hashed(h) for h in hashes.values()),'diagnostic inventory')
    check(hashes['r92/serial.log']+'  serial.log' in
          (HERE/'run/test-logs.sha256').read_text().splitlines(),'completed serial run')
    check('slots=test ' in (folder/'baseline.txt').read_text()
          and '3 passed; 3 failed' in (folder/'serial-failure.txt').read_text()
          and '6 passed; 0 failed' in (folder/'confirmed-cli.txt').read_text(),'attempts')
    profiles={s.split()[0]:json.loads(s.split(' ',1)[1]) for s in
              (folder/'features.txt').read_text().splitlines()}
    reduced=(folder/'before.txt').read_text().splitlines()[4].split()[0]
    full=(folder/'confirmed.txt').read_text().splitlines()[0].split()[0]
    check(full!=reduced and set(profiles[reduced])=={'native-node','software','stcp'}
          and {'pause','epp','ltp','spp','pq'}<=set(profiles[full]),'CLI profiles')


def verify(write=False):
    """Recreate every derived table and compare against the public evidence inventory."""
    src = sources()
    with tempfile.TemporaryDirectory() as temp:
        dest = Path(temp)
        storage(src,dest)
        diagnostic_inputs()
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
