# SPDX-License-Identifier: Apache-2.0
"""Recompute boot, stress and qualification results from independently checked ledgers."""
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

from stress import CASES
HERE = Path(__file__).resolve().parent
FLIGHT = HERE.parent/'flight-57'
BASE = HERE.parent/'remaining-59'
sys.path.insert(0, str(FLIGHT))
import native_assessment as native
from native_assessment import check, hashed, read, save, unpack
from verify_native import workspace
from check_boot import inspect

REV = 'e9a0a4e9c22a325f52ba9edd480f685639902fc1'
SHA = 'bec5597e3a6a1900dd6779a03c706a0e2e0449e18b34830b5a79f36d4865d368'
MAP = 'b63b7ba7c840e61d198384f5751388270c1538eb0329444e78e65528a2c72f2c'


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


def challenge(data, identity, size, locked, failures):
    """Verify each original boot, including the lock diagnostic on every failed control."""
    check(data['module']==identity and hashed(identity),'boot identity')
    check([b['attempt'] for b in data['attempts']]==list(range(1,size+1)),'trial inventory')
    errors = 0
    for b in data['attempts']:
        check(locked == ('held_ms' in b) and (not locked or b['held_ms']>=500),'writer duration')
        trace = '\n'.join(b['trace'])
        if 'database is locked' in trace:
            check(locked and 'BPNode packet ingress: database is locked' in trace and
                  'command pipe ready' not in trace and 'Application RUST_BPNODE called CFE_ES_ExitApp' in trace
                  and 'entering OPERATIONAL state' in trace and b['inbox'] and b['boot']
                  and hashed(b['startup']),'ingress exit')
            check(b['inputs']['LTP_ENGINE_ID']=='20' and b['inputs']['LTP_PEER_ID']=='10'
                  and b['inputs']['LISTEN']=='127.0.0.1:0','contested link')
            errors += 1
        else:
            check(native.check_case('ltp',b,'delivery',{'ltp'})=='ready','LTP challenge')
    check(errors==failures,'unexpected lock count')


def trials(rows, intermediate=False):
    """Distinguish failed tests from successful tests that logged forwarding contention."""
    expected = [(name,str(i)) for _,name,n in CASES for i in range(1,n+1)]
    check([(r['test'],r['attempt']) for r in rows]==expected, 'stress inventory')
    binaries = defaultdict(set)
    for r in rows:
        for k in ['log_sha256','binary_sha256']:
            check(hashed(r[k]), k)
        binaries[r['test'].split('::')[0]].add(r['binary_sha256'])
        n = int(r['attempt'])
        warning = intermediate and r['test']==CASES[1][1] and n in (6,16,18,29,33,59,81)
        failed = intermediate and r['test']==CASES[2][1] and n==17
        check(r['exit']==('101' if failed else '0') and
              r['result']==('fail' if failed or warning else 'pass'), ('stress outcome',r))
    check(len(binaries)==2 and all(len(v)==1 for v in binaries.values()),'executable drift')


def history(modules):
    """Require the matched baseline, intermediate diagnostics and final controlled reruns."""
    old = unpack(FLIGHT/'images.json.gz')[native.ANOMALY]['delivery']['sha256']
    new = modules[native.ANOMALY]['delivery']['sha256']
    check(old!=new,'stale module')
    challenge(unpack(HERE/'before-ltp.json.gz'), old, 220, False, 0)
    challenge(unpack(HERE/'before-lock.json.gz'), old, 50, True, 49)
    challenge(unpack(HERE/'after-lock.json.gz'), new, 50, True, 0)
    challenge(unpack(HERE/'retry.json.gz'), new, 50, False, 0)
    for stage,errors in [('before',16),('after',0),('replay-before',27),('replay-after',0)]:
        raw = gzip.decompress((HERE/(stage+'-open.gz')).read_bytes())
        check(raw.count(b'running 1 test')==60 and raw.count(b'test result: ok.')==60-errors
              and raw.count(b'test result: FAILED.')==errors and
              raw.count(b'switching to WAL: SqliteFailure(Error { code: DatabaseBusy')==errors,
              ('first-open diagnosis',stage))
    prior = read(HERE/'intermediate.csv')
    trials(prior,True)
    for path,case in [('serial-incident.txt','retired'),('stress-incident.txt.gz','staged')]:
        log = (gzip.decompress((HERE/path).read_bytes()).decode()
               if path.endswith('.gz') else (HERE/path).read_text())
        check('Kind(WouldBlock)' in log and 'writer_queue_revalidates_before_arm '+case in log, path)
    check(hashlib.sha256(gzip.decompress((HERE/'stress-incident.txt.gz').read_bytes())).hexdigest()==next(r['log_sha256'] for r in prior
          if r['exit']=='101'),'intermediate timeout')
    logs = read(HERE/'forwarding.csv')
    check([(r['attempt'],r['sha256']) for r in logs]==
          [(r['attempt'],r['log_sha256']) for r in prior if r['result']=='fail' and r['exit']=='0']
          and sum(int(r['locks']) for r in logs)==20,'intermediate diagnostics')
    final = read(HERE/'stress.csv')
    trials(final)
    pressure = read(HERE/'pressure.csv')
    expected = [(r['attempt'],r['exit'],r['log_sha256']) for r in final if r['test']==CASES[1][1]]
    check([(r['attempt'],r['exit'],r['sha256']) for r in pressure]==expected and
          all(int(r['busy'])==0 and int(r['backpressure'])=={'31':8,'60':12}.get(r['attempt'],0)
              for r in pressure),'forwarding diagnostics')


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

def recheck(src,dest):
    """Score two complete acquisitions separately and challenge changed decision 918."""
    run = HERE/'run'
    base, suite = workspace.base, workspace.suite
    workspace.RUN = base.RUN = suite.ROOT = run
    rows,events = workspace.rows,workspace.events
    traces = read(HERE/'traces.csv')
    workspace.regressions(src,traces)
    sites = rows('sites')
    check(workspace.digest(run/'sites.csv')==MAP,'changed discovery map')
    reference = read(BASE/'run/decisions.csv')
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
              set(native.gaps(report))==set(native.gaps(reference)),stage)
        scores.append(result)
        for a,b in zip(reference,report,strict=True):
            check(all(a[k]==b[k] for k in ('id','kind','file','shape','scope','conditions')),b['id'])
            changed = a['expression_sha256']!=b['expression_sha256']
            check(changed==(b['id']=='918'), ('changed expression',b['id']))
            if changed:
                check(b['expression_sha256']=='7cdf8692c58fe685d5637d228562e911a6a726b6e51919a2c871b0ad17091af3'
                      and b['paths']=='0=0 1=1' and b['demonstrated']=='1','clock selector')
            if b['scope']=='candidate' and (changed or
                    workspace.review.operands(a)!=workspace.review.operands(b)):
                changes.append([stage,b['id'],b['file'],b['line'],int(changed),a['paths'],b['paths']])
    check([(r[0],r[1]) for r in changes]==[('run','918'),('repeat','918')],'coverage drift')
    save(dest/'audit.csv','scope events sites conditions paired complete_inputs short_circuit',scores)
    save(dest/'changes.csv','scope id file line revised prior_paths new_paths',changes)
    print('Independent acquisition scores',scores)
    report = rows('decisions')
    workspace.isolated(sites,report,src,traces)
    workspace.contacts.listener_paths(sites,events(run/'isolated.gz'),dest)
    workspace.review.check_cases(sites,events(run/'isolated.gz'),dest)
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
    logs = {k:v for v,k in [s.split('  ') for s in (HERE/'handoff/logs.sha256').read_text().splitlines()]}
    for n in range(1,4):
        path = HERE/'handoff'/('events'+str(n))
        check(workspace.digest(path)==logs[path.name],'handoff digest')
        targets = [workspace.contacts.vector(sites,r) for r in
                   (s.split(',') for s in path.read_text().splitlines()) if r[0]=='602']
        check(targets==[(602,'0',0),(602,'1',1)],'handoff pacing')
    first = (HERE/'first-incident.txt').read_text()
    check('bounded_duplex_and_return_path downstream' in first and 'UnexpectedEof' in first
          and re.fullmatch('[0-9a-f]{64}  test1.log\n',(HERE/'first.sha256').read_text()),
          'preserved TCPCL incident')
    tcp = read(HERE/'duplex.csv')
    binary, = {r['binary_sha256'] for r in read(HERE/'stress.csv') if r['test']==CASES[1][1]}
    check([r['attempt'] for r in tcp]==list(map(str,range(1,26))) and
          all(r['exit']==('101' if r['attempt']=='1' else '0') and r['binary_sha256']==binary
              and hashed(r['log_sha256']) for r in tcp) and
          tcp[0]['log_sha256']==hashlib.sha256(gzip.decompress((HERE/'duplex-incident.txt.gz').read_bytes())).hexdigest()
          and b'UnexpectedEof' in gzip.decompress((HERE/'duplex-incident.txt.gz').read_bytes()),'downstream rechecks')
    quiet = read(HERE/'quiet.csv')
    check([(r['test'],r['attempt']) for r in quiet] ==
          [(test,str(i)) for test,n in [(CASES[1][1],50),
           ('qualification::bounded_duplex_and_return_path',25)] for i in range(1,n+1)]
          and all(r['exit']==r['busy']==r['backpressure']=='0' and r['binary_sha256']==binary
                  and hashed(r['log_sha256']) for r in quiet),'quieter comparison')
    deadlines = read(HERE/'deadline.csv')
    check(len(deadlines)==10,'deadline inventory')
    for n,row in enumerate(deadlines,1):
        expired = (n%2==0 or n==1)
        check(row['attempt']==str(n) and row['hold_ms']==('0' if n%2 else '1200') and
              row['binary_sha256']==binary and row['exit']==('101' if expired else '0') and
              row['observed']==('EOF after admission' if expired else 'pass') and
              int(row['elapsed_ms'])>=int(row['hold_ms']) and hashed(row['log_sha256']),
              ('deadline comparison',n))


def verify(write=False):
    """Recreate every derived table and compare against the public evidence inventory."""
    src = sources()
    with tempfile.TemporaryDirectory() as temp:
        dest = Path(temp)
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
