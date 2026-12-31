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

HERE = Path(__file__).resolve().parent
STARTUP = HERE.parent/'startup-recovery'
sys.path.insert(0, str(STARTUP))
from timing import intervals
from stress import CASES
from verify_startup import challenge, trials
FLIGHT = HERE.parent/'flight-57'
BASE = HERE.parent/'remaining-59'
sys.path.insert(0, str(FLIGHT))
import native_assessment as native
from native_assessment import check, hashed, read, save, unpack
from verify_native import workspace
from check_boot import inspect

REV = 'f573d0ae418701b80c5b9109125f47a26cf56756'
SHA = '2482145c093e0f31856f800709ffe367a230206ba888dfa3cf850d0e8efbe9dd'
MAP = 'b4ade0b1b80cf6a6f6e363c59d8bcd18b15c22133ecc7d039fe0dfc60e69d2a5'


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
    check([(r['attempt'],r['exit'],r['sha256']) for r in pressure]==expected and
          all(int(r['busy'])==0 and int(r['backpressure'])=={'89':2}.get(r['attempt'],0)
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
        # The eight-record egress fixture may drain in several short passes.
        # Do not combine its evidence with the separate controlled procedure.
        limited = stage == 'run'
        expected = set(native.gaps(reference)) | ({'602.1'} if limited else set())
        missing = set()
        for item in report:
            if item['scope']=='candidate':
                covered = {int(w.split(':')[0]) for w in item['witnesses'].split()}
                missing.update(f"{item['id']}.{i}" for i in range(1,int(item['conditions'])+1)
                               if i not in covered)
        check(result[2:]==[2038,2324,2267-int(limited),1602-int(limited),665] and
              missing==expected and report[602]['paths']==('0=0' if limited else '0=0 1=1'),stage)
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
    check([(r[0],r[1]) for r in changes]==[('run','602'),('run','918'),('repeat','918')],'coverage drift')
    save(dest/'audit.csv','scope events sites conditions paired complete_inputs short_circuit',scores)
    save(dest/'changes.csv','scope id file line revised prior_paths new_paths',changes)
    print('Independent acquisition scores',scores)
    report = rows('decisions')
    workspace.isolated(sites,report,src,traces)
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
    logs = {k:v for v,k in [s.split('  ') for s in (HERE/'handoff/logs.sha256').read_text().splitlines()]}
    for n in range(1,4):
        path = HERE/'handoff'/('events'+str(n))
        check(workspace.digest(path)==logs[path.name],'handoff digest')
        targets = [workspace.contacts.vector(sites,r) for r in
                   (s.split(',') for s in path.read_text().splitlines()) if r[0]=='602']
        check(targets==[(602,'0',0),(602,'1',1)],'handoff pacing')
    binary, = {r['binary_sha256'] for r in read(HERE/'stress.csv') if r['test']==CASES[1][1]}
    quiet = read(HERE/'quiet.csv')
    check([(r['test'],r['attempt']) for r in quiet] ==
          [(test,str(i)) for test,n in [(CASES[1][1],50),
           ('qualification::bounded_duplex_and_return_path',25)] for i in range(1,n+1)]
          and all(r['exit']==r['busy']=='0' and r['binary_sha256']==binary
                  and int(r['backpressure'])==(2 if r['test']==CASES[1][1] and r['attempt']=='7' else 0)
                  and hashed(r['log_sha256']) for r in quiet),'quieter comparison')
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
    prior, = {r['binary_sha256'] for r in read(STARTUP/'deadline.csv')}
    check(prior != binary,'binary distinction')
    deadlines(read(HERE/'before.csv'),prior,True)
    check((HERE/'before-logs.json.gz').read_bytes()==(HERE/'early/before-logs.json.gz').read_bytes(),
          'matched baseline logs')
    for folder in [HERE,HERE/'early']:
        deadlines(read(folder/'deadline.csv'),binary,False,folder)
        signals(read(folder/'signals.csv'),binary,folder)


def deadlines(rows, binary, original, folder=HERE):
    """Verify alternating controls against each raw test transcript and binary."""
    check(len(rows)==20,'deadline inventory')
    logs = unpack(folder/('before-logs.json.gz' if original else 'deadline-logs.json.gz'))
    check(len(logs)==20,'deadline transcripts')
    for n,(row,log) in enumerate(zip(rows,logs,strict=True),1):
        held = n%2==0
        failed = original and held
        check(row['attempt']==str(n) and row['hold_ms']==('1200' if held else '0')
              and row['binary_sha256']==binary and row['exit']==('101' if failed else '0')
              and row['observed']==('EOF after admission' if failed else 'pass')
              and row['log_sha256']==hashlib.sha256(log.encode()).hexdigest()
              and 'qualification::bounded_duplex_and_return_path' in log
              and (('UnexpectedEof' in log and 'cfs_bpnode_app.rs:8407:34' in log
                    and int(row['elapsed_ms'])>=1200) if failed else
                   ('1 passed; 0 failed;' in log and (not held or int(row['elapsed_ms'])<1200))),
              ('deadline comparison',n))


def signals(rows, binary, folder=HERE):
    """Reject omitted retries, substitutions and skipped negative controls."""
    expected = [(str(i),case) for i in range(1,101)
                for case,step in [('busy',1),('signal',4),('late',20)] if i%step==0]
    check([(r['attempt'],r['scenario']) for r in rows]==expected,'signal inventory')
    logs = unpack(folder/'signal-logs.json.gz')
    for row,log in zip(rows,logs,strict=True):
        check(row['binary_sha256']==binary and row['exit']=='0'
              and row['log_sha256']==hashlib.sha256(log.encode()).hexdigest()
              and 'qualification::bounded_duplex_and_return_path ... ok' in log
              and '1 passed; 0 failed;' in log
              and (row['scenario']!='late' or int(row['elapsed_ms'])>=800),
              ('signal result',row['attempt']))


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
