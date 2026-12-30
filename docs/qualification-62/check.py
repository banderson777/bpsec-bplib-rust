# SPDX-License-Identifier: Apache-2.0
"""Recompute primary and build-specific evidence from the pinned Rust source."""
from collections import Counter, defaultdict
import csv
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parent
BASE = ROOT.parent/'qualification-78'
sys.path.insert(0,str(ROOT.parent/'npr7150'))
sys.path.insert(0, str(ROOT.parent/'qualification-91'))
import condition_delta as delta
import decisions
import feature_witnesses
import gpu
import mcdc
import mission_drivers
import reverse
import variant
from collect import check
import injection
import replay

REV = '04aa3f45c6ea9cc75b44bc751dccd7361303f2fe'
SHA = 'a6c5a2f5f355111eeec68414e8bffc874586784f2da6d4653da79ee45af84f83'


def digest(data):
    """Use lowercase hex for both tar and observation identities."""
    return hashlib.sha256(data).hexdigest()


def sources():
    """Read only the measured source, never the tip of a later checkout."""
    path = ROOT/'source.tar'
    data = path.read_bytes() if path.exists() else subprocess.check_output(
        ['git', '-C', str(ROOT.parents[1]), "archive", '--format=tar', REV])
    check(digest(data) == SHA, 'source archive')
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        return {m.name: archive.extractfile(m).read() for m in archive
                if m.isfile() and (m.name.endswith('.rs') or m.name == 'Cargo.lock')}


def rows(name):
    """Load a current evidence table."""
    return delta.load(ROOT/name)


def events(name):
    """Stream recorded events without combining configurations."""
    with gzip.open(ROOT/name, 'rt', encoding='ascii') as stream:
        yield from csv.reader(stream)


def encode(columns, data):
    """Serialize derived evidence in repository order."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator='\n')
    writer.writerow(columns.split())
    writer.writerows(data)
    return out.getvalue()


# The Rust visitors enumerate predicates in lexical order. Moving a helper
# also renumbers its unchanged neighbours. Keys are from the previous ledger.
MOVED = {283:285, 284:283, 285:284,
         764:758, **{n:n+1 for n in range(758,764)},
         796:801, 797:796, 798:802, **{n:n-2 for n in range(799,803)}}
REVIEWED = {
    283: ('6558592ddb525ebd8b2f52c6694ecdbc35a3c169e0f79b6b43a0752a9875e5c0',
          'Pass wire[1] as marker to the same ordered sink checks'),
    796: ('4009e3b1484352259feb2a8325a090c27e7abab79960450e884b602b694d78a1',
          'Compare the decoded protected fixture with the borrowed expected bundle'),
    798: ('af8749c3788c20f8e870cdb1558b5365d599eec000bb1a19adf2c16950a5f7c2',
          'Retain wire equality before comparing with the borrowed decoded plain fixture'),
    1331: ('5e9bdde2341793022c7ef4bef057ec35b386be0e9f334a651a758d6f616a07bf',
           'Retain 64-byte threshold and SSE4.2 detection with a test-only forced fallback'),
}

FOLLOW_UP = {
    604: 'LTP feature fixed per build. Handoff runs with and without LTP in separate binaries.',
    1169: 'PAUSE feature fixed per build. Check usage separately for each CLI.',
    1479: 'LTP feature fixed per build. Store opens under both separate storage policies.',
}


def matched(old, new):
    """Pair by reviewed lexical move, requiring a one-to-one site correspondence."""
    check(len(old)==len(new)==2036, 'site count')
    check(sorted(MOVED)==sorted(MOVED.values()), 'site permutation')
    for previous, a in enumerate(old):
        j = MOVED.get(previous, previous)
        b = new[j]
        check(a['id']==str(previous) and b['id']==str(j) and
              all(a[k]==b[k] for k in ('file','scope','kind','shape','conditions')),
              f'changed site {previous} to {j}')
        yield previous, j, a, b


def check_sites(old, new):
    """Reject any unreviewed expression change even at a relocated predicate."""
    changes = []
    for previous, j, a, b in matched(old,new):
        expected, note = REVIEWED.get(previous,(a['expression_sha256'],'Unchanged expression moved'))
        check(b['expression_sha256']==expected, f'unreviewed expression {j}')
        if previous!=j or previous in REVIEWED:
            changes.append([previous,j,b['file'],a['line'],b['line'],a['expression_sha256'],expected,note])
    return changes


def compare(old, new, extras):
    """Account for every operand, keeping first-party and alternate builds separate."""
    changes = check_sites(old, new)
    isolated = defaultdict(list)
    for row in rows('isolated.csv'):
        for token in row['site_operands'].split():
            isolated[token].append(row['trace'])
    ledger, review = [], []
    for previous,j,a,b in matched(old,new):
        if b['scope']!='candidate':
            continue
        before, after = delta.pairs(a), delta.pairs(b)
        for i in range(1,int(b['conditions'])+1):
            state = ('retained' if i in before else 'gained') if i in after else (
                    'lost' if i in before else 'open')
            key = f'{j}.{i}'
            other = [name for name, pairs in extras.items() if key in pairs]
            record = [b['file'],a['line'],b['line'],j,i,before.get(i,''),after.get(i,''),
                      state,' '.join(isolated[key]),' '.join(other),previous]
            ledger.append(record)
            if i in before or b['file'] in delta.PRIORITY:
                continue
            check(i in after or other or j in FOLLOW_UP, 'unclassified open operand '+key)
            follow = '' if i in after or other else FOLLOW_UP[j]
            review.append(record+[b['paths'],follow])
    counts = Counter(r[7] for r in ledger)
    supplemental = Counter(r[9] for r in review if r[7]=='open')
    print('All candidate operands',counts)
    print('Outside the four files',Counter(r[7] for r in review),supplemental)
    outside = [r for r in ledger if r[0] not in delta.PRIORITY]
    check(len(outside)==1424 and sum(bool(r[6]) for r in outside)==1374, 'outside totals')
    check({r[3] for r in review if r[7]=='open' and not r[9]}==set(FOLLOW_UP), 'follow up')
    check(counts=={'retained':2221,'gained':12,'open':91},'primary totals')
    check(len(review)==62 and sum(r[7]=='gained' for r in review)==12,'outside gains')
    check(supplemental=={'accelerator':31,'plain':10,'mode-stcp':1,'mode-tcpcl':1,'windows':4,'':3},
          'outside supplemental builds')
    columns = 'file previous_line line site operand previous_pair pair primary isolated_pairs other_builds previous_site'
    return {'delta.csv':encode(columns,ledger),
            'review.csv':encode(columns+' paths remaining_check',review),
            'changes.csv':encode('previous_site site file previous_line line previous_sha256 sha256 rationale',changes)}


def validate_tests(src):
    """Require exact test identities, two passing inventories and real source anchors."""
    tests, traces = rows('tests.csv'), rows('traces.csv')
    def inventory(data):
        return Counter((reverse.key(r),r['result']) for r in data)
    check(inventory(tests)==inventory(traces) and len(set(map(reverse.key, tests)))==638
          and len({r['id'] for r in traces})==len(tests)==638, 'trace mismatch')
    check(Counter(r['result'] for r in tests)=={'ok':633,'ignored':5}, 'test results')
    for r in traces:
        file, line = r['test_source'].rsplit(':',1)
        check(re.search(r'\bfn\s+'+re.escape(r['name'].split('::')[-1])+r'\s*\(',
                        src[file].decode().splitlines()[int(line)-1]), r['id'])
    runs = rows('runs.csv')
    for i in (1,2):
        check(all(r['executions_run1']==r['executions_run2'] and
                  int(r['executions_run1'])>=1 for r in tests),'repeat discrepancy')
        totals = Counter()
        for r in tests:
            totals[r['result']] += int(r[f'executions_run{i}'])
        check(totals=={'ok':638,'ignored':5} and runs[i-1]['passed_events']=='638'
              and runs[i-1]['ignored_events']=='5','execution totals')
    check([r['passed_events'] for r in runs[2:]]==['3','43'], 'doc/minimal')
    missions = json.loads((ROOT/'missions.json').read_text())
    mission_drivers.validate(missions)
    check({t for group in missions['drivers'].values() for t in group}==
          {r['id'] for r in traces if r['result']=='ignored'}, 'driver links')
    faults = rows('faults.csv')
    check(len(faults)==3 and all(list(r.values())[2:]==['1']*7 for r in faults), 'faults')
    check(len(rows('mcdc_vectors.csv'))==480 and len(rows('mcdc.csv'))==106 and mcdc.evaluate(rows('mcdc_vectors.csv'),
          {f:src[f].decode() for f in mcdc.SOURCES})==(ROOT/'mcdc.csv').read_text(), 'manual witnesses')
    check(not rows('clippy.csv') and len(rows('complexity.csv'))==2148 and
          max(int(r['score']) for r in rows('complexity.csv'))==15, 'static checks')
    check([sum(int(row[k]) for row in rows('coverage.csv')) for k in ('covered','lines')]
          ==[16475,18526], 'line totals')
    check(len(rows('endpoint.csv'))==4 and all(r['records']==r['receipts']=='18' and
          r['result']=='ok' and r['eof']=='1' for r in rows('endpoint.csv')), 'endpoint')
    check(len(rows('isolated.csv'))==242, 'replay count')
    check(len((ROOT/'cli-repeats.sha256').read_text().splitlines())==10, 'CLI repeats')
    check(digest(src['Cargo.lock'])+'  Cargo.lock' in (ROOT/'toolchain.txt').read_text(), 'lock')


def attribution(review, sites):
    """Find both outcomes of every gain in independently run, named cases."""
    paths = defaultdict(set)
    for key, site, bits, _ in events('isolated.gz'):
        width = sites[int(site)]['shape'].count('x')
        vector = ''.join('-01?'[(int(bits) >> (2*j)) & 3] for j in range(width))
        paths[site,vector].add(key)
    evidence = []
    for row in csv.DictReader(io.StringIO(review)):
        if row['primary'] != 'gained':
            continue
        site = row['site']
        a,b = row['pair'].split('/')
        left,right = paths[site,a],paths[site,b]
        check(left and right, 'unattributed gain '+site)
        evidence.append([site,row['operand'],a,' '.join(sorted(left)),b,' '.join(sorted(right))])
    check(len(evidence)==12, 'gains')
    return encode('site operand vector_a runs_a vector_b runs_b',evidence)


def check_builds(new, reports, extras):
    """Keep platform evidence and constant feature outcomes out of primary pairs."""
    check(extras['windows']=={'1067.1','1068.1','1869.1','1870.1'}, 'Windows helpers')
    native = (ROOT/'windows.txt').read_text()
    check(native.count('test result: ok. 2 passed; 0 failed; 0 ignored')==2 and
          all(native.count(case+' ... ok')==2 for case in
              ('compare_native_file_ids','publish_without_overwrite')), 'native helper tests')
    check(re.findall(r'^[0-9A-F]{64}$',native,re.M)==[
          'F2CA15662E7BF9BFFA9CEBA9AD97D46D22DA959D3857BF964A38864926BD2F7E',
          '690ABEB2B9382538303BA4523CEA84DACDA3B333EAA9A09B39F1DE7EFE99A00C'],
          'Windows source identities')
    reduced = {int(r['id']):r for r in csv.DictReader(io.StringIO(reports['mode-stcp.csv']))}
    for j in FOLLOW_UP:
        enabled, disabled = ('1=1','0=0') if j==1169 else ('10=0 11=1','0-=0')
        check(new[j]['paths']==enabled and reduced[j]['paths']==disabled and
              1 not in delta.pairs(new[j]) and 1 not in delta.pairs(reduced[j]),
              f'constant feature {j}')


def main(write=False):
    """Verify observations first. Only explicitly requested derived tables can change."""
    check(digest((BASE/'decisions.csv').read_bytes())==
          'd96e0ecf75d461a1d6afecf4dc9ded06f20ea5baecbbd5de0a95580f653174ad', 'previous decision inventory')
    for entry in ([] if write else (ROOT/'SHA256SUMS').read_text().splitlines()):
        expected, name = entry.split('  ')
        check(Path(name).name==name and digest((ROOT/name).read_bytes())==expected, name)
    src = sources()
    validate_tests(src)
    sites = rows('sites.csv')
    hashes = dict(line.split('  ')[::-1] for line in (ROOT/'decision.sha256').read_text().splitlines())
    check(hashes['sites.csv']==digest((ROOT/'sites.csv').read_bytes()) and
          hashes['observations.log']==digest(gzip.decompress((ROOT/'observations.gz').read_bytes())),
          'primary identities')
    primary = decisions.render(sites, events('observations.gz'), src)
    check(primary==(ROOT/'decisions.csv').read_text(), 'decision replay')
    new = rows('decisions.csv')
    check(replay.summarize(new,rows('traces.csv'),events('isolated.gz'))==
          (ROOT/'isolated.csv').read_text(),'isolated replay')
    check(injection.ledger(sites,events('boundary.gz'),src)==(ROOT/'boundary.csv').read_text(),
          'injected conditions')
    check(gpu.counters((ROOT/'cuda.txt').read_text())==(ROOT/'cuda.csv').read_text(), 'CUDA counters')
    for name, log, label in [('cuda','cuda_host','events'),
                             ('accelerator','accelerator','accelerator.log'),
                             ('plain','plain','plain.log')]:
        manifest = (ROOT/(log+'.txt')).read_text()
        check(hashes['sites.csv']+'  sites.csv' in manifest and
              digest(gzip.decompress((ROOT/(name+'.gz')).read_bytes()))+'  '+label in manifest, log)
    modes = (ROOT/'modes.sha256').read_text().splitlines()
    check(modes==[hashes['sites.csv']+'  ../sites.csv']+
          [digest((ROOT/name).read_bytes())+'  '+name for name in ('mode-stcp.gz','mode-tcpcl.gz')],
          'feature build evidence')
    device = (ROOT/'accelerator.txt').read_text()
    for case in ('device_failure_keeps_crc_validation','incomplete_device_group_is_rejected'):
        check(case+' ... ok' in device,case)
    reports = {'reverse.csv':reverse.reverse(rows)}
    extras = {}
    for name, func in [('cuda',gpu.ledger),('accelerator',feature_witnesses.ledger),
                       ('mode-stcp',feature_witnesses.ledger),('mode-tcpcl',feature_witnesses.ledger),
                       ('windows',feature_witnesses.ledger),('plain',feature_witnesses.ledger),('reduced',variant.ledger)]:
        table = func(sites,events(name+'.gz'),src)
        if name=='reduced':
            check(table==(ROOT/'reduced.csv').read_text(), 'STCP reduced build')
        else:
            reports['cuda_decisions.csv' if name=='cuda' else name+'.csv'] = table
        extras[name] = {r['id']+'.'+str(i) for r in csv.DictReader(io.StringIO(table))
                        for i in delta.pairs(r)}
    extras['injected'] = {r['site']+'.1' for r in rows('boundary.csv')}
    check_builds(new, reports, extras)
    reports.update(compare(delta.load(BASE/'decisions.csv'),new,extras))
    reports['gains.csv'] = attribution(reports['review.csv'], new)
    for name, value in reports.items():
        path = ROOT/name
        if write:
            path.write_bytes(value.encode())
        check(value.encode()==path.read_bytes(), name)
    records = sorted(p for p in ROOT.iterdir() if p.suffix in {'.csv','.sha256','.txt','.gz','.json','.lock'})
    manifest = ''.join(digest(p.read_bytes())+'  '+p.name+'\n' for p in records)
    if write:
        (ROOT/'SHA256SUMS').write_text(manifest)
    check(manifest==(ROOT/'SHA256SUMS').read_text(),'evidence manifest')
    print('Verified',REV)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']), 'usage: check.py [--write]')
    main(bool(sys.argv[1:]))
