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
BASE = ROOT.parent/'qualification-91'
sys.path.insert(0,str(ROOT.parent/'npr7150'))
sys.path.insert(0, str(BASE))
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

REV = '325c94a042448868e70ad074e776d29215d855b6'
SHA = '67bf27c63e00136811027f69e54eedaa3a6c4e181a1adec38b57efd39ada87b1'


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


# Explicitly reviewed equivalent predicates. All other expression bytes must match.
REVIEWED = {
    6: ('0c0ecb7ca17ee2a26d2b7d8767ef8fbe2686f948f1829e47c596c2bb6f37ca44',
        'Compare the captured HKDF result with the same output length'),
    41: ('1dbe9947ea969d37b32de6607ebcda14c2f391e77f1b5a2a9dd6618d080cb311',
         'Compare the captured HMAC result with the same 64-byte requirement'),
    1384: ('5fe4faf23b31e7449176352f2a18f3dd55eb84b6e67007031a2e72e84fd403a0',
           'Pass the original slice length to a helper. Empty, local limit and wire bound retain order'),
}

# These are follow-up actions, never waivers.
FOLLOW_UP = {
    283: 'Bundle::decode already requires a CRC-bearing primary. Review duplicate sink check.',
    584: 'configured_node rejects zero before redial. Retain a configuration rejection test.',
    604: 'LTP selection is a build constant. Check handoff behavior on both builds separately.',
    764: 'Ipn::administrative_uri rejects a null peer first. Review overlapping route guard.',
    796: 'Exact wire equality and successful opening precede comparison. Review fixture invariant.',
    798: 'The unchanged plain fixture has deterministic decoded fields. Review invariant.',
    1067: 'Exercise Windows file identity lookup errors on a disposable volume.',
    1068: 'Compare Windows handles to same and different files.',
    1122: 'The signable bundle decoder rejects missing primary CRC before this check.',
    1169: 'PAUSE selection is a build constant. Compare usage in separate CLI builds.',
    1237: 'Duplicate ages fail singleton validation before normalization.',
    1243: 'Plain parsing excludes custody before local age lookup.',
    1249: 'Duplicate ages fail singleton validation before age extraction.',
    1294: 'The singleton check rejects a second custody block before recording it.',
    1331: 'Repeat long CRC inputs on an x86 CPU without SSE4.2. Keep measurements separate.',
    1409: 'validate_admin_extension rejects trailing age bytes before clockless_ccs_age. See T589.',
    1479: 'LTP selection is a build constant. Compare storage policy on each feature set.',
    1869: 'Exercise an embedded NUL on the Windows publication path.',
    1870: 'Exercise failed Windows file replacement while verifying the retained file.',
}


def check_sites(old, new):
    """Validate the complete inventory before loading any supplemental evidence."""
    changes = []
    check(len(old)==len(new)==2036, 'site count')
    for j,(a,b) in enumerate(zip(old,new,strict=True)):
        check(all(a[k]==b[k] for k in ('id','file','scope','kind','shape','conditions')),
              f'changed site {j}')
        if j in REVIEWED:
            expected, note = REVIEWED[j]
            check(b['expression_sha256']==expected, f'review site {j}')
            changes.append([j,b['file'],a['line'],b['line'],a['expression_sha256'],expected,note])
        else:
            check(a['expression_sha256']==b['expression_sha256'], f'unreviewed expression {j}')
    return changes


def compare(old, new, extras):
    """Account for every operand, keeping first-party and alternate builds separate."""
    changes = check_sites(old, new)
    isolated = defaultdict(list)
    for row in rows('isolated.csv'):
        for token in row['site_operands'].split():
            isolated[token].append(row['trace'])
    ledger, review = [], []
    for j,(a,b) in enumerate(zip(old,new,strict=True)):
        if b['scope']!='candidate':
            continue
        before, after = delta.pairs(a), delta.pairs(b)
        for i in range(1,int(b['conditions'])+1):
            state = ('retained' if i in before else 'gained') if i in after else (
                    'lost' if i in before else 'open')
            key = f'{j}.{i}'
            other = [name for name, pairs in extras.items() if key in pairs]
            record = [b['file'],a['line'],b['line'],j,i,before.get(i,''),after.get(i,''),
                      state,' '.join(isolated[key]),' '.join(other)]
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
    check(counts=={'retained':2205,'gained':16,'open':103},'primary totals')
    check(len(review)==78 and sum(r[7]=='gained' for r in review)==16,'outside gains')
    check(supplemental=={'accelerator':31,'plain':10,'mode-stcp':1,'mode-tcpcl':1,'':19},
          'outside supplemental builds')
    columns = 'file previous_line line site operand previous_pair pair primary isolated_pairs other_builds'
    return {'delta.csv':encode(columns,ledger),
            'review.csv':encode(columns+' paths remaining_check',review),
            'changes.csv':encode('site file previous_line line previous_sha256 sha256 rationale',changes)}
def validate_tests(src):
    """Require exact test identities, two passing inventories and real source anchors."""
    tests, traces = rows('tests.csv'), rows('traces.csv')
    def inventory(data):
        return Counter((reverse.key(r),r['result']) for r in data)
    check(inventory(tests)==inventory(traces) and len(set(map(reverse.key, tests)))==634
          and len({r['id'] for r in traces})==len(tests)==634, 'trace mismatch')
    check(Counter(r['result'] for r in tests)=={'ok':629,'ignored':5}, 'test results')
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
        check(totals=={'ok':634,'ignored':5} and runs[i-1]['passed_events']=='634'
              and runs[i-1]['ignored_events']=='5','execution totals')
    check([r['passed_events'] for r in runs[2:]]==['3','42'], 'doc/minimal')
    missions = json.loads((ROOT/'missions.json').read_text())
    mission_drivers.validate(missions)
    check({t for group in missions['drivers'].values() for t in group}==
          {r['id'] for r in traces if r['result']=='ignored'}, 'driver links')
    faults = rows('faults.csv')
    check(len(faults)==3 and all(list(r.values())[2:]==['1']*7 for r in faults), 'faults')
    check(len(rows('mcdc.csv'))==106 and mcdc.evaluate(rows('mcdc_vectors.csv'),
          {f:src[f].decode() for f in mcdc.SOURCES})==(ROOT/'mcdc.csv').read_text(), 'manual witnesses')
    check(not rows('clippy.csv') and len(rows('complexity.csv'))==2136 and
          max(int(r['score']) for r in rows('complexity.csv'))==15, 'static checks')
    check([sum(int(row[k]) for row in rows('coverage.csv')) for k in ('covered','lines')]
          ==[16411,18465], 'line totals')
    check(len(rows('endpoint.csv'))==4 and all(r['records']==r['receipts']=='18' and
          r['result']=='ok' and r['eof']=='1' for r in rows('endpoint.csv')), 'endpoint')
    check(len(rows('isolated.csv'))==238, 'replay count')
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
    check(len(evidence)==16, 'gains')
    return encode('site operand vector_a runs_a vector_b runs_b',evidence)


def main(write=False):
    """Verify observations first. Only explicitly requested derived tables can change."""
    check(digest((BASE/'decisions.csv').read_bytes())==
          'f5206017e7d43d6fdc38a913f556161d9e84194605aa87a86b52518c5853b8e2', 'previous decision inventory')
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
                       ('plain',feature_witnesses.ledger),('reduced',variant.ledger)]:
        table = func(sites,events(name+'.gz'),src)
        if name=='reduced':
            check(table==(ROOT/'reduced.csv').read_text(), 'STCP reduced build')
        else:
            reports['cuda_decisions.csv' if name=='cuda' else name+'.csv'] = table
        extras[name] = {r['id']+'.'+str(i) for r in csv.DictReader(io.StringIO(table))
                        for i in delta.pairs(r)}
    extras['injected'] = {r['site']+'.1' for r in rows('boundary.csv')}
    reports.update(compare(delta.load(BASE/'decisions.csv'),new,extras))
    reports['gains.csv'] = attribution(reports['review.csv'], new)
    for name, value in reports.items():
        path = ROOT/name
        if write:
            path.write_bytes(value.encode())
        check(value.encode()==path.read_bytes(), name)
    records = sorted(p for p in ROOT.iterdir() if p.suffix in {'.csv','.sha256','.txt','.gz','.json'})
    manifest = ''.join(digest(p.read_bytes())+'  '+p.name+'\n' for p in records)
    if write:
        (ROOT/'SHA256SUMS').write_text(manifest)
    check(manifest==(ROOT/'SHA256SUMS').read_text(),'evidence manifest')
    print('Verified',REV)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']), 'usage: check.py [--write]')
    main(bool(sys.argv[1:]))
