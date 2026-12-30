# SPDX-License-Identifier: Apache-2.0
"""Recompute primary and build-specific evidence from the pinned Rust source."""
from collections import Counter, defaultdict
import csv
import difflib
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
BASE = ROOT.parent/'npr7150'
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

REV = 'c7ba25878966dde1da5e317c80638fa237347eea'
SHA = '7bb8e7dd0ba03a621cf91e9e2877735abc2820a5957bfda928d610671c4a5889'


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


def crosswalk(old, new):
    """Pair unchanged sites in order. Expose every replacement for review."""
    def identity(row):
        return tuple(row[k] for k in ('file','kind','shape','expression_sha256','scope'))
    matcher = difflib.SequenceMatcher(None, list(map(identity, old)),
                                     list(map(identity, new)), autojunk=False)
    mapping = {}
    changes = []
    for tag, a, b, c, d in matcher.get_opcodes():
        if tag == 'equal':
            mapping.update(zip(range(a, b), range(c, d), strict=True))
        else:
            changes.append((a,b,c,d))
    # Half-open ranges in the old and new ordered inventories.
    check(changes==[(118,120,118,119),(241,242,240,241),(576,577,575,576),
                    (622,623,621,622),(687,687,686,692),(807,810,812,814),
                    (813,814,817,817),(1198,1198,1201,1202),(1212,1213,1216,1218),
                    (1266,1267,1271,1272),(1293,1293,1298,1300)], 'review site alignment')
    return mapping


def operands(site):
    """Return the one-based operands in the primary candidate boundary."""
    if site['scope'] == 'candidate':
        yield from range(1, int(site['conditions'])+1)


def compare(old, new, extras):
    """Produce complete current and retired ledgers plus the original 91 rows."""
    mapping = crosswalk(old, new)
    inverse = {v:k for k,v in mapping.items()}
    isolated = defaultdict(list)
    for row in rows('isolated.csv'):
        for token in row['site_operands'].split():
            isolated[token].append(row['trace'])
    ledger = []
    current = {}
    for index, row in enumerate(new):
        prev = inverse.get(index)
        for i in operands(row):
            before = delta.pairs(old[prev]).get(i, '') if prev is not None else ''
            after = delta.pairs(row).get(i, '')
            if prev is None:
                state = 'new-paired' if after else 'new-open'
            elif before:
                state = 'retained' if after else 'lost'
            else:
                state = 'gained' if after else 'open'
            key = f'{index}.{i}'
            more = ' '.join(name for name, pairs in extras.items() if key in pairs)
            current[index, i] = (after, state, ' '.join(isolated[key]), more)
            ledger.append([row['file'],row['line'],index,i,prev,before,*current[index,i]])
    retired = [[r['file'],r['line'],j,i,delta.pairs(r).get(i,'')]
               for j,r in enumerate(old) if j not in mapping for i in operands(r)]
    review = []
    for r in delta.load(BASE/'review.csv'):
        if r['primary'] != 'open':
            continue
        j, i = int(r['site']), int(r['operand'])
        check(old[j]['file']==r['file'] and old[j]['line']==r['line'] and
              i not in delta.pairs(old[j]) and j in mapping, r)
        index = mapping[j]
        row = new[index]
        pair, status, cases, builds = current[index,i]
        review.append([r['file'],r['line'],j,row['line'],index,i,row['paths'],pair,
                       status,cases,builds,r['review'],'' if pair else r['next_check']])
    check(len(review)==len({(r[4],r[5]) for r in review})==91, 'review inventory')
    check(Counter(r[7] for r in ledger)==dict(retained=2166,gained=15,open=115,
          **{'new-open':4,'new-paired':24}) and len(retired)==19, 'primary delta')
    check(Counter(r[10] for r in review if r[8]=='open')=={'accelerator':28,'plain':10,'':38},
          'supplemental configuration counts')
    print('Previous 91',Counter(r[8] for r in review))
    for group in (True,False):
        counts = Counter(r[7] for r in ledger if (r[0] in delta.PRIORITY)==group)
        print('Priority' if group else 'Other',counts)
    print('Retired', len(retired), 'paired',sum(bool(r[-1]) for r in retired))
    print('Additional builds on primary gaps',Counter(r[9] for r in ledger if not r[6]))
    return {
        'delta.csv': encode('file line site operand previous_site previous_pair current_pair change isolated_pairs other_builds', ledger),
        'retired.csv': encode('file line previous_site operand previous_pair', retired),
        'review.csv': encode('file previous_line previous_site line site operand paths pair primary isolated_pairs other_builds category remaining_check', review),
    }


def validate_tests(src):
    """Require exact test identities, two passing inventories and real source anchors."""
    tests, traces = rows('tests.csv'), rows('traces.csv')
    def inventory(data):
        return Counter((reverse.key(r),r['result']) for r in data)
    check(inventory(tests)==inventory(traces) and len(set(map(reverse.key, tests)))==625
          and len({r['id'] for r in traces})==len(tests)==625, 'trace mismatch')
    check(Counter(r['result'] for r in tests)=={'ok':620,'ignored':5}, 'test results')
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
        check(totals=={'ok':625,'ignored':5} and runs[i-1]['passed_events']=='625'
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
    check(not rows('clippy.csv') and len(rows('complexity.csv'))==2134 and
          max(int(r['score']) for r in rows('complexity.csv'))==15, 'static checks')
    check([sum(int(row[k]) for row in rows('coverage.csv')) for k in ('covered','lines')]
          ==[16379,18447], 'line totals')
    check(len(rows('endpoint.csv'))==4 and all(r['records']==r['receipts']=='18' and
          r['result']=='ok' and r['eof']=='1' for r in rows('endpoint.csv')), 'endpoint')
    check(len(rows('isolated.csv'))==227, 'replay count')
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
    check(len(evidence)==15, 'gains')
    return encode('site operand vector_a runs_a vector_b runs_b',evidence)


def main(write=False):
    """Verify observations first. Only explicitly requested derived tables can change."""
    for entry in (ROOT/'SHA256SUMS').read_text().splitlines():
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
    reports = {'reverse.csv':reverse.reverse(rows)}
    extras = {}
    for name, func in [('cuda',gpu.ledger),('accelerator',feature_witnesses.ledger),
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
    print('Verified',REV)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']), 'usage: check.py [--write]')
    main(bool(sys.argv[1:]))
