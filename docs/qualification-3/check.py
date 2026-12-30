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
BASE = ROOT.parent/'qualification-62'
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

REV = '876518109e1515336c3ec5d93aba02ac60739667'
SHA = '266d91db8c978fc8f6953ba1113141b13f6a7a8578ebe7f9e705c5ca877ae011'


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


def mapping(k):
    """Map each baseline site to one successor or an ordered decision split."""
    if k==338:
        return (404,)
    if 339<=k<=404:
        return (k-1,)
    if k==815:
        return (815,816)
    if k==1638:
        return (1640,)
    if k==1639:
        return (1639,)
    if k==1772:
        return (1773,1774)
    return (k+int(k>815)+int(k>1772),)


RATIONALE = {
    181:'Use one batching policy for both handoff paths',
    186:'Validate LTP adapter availability during option parsing',
    188:'Keep value check before EPP capability',
    192:'Keep LTP support and all stream conflict checks',
    306:'Read the device setting once and check the same capability and key restrictions',
    338:'Check staged record cardinality before creating links',
    405:'Check input count before invoking the device',
    409:'Require PQ support when requested',
    604:'Require compiled LTP and a relay role',
    815:'Check the application pair and clock first, then report authority',
    837:'Retain the platform requirement for automatic pairing',
    841:'Use automatic pacing or the build batching policy',
    1169:'Select PAUSE help text using the compiled capability',
    1479:'Apply the LTP creation hint only to known roles on a supported build',
    1639:'Compare the socket result to the expected datagram length',
    1772:'Reject cancelled or oversized segments first, then check final extent',
}


def check_sites(old, new):
    """Require the reviewed byte ranges and account for each operand exactly once."""
    check(len(old)==2036 and len(new)==2038,'site count')
    check(digest((ROOT/'predicates.csv').read_bytes())==
          '60dd1de2b990dc3e060843bbb646e74d6cdcbcdeec2062d9a84ce35002bf4a66','reviewed expressions')
    changes = []
    reviewed = {(int(r['previous_site']),int(r['site'])):r for r in rows('predicates.csv')}
    check(set(reviewed)=={(k,j) for k in RATIONALE for j in mapping(k)},'review scope')
    check(sorted(j for k in range(len(old)) for j in mapping(k))==list(range(len(new))),
          'site permutation')
    for k,a in enumerate(old):
        check(int(a['id'])==k,'baseline order')
        total = 0
        for j in mapping(k):
            b = new[j]
            check(int(b['id'])==j and a['file']==b['file'] and a['scope']==b['scope'],
                  f'changed site {k} to {j}')
            expected = reviewed.get((k,j),a)
            check(all(expected[key]==b[key] for key in ('expression_sha256','kind','shape')),
                  f'unreviewed predicate {k} to {j}')
            total += int(b['conditions'])
            if k in RATIONALE:
                changes.append([k,j,a['file'],a['line'],b['line'],a['shape'],b['shape'],
                                a['expression_sha256'],b['expression_sha256'],RATIONALE[k]])
        check(total==int(a['conditions']),f'operand count {k}')
    return changes


def compare(old, new, extras):
    """Preserve operand order through both splits. Never pool builds or test types."""
    changes = check_sites(old, new)
    isolated = defaultdict(list)
    for row in rows('isolated.csv'):
        for token in row['site_operands'].split():
            isolated[token].append(row['trace'])
    ledger, review = [], []
    for k,a in enumerate(old):
        if a['scope']!='candidate':
            continue
        before = delta.pairs(a)
        index = 0
        for j in mapping(k):
            b = new[j]
            after = delta.pairs(b)
            for i in range(1,int(b['conditions'])+1):
                index += 1
                state = ('retained' if index in before else 'gained') if i in after else (
                        'lost' if index in before else 'open')
                key = f'{j}.{i}'
                other = [name for name, pairs in extras.items() if key in pairs]
                record = [b['file'],a['line'],b['line'],j,i,before.get(index,''),after.get(i,''),
                          state,' '.join(isolated[key]),' '.join(other),k,index]
                ledger.append(record)
                if index not in before:
                    review.append(record+[b['paths'],'priority' if b['file'] in delta.PRIORITY else 'outside'])
    counts = Counter(r[7] for r in ledger)
    outside = [r for r in ledger if r[0] not in delta.PRIORITY]
    supplemental = Counter(r[9] for r in review if r[7]=='open')
    print('All candidate operands',counts)
    print('Outside priority files',Counter(r[7] for r in outside))
    print('Supplemental pairs on primary gaps',supplemental)
    check(counts=={'retained':2233,'gained':25,'open':66},'primary totals')
    check(len(outside)==1424 and sum(bool(r[6]) for r in outside)==1377,'outside totals')
    check(len(review)==91 and all(r[6] or r[9] for r in review),'condition classification')
    check({(r[10],r[11]) for r in review if r[-1]=='outside' and r[6]}==
          {(604,1),(1169,1),(1479,1)},'feature policy gains')
    check(supplemental=={'accelerator':31,'plain':10,'mode-stcp':1,'mode-tcpcl':1,'windows':4,
                         'reduced':4,'injected':3,'cuda':12},'supplemental builds')
    columns = 'file previous_line line site operand previous_pair pair primary isolated_pairs other_builds previous_site previous_operand'
    return {'delta.csv':encode(columns,ledger),
            'review.csv':encode(columns+' paths component',review),
            'changes.csv':encode('previous_site site file previous_line line previous_shape shape previous_sha256 sha256 rationale',changes)}


def validate_tests(src):
    """Require exact test identities, two passing inventories and real source anchors."""
    tests, traces = rows('tests.csv'), rows('traces.csv')
    def inventory(data):
        return Counter((reverse.key(r),r['result']) for r in data)
    check(inventory(tests)==inventory(traces) and len(set(map(reverse.key, tests)))==647
          and len({r['id'] for r in traces})==len(tests)==647, 'trace mismatch')
    check(Counter(r['result'] for r in tests)=={'ok':642,'ignored':5}, 'test results')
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
        check(totals=={'ok':647,'ignored':5} and runs[i-1]['passed_events']=='647'
              and runs[i-1]['ignored_events']=='5','execution totals')
    check([r['passed_events'] for r in runs[2:]]==['3','44'], 'doc/minimal')
    missions = json.loads((ROOT/'missions.json').read_text())
    mission_drivers.validate(missions)
    check({t for group in missions['drivers'].values() for t in group}==
          {r['id'] for r in traces if r['result']=='ignored'}, 'driver links')
    faults = rows('faults.csv')
    check(len(faults)==3 and all(list(r.values())[2:]==['1']*7 for r in faults), 'faults')
    check(len(rows('mcdc_vectors.csv'))==480 and len(rows('mcdc.csv'))==106 and mcdc.evaluate(rows('mcdc_vectors.csv'),
          {f:src[f].decode() for f in mcdc.SOURCES})==(ROOT/'mcdc.csv').read_text(), 'manual witnesses')
    check(not rows('clippy.csv') and len(rows('complexity.csv'))==2164 and
          max(int(r['score']) for r in rows('complexity.csv'))==15, 'static checks')
    check([sum(int(row[k]) for row in rows('coverage.csv')) for k in ('covered','lines')]
          ==[16554,18597], 'line totals')
    check(len(rows('endpoint.csv'))==4 and all(r['records']==r['receipts']=='18' and
          r['result']=='ok' and r['eof']=='1' for r in rows('endpoint.csv')), 'endpoint')
    check(len(rows('isolated.csv'))==253, 'replay count')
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
    check(len(evidence)==25, 'gains')
    return encode('site operand vector_a runs_a vector_b runs_b',evidence)


def supplemental_pairs(review, reports):
    """Record the exact configuration and pair for each remaining gap."""
    pairs = {}
    for build in ('plain','accelerator','cuda','windows','mode-stcp','mode-tcpcl','reduced'):
        name = 'cuda_decisions.csv' if build=='cuda' else build+'.csv'
        table = rows(name) if build=='reduced' else csv.DictReader(io.StringIO(reports[name]))
        for site in table:
            for i,pair in delta.pairs(site).items():
                pairs[build,site['id'],str(i)] = pair
    for site in rows('boundary.csv'):
        check(site['witnesses']=='1:0/1','fault injection pair')
        pairs['injected',site['site'],'1'] = '0/1'
    data = []
    for r in csv.DictReader(io.StringIO(review)):
        if r['primary']=='open':
            for name in r['other_builds'].split():
                data.append([r['component'],r['file'],r['line'],r['previous_site'],r['previous_operand'],
                             r['site'],r['operand'],name,pairs[name,r['site'],r['operand']]])
    check(len(data)==66 and sum(r[0]=='outside' for r in data)==47,'alternate pair count')
    return encode('component file line previous_site previous_operand site operand build pair',data)


def check_capabilities():
    """Require uninstrumented behavior on all twelve real database creations."""
    expected = Counter()
    for build in ('primary','reduced'):
        for role in ('','source','relay','destination','unknown'):
            hint = build=='primary' and role in ('source','relay','destination')
            expected[build,role,'','1024' if hint else '4096'] += 1
        expected[build,'relay','2048','2048'] += 1
    actual = Counter()
    for r in rows('capabilities.csv'):
        check(r['pause_help']==str(int(r['build']=='primary')) and r['integrity']=='ok' and
              r['created']==r['reopened'],'capability result')
        actual[r['build'],r['role'],r['override'],r['created']] += 1
    check(actual==expected,'capability matrix')


def check_builds(new, reports, extras):
    """Keep platform evidence and constant feature outcomes out of primary pairs."""
    check(extras['windows']=={'1068.1','1069.1','1871.1','1872.1'}, 'Windows helpers')
    native = (ROOT/'windows.txt').read_text()
    check(native.count('test result: ok. 2 passed; 0 failed; 0 ignored')==2 and
          all(native.count(case+' ... ok')==2 for case in
              ('compare_native_file_ids','publish_without_overwrite')), 'native helper tests')
    check(re.findall(r'^[0-9A-F]{64}$',native,re.M)==[
          'F2CA15662E7BF9BFFA9CEBA9AD97D46D22DA959D3857BF964A38864926BD2F7E',
          '71AC8F1F6FCAFF9A53294796E6D5284531616FAE83CF522968B07934C99661CB'],
          'Windows source identities')
    reduced = {int(r['id']):r for r in csv.DictReader(io.StringIO(reports['mode-stcp.csv']))}
    for j in (604,1170,1480):
        disabled = '0=0' if j==1170 else '0-=0'
        check(reduced[j]['paths']==disabled and 1 not in delta.pairs(reduced[j]),
              f'unexpected reduced feature {j}')
        check(1 in delta.pairs(new[j]),f'missing primary policy pair {j}')


def main(write=False):
    """Verify observations first. Only explicitly requested derived tables can change."""
    check(digest((BASE/'decisions.csv').read_bytes())==
          'da79d4fe92983a24f263015096e3ba24fa4762288db079dafcec998f39b6af65', 'previous decision inventory')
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
    check_capabilities()
    check_builds(new, reports, extras)
    reports.update(compare(delta.load(BASE/'decisions.csv'),new,extras))
    reports['supplemental.csv'] = supplemental_pairs(reports['review.csv'], reports)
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
