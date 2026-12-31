# SPDX-License-Identifier: Apache-2.0
"""Verify the post-fix AlmaLinux acquisition and rebuild the review tables."""
from collections import Counter, defaultdict
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

from effects import HERE, crosswalk, custody, procedures, read, require, save, vector
from oracle import audit, digest, events, observed_pairs, unique_cause

BASE = HERE.parents[1] / 'qualification-3'
sys.path.insert(0, str(BASE))
import check as suite

REV = '1ba5ee54496b2f49f4a7848ac95b8f9b0517b668'
SHA = '280465aa60bf96e20d65369d8af3e1b670cc10f1131371aa377a2bd094ecf438'
RUN = HERE / 'run'
OLD = HERE.parent / 'flight-dispositions/run'


def sources():
    """Require the qualified Git archive even when reviewing an offline export."""
    path = HERE / 'source.tar'
    data = path.read_bytes() if path.exists() else subprocess.check_output(
        ['git', '-C', str(HERE.parents[2]), 'archive', '--format=tar', REV])
    require(hashlib.sha256(data).hexdigest() == SHA, 'archive mismatch')
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        return {m.name: archive.extractfile(m).read() for m in archive
                if m.isfile() and (m.name.endswith('.rs') or m.name == 'Cargo.lock')}


def tables(name):
    """Read one captured CSV, without borrowing results from older runs."""
    return read(RUN / (name + '.csv'))


def runs(src, traces):
    """Check exact case identities, anchors, outcomes and feature-specific gates."""
    tests = tables('tests')
    key = suite.reverse.key
    require(len(set(map(key, tests))) == len({t['id'] for t in traces}) ==
            len(tests) == len(traces) == 649, 'case identities')
    require(Counter((key(t), t['result']) for t in tests) ==
            Counter((key(t), t['result']) for t in traces), 'trace links')
    require(Counter(t['result'] for t in tests) == {'ok': 644, 'ignored': 5}, 'outcomes')
    for t in traces:
        file, number = t['test_source'].rsplit(':', 1)
        line = src[file].decode().splitlines()[int(number)-1]
        require(re.search(r'\bfn\s+' + re.escape(t['name'].split('::')[-1]) + r'\s*\(', line),
                ('test location', t['id']))
    require(all(t['executions_run1'] == t['executions_run2'] and int(t['executions_run1']) > 0
                for t in tests), 'repeat counts')
    for column in ('executions_run1', 'executions_run2'):
        require(sum(int(t[column]) for t in tests if t['result'] == 'ok') == 649, column)
    require([(r['passed_events'], r['ignored_events']) for r in tables('runs')] ==
            [('649', '5'), ('649', '5'), ('3', '0'), ('44', '0')], 'test totals')
    reports = json.loads((RUN / 'missions.json').read_bytes())
    suite.mission_drivers.validate(reports)
    require({t for group in reports['drivers'].values() for t in group} ==
            {r['id'] for r in traces if r['result'] == 'ignored'}, 'external drivers')
    require(len(tables('faults')) == 3 and all(list(r.values())[2:] == ['1']*7
            for r in tables('faults')), 'fault injection')
    require(len((RUN / 'cli-repeats.sha256').read_text().splitlines()) == 10, 'restarts')
    for name in ('clippy', 'endpoint', 'dependencies', 'capabilities', 'mcdc_vectors'):
        require(digest(RUN / (name+'.csv')) == digest(OLD / (name+'.csv')), name)
    require(not tables('clippy') and max(int(r['score']) for r in tables('complexity')) <= 15,
            'static checks')
    suite.check_capabilities()
    tools = (RUN / 'toolchain.txt').read_text()
    require('AlmaLinux release 10.3' in tools and '\nEnforcing\n1\n' in tools and
            suite.digest(src['Cargo.lock'])+'  Cargo.lock' in tools, 'environment')
    require({r['file'] for r in tables('coverage')} ==
            {r['file'] for r in read(OLD/'coverage.csv')}, 'coverage file inventory')
    prior = read(OLD/'mcdc.csv')
    for row in prior:
        if row['file'] == 'examples/support/secure_epp.rs':
            row['line'] = str(int(row['line']) + 33)
    require(tables('mcdc') == prior, 'interface vectors or expressions changed')
    require(suite.mcdc.evaluate(tables('mcdc_vectors'),
            {f: src[f].decode() for f in suite.mcdc.SOURCES}) == (RUN/'mcdc.csv').read_text()
            and unique_cause(tables('mcdc_vectors'), tables('mcdc')) == (27, 106, 480),
            'interface vectors')


def variants(sites, src, mapping, path):
    """Validate CPU variant reports separately and identify gaps outside this platform."""
    for label, module in [('reduced', suite.variant), ('boundary', suite.injection)]:
        report = module.ledger(sites, events(RUN / (label+'.gz')), src)
        require(report == (RUN / (label+'.csv')).read_text(), label)
    gap_rows = []
    pairs = {}
    for label in ('reduced', 'plain', 'injected', 'mode-stcp', 'mode-tcpcl'):
        stream = 'boundary' if label == 'injected' else label
        seen = defaultdict(set)
        for row in events(RUN / (stream+'.gz')):
            i, v, y = vector(sites, row[-3:])
            seen[i].add((v, y))
        require(seen, stream)
        for i, observations in seen.items():
            pairs[label, i] = observed_pairs(sites[i]['shape'], observations)[0]
    for gap in read(BASE / 'supplemental.csv'):
        label, i, k = gap['build'], mapping[int(gap['site'])], int(gap['operand'])
        require(k not in {int(x.split(':')[0]) for x in sites[i]['witnesses'].split()},
                ('gap changed', i, k))
        if label in ('windows', 'accelerator', 'cuda'):
            result, witness = 'outside run', ''
        else:
            witness = gap['pair']
            require(tuple(sorted(witness.split('/'))) in pairs[label, i].get(k, set()),
                    ('variant pair', label, i, k))
            result = 'separate build'
        gap_rows.append([i, k, sites[i]['file'], sites[i]['line'], label, result, witness])
    gaps = {(int(r['id']), k) for r in sites if r['scope'] == 'candidate'
            for k in range(1, int(r['conditions'])+1)
            if k not in {int(w.split(':')[0]) for w in r['witnesses'].split()}}
    require(gaps == {(r[0], r[1]) for r in gap_rows} and len(gaps) == len(gap_rows) == 66,
            'gap reconciliation')
    save(path, 'site condition file line configuration status pair', gap_rows)


def derive(dest):
    """Recompute both scoring methods without pooling builds or filling unseen inputs."""
    src = sources()
    suite.ROOT = RUN
    traces = read(HERE / 'traces.csv')
    runs(src, traces)
    sites, report = tables('sites'), tables('decisions')
    hashes = {k: v for v, k in (line.split('  ') for line in
                                (RUN / 'decision.sha256').read_text().splitlines())}
    require(digest(RUN / 'sites.csv') == hashes['sites.csv'] and
            suite.digest(gzip.decompress((RUN / 'observations.gz').read_bytes())) ==
            hashes['observations.log'], 'raw measurements')
    require(suite.decisions.render(sites, events(RUN/'observations.gz'), src) ==
            (RUN/'decisions.csv').read_text(), 'primary scoring')
    inventory = []
    result = audit(sites, events(RUN/'observations.gz'), report, src, 'primary', inventory)
    require(result[3:5] == [2324, 2258], result)
    save(dest / 'audit.csv', 'scope events sites conditions paired complete_inputs short_circuit',
         [result])
    save(dest / 'independence.csv', 'site condition file line observation witness', inventory)
    changes = crosswalk(read(OLD/'decisions.csv'), report)
    save(dest / 'crosswalk.csv', 'old old_line new new_line file status shape paths witnesses', changes)
    variants(report, src, {r[0]: r[2] for r in changes if r[5]=='retained'}, dest / 'gaps.csv')
    isolated = suite.replay.summarize(report, traces, events(RUN/'isolated.gz'))
    require(len(tables('isolated')) == 256 and isolated == (RUN/'isolated.csv').read_text(),
            'isolated replay')
    save(dest / 'procedures.csv', 'site file line path isolated_cases',
         procedures(report, events(RUN/'isolated.gz'), events(RUN/'controls.gz')))
    evidence = custody(sites, tables('trials'), events(RUN/'custody.gz'), src)
    save(dest / 'outcomes.csv',
         'repeat scenario test receipt_ms clock_ms effective_age_ms offers path supplied_inputs',
         evidence)
    lines = [sum(int(r[k]) for r in tables('coverage')) for k in ('covered', 'lines')]
    print('Independent primary score', result, 'LLVM lines', lines, 'complexity entries',
          len(tables('complexity')))


def verify(write=False):
    """Create reviewed tables only on request. Otherwise reject any package drift."""
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp)
        derive(dest)
        for file in dest.iterdir():
            target = HERE / file.name
            if write:
                shutil.copyfile(file, target)
            require(digest(file) == digest(target), target)
    files = sorted(p for p in HERE.rglob('*') if p.is_file() and '__pycache__' not in p.parts
                   and p.name not in ('README.md', 'SHA256SUMS', 'source.tar'))
    manifest = ''.join(f'{digest(p)}  {p.relative_to(HERE)}\n' for p in files)
    path = HERE / 'SHA256SUMS'
    if write:
        path.write_text(manifest)
    require(manifest == path.read_text(), 'evidence manifest')
    print('Verified qualification package', len(files), 'files')


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--rerun':
        root = Path(sys.argv[2]).resolve()
        require(digest(root / 'source.tar') == SHA, 'rerun source')
        RUN = root / 'run'
        review = root / 'review'
        review.mkdir()
        derive(review)
    elif sys.argv[1:] in ([], ['--write']):
        verify(bool(sys.argv[1:]))
    else:
        raise SystemExit('usage: verify.py [--write | --rerun DIRECTORY]')
