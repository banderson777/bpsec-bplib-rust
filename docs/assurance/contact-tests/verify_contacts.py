# SPDX-License-Identifier: Apache-2.0
"""Validate listener isolation, serial parity and qualification evidence on the measured revision."""
from collections import Counter, defaultdict
import gzip
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

from challenge import REPEATS

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / 'primary-gaps'
sys.path.insert(0, str(PRIOR))
import verify_gaps as previous
from disposition import operands
from verify_gaps import (attribution, audit, custody, digest, events, procedures, read,
                         require, save, suite, unique_cause, vector)

RUN = HERE / 'run'
PLATFORMS = HERE / 'platforms'
REV = 'b512ee6d643ba291a80c0fb9e10c69e6c9d90096'
SHA = '290c46847d08b9f89dcd8cf04f3f804a8e1ed7b063817f5bdd5401f3628d60dc'
MAP = 'e3897664a1deba18804fb9255d4d96da0ed1c9ae2d1f90a1a30f7bcb4b2c4bfc'


def sources(archive=None):
    """Read only the reviewed source archive, including for offline assessment."""
    archive = archive or HERE / 'source.tar'
    data = archive.read_bytes() if archive.exists() else subprocess.check_output(
        ['git', '-C', str(HERE.parents[2]), 'archive', '--format=tar', REV])
    require(suite.digest(data) == SHA, 'source archive')
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        src = {m.name: tar.extractfile(m).read() for m in tar if m.isfile()
               and (m.name.endswith('.rs') or m.name in ('Cargo.lock', 'examples/Makefile.cfs'))}
    return src


def rows(name):
    """Read one CSV from the active AlmaLinux evidence directory."""
    return read(RUN/(name+'.csv'))


def regressions(src, traces):
    """Reconcile both complete runs, external cases and diagnostic checks."""
    tests = rows('tests')
    key = suite.reverse.key
    require(len({r['id'] for r in traces}) == len(traces) == len(tests)
            == len(set(map(key, tests))) == 655, 'inventory')
    require(Counter((key(t), t['result']) for t in tests) ==
            Counter((key(t), t['result']) for t in traces), 'procedure links')
    require(Counter(t['result'] for t in tests) == {'ok':650, 'ignored':5}, 'outcomes')
    require(all(t['executions_run1'] == t['executions_run2'] and int(t['executions_run1']) > 0
                for t in tests), 'repeat count')
    previous = {r['id']:r for r in read(PRIOR/'traces.csv')}
    for t in traces:
        f, line = t['test_source'].rsplit(':', 1)
        require(re.search(r'\bfn\s+'+re.escape(t['name'].split('::')[-1])+r'\s*\(',
                          src[f].decode().splitlines()[int(line)-1]), ('test location',t['id']))
        old = previous.pop(t['id'], None)
        if old:
            require(key(t) == key(old) and old['result'] == t['result'], t['id'])
    require(not previous, 'lost test')
    require(sum(int(t['executions_run1']) for t in tests if t['result']=='ok') == 655 and
            [(r['passed_events'],r['ignored_events']) for r in rows('runs')] ==
            [('655','5'),('655','5'),('3','0'),('44','0')], 'totals')
    parity(tests, rows('serial'), rows('challenge'))
    logs = (RUN/'test-logs.sha256').read_text().splitlines()
    require(logs[:2] == [r['sha256']+'  '+r['log'] for r in rows('runs')[:2]]
            and len(logs)==3 and re.fullmatch(r'[0-9a-f]{64}  serial\.log', logs[2]), 'logs')
    mission = json.loads((RUN/'missions.json').read_bytes())
    suite.mission_drivers.validate(mission)
    require({t for group in mission['drivers'].values() for t in group} ==
            {r['id'] for r in traces if r['result']=='ignored'}, 'external inventory')
    require(len(rows('faults')) == 3 and all(list(r.values())[2:] == ['1']*7
            for r in rows('faults')), 'faults')
    require(len((RUN/'cli-repeats.sha256').read_text().splitlines()) == 10 and
            len((RUN/'extra.sha256').read_text().splitlines()) == 5, 'CLI and features')
    for name in ('clippy', 'endpoint', 'dependencies', 'capabilities', 'mcdc_vectors'):
        require(digest(RUN/(name+'.csv')) == digest(PRIOR/'run'/(name+'.csv')), name)
    require(not rows('clippy') and max(int(r['score']) for r in rows('complexity')) <= 15,
            'static analysis')
    suite.check_capabilities()
    host = (RUN/'toolchain.txt').read_text()
    require('AlmaLinux release 10.3' in host and '\nEnforcing\n1\n' in host and
            suite.digest(src['Cargo.lock'])+'  Cargo.lock' in host, 'environment')
    require({r['file'] for r in rows('coverage')} ==
            {r['file'] for r in read(PRIOR/'run/coverage.csv')}, 'LLVM scope')
    require(suite.mcdc.evaluate(rows('mcdc_vectors'),
            {f:src[f].decode() for f in suite.mcdc.SOURCES}) == (RUN/'mcdc.csv').read_text()
            and unique_cause(rows('mcdc_vectors'), rows('mcdc')) == (27,106,480),
            'interface MC/DC')


def parity(tests, serial, challenge):
    """Reject missing, duplicated, renamed or skipped procedures and shortened waits."""
    key = suite.reverse.key
    require(Counter((key(r), r['result'], r['executions_run1']) for r in tests) ==
            Counter((key(r), r['result'], r['executions']) for r in serial), 'serial parity')
    require(Counter((r['id'], int(r['attempt'])) for r in challenge) ==
            Counter((k, n) for k, count in REPEATS.items() for n in range(1, count + 1)),
            'challenge inventory')
    for r in challenge:
        require(r['result'] == 'ok' and re.fullmatch('[0-9a-f]{64}', r['log_sha256'])
                and int(r['elapsed_ms']) >= (12000 if r['id'] in ('T603', 'T604') else 0),
                ('challenge', r['id']))


def preserved(before, after):
    """Allow line movement, require the same expression and the same paired operands."""
    require(len(before) == len(after) == 2038, 'decision count')
    for i, (a, b) in enumerate(zip(before, after, strict=True)):
        for key in ('id', 'file', 'kind', 'scope', 'shape', 'expression_sha256', 'conditions'):
            require(a[key] == b[key], ('decision', i, key))
        require(operands(a) == operands(b), ('effect', i))


def primary(src, dest):
    """Recompute the primary score from raw events twice and retain all previous effects."""
    sites, report = rows('sites'), rows('decisions')
    hashes = {file:value for value,file in (line.split('  ') for line in
              (RUN/'decision.sha256').read_text().splitlines())}
    require(digest(RUN/'sites.csv') == hashes['sites.csv'] == MAP and
            suite.digest(gzip.decompress((RUN/'observations.gz').read_bytes())) ==
            hashes['observations.log'], 'primary identity')
    require(suite.decisions.render(sites,events(RUN/'observations.gz'),src) ==
            (RUN/'decisions.csv').read_text(), 'primary scoring')
    if RUN == HERE/'run':
        # Archive the separate diagnostic bytes and validate both boundaries.
        measured = gzip.decompress((RUN/'observations.gz').read_bytes())
        extra = gzip.decompress((HERE/'excluded.gz').read_bytes())
        require(len(measured.splitlines()) == 76402 and len(extra.splitlines()) == 531 and
                hashes['observations.log'] ==
                'd0c18ff21d4693dbe9bb874b30065cc08dd6a9b92a9484d8645d9f6e693ae482' and
                suite.digest(measured + extra) ==
                '695c500dc08d36b38012438dc52841d32a4e7e817d55e6c67004f714cc855df5',
                'measured vs excluded observations')
    result = audit(sites, events(RUN/'observations.gz'), report, src, 'primary')
    require(result[3:5] == [2324,2265], result)
    preserved(read(PRIOR/'run/decisions.csv'), report)
    save(dest/'audit.csv', 'scope events sites conditions paired complete_inputs short_circuit',
         [result])
    print('Primary replay', result)
    return sites, report


def isolated(sites, report, src, traces):
    """Confirm every new outcome inside its own isolated procedure, including prior safeguards."""
    require(len(rows('isolated')) == 262 and
            suite.replay.summarize(report,traces,events(RUN/'isolated.gz')) ==
            (RUN/'isolated.csv').read_text(), 'isolated replay')
    require(len(custody(sites,rows('trials'),events(RUN/'custody.gz'),src)) == 30,
            'custody controls')
    procedures(report,events(RUN/'isolated.gz'),events(RUN/'controls.gz'))
    return attribution(((r[0], *vector(sites,r[1:])) for r in events(RUN/'isolated.gz')
                        if r[0] in ('T465','T649','T650','T651','T652')), report, src)


def listener_paths(sites, raw, dest):
    """Tie named tests to the precise decisions they exercise, including shutdown vs timeout."""
    checks = {}
    for key, ids, paths in [
            (('T549',), (295, 296), '0=0 1=1'),
            (('T550', 'T551'), (551,), '00=0 01=1 1-=1'),
            (('T559', 'T560'), (793, 794), '0=0 1=1'),
            (('T653', 'T654'), (791,), '0=1 1=0')]:
        for test in key:
            for i in ids:
                checks[test, i] = paths
    for i, timeout, closed in [(297, (605,), (614,)), (553, (601, 602), (610, 611)),
                               (792, (603, 604), (612, 613))]:
        for n in timeout:
            checks[f'T{n}', i] = '10=0 11=1'
        for n in closed:
            # The shutdown driver can stop the socket before or after the first poll.
            checks[f'T{n}', i] = '0-=0'
    observed = defaultdict(set)
    for test, *event in raw:
        if (test, int(event[0])) in checks:
            i, bits, outcome = vector(sites, event)
            observed[test, i].add(f'{bits}={outcome}')
    data = []
    for (test, i), want in sorted(checks.items()):
        seen = observed[test, i]
        allowed = set(want.split())
        if want == '0-=0':
            allowed.add('11=1')
        require(set(want.split()) <= seen <= allowed, ('listener path', test, i, seen))
        data.append((test, i, sites[i]['file'], sites[i]['line'], ' '.join(sorted(seen))))
    save(dest/'contacts.csv', 'test site file line paths', data)


def derive(dest, archive=None):
    """Replay primary and isolated measurements and recheck the prior build dispositions."""
    suite.ROOT = RUN
    src = sources(archive)
    traces = read(HERE/'traces.csv')
    regressions(src, traces)
    sites, report = primary(src, dest)
    cases = isolated(sites, report, src, traces)
    listener_paths(sites, events(RUN/'isolated.gz'), dest)
    # The earlier checker accepts an alternate run directory and map for separate builds.
    original = previous.RUN, previous.PLATFORMS, previous.MAP
    try:
        previous.RUN, previous.PLATFORMS, previous.MAP = RUN, PLATFORMS, MAP
        pairs = previous.separate(sites, src)
    finally:
        previous.RUN, previous.PLATFORMS, previous.MAP = original
    gaps = read(previous.PRIOR/'gaps.csv')
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        previous.decisions(gaps, report, pairs, cases, tmp/'dispositions.csv')
        previous.selections(gaps, read(PLATFORMS/'builds.csv'), tmp)
        for table in ('dispositions.csv', 'by-build.csv', 'actions.csv', 'flight.csv'):
            require(digest(tmp/table) == digest(PRIOR/table), table)
    host = (PLATFORMS/'build-host.txt').read_text()
    for name in ('Cargo.lock', 'examples/Makefile.cfs'):
        require(suite.digest(src[name])+'  '+name in host, name)
    print('LLVM lines', [sum(int(r[k]) for r in rows('coverage')) for k in ('covered','lines')],
          'complexity entries', len(rows('complexity')))


def verify(write=False):
    """Regenerate only when explicitly requested. Otherwise compare every output and digest."""
    with tempfile.TemporaryDirectory() as work:
        dest = Path(work)
        derive(dest)
        for file in dest.iterdir():
            target = HERE/file.name
            if write:
                shutil.copyfile(file, target)
            require(digest(file)==digest(target), target)
    files = sorted(p for p in HERE.rglob('*') if p.is_file() and '__pycache__' not in p.parts
                   and p.name not in ('README.md','SHA256SUMS','source.tar'))
    manifest = ''.join(f'{digest(p)}  {p.relative_to(HERE)}\n' for p in files)
    if write:
        (HERE/'SHA256SUMS').write_text(manifest)
    require((HERE/'SHA256SUMS').read_text()==manifest, 'manifest')
    print('Verified',len(files),'files')


if __name__ == '__main__':
    if len(sys.argv) in (3,4) and sys.argv[1]=='--rerun':
        root = Path(sys.argv[2]).resolve()
        require(digest(root/'source.tar') == SHA, 'rerun source')
        RUN = root/'run'
        if len(sys.argv)==4:
            PLATFORMS = Path(sys.argv[3]).resolve()
        review = root/'review'
        review.mkdir()
        derive(review, root/'source.tar')
    elif sys.argv[1:] in ([], ['--write']):
        verify(bool(sys.argv[1:]))
    else:
        raise SystemExit('usage: verify_contacts.py [--write | --rerun DIRECTORY [PLATFORMS]]')
