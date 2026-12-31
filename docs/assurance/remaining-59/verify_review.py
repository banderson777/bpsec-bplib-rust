# SPDX-License-Identifier: Apache-2.0
"""Replay the evidence and require an explicit disposition of each of the previous 59 gaps."""
from collections import Counter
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

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / 'probe-output'
sys.path.insert(0, str(PRIOR))
import verify_output as base
from verify_output import contacts, previous, read, require, suite, events, digest
from verify_contacts import audit, save, unique_cause, custody, procedures
import primary_review as review

RUN = HERE / 'run'
PLATFORMS = HERE / 'platforms'
REV = '075aa05f357be4645f50e7ce8f6199427b30ee84'
SHA = '0af779a36eda42c1d92ea59aff9407c8269f5835272359e74a3e1f71937f0e41'
MAP = 'bebb7ee50e27db5f6bb8bac1ecac5d8fc07bc77dff2198694465aa78a79aada2'


def sources(archive=None):
    """Read only the reviewed source archive, including for offline assessment."""
    archive = archive or HERE / 'source.tar'
    data = archive.read_bytes() if archive.exists() else subprocess.check_output(
        ['git', '-C', str(HERE.parents[2]), 'archive', '--format=tar', REV])
    require(suite.digest(data) == SHA, 'source archive')
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        src = {m.name: tar.extractfile(m).read() for m in tar if m.isfile()
               and (m.name.endswith('.rs') or m.name in ('Cargo.lock', 'examples/Makefile.cfs', 'docs/npr7150/probe.sh',
                           'docs/npr7150/complexity/src/runtime.in'))}
    return src


def rows(name):
    """Read one CSV from the active AlmaLinux evidence directory."""
    return read(RUN/(name+'.csv'))


def regressions(src, traces):
    """Reconcile both complete runs, external cases and diagnostic checks."""
    tests = rows('tests')
    key = suite.reverse.key
    require(len({r['id'] for r in traces}) == len(traces) == len(tests)
            == len(set(map(key, tests))) == 658, 'inventory')
    require(Counter((key(t), t['result']) for t in tests) ==
            Counter((key(t), t['result']) for t in traces), 'procedure links')
    require(Counter(t['result'] for t in tests) == {'ok':653, 'ignored':5}, 'outcomes')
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
    require(sum(int(t['executions_run1']) for t in tests if t['result']=='ok') == 658 and
            [(r['passed_events'],r['ignored_events']) for r in rows('runs')] ==
            [('658','5'),('658','5'),('3','0'),('44','0')], 'totals')
    contacts.parity(tests, rows('serial'), rows('challenge'))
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
    result = audit(sites, events(RUN/'observations.gz'), report, src, 'primary')
    require(result[3:5] == [2324,2267], result)
    save(dest/'audit.csv', 'scope events sites conditions paired complete_inputs short_circuit',
         [result])
    print('Primary replay', result)
    return sites, report


def isolated(sites, report, src, traces):
    """Confirm every new outcome inside its own isolated procedure, including prior safeguards."""
    require(len(rows('isolated')) == 265 and
            suite.replay.summarize(report,traces,events(RUN/'isolated.gz')) ==
            (RUN/'isolated.csv').read_text(), 'isolated replay')
    require(len(custody(sites,rows('trials'),events(RUN/'custody.gz'),src)) == 30,
            'custody controls')
    procedures(report,events(RUN/'isolated.gz'),events(RUN/'controls.gz'))


def derive(dest, archive=None):
    """Validate acquisition, scoring and exclusion evidence before generating the register."""
    src = sources(archive)
    traces = read(HERE/'traces.csv')
    before = read(PRIOR/'run/decisions.csv')
    prior = [r for r in read(contacts.PRIOR/'dispositions.csv') if r['primary']=='open']
    base.RUN = suite.ROOT = RUN
    regressions(src, traces)
    sites, report = primary(src, dest)
    review.check_delta(before, report, src)
    isolated(sites, report, src, traces)
    contacts.listener_paths(sites, events(RUN/'isolated.gz'), dest)
    review.check_cases(sites, events(RUN/'isolated.gz'), dest)
    pin, = [line.split()[0] for line in (RUN / 'decision.sha256').read_text().splitlines()
            if line.endswith('  observations.log')]
    base.check_snapshot(gzip.decompress((RUN / 'observations.gz').read_bytes()), rows('snapshot'), pin)
    count = base.check_replay(sites, rows('redirection'), events(RUN / 'redirection.gz'))
    reason = (RUN / 'missing-path.txt').read_text().splitlines()
    require(len(reason) == 2 and reason[0] == 'T653 rejected missing DECISION_FILE at runtime'
            and re.fullmatch('[0-9a-f]{64}  missing.log', reason[1]), 'missing destination')
    print('Events in separate diagnostic files', count)
    base.check_tool(sites, src)
    base.check_child(sites)
    original = previous.RUN, previous.PLATFORMS, previous.MAP, suite.ROOT
    try:
        previous.RUN, previous.PLATFORMS = RUN, PLATFORMS
        previous.MAP, suite.ROOT = MAP, RUN
        pairs = previous.separate(sites, src)
    finally:
        previous.RUN, previous.PLATFORMS, previous.MAP, suite.ROOT = original
    gates = review.check_gates(report, src, rows('exclusions'), json.loads((RUN/'features.json').read_bytes()))
    review.disposition(before, report, prior, gates, pairs, dest)
    review.selections(read(PLATFORMS/'builds.csv'), prior, dest)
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
        output = root/'review'
        output.mkdir()
        derive(output, root/'source.tar')
    elif sys.argv[1:] in ([], ['--write']):
        verify(bool(sys.argv[1:]))
    else:
        raise SystemExit('usage: verify_review.py [--write | --rerun DIRECTORY [PLATFORMS]]')
