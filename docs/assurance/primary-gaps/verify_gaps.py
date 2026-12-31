# SPDX-License-Identifier: Apache-2.0
"""Replay the primary and supplemental observations for the original 66 gaps."""
from collections import Counter, defaultdict
import csv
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

from disposition import HERE, attribution, decisions, delta, selections
from oracle import audit, digest, events, observed_pairs, read, require, save, unique_cause

PRIOR = HERE.parent / 'custody-expiry'
sys.path.insert(0, str(PRIOR))
from effects import custody, procedures, vector
from verify import suite

RUN = HERE / 'run'
PLATFORMS = HERE / 'platforms'
REV = '1637ce84d705d8b714b0a13624ef6cb69f4b7ce6'
SHA = '6de821b889b2132ea1b1cef3271b92608f0a29fe7234c759086885978bfa53fa'
MAP = '9eb0aae5a6b898a9bcfa72cef52e1788a7ff0006b8e4049753d4070ddefc600e'


def sources():
    """Read only the reviewed source archive, including for offline assessment."""
    archive = HERE / 'source.tar'
    data = archive.read_bytes() if archive.exists() else subprocess.check_output(
        ['git', '-C', str(HERE.parents[2]), 'archive', '--format=tar', REV])
    require(suite.digest(data) == SHA, 'source archive')
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        src = {m.name: tar.extractfile(m).read() for m in tar if m.isfile()
               and (m.name.endswith('.rs') or m.name in ('Cargo.lock', 'examples/Makefile.cfs'))}
    return src


def production_scope(src):
    """Remove only the reviewed test additions and recover the prior 108-file Rust digest."""
    files = {p: data for p, data in src.items() if p.endswith('.rs') and not p.startswith('docs/')}
    app = 'examples/cfs_bpnode_app.rs'
    lines = files[app].splitlines(keepends=True)
    controls = [b'primary_checks::before_claim(&frame);',
                b'primary_checks::before_spawn(&name, self.threads.len())?;',
                b'let listener = primary_checks::Listener(listener);', b'let listener = listener.0;']
    require(lines[8577].startswith(b'/// Single-use test controls') and
            lines[8579].strip() == b'test,', 'test module')
    del lines[8576:]
    for start, call in reversed(list(zip((564,848,3155,3167),controls))):
        block = lines[start-1:start+8]
        require(block[0].strip() == b'#[cfg(all(' and block[1].strip()==b'test,'
                and block[-1].strip()==call, ('test hook', start))
        del lines[start-1:start+8]
    files[app] = b''.join(lines)
    endpoint = 'examples/full_endpoint.rs'
    lines = files[endpoint].splitlines(keepends=True)
    require(lines[1983].startswith(b'#[cfg(all(test,') and
            lines[2263].strip().startswith(b'/// [T651]'), 'endpoint test module')
    del lines[2262:2354]
    files[endpoint] = b''.join(lines)
    manifest = b''.join(p.encode()+b'\0'+hashlib.sha256(files[p]).digest() for p in sorted(files))
    require(len(files)==108 and suite.digest(manifest)==
            'c4f85a1b3a5e4b6f81c78e9545d0297a8788c7d1dbdf383df4e6ec86df968f52',
            'prior Rust tree differs beyond the reviewed test edits')


def rows(name):
    """Read one CSV from the active AlmaLinux evidence directory."""
    return read(RUN/(name+'.csv'))


def regressions(src, traces):
    """Reconcile both complete runs, external cases and diagnostic checks."""
    tests = rows('tests')
    key = suite.reverse.key
    require(len({r['id'] for r in traces}) == len(traces) == len(tests)
            == len(set(map(key, tests))) == 653, 'inventory')
    require(Counter((key(t), t['result']) for t in tests) ==
            Counter((key(t), t['result']) for t in traces), 'procedure links')
    require(Counter(t['result'] for t in tests) == {'ok':648, 'ignored':5}, 'outcomes')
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
    require(sum(int(t['executions_run1']) for t in tests if t['result']=='ok') == 653 and
            [(r['passed_events'],r['ignored_events']) for r in rows('runs')] ==
            [('653','5'),('653','5'),('3','0'),('44','0')], 'totals')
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


def separate(sites, src):
    """Score each additional configuration in isolation and bind the raw event hashes."""
    for name, output, label in [('cuda','cuda_host','events'),
                                ('accelerator','accelerator','accelerator.log'),
                                ('plain','plain','plain.log')]:
        folder = RUN if name=='plain' else PLATFORMS
        info = (folder/(output+'.txt')).read_text()
        data = gzip.decompress((folder/(name+'.gz')).read_bytes())
        require(MAP+'  sites.csv' in info and suite.digest(data)+'  '+label in info, name)
    require((RUN/'modes.sha256').read_text().splitlines() == [MAP+'  ../sites.csv']+
            [digest(RUN/name)+'  '+name for name in ('mode-stcp.gz','mode-tcpcl.gz')], 'modes')
    require(suite.gpu.counters((PLATFORMS/'cuda.txt').read_text()) ==
            (PLATFORMS/'cuda.csv').read_text(), 'CUDA transfers')
    require(suite.gpu.ledger(sites,events(PLATFORMS/'cuda.gz'),src) ==
            (PLATFORMS/'cuda_decisions.csv').read_text(), 'CUDA paths')
    device = (PLATFORMS/'accelerator.txt').read_text()
    require(device.count(' ... ok') == 11 and 'stored 2 bundles using CUDA CRC-16' in device
            and 'incomplete_device_group_is_rejected ... ok' in device, 'accelerator checks')
    windows = (PLATFORMS/'windows.txt').read_text()
    require('x86_64-pc-windows-msvc' in windows and
            windows.count('test result: ok. 2 passed; 0 failed;') == 2 and
            windows.rstrip().endswith(gzip.decompress(
                (PLATFORMS/'windows.gz').read_bytes()).decode().rstrip()), 'Windows helper run')
    for name, module in [('boundary',suite.injection),('reduced',suite.variant)]:
        require(module.ledger(sites,events(RUN/(name+'.gz')),src) ==
                (RUN/(name+'.csv')).read_text(), name)
    pairs = {}
    for name in ('reduced','injected','plain','mode-stcp','mode-tcpcl','cuda','accelerator','windows'):
        folder = PLATFORMS if name in ('cuda','accelerator','windows') else RUN
        file = 'boundary' if name=='injected' else name
        seen = defaultdict(set)
        for event in events(folder/(file+'.gz')):
            i, v, outcome = vector(sites, event[-3:])
            seen[i].add((v, outcome))
        for i, paths in seen.items():
            pairs[name, i] = observed_pairs(sites[i]['shape'], paths)[0]
    return pairs


def primary(src, dest):
    """Recompute the primary score from raw events twice and retain all previous effects."""
    sites, report = rows('sites'), rows('decisions')
    hashes = {file:value for value,file in (line.split('  ') for line in
              (RUN/'decision.sha256').read_text().splitlines())}
    require(digest(RUN/'sites.csv') == hashes['sites.csv'] == MAP and
            suite.digest(gzip.decompress((RUN/'observations.gz').read_bytes())) ==
            hashes['observations.log'], 'primary identity')
    if RUN == HERE/'run':
        tries = rows('probe-attempts')
        require([(t['result'], t['threads']) for t in tries] ==
                [('excluded T604 AddrInUse', 'default'), ('excluded T549 T550 T551 readiness output', '1'),
                 ('accepted', 'default')], 'probe attempts')
        require(len({r['events_sha256'] for r in tries}) == 3 and
                tries[-1]['events_sha256'] == hashes['observations.log']
                and tries[-1]['log_sha256'] == hashes['probe.log'], 'probe attribution')
    require(suite.decisions.render(sites,events(RUN/'observations.gz'),src) ==
            (RUN/'decisions.csv').read_text(), 'primary scoring')
    inventory = []
    result = audit(sites,events(RUN/'observations.gz'),report,src,'primary',inventory)
    require(result[3:5] == [2324,2265], result)
    delta(read(PRIOR/'run/decisions.csv'), report, read(PRIOR/'gaps.csv'))
    save(dest/'audit.csv', 'scope events sites conditions paired complete_inputs short_circuit',
         [result])
    save(dest/'independence.csv', 'site condition file line observation witness', inventory)
    print('Primary replay', result)
    return sites, report


def isolated(sites, report, src, traces):
    """Confirm every new outcome inside its own isolated procedure, including prior safeguards."""
    require(len(rows('isolated')) == 260 and
            suite.replay.summarize(report,traces,events(RUN/'isolated.gz')) ==
            (RUN/'isolated.csv').read_text(), 'isolated replay')
    require(len(custody(sites,rows('trials'),events(RUN/'custody.gz'),src)) == 30,
            'custody controls')
    procedures(report,events(RUN/'isolated.gz'),events(RUN/'controls.gz'))
    return attribution(((r[0], *vector(sites,r[1:])) for r in events(RUN/'isolated.gz')
                        if r[0] in ('T465','T649','T650','T651','T652')), report, src)


def derive(dest):
    """Keep measurements, supplemental pairs and per-selection decisions distinct."""
    suite.ROOT = RUN
    src = sources()
    production_scope(src)
    traces = read(HERE/'traces.csv')
    regressions(src, traces)
    sites, report = primary(src, dest)
    cases = isolated(sites, report, src, traces)
    original = read(PRIOR/'gaps.csv')
    decisions(original, report, separate(sites,src), cases, dest/'dispositions.csv')
    selections(original, read(PLATFORMS/'builds.csv'), dest)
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
        derive(review)
    elif sys.argv[1:] in ([], ['--write']):
        verify(bool(sys.argv[1:]))
    else:
        raise SystemExit('usage: verify_gaps.py [--write | --rerun DIRECTORY [PLATFORMS]]')
