# SPDX-License-Identifier: Apache-2.0
"""Recheck the recorder, diagnostic separation, primary score and alternate measurements."""
from collections import defaultdict
import gzip
import importlib.util
import io
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

from redirect import CASES, sha

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / 'contact-tests'
sys.path.insert(0, str(PRIOR))
import verify_contacts as contacts
from verify_contacts import digest, events, previous, read, require, suite, vector

# The flight oracle and the loopback campaign both have a module named challenge.
spec = importlib.util.spec_from_file_location(
    'syntax_challenge', HERE.parent / 'flight-mcdc/challenge.py')
syntax = importlib.util.module_from_spec(spec)
spec.loader.exec_module(syntax)

RUN = HERE / 'run'
PLATFORMS = HERE / 'platforms'
REV = 'b3497f6198cf26a76f9a7f98e0aab861314212be'
SHA = 'd9f4bd2be221e0dd4d16d686d53d91e70e7cd15666fdc59fd4154b54237a8251'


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


def check_snapshot(data, ledger, expected):
    """Both observations must describe the exact bytes bound to the original digest."""
    require(sha(data) == expected and data.endswith(b'\n'), 'snapshot identity')
    require(ledger == [dict(phase=stage, bytes=str(len(data)),
                            events=str(len(data.splitlines())), sha256=expected)
                       for stage in ('before', 'after')], 'snapshot changed')


def check_replay(sites, ledger, raw):
    """Reconstruct all fourteen private files and require the right local paths."""
    expected = {(key, str(i)) for key in CASES for i in (1, 2)}
    blobs, seen = defaultdict(bytearray), defaultdict(set)
    for case, run, site, packed, outcome in raw:
        key = case, run
        require(key in expected, ('unknown redirection', key))
        i, bits, result = vector(sites, (site, packed, outcome))
        seen[key].add((i, f'{bits}={result}'))
        blobs[key].extend(f'{site},{packed},{outcome}\n'.encode('ascii'))
    require(set(blobs) == expected and len(ledger) == len(expected) and
            {(r['test'], r['run']) for r in ledger} == expected, 'redirection inventory')
    for row in ledger:
        key = row['test'], row['run']
        data = blobs[key]
        require(sha(data) == row['sha256'] and len(data.splitlines()) == int(row['events']),
                ('redirected bytes', key))
        if key[0] in ('T603', 'T604'):
            require(seen[key] == {(792, '11=1'), (792, '10=0')}, key)
        elif key[0] in ('T653', 'T654'):
            require(seen[key] == {(791, '0=1'), (791, '1=0')}, key)
        elif key[0] == 'T549':
            require({(s, v) for s in (295, 296) for v in ('0=0', '1=1')} <= seen[key], key)
        else:
            require({(551, v) for v in ('00=0', '01=1', '1-=1')} <= seen[key], key)
    return sum(len(b.splitlines()) for b in blobs.values())


def check_tool(sites, src):
    """Validate input order, Boolean results and emitted events against the synthetic oracle."""
    folder = RUN / 'fixture'
    stats = syntax.verify(sites, folder)
    hashes = {name: value for value, name in
              (s.split('  ') for s in (folder / 'exact.sha256').read_text().splitlines())}
    require(set(hashes) == {'primary', 'challenge', 'sites.csv', 'examples/fixture.rs',
                            'events', 'output'}, 'instrument inventory')
    require(hashes['primary'] == hashes['challenge'] and
            hashes['sites.csv'] == digest(folder / 'fixture-sites.csv'), 'fixture identity')
    for name, file in [('examples/fixture.rs', 'rewritten'), ('events', 'fixture-events'),
                       ('output', 'original')]:
        require(hashes[name] == sha(gzip.decompress((folder / (file+'.gz')).read_bytes())), name)
    runtime = src['docs/npr7150/complexity/src/runtime.in']
    require(gzip.decompress((folder / 'rewritten.gz').read_bytes()).endswith(runtime),
            'different logger')
    require('test result: ok.' in (folder/'tool-tests.txt').read_text(), 'rewriter tests')
    tests = (RUN / 'runtime-tests.txt').read_text()
    names = {'concurrent_destinations', 'invalid_destination', 'reuse_and_thread_deduplication',
             'shared_destination'}
    require(set(re.findall(r'^test_(\w+) \(__main__\.ProbeOutput\.', tests, re.M)) == names
            and tests.count(' ... ok') == 4 and tests.rstrip().endswith('OK'),
            'runtime checks')
    print('Forms, shapes, inputs, distinct events', stats)


def check_child(sites):
    """Recover the reduced-build bytes and verify the three fresh, environment-cleared children."""
    reduced = b''.join((','.join(row[1:]) + '\n').encode('ascii')
                       for row in events(RUN/'reduced.gz'))
    require((RUN/'reduced-before.sha256').read_text() ==
            sha(reduced)+'  reduced/events\n', 'changed reduced destination')
    raw = gzip.decompress((RUN/'child.gz').read_bytes())
    hashes = (RUN/'child.sha256').read_text().splitlines()
    require(len(hashes)==2 and re.fullmatch('[0-9a-f]{64}  child.log', hashes[0])
            and hashes[1] == sha(raw)+'  child.csv', 'child hash')
    paths = [vector(sites, row) for row in events(RUN/'child.gz')]
    require(paths.count((238, '0', 0)) == 3 and paths.count((240, '0000', 0)) == 3,
            'missing child observation')
    print('Reduced-build child events', len(paths))


def derive(dest, archive=None):
    """Use the prior verification rules on the current run, without pooling diagnostics."""
    src = sources(archive)
    traces = read(HERE / 'traces.csv')
    before = read(PRIOR / 'traces.csv')
    require([(t['id'], suite.reverse.key(t), t['result']) for t in traces] ==
            [(t['id'], suite.reverse.key(t), t['result']) for t in before], 'changed inventory')
    old = contacts.RUN, suite.ROOT
    try:
        contacts.RUN = suite.ROOT = RUN
        contacts.regressions(src, traces)
        sites, report = contacts.primary(src, dest)
        contacts.preserved(read(PRIOR / 'run/decisions.csv'), report)
        cases = contacts.isolated(sites, report, src, traces)
        contacts.listener_paths(sites, events(RUN / 'isolated.gz'), dest)
    finally:
        contacts.RUN, suite.ROOT = old
    pin, = [line.split()[0] for line in (RUN / 'decision.sha256').read_text().splitlines()
            if line.endswith('  observations.log')]
    check_snapshot(gzip.decompress((RUN / 'observations.gz').read_bytes()), rows('snapshot'), pin)
    count = check_replay(sites, rows('redirection'), events(RUN / 'redirection.gz'))
    reason = (RUN / 'missing-path.txt').read_text().splitlines()
    require(len(reason) == 2 and reason[0] == 'T653 rejected missing DECISION_FILE at runtime'
            and re.fullmatch('[0-9a-f]{64}  missing.log', reason[1]), 'missing destination')
    print('Events in separate diagnostic files', count)
    check_tool(sites, src)
    check_child(sites)
    original = previous.RUN, previous.PLATFORMS, previous.MAP, suite.ROOT
    try:
        previous.RUN, previous.PLATFORMS = RUN, PLATFORMS
        previous.MAP, suite.ROOT = contacts.MAP, RUN
        pairs = previous.separate(sites, src)
    finally:
        previous.RUN, previous.PLATFORMS, previous.MAP, suite.ROOT = original
    gaps = read(previous.PRIOR/'gaps.csv')
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        previous.decisions(gaps, report, pairs, cases, tmp/'dispositions.csv')
        previous.selections(gaps, read(PLATFORMS/'builds.csv'), tmp)
        for table in ('dispositions.csv', 'by-build.csv', 'actions.csv', 'flight.csv'):
            require(digest(tmp/table) == digest(contacts.PRIOR/table), table)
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
        raise SystemExit('usage: verify_output.py [--write | --rerun DIRECTORY [PLATFORMS]]')
