# SPDX-License-Identifier: Apache-2.0
"""Check this evidence snapshot. Never assign mission applicability or approval."""
import argparse
import csv
import hashlib
import html
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parent
FILES = """README.md baseline.json matrix.csv roles.csv traces.csv records.csv changes.csv
dependencies.csv runs.csv tests.csv clippy.csv routes.csv mtls.txt toolchain.txt
collect.py verify.py rerun.sh""".split()


def require(valid, detail):
    if not valid:
        raise ValueError(detail)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def rows(name):
    with (ROOT / name).open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def mapping(r):
    return (r['section'], r['id'], r['authority_A_to_E'], *(r[c] for c in 'ABCDE'),
            r['authority_F'], r['F'])


def check_appendix(path, matrix):
    """Match NASA Table 2 in a separately obtained NODIS HTML file."""
    page = path.read_text(encoding='utf-8')
    require('NPR 7150.2D' in page, 'wrong directive')
    table = page.split('Table 2. Requirements Mapping Matrix</b>', 1)[1].split('</table>', 1)[0]
    official = []
    for tr in re.findall('<tr[^>]*>(.*?)</tr>', table, re.S | re.I):
        cells = [' '.join(html.unescape(re.sub('<[^>]+>', ' ', td)).split())
                 for td in re.findall('<td[^>]*>(.*?)</td>', tr, re.S | re.I)]
        if cells and cells[1]:
            require(len(cells) == 12, 'unexpected NASA columns')
            official.append((cells[0], 'SWE-'+cells[1], *cells[3:9], *cells[10:]))
    require(official == list(map(mapping, matrix)), 'review Appendix C revision or parsing')


def verify(args):
    bundle = {name: (ROOT/name).read_bytes() for name in FILES}
    base = json.loads(bundle['baseline.json'])
    tar = ROOT / 'source.tar'
    if tar.is_file():
        raw = tar.read_bytes()
    else:
        raw = subprocess.check_output(['git', 'archive', '--format=tar', base['rust_commit']], cwd=ROOT.parents[1])
    require(digest(raw) == base['archive_tar_sha256'], 'wrong archive or Git archive format')
    bundle['source.tar'] = raw
    sums = ''.join(f'{digest(b)}  {name}\n' for name, b in sorted(bundle.items()))
    if tar.is_file():
        require((ROOT/'SHA256SUMS').read_text() == sums, 'package content changed')
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as tf:
        files = {f.name for f in tf if f.isfile()}
        require(digest(tf.extractfile('Cargo.lock').read()) == base['lock_sha256'], 'Cargo.lock')
    matrix = rows('matrix.csv')
    ids = {r['id'] for r in matrix}
    roles = rows('roles.csv')
    other = {r['id'] for r in roles}
    require(len(matrix) == len(ids) == 100 and len(roles) == len(other) == 30 and
            not ids.intersection(other), 'SWE inventory')
    require([sum(r[c] == 'X' for r in matrix) for c in 'ABCDEF'] == [100,100,92,64,12,65],
            'class markings')
    if args.appendix_c:
        check_appendix(args.appendix_c, matrix)
    records = rows('records.csv')
    keys = {r['key'] for r in records}
    require(len(keys) == len(records), 'duplicate record')
    for r in records:
        path = r['path']
        require(path in FILES or (path.startswith('source/') and path[7:] in files), path)
    for r in matrix:
        refs = set(r['records'].split())
        require(refs <= keys and r['evidence_state'] == ('Supporting' if refs else 'Open')
                and r['applicability'] == 'Pending' and not r['approval_reference'], r['id'])
    tests = rows('tests.csv')
    observed = set()
    for r in tests:
        key = r['package'], r['target'], r['name']
        require(r['result'] in ('ignored','ok') and r['executions_run1'] == r['executions_run2']
                and int(r['executions_run1']) > 0, key)
        if r['result'] == 'ok':
            observed.add(key)
    require(len(tests) == 332 and len(observed) == 327 and
            sum(r['result']=='ignored' for r in tests) == 5, 'test inventory')
    for run in rows('runs.csv')[:2]:
        require(int(run['passed_events']) ==
                sum(int(t['executions_run1']) for t in tests if t['result']=='ok') and
                run['ignored_events'] == '5', 'run counts')
    traces = rows('traces.csv')
    require(len(traces) == len({r['id'] for r in traces}) == 28, 'trace inventory')
    for r in traces:
        require(r['implementation'] in files and set(r['SWE_links'].split()) <= ids and
                (r['package'], r['target'], r['name']) in observed, r['id'])
    routes = rows('routes.csv')
    require(len(routes) == len({(r['cla'],r['source'],r['sink']) for r in routes}) == 41 and
            all('Rust' in (r['source'],r['sink']) and r['status']=='pass' and
                r['payload_crc']=='48' and r['delivered']=='49' for r in routes), 'route evidence')
    require(bundle['mtls.txt'].count(b' rejected') == 9 and bundle['mtls.txt'].count(b'"ready"') == 3,
            'TLS controls')
    selected = [r for r in matrix if not args.software_class or r[args.software_class]=='X']
    count = sum(bool(r['records']) for r in selected)
    print(f'{len(selected)} rows in view, {count} supporting, {len(selected)-count} open. '
          'No approvals inferred.')
    print('Verified snapshot links and counts. 327 distinct passes, 5 ignored, 41 Rust routes.')
    if args.output:
        with ZipFile(args.output, 'x', compression=ZIP_DEFLATED) as z:
            for name, data in sorted(bundle.items()):
                z.writestr(name, data)
            z.writestr('SHA256SUMS', sums)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--appendix-c', type=Path, help='local NASA Appendix C HTML')
    parser.add_argument('--software-class', choices=list('ABCDEF'), help='view one class, no tailoring')
    parser.add_argument('--output', type=Path, help='new evidence ZIP with the tested source')
    verify(parser.parse_args())
