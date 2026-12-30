# SPDX-License-Identifier: Apache-2.0
"""Join measured LLVM lines and Rust syntax. Keep missing files visible."""
import csv
import hashlib
import json
from collections import defaultdict
from pathlib import Path
import sys

from collect import check, read_tests


def sources():
    return sorted(str(p) for d in ('src', 'examples', 'crypto/src', 'bpsec-kem/src', 'cuda-gcm')
                  for p in Path(d).rglob('*.rs') if 'target' not in p.parts)


def ranges(numbers):
    groups = []
    for n in sorted(numbers):
        if not groups or groups[-1][1]+1 != n:
            groups.append([n,n])
        else:
            groups[-1][1] = n
    return ' '.join(str(a) if a == b else f'{a}-{b}' for a,b in groups)


TEST_ONLY = {'examples/support/'+f+'.rs' for f in
             ('secure_epp_tests','concurrent_contacts','constellation_host')}


def scope(file):
    if file in TEST_ONLY:
        return 'test-only'
    if file.startswith('examples/'):
        return 'applications'
    if file.startswith('cuda-gcm/'):
        return 'gpu'
    if file.startswith('src/bin/'):
        return 'binaries'
    return 'libraries'


def lcov(path, root, files):
    counts = {}
    paths = set()
    current = None
    for line in path.read_text().splitlines():
        if line.startswith('SF:'):
            p = Path(line[3:]).resolve()
            current = str(p.relative_to(root)) if p.is_relative_to(root) else None
            # Test helpers can appear through several relative module paths.
            if current not in files:
                current = None
            if current:
                # The standalone provider test uses crypto/../bpsec-kem.
                # Merge hits per physical line, rejecting repeated raw records.
                check(line not in paths, line)
                paths.add(line)
                record = set()
                counts.setdefault(current, {})
        elif current and line.startswith('DA:'):
            n, hits = map(int,line[3:].split(',')[:2])
            check(n > 0 and hits >= 0 and n not in record, line)
            record.add(n)
            counts[current][n] = max(hits, counts[current].get(n, 0))
    return counts


def save(name, header, rows):
    with (summary/name).open('x',newline='') as f:
        writer = csv.writer(f,lineterminator='\n')
        writer.writerow(header.split())
        writer.writerows(rows)


def measure():
    check(read_tests(cov/'test.log') == read_tests(out/'test1.log'), 'coverage test set differs')
    source = Path.cwd()
    files = sources()
    raw = json.loads((cov/'summary.json').read_text())['data'][0]['files']
    # Function and region fields are raw per-compilation results.
    totals = defaultdict(lambda: defaultdict(lambda: defaultdict(int)))
    for item in raw:
        path = Path(item['filename']).resolve()
        if path.is_relative_to(source):
            file = str(path.relative_to(source))
            for key in ('lines', 'functions', 'regions'):
                for field in ('count', 'covered'):
                    totals[file][key][field] += item['summary'][key][field]
    hits = lcov(cov/'lines.info',source,set(files))
    for file in ('src/ltp.rs','crypto/src/lib.rs','src/bin/lunar_node.rs','src/bin/custody_node.rs'):
        check(file in hits and any(hits[file].values()), 'missing coverage for '+file)
    exclusions = defaultdict(set)
    scores = []
    with (out/'screen.csv').open() as stream:
        for r in csv.DictReader(stream):
            file = r['file']
            check(file in files, file)
            if file in TEST_ONLY:
                continue
            if r['symbol'] == '<test>':
                exclusions[file].update(range(int(r['start']),int(r['end'])+1))
            else:
                scores.append(r)
    rows = []
    for file in files:
        seen = hits.get(file,{})
        stats = totals.get(file,{})
        check(bool(seen) == bool(stats.get('lines',{}).get('count',0)),file)
        # LCOV DA records count distinct physical lines. JSON function totals can overlap.
        length = len(Path(file).read_text().splitlines())
        check(all(1 <= n <= length for n in seen), file)
        lines = set() if file in TEST_ONLY else set(seen)-exclusions[file]
        missing = {i for i in lines if not seen[i]}
        rows.append((scope(file),file,'mapped' if lines else 'unmeasured',
                     len(lines)-len(missing),len(lines),len(seen)-len(lines),
                     *(stats.get(k,{}).get(field,0) for k in ('functions','regions')
                       for field in ('covered','count')),ranges(missing)))
    check(scores and all(int(r['score'])>0 for r in scores), 'check analyzer output')
    ranking = sorted(scores,key=lambda r:(-int(r['score']),r['file'],int(r['start']),int(r['column'])))
    save('complexity.csv','file start column end symbol score macros disposition',
         [(*r.values(),'review' if int(r['score'])>15 else 'screened') for r in ranking])
    save('coverage.csv','scope file status covered lines test_lines raw_functions_hit raw_functions '
         'raw_regions_hit raw_regions missed_lines', rows)
    save('instrumentation.csv','artifact sha256',[(f,hashlib.sha256((cov/f).read_bytes()).hexdigest())
         for f in ('test.log','all.profdata','lines.info','summary.json')])
    (summary/'llvm.txt').write_bytes((cov/'llvm.txt').read_bytes())


if __name__ == '__main__':
    out = Path(sys.argv[1])
    cov, summary = out/'instrumented',out/'summary'
    measure()
