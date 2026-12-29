# SPDX-License-Identifier: Apache-2.0
"""Check recorded short-circuit paths. Missing observations never earn credit."""
import csv
import hashlib
import io
from itertools import combinations
from pathlib import Path
import sys

from collect import check, read_tests

HEADER = 'id file line column start end kind shape'.split()


def evaluate(shape, vector):
    """Parse prefix logic independently and require the exact Rust evaluation path."""
    position = leaf = 0

    def walk(live):
        nonlocal position, leaf
        check(position < len(shape), 'truncated expression')
        op = shape[position]
        position += 1
        if op == 'x':
            check(leaf < len(vector), 'missing operand')
            value = vector[leaf]
            leaf += 1
            check(value in ('01' if live else '-'), 'invalid short circuit')
            return value == '1'
        if op == '!':
            return not walk(live)
        check(op in '&|', 'unknown operator')
        left = walk(live)
        right = walk(live and left == (op == '&'))
        return left and right if op == '&' else left or right

    answer = walk(True)
    check(position == len(shape) and leaf == len(vector), 'trailing data')
    return int(answer)


def witnesses(shape, vectors):
    # Only the target may differ among conditions evaluated in both runs.
    # Either run may skip other conditions. Never infer a skipped value.
    outcomes = {v: evaluate(shape, v) for v in sorted(vectors)}
    pairs = {}
    for a, b in combinations(outcomes, 2):
        if outcomes[a] == outcomes[b]:
            continue
        changed = [i for i, (x, y) in enumerate(zip(a, b, strict=True))
                   if x != y and '-' not in (x, y)]
        if len(changed) == 1:
            pairs.setdefault(changed[0], (a, b))
    return pairs


def classify(file):
    # Conservative candidate boundary pending a project safety allocation.
    if file.startswith('examples/') and not file.startswith(
            ('examples/support/', 'examples/cfs_', 'examples/full_endpoint.rs')):
        return 'lab'
    return 'candidate'


def render(sites, events, sources):
    observations = [set() for _ in sites]
    for entry in events:
        site, bits, result = map(int, entry)
        check(0 <= site < len(sites) and bits >= 0, 'bad event')
        shape = sites[site]['shape']
        width = shape.count('x')
        check(width and bits >> (2 * width) == 0, 'invalid width')
        v = ''.join('-01?'[(bits >> (2*i)) & 3] for i in range(width))
        check(evaluate(shape, v) == result, 'wrong decision outcome')
        observations[site].add(v)
    data = io.StringIO()
    w = csv.writer(data, lineterminator='\n')
    w.writerow(HEADER + 'scope expression_sha256 conditions demonstrated status paths witnesses'.split())
    seen = set()
    for index, (r, paths) in enumerate(zip(sites, observations, strict=True)):
        file, shape = r['file'], r['shape']
        src = sources[file]
        start, end = int(r['start']), int(r['end'])
        check((file, start, end) not in seen and int(r['id']) == index and
              0 <= start < end <= len(src), 'invalid site')
        seen.add((file, start, end))
        prefix = src[:start].decode()
        check(int(r['line']) == 1 + prefix.count('\n') and
              int(r['column']) == 1 + len(prefix.rsplit('\n', 1)[-1]), 'bad location')
        digest = hashlib.sha256(src[start:end]).hexdigest()
        pairs = witnesses(shape, paths)
        n = shape.count('x')
        check((n > 0 and r['kind'] in ('if','while','logic','guard','comparison')) or
              (shape == '-' and r['kind'] == 'pattern'), 'bad shape')
        status = ('pattern' if not n else 'unobserved' if not paths else
                  'complete' if len(pairs) == n else 'partial' if pairs else 'one-sided')
        w.writerow([r[k] for k in HEADER] + [classify(file), digest, n, len(pairs), status,
                    ' '.join(f'{v}={evaluate(shape,v)}' for v in sorted(paths)),
                    ' '.join(f'{i+1}:{a}/{b}' for i,(a,b) in sorted(pairs.items()))])
    return data.getvalue()


def verify(rows, sources):
    def events():
        for r in rows:
            for path in r['paths'].split():
                v, outcome = path.split('=')
                yield r['id'], sum('-01'.index(x) << (2*i) for i,x in enumerate(v)), outcome
    return render(rows, events(), sources)


if __name__ == '__main__':
    out = Path(sys.argv[1])
    check(read_tests(out/'probe.log') == read_tests(out/'test1.log'), 'different probe tests')
    with (out/'sites.csv').open() as f:
        sites = list(csv.DictReader(f))
    sources = {name:Path(name).read_bytes() for name in {r['file'] for r in sites}}
    with (out/'observations.log').open() as f:
        table = render(sites, csv.reader(f), sources)
    with (out/'summary/decisions.csv').open('x') as f:
        f.write(table)
