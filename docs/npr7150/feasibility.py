# SPDX-License-Identifier: Apache-2.0
"""Check two repeated-input constraints. No simulated vector earns test credit."""
from itertools import product

from collect import check
from decisions import evaluate, witnesses

# Site, expression digest, earlier leaf, target leaf (one-based), opposite polarity.
CONSTRAINTS = [
    (811, '3d51a1405291374ad79ed7513d92db4cb5711c15c8999ec1c316931c3d16c59a', 3, 7, True),
    (1765, '581027b57bb0f4bf86820354dd40a755f3ccf3f2526bcfe8e6f9fcbd9da481e5', 2, 6, False),
]


def project(shape, assignment):
    """Apply short circuit evaluation to one complete assignment."""
    ops = iter(shape)
    values = iter(assignment)
    path = []

    def visit(enabled):
        op = next(ops)
        if op == 'x':
            value = next(values)
            path.append(str(int(value)) if enabled else '-')
            return value
        left = visit(enabled)
        if op == '!':
            return not left
        check(op in '&|', 'operator')
        right = visit(enabled and (left == (op == '&')))
        return left and right if op == '&' else left or right

    outcome = visit(True)
    vector = ''.join(path)
    check(evaluate(shape,vector)==outcome, 'model disagrees with evaluator')
    return vector


def review(sites):
    for i,digest,early,target,opposite in CONSTRAINTS:
        site = sites[i]
        check(site['expression_sha256']==digest, 'review repeated predicate')
        shape = site['shape']
        all_paths, possible = set(), set()
        for bits in product([False,True],repeat=shape.count('x')):
            v = project(shape,bits)
            all_paths.add(v)
            if (bits[early-1] != bits[target-1]) == opposite:
                possible.add(v)
        observed = {item.split('=')[0] for item in site['paths'].split()}
        check(observed <= possible, 'observed path contradicts repeated input')
        check(target-1 in witnesses(shape,all_paths) and target-1 not in witnesses(shape,possible),
              'review condition coupling')
        yield i, target, len(all_paths), len(possible)


if __name__=='__main__':
    import csv
    from pathlib import Path
    with Path(__file__).with_name('decisions.csv').open() as stream:
        for row in review(list(csv.DictReader(stream))):
            print('%s.%s  unconstrained paths %s  possible paths %s' % row)
