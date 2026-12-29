# SPDX-License-Identifier: Apache-2.0
"""Compare individual conditions only when the entire measured inventory matches."""
import csv
import io
from pathlib import Path
import sys

from decisions import HEADER


def load(path):
    with Path(path).open(newline='') as f:
        return list(csv.DictReader(f))


def pairs(site):
    result = {}
    for item in site['witnesses'].split():
        number, pair = item.split(':')
        index = int(number)
        if not 1 <= index <= int(site['conditions']) or index in result or not pair:
            raise ValueError('invalid witness index')
        result[index] = pair
    if len(result) != int(site['demonstrated']):
        raise ValueError('inconsistent witness count')
    return result


def compare(before, after):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator='\n')
    writer.writerow('file line column site operand previous_pair current_pair change current_status'.split())
    identity = HEADER + ['scope','expression_sha256','conditions']
    for old, new in zip(before, after, strict=True):
        if any(old[k] != new[k] for k in identity):
            raise ValueError(f"rebaseline site {old['id']} after reviewing the changed source")
        if new['scope'] != 'candidate':
            continue
        a, b = pairs(old), pairs(new)
        for i in range(1, int(new['conditions']) + 1):
            if i in a:
                status = 'retained' if i in b else 'lost'
            else:
                status = 'gained' if i in b else 'open'
            writer.writerow([new[k] for k in ('file','line','column','id')] +
                            [i, a.get(i,''), b.get(i,''), status, new['status']])
    return out.getvalue()


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit('Use python3 condition_delta.py BEFORE.csv AFTER.csv')
    sys.stdout.write(compare(load(sys.argv[1]), load(sys.argv[2])))
