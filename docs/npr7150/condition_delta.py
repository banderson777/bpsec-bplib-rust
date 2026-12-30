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


PRIORITY = {'examples/cfs_bpnode_app.rs':19, 'examples/support/secure_epp.rs':6,
            'src/ltp.rs':6, 'examples/full_endpoint.rs':8}


def priority(delta, isolated, cuda, previous, reduced=(), injected=()):
    """Freeze the original four backlogs and link individually observed pairs."""
    remaining = {(r['site'],r['operand']) for r in previous
                 if r['change']=='open' and not r['gpu_build_pair'] and not r.get('stcp_build_pair')}
    if len(remaining) != sum(PRIORITY.values()):
        raise ValueError('prior unresolved inventory')
    device = {(r['id'], str(i)): pair for r in cuda for i, pair in pairs(r).items()}
    stcp = {(r['id'], str(i)): pair for r in reduced for i, pair in pairs(r).items()}
    simulated = {(r['site'], '1'): r['procedure'] for r in injected}
    by_operand = {}
    for procedure in isolated:
        for key in procedure['site_operands'].split():
            by_operand.setdefault(key, []).append(procedure['trace'])
    output = io.StringIO()
    writer = csv.writer(output, lineterminator='\n')
    fields = 'file line column site operand change current_pair current_status'.split()
    writer.writerow(fields + ['isolated_pairs', 'gpu_build_pair', 'stcp_build_pair', 'boundary_procedure'])
    for path, count in PRIORITY.items():
        gaps = [r for r in delta if r['file'] == path and not r['previous_pair']
                and (r['site'],r['operand']) in remaining]
        if len(gaps) != count:
            raise ValueError('changed priority inventory for ' + path)
        for r in gaps:
            key = r['site'] + '.' + r['operand']
            writer.writerow([r[k] for k in fields] + [
                ' '.join(by_operand.get(key, [])), device.get((r['site'], r['operand']), ''),
                stcp.get((r['site'], r['operand']), ''),
                simulated.get((r['site'], r['operand']), '')])
    return output.getvalue()


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit('Use python3 condition_delta.py BEFORE.csv AFTER.csv')
    sys.stdout.write(compare(load(sys.argv[1]), load(sys.argv[2])))
