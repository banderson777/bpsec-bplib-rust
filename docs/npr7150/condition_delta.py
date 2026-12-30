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
    """Track the exact prior four-component review, including its previous gains."""
    keys = {(r['site'],r['operand']) for r in previous}
    if len(keys) != sum(PRIORITY.values()) or len(keys) != len(previous):
        raise ValueError('prior review inventory')
    selected = [r for r in delta if (r['site'],r['operand']) in keys]
    for path, count in PRIORITY.items():
        if sum(r['file']==path for r in selected) != count:
            raise ValueError('changed priority inventory for ' + path)
    return attribute(selected, isolated, cuda, reduced, injected)


def outside(delta, isolated, cuda, reduced, sites, sources):
    """Follow all previously missing CPU pairs outside the four reviewed files."""
    gaps = [r for r in delta if not r['previous_pair'] and r['file'] not in PRIORITY]
    if len(gaps) != 133 or len({r['file'] for r in gaps}) != 30:
        raise ValueError('changed outside inventory')
    evidence = csv.DictReader(io.StringIO(attribute(gaps, isolated, cuda, reduced, [])))
    out = io.StringIO()
    w = csv.DictWriter(out, fieldnames=evidence.fieldnames+['shape','paths','expression'],
                       lineterminator='\n')
    w.writeheader()
    for row in evidence:
        site = sites[int(row['site'])]
        if (site['id'],site['file']) != (row['site'],row['file']):
            raise ValueError('unmatched condition site')
        raw = sources[site['file']][int(site['start']):int(site['end'])]
        # Keep line boundaries visible without splitting a CSV entry over multiple lines.
        w.writerow(dict(row, shape=site['shape'], paths=site['paths'],
                        expression=raw.decode('utf-8').replace('\n', r'\n')))
    return out.getvalue()


def attribute(selected, isolated, cuda, reduced, injected):
    """Report independent builds side by side. Only pooled CPU paths set change."""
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
    for r in selected:
        key = r['site'] + '.' + r['operand']
        writer.writerow([r[k] for k in fields] + [
            ' '.join(by_operand.get(key, [])), device.get((r['site'], r['operand']), ''),
            stcp.get((r['site'], r['operand']), ''),
            simulated.get((r['site'], r['operand']), '')])
    return output.getvalue()


def replay_paths(sites, gaps, events, new_ids):
    """Find either side of the pooled pair in the new procedures run individually.

    Call after isolate.summarize has validated the raw stream. A single observed
    side is attribution evidence only. It cannot close an open condition.
    """
    paths = {}
    for trace, index, bits, _ in events:
        if trace in new_ids:
            n = int(sites[int(index)]['conditions'])
            packed = int(bits)
            vector = ''.join('-01?'[(packed >> (2*j)) & 3] for j in range(n))
            paths.setdefault((index,vector),set()).add(trace)
    out = io.StringIO()
    writer = csv.writer(out,lineterminator='\n')
    writer.writerow('site operand left left_traces right right_traces shared_traces'.split())
    for row in gaps:
        if not row['current_pair']:
            continue
        index = row['site']
        a,b = row['current_pair'].split('/')
        left = paths.get((index,a), set())
        right = paths.get((index,b), set())
        writer.writerow([index,row['operand'],a,' '.join(sorted(left)),b,' '.join(sorted(right)),
                         ' '.join(sorted(left & right))])
    return out.getvalue()


def by_file(delta, gaps):
    """Show both new pairs and lost pairs, including files with no prior gaps."""
    out = io.StringIO()
    w = csv.writer(out, lineterminator='\n')
    w.writerow('file total previous missing_before gained lost current missing_now new_in_isolation'.split())
    for path in sorted({r['file'] for r in delta} - PRIORITY.keys()):
        rows = [r for r in delta if r['file']==path]
        initial = [r for r in gaps if r['file']==path]
        before = sum(bool(r['previous_pair']) for r in rows)
        after = sum(bool(r['current_pair']) for r in rows)
        gains = sum(r['change']=='gained' for r in rows)
        losses = sum(r['change']=='lost' for r in rows)
        if len(initial) != len(rows)-before or before+gains-losses != after:
            raise ValueError('inconsistent coverage for ' + path)
        direct = sum(bool(r['isolated_pairs']) and r['change']=='gained' for r in initial)
        w.writerow([path,len(rows),before,len(initial),gains,losses,after,len(rows)-after,direct])
    return out.getvalue()


def require_retained(delta):
    """Reject substitution of a different new pair for a missing baseline pair."""
    missing = [f"{r['file']}:{r['line']} ({r['site']}.{r['operand']})"
               for r in delta if r['previous_pair'] and not r['current_pair']]
    if missing:
        raise ValueError('lost primary pairs: ' + ', '.join(missing))


if __name__ == '__main__':
    args = sys.argv[1:]
    strict = args[:1] == ['--require-retained']
    if strict:
        args = args[1:]
    if len(args) != 2:
        sys.exit('Use python3 condition_delta.py [--require-retained] BEFORE.csv AFTER.csv')
    report = compare(load(args[0]), load(args[1]))
    sys.stdout.write(report)
    if strict:
        require_retained(csv.DictReader(io.StringIO(report)))
