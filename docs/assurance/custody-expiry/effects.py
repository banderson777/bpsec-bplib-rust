# SPDX-License-Identifier: Apache-2.0
"""Relate the changed decision sites and validate the isolated regression paths."""
from collections import defaultdict
import hashlib
from pathlib import Path
import re
import sys

from record import LABELS

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'flight-mcdc'))
from oracle import read, require, save, truth

EGRESS = 'examples/support/egress.rs'
SERVICE = 'examples/support/secure_epp.rs'
NEW = {
    605: (EGRESS, 'ltp || direct', '|xx', '00=0 01=1 1-=1'),
    611: (EGRESS, 'coordinated', 'x', '0=0 1=1'),
    864: (SERVICE, 'discard_expired(store, &frame, now, None, None)?', 'x', '0=0 1=1'),
}


def vector(sites, event):
    """Decode one bounded event against the independent short-circuit truth table."""
    i, bits, result = map(int, event)
    require(0 <= i < len(sites) and bits >= 0 and result in (0, 1), event)
    shape = sites[i]['shape']
    v = ''
    for _ in range(shape.count('x')):
        bits, code = divmod(bits, 4)
        require(code != 3, event)
        v += '-01'[code]
    require(v and not bits and (v, result) in truth(shape).values(), event)
    return i, v, result


def demonstrated(row):
    """Preserve each observed operand, including partial decisions."""
    return {int(w.split(':')[0]) for w in row['witnesses'].split()}


def crosswalk(old, new):
    """Map unchanged expressions by edit offsets and verify their bytes, scope and effects."""
    require(len(old) == len(new) == 2038, 'inventory size')
    used = set()
    rows = []
    for i, before in enumerate(old):
        require(int(before['id']) == i, i)
        if i in (610, 864, 865):
            rows.append([i, before['line'], '', '', before['file'], 'retired',
                         before['shape'], before['paths'], before['witnesses']])
            continue
        # Insert a two-input selector after 604. The size check moves after
        # the recheck. The two obsolete guards disappear before contact close.
        j = 865 if i == 863 else i + int(605 <= i <= 862)
        after = new[j]
        require(j not in used and int(after['id']) == j, j)
        used.add(j)
        for key in ('file', 'expression_sha256', 'shape', 'kind', 'scope', 'conditions'):
            require(before[key] == after[key], ('different expression', i, j, key))
        if before['scope'] == 'candidate':
            require(demonstrated(before) <= demonstrated(after), ('lost effect', i, j))
        rows.append([i, before['line'], j, after['line'], after['file'], 'retained',
                     after['shape'], after['paths'], after['witnesses']])
    require(set(range(len(new))) - used == set(NEW), 'unmapped site')
    for j, (file, expression, shape, paths) in NEW.items():
        row = new[j]
        require(int(row['id']) == j and row['scope'] == 'candidate' and row['file'] == file
                and row['expression_sha256'] == hashlib.sha256(expression.encode()).hexdigest()
                and row['shape'] == shape and row['paths'] == paths
                and demonstrated(row) == set(range(1, shape.count('x')+1)), ('new effect', j))
        rows.append(['', '', j, row['line'], file, 'new', shape, paths, row['witnesses']])
    return rows


def custody(sites, trials, events, sources):
    """Require each exact invocation to prove its own age decision or selector paths."""
    expected = [(str(i), label) for i in range(1, 4) for label in LABELS]
    require([(r['repeat'], r['scenario']) for r in trials] == expected, 'trial inventory')
    require(len({r['binary_sha256'] for r in trials}) == 1, 'mixed executables')
    stream = iter(events)
    rows = []
    for trial in trials:
        key = (trial['repeat'], trial['scenario'])
        label = key[1]
        test = 'T648' if label == 'selection' else 'T647'
        require(trial['test'] == test and all(re.fullmatch('[0-9a-f]{64}', trial[k])
                for k in ('binary_sha256', 'stdout_sha256')), key)
        paths = defaultdict(list)
        for _ in range(int(trial['events'])):
            event = next(stream, None)
            require(event and tuple(event[:2]) == key, ('missing observation', key))
            i, v, outcome = vector(sites, event[2:])
            paths[i].append(f'{v}={outcome}')
        if test == 'T648':
            # The right input in 1- is supplied by an explicit immutable test
            # tuple. Do not rewrite the raw observation as a full evaluation.
            body = sources[EGRESS].decode().split('fn packet_handoff_writer_selection() {', 1)[1]
            body = body.split('\n    }', 1)[0]
            require(''.join(body.split()) == (
                'for(ltp,direct,expected)in[(false,false,false),(false,true,true),'
                '(true,false,true),]{assert_eq!(coordinate_packet_handoff(ltp,direct),expected);}'),
                'selector input binding')
            require(paths[605] == ['00=0', '01=1', '1-=1'], key)
            rows.append([*key, test, '', '', '', '', ' '.join(paths[605]), '00/01/10'])
            continue
        require(paths[862] == ['0=0'], ('first check', key))
        base = {'stable': 70000, 'no-clock': 70000, 'limit': 69013,
                'direct-limit': 69013, 'over': 69012, 'younger': 69500}.get(label, 68000)
        if label == 'no-clock':
            require(not paths[864] and not paths[865], key)
            rows.append([*key, test, base, '', '', 0, 'clock error', ''])
            continue
        tick = 70000 + int(label == 'later')
        age = 13 + tick - base
        expired = int(age > 1000)
        require(paths[864] == [f'{expired}={expired}'] and
                paths[865] == ([] if expired else ['0=0']), ('final expiry', key))
        rows.append([*key, test, base, tick, age, 1-expired, paths[864][0], ''])
    require(next(stream, None) is None, 'unclaimed events')
    return rows

def procedures(sites, stream, controls):
    """Link each affected observed path to the individual procedures that reached it."""
    selected = (604, 605, 606, 611, 861, 862, 863, 864, 865, 866, 868)
    seen = defaultdict(set)
    for case, site, packed, y in stream:
        if int(site) in selected:
            i, v, result = vector(sites, (site, packed, y))
            seen[i, f'{v}={result}'].add(case)
    for case, *event in controls:
        require(case in ('T408', 'T452'), case)
        i, v, result = vector(sites, event)
        if i in selected:
            seen[i, f'{v}={result}'].add(case)
    for i, test in ((862, 'T408'), (863, 'T408'), (865, 'T452')):
        require(test in seen[i, '1=1'], ('missing rejection', test, i))
    for i, test in ((605, 'T648'), (611, 'T467'), (864, 'T647')):
        for path in sites[i]['paths'].split():
            require(test in seen[i, path], ('missing isolated path', test, i, path))
    require(all(seen[i, path] for i in selected for path in sites[i]['paths'].split()),
            'unattributed primary path')
    return [[i, sites[i]['file'], sites[i]['line'], path, ' '.join(sorted(seen[i, path]))]
            for i in selected for path in sites[i]['paths'].split()]
