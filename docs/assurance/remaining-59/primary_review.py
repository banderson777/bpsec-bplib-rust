# SPDX-License-Identifier: Apache-2.0
"""Check the two gains and record per-condition evidence without sharing build credit."""
from collections import Counter, defaultdict
import re
from exclusions import EXCLUDED, CONTROLS
from oracle import require, save
from disposition import gaps, operands
from effects import vector
from builds import choices
import register

GAINS = {(240, 1), (240, 3)}
APP = 'examples/cfs_bpnode_app.rs'


def check_delta(before, after, sources):
    """Require stable decision identity outside the documented passive validation change."""
    require(len(before) == len(after) == 2038, 'decision inventory')
    for i, (a, b) in enumerate(zip(before, after, strict=True)):
        for key in ('id', 'file', 'kind', 'scope', 'shape', 'conditions'):
            require(a[key] == b[key], (i, key))
        if i == 239:
            expr = sources[APP][int(b['start']):int(b['end'])].decode()
            require(''.join(expr.split()) ==
                    'tcpcl_tls_context().is_err()||configured_passive_limits(DEFAULT_SESSION_BUNDLES,'
                    'Duration::from_millis(DEFAULT_TCPCL_TIMEOUT_MS.into()),).is_err()||fair_tcpcl_inbox().is_err()'
                    and b['paths'] == a['paths'] == '000=0 001=1 01-=1 1--=1', 'passive decision')
        else:
            require(a['expression_sha256'] == b['expression_sha256'], ('changed expression', i))
        require(operands(a) <= operands(b), ('lost effect', i))
    require(len(gaps(before)) == 59 and len(gaps(after)) == 57 and
            gaps(before) - gaps(after) == GAINS, 'unexpected gap change')


def check_gates(sites, src, rows, features):
    """Match the actual Cargo feature resolution, compiler diagnostics and source attributes."""
    require(features == {
        'bpsec-bplib-rust': ['default', 'epp', 'ltp', 'native-node', 'pause', 'pq',
                             'software', 'spp', 'stcp', 'tcpcl'],
        'bpsec-crypto': ['pq', 'software']}, 'primary features')
    expected = {**CONTROLS, 'excluded': sorted(EXCLUDED)}
    require(len(rows) == 58 and
            Counter((r['phase'], int(r['site'])) for r in rows) ==
            Counter((phase, i) for phase, ids in expected.items() for i in ids), 'marker inventory')
    hashes = {}
    for row in rows:
        phase, i = row['phase'], int(row['site'])
        require(row['file'] == sites[i]['file'] and row['line'] == sites[i]['line'] and
                row['cargo_exit'] == ('0' if phase == 'excluded' else '101') and
                row['diagnosed'] == ('0' if phase == 'excluded' else '1'), ('diagnostic', i))
        digest = row['log_sha256']
        require(re.fullmatch('[0-9a-f]{64}', digest) and hashes.setdefault(phase, digest) == digest,
                ('compiler identity', phase))
    require(src[APP].decode().splitlines()[889].strip() ==
            '[cfg!(feature = "stcp"), cfg!(feature = "tcpcl")][usize::from(tcpcl)]'
            and sites[243]['paths'] == '1=0', 'transport selector')
    locations = {}
    for i, (line, gate) in EXCLUDED.items():
        file = sites[i]['file']
        if file == 'src/bundle/batch.rs':
            file = 'src/bundle.rs'
            require(src[file].decode().splitlines()[line] == 'pub mod batch;', 'module binding')
        attr = 'windows' if gate == 'windows' else f'feature = "{gate.lstrip("!")}"'
        if gate.startswith('!'):
            attr = f'not({attr})'
        require(src[file].decode().splitlines()[line-1].strip() == f'#[cfg({attr})]', ('gate', i))
        selected = features['bpsec-crypto' if file.startswith('crypto/') else 'bpsec-bplib-rust']
        require((gate.lstrip('!') in selected) == gate.startswith('!'), ('gate enabled', i))
        locations[i] = (file, line, attr)
    require(sum(int(sites[i]['conditions']) for i in EXCLUDED) == 56 and
            all(not sites[i]['paths'] for i in EXCLUDED), 'compiled-out count')
    return locations


def check_cases(sites, raw, dest):
    """Require independent, isolated public-entry observations for every shared setting."""
    cases = defaultdict(list)
    for name, *event in raw:
        if name in ('T465', 'T655', 'T656', 'T657'):
            i, bits, result = vector(sites, event)
            if i in (239, 240, 243):
                cases[name, i].append(f'{bits}={result}')
    require(cases['T465', 239] == ['000=0'] * 3 and
            cases['T465', 240] == ['0000=0', '1---=1', '001-=1'], 'shared limits')
    full = ['0000=0', '1---=1', '01--=1', '001-=1', '0001=1']
    require(cases['T655', 239] == ['000=0'] * 5 and cases['T655', 240] == full,
            'independent shared settings')
    require(cases['T656', 239] == ['000=0'] * 3 + ['01-=1'] * 4 + ['000=0'] * 2 and
            cases['T656', 240] == ['0000=0'] * 3 + ['1---=1', '001-=1'], 'passive inheritance')
    require(cases['T657', 243] == ['1=0', '1=0'], 'dual transport')
    save(dest/'startup.csv', 'test site observations',
         [(name, i, ' '.join(observed)) for (name, i), observed in sorted(cases.items())])


def disposition(before, report, prior, gates, pairs, dest):
    """Issue an engineering disposition and a reopening condition for each of the prior gaps."""
    rows = []
    for old in prior:
        i, k = map(int, old['condition'].split('.'))
        current = report[i]
        config = old['separate_build']
        expected = tuple(sorted(old['separate_pair'].split('/')))
        require(expected in pairs.get((config, i), {}).get(k, []), ('alternate evidence', i, k))
        primary = dict(w.split(':') for w in current['witnesses'].split()).get(str(k), '')
        require(bool(primary) == ((i, k) in GAINS), ('primary pair', i, k))
        if primary:
            outcome, proof = 'demonstrated', 'T465 T655 T656'
            cause = 'The shared parser now rejects the invalid '+('session count' if k == 1 else 'timeout')+' at 240.'
            action = 'Retest missing, valid and invalid shared values with explicit passive overrides.'
        elif i == 243:
            outcome, proof = 'constant in primary', 'T657'
            cause = 'Both stream capability entries are true. Neither selector can choose an absent transport.'
            action = 'Repeat both identity choices when either stream feature or transport mapping changes.'
        else:
            file, line, attr = gates[i]
            outcome = 'target excluded' if attr == 'windows' else 'feature excluded'
            proof = f'{file}:{line}'
            cause = f'cfg({attr}) is false in this build. The compiler omitted the marked decision.'
            action = old['reopen_or_verify']
        rows.append([old['condition'], current['file'], current['line'], current['expression_sha256'],
                     current['shape'], before[i]['paths'], current['paths'], outcome, primary, proof,
                     cause, config, old['separate_pair'], action, 'pending'])
    require(len(rows) == 59 and {tuple(map(int, row[0].split('.'))) for row in rows} == gaps(before)
            and Counter(row[7] for row in rows) == {'demonstrated':2, 'constant in primary':1,
                                                     'target excluded':4, 'feature excluded':52},
            'disposition scope')
    save(dest/'dispositions.csv', 'condition file line expression_sha256 shape previous_paths '
         'primary_paths status primary_pair evidence basis alternate_build alternate_pair '
         'reopen_or_verify approval', rows)


def selections(builds, prior, dest):
    """Apply the current review to every native cFE selection, keeping target acceptance open."""
    plans = {p+'-'+''.join(flags.values()): (p, flags, cfg, feat) for p, flags, cfg, feat in choices()}
    actions = {k: v for k, v in register.ACTIONS.items() if k != 'prior-guard'}
    require(len(plans) == len(builds) == 186 and set(plans) == {r['selection'] for r in builds},
            'selection inventory')
    counts, rows, hashes = [], [], defaultdict(set)
    for build in builds:
        name = build['selection']
        profile, flags, config, features = plans[name]
        require(build['profile'] == profile and build['configuration'] == config and
                all(build[k] == v for k, v in flags.items()) and build['status'] == 'checked' and
                set(build['features'].split()) == set(features) | {'native-node'} and
                len(bytes.fromhex(build['log_sha256'])) == 32, name)
        hashes[config].add(build['log_sha256'])
        tally = Counter()
        for gap in prior:
            site, operand = gap['condition'].split('.')
            # Both shared settings now reach the same guard with or without TCPCL.
            action = 'target-test' if site == '240' else register.disposition(
                dict(gap, site=site, operand=operand), build)
            require(action in actions, (name, site, action))
            tally[action] += 1
            rows.append((name, gap['condition'], action, 'pending'))
        counts.append([name, config, *[tally[k] for k in actions]])
    require(len(hashes) == 138 and all(len(h) == 1 for h in hashes.values()), 'configuration aliases')
    save(dest/'by-build.csv', 'selection configuration '+' '.join(actions), counts)
    save(dest/'flight.csv', 'selection condition action approval', rows)
    save(dest/'actions.csv', 'action reason required_review', [(k, *v) for k, v in actions.items()])
