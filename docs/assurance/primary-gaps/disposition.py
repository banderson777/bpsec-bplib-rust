# SPDX-License-Identifier: Apache-2.0
"""Explain the original 66 condition gaps without pooling configurations."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'flight-mcdc'))
from oracle import read, require, save
from builds import choices
import register

# Each new cause is a specific test, never a transfer from a different binary.
EXERCISED = {
    76: ('T649', 'durable race', 'A second SQLite connection retires the frame after the scan.',
         'Repeat with target storage scheduling and confirm no second retirement.'),
    247: ('T650', 'simulated error', 'The test adapter refuses nonblocking setup on a bound socket.',
          'Repeat with a target socket failure and check the same port can be reused.'),
    248: ('T650', 'simulated error', 'Start fails after registering the first real worker.',
          'Reproduce a target worker allocation failure and verify all resources return.'),
    326: ('T651', 'defensive state', 'Normal CPU configuration rejects batching upstream. A private fixture requests it at dispatch.',
          'Retain the fail-closed check. Recheck the operational path on GPU builds.'),
    393: ('T652', 'diagnostic state', 'The host can track record-zero replay with an explicit flag. CPU startup disallows CUDA.',
          'Check live device replay counters on an enabled endpoint. No device credit from this test.'),
}


def ruling(i, configuration, file):
    """Return primary-build applicability, engineering basis and required follow-up."""
    if i in EXERCISED:
        return EXERCISED[i]
    if i == 240:
        return ('T465', 'earlier rejection',
                'TCPCL ingress_limits checks count and timeout at 239 before 240. '
                'Repeating either parse cannot fail under fixed settings after it succeeded.',
                'Reopen on mutable configuration or validation changes. Check both bounds on reduced builds.')
    if i == 243:
        return ('', 'constant capability',
                'Both STCP and TCPCL are compiled. Either identity choice indexes a true entry.',
                'Reopen for a changed feature set. Verify refusal without transport fallback.')
    if configuration == 'windows':
        return ('', 'target excluded', 'The helper is compiled only for Windows.',
                'Repeat native identity and no-overwrite tests on the selected filesystem.')
    if configuration in ('accelerator', 'cuda'):
        feature = 'gpu' if file in ('src/bundle/batch.rs', 'src/bin/lunar_node.rs') else 'gpu-gcm'
        return ('', 'feature excluded', f'The CPU profile omits {feature}.',
                'Rerun device tests with the deployment compiler, device and runtime if enabled.')
    if i in (238, 273):
        return ('', 'feature excluded', 'TCPCL is enabled. This rejection path requires TCPCL disabled.',
                'Require explicit rejection of unsupported settings in builds without TCPCL.')
    require(configuration in ('plain', 'mode-tcpcl'), (i, configuration))
    return ('', 'feature excluded', 'PAUSE is enabled. This path requires PAUSE disabled.',
            'Recheck command handling and storage with PAUSE disabled if selected.')


def operands(r):
    """Identify paired conditions separately even in a partially covered decision."""
    return {int(w.split(':')[0]) for w in r['witnesses'].split()}


def gaps(rows):
    """Compute the unpaired candidate set from a complete, independently checked report."""
    return {(int(r['id']), k) for r in rows if r['scope'] == 'candidate'
            for k in range(1, int(r['conditions'])+1) if k not in operands(r)}


def delta(before, after, original):
    """Forbid losses, changed decisions, renumbering or denominator shrinkage."""
    require(len(before) == len(after) == 2038, 'site count')
    for i, (a, b) in enumerate(zip(before, after, strict=True)):
        for key in ('id', 'file', 'kind', 'scope', 'shape', 'expression_sha256', 'conditions'):
            require(a[key] == b[key], ('changed site', i, key))
        require(operands(a) <= operands(b), ('lost effect', i))
    previous = gaps(before)
    require(previous == {(int(g['site']), int(g['condition'])) for g in original}
            and len(previous) == len(original) == 66, 'original gaps')
    require(gaps(after) == {(i, k) for i, k in previous if i not in EXERCISED},
            'unexpected primary delta')


def attribution(isolated, primary, src):
    """Verify the exact test and vector sequence before attributing any new pair."""
    cases = defaultdict(list)
    # The recorder keeps the first occurrence of a tuple on each thread.
    # Child processes start fresh. Repeated successful worker launches in
    # the same process are checked by T650's worker-count assertion.
    for name, i, v, y in isolated:
        cases[name, i].append(f'{v}={y}')
    require(cases['T649', 76] == ['1=1', '0=0'], 'retirement order')
    require(cases['T650', 247] == ['1=1', '0=0', '0=0'], 'listener recovery')
    require(cases['T650', 248] == ['0=0', '0=0', '1=1'],
            'second-worker rollback')
    require(cases['T651', 326] == ['1=1', '0=0'], 'unsupported batch')
    require(cases['T652', 393] == ['0--=0', '10-=0', '110=0', '111=1'],
            'diagnostic replay')
    body = src['examples/full_endpoint.rs'].decode().split('fn publication_replay_observation() {',1)[1]
    inputs = body.split('in [',1)[1].split(']',1)[0]
    require(''.join(inputs.split()) == (
        '(false,0,true,true),(true,1,true,true),(true,0,false,true),'
        '(true,0,true,true),(true,1,false,false),(false,0,false,false),'),
        'replay input binding')
    require(cases['T465', 239] == ['000=0', '01-=1', '01-=1'] and
            cases['T465', 240] == ['0000=0'], 'upstream rejection proof')
    for i, (name, *_) in EXERCISED.items():
        require(set(cases[name, i]) == set(primary[i]['paths'].split()), ('attribution', name, i))
    return cases


def reference(gap, row):
    """Recover only the expected vector names. Always require new raw observations."""
    # The earlier handoff change shifted live_relay by one. The other gaps
    # lie outside the renumbered region or precede it.
    site = '699' if gap['site']=='700' else gap['site']
    key = site + '.' + gap['condition']
    historical = REGISTER[key]
    require(historical['file'] == row['file'] and
            historical['expression_sha256'] == row['expression_sha256'] and
            historical['supporting_build'] == gap['configuration'], ('old binding', key))
    expected = historical['supporting_pair']
    require(not gap['pair'] or gap['pair'] == expected, ('changed witness', key))
    return expected


REGISTER = {r['condition']:r for r in read(HERE.parent/'flight-mcdc/register.csv')}


def decisions(original, report, pairs, cases, path):
    """Require the original witness on a fresh, separately scored supporting build."""
    rows = []
    for gap in original:
        i, k, config = int(gap['site']), int(gap['condition']), gap['configuration']
        r = report[i]
        key = (config, i)
        witness = reference(gap, r)
        pair = tuple(sorted(witness.split('/')))
        require(pair in pairs[key].get(k, []), ('missing separate evidence', key, k))
        test, status, reason, followup = ruling(i, config, r['file'])
        primary = next((w.split(':')[1] for w in r['witnesses'].split()
                        if w.split(':')[0] == str(k)), '')
        require(bool(primary) == (i in EXERCISED), ('disposition', i, k))
        source = {1:'011/111', 2:'101/111', 3:'110/111'}[k] if i == 393 else ''
        rows.append([f'{i}.{k}', r['file'], r['line'], r['expression_sha256'], r['shape'],
                     'paired' if primary else 'open', primary, test, ' '.join(cases[test, i]),
                     source, status, reason, config, witness, followup, 'pending'])
    require(Counter(row[5] for row in rows) == {'paired':7, 'open':59}, 'disposition totals')
    save(path, 'condition file line expression_sha256 shape primary pair test observed_paths '
         'fixture_inputs disposition basis separate_build separate_pair reopen_or_verify approval', rows)


def selections(original, measured, dest):
    """Reapply feature-specific rules to this source and every Makefile selection."""
    expected = {profile+'-'+''.join(settings.values()): (profile, settings, key, features)
                for profile, settings, key, features in choices()}
    require(len(expected) == len(measured) == 186 and
            {r['selection'] for r in measured} == set(expected), 'flight selections')
    by_build = []
    actions = []
    identities = defaultdict(set)
    for build in measured:
        name = build['selection']
        profile, settings, key, features = expected[name]
        require(build['profile'] == profile and build['configuration'] == key and
                all(build[k] == v for k,v in settings.items()) and build['status'] == 'checked'
                and set(build['features'].split()) == set(features) | {'native-node'}
                and len(bytes.fromhex(build['log_sha256'])) == 32, name)
        identities[key].add(build['log_sha256'])
        counts = Counter()
        for r in original:
            adapted = dict(r, operand=r['condition'])
            code = register.disposition(adapted, build)
            key_id = r['site']+'.'+r['condition']
            counts[code] += 1
            actions.append([name, key_id, code, 'pending'])
        by_build.append([name, key, *[counts[code] for code in register.ACTIONS]])
    require(len(identities) == 138 and all(len(items)==1 for items in identities.values()),
            'configuration aliases')
    save(dest/'flight.csv', 'selection condition action approval', actions)
    save(dest/'by-build.csv', 'selection configuration '+' '.join(register.ACTIONS), by_build)
    save(dest/'actions.csv', 'action reason required_review',
         [[code, *description] for code, description in register.ACTIONS.items()])
