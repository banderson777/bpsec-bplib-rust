# SPDX-License-Identifier: Apache-2.0
"""Rebuild qualification tables from pinned sources, raw observations and the prior oracles."""
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'native-99'))
import qualify as suite
from qualify import (baseline, old, bind, check, read, save, unpack, verification as evidence)
from verify_concurrent import sync_trials

ROLES = {'sink', 'relay', 'source'}


def digest(data):
    """Identify the exact bytes used by the tests, including the archived trailing newline."""
    return hashlib.sha256(data).hexdigest()


def sources():
    """Reject changed launchers and any divergence in the pinned Rust production inputs."""
    lines = (HERE/'drivers.sha256').read_text().splitlines()
    drivers = {p.name for p in HERE.glob('*.py')} - {'review100.py', 'test_reserved.py', 'test_lanes.py'}
    names = set()
    for line in lines:
        expected, name = line.split('  ')
        path = HERE.parents[2]/name
        check(path.resolve().is_relative_to(HERE.parent) and path not in names, name)
        names.add(path)
        data = path.read_bytes()
        if name.endswith('/native-99/pressure.py'):
            data += b'\n'
        check(digest(data) == expected, name)
    check({p.name for p in names if p.parent == HERE} == drivers, 'acquisition scripts')
    pinned = HERE.parent/'native-99'
    for label in ['images', 'native']:
        current = unpack(HERE/(label+'.json.gz'))
        reference = unpack(pinned/(label+'.json.gz'))
        check(current.keys() == reference.keys() and len(current) == 138, 'native inventory')
        image, key = ('sha256', 'plain') if label == 'images' else ('module', 'probe')
        rows = read(HERE/'relinked-inputs.csv')
        check([r['configuration'] for r in rows] == sorted(current), 'receipt order')
        for row in rows:
            n = row['configuration']
            for role in ('default', 'delivery'):
                check(current[n][role][image] == reference[n][role][image], (n, role, image))
            original, final = row['original_'+key], row['final_'+key]
            check(final == current[n].get('build', current[n])['sha256'] and
                  (original != final) == n.startswith('release-'), 'archive identity')
    return suite.inputs()


def ltp(dest):
    """Check all positive timing windows, the old schedule failure and both startup bounds."""
    old_run, together, late = unpack(HERE/'cold.json.gz')
    check(old_run['delays'] == together['delays'] == {'source': 3.1, 'relay': 3.1} and
          not old_run['barrier'] and 'retirement' in old_run['error'] and
          'sink' not in old_run['completed'] and old_run['duration_ns'] >= 6_000_000_000,
          'missing baseline failure')
    check(together['barrier'] and together['admission_released'] and
          set(together['completed']) == ROLES and together['duration_ns'] < 6_000_000_000,
          'bounded launch')
    evidence.validate('ltp', together['case'])
    check(late['delays'] == {'sink': 5.2} and 'startup' in late['error'] and late['barrier']
          and not late['admission_released'] and 'source' not in late['completed'], 'late control')
    samples = unpack(HERE/'ltp-repeat.json.gz')
    activity = unpack(HERE/'ltp-activity.json.gz')
    check(all(0 < a <= b and 0 < n <= 262144 for a, b, n in activity), 'writer')
    rows = []
    for row in samples:
        timing = row['timing']
        check(timing['exits'] == dict.fromkeys(ROLES, 0), 'unclean worker')
        launched, ready = timing['launch_ns'], timing['ready_ns']
        check(set(launched) == set(ready) == ROLES and
              all(0 <= launched[k] <= ready[k] <= timing['release_ns'] < 5_000_000_000 for k in ROLES)
              and timing['release_ns'] < timing['drain_ns'] < 6_000_000_000, 'clock order')
        overlap = sum(1 for a, b, _ in activity if a < row['end_ns'] and b >= row['epoch_ns'])
        check(overlap > 0, 'no competing writer')
        rows.append([row['name'], row['trial'], *(ready[k]//1000 for k in sorted(ROLES)),
                     timing['release_ns']//1000, timing['drain_ns']//1000, row['elapsed_us'],
                     overlap, row['load']])
    check({v['module'] for v in (old_run, together, late)} ==
          {r['module'] for r in samples if r['name'].startswith('release-')}, 'release identity')
    save(dest/'ltp.csv', 'configuration trial relay_us sink_us source_us release_us drain_us elapsed_us '
         'overlapping_writes load_1m', rows)


def startup_controls():
    """Keep all unsuccessful observations separate from scored synchronized pairs."""
    missed = []
    original = unpack(HERE/'interleaved.json.gz')
    check(len(original) == 160, 'original paired inventory')
    for row in original:
        check(digest(row['log'].encode('latin1')) == row['published_sha256'], 'old startup log')
        try:
            baseline.native.check_case(row['case'], row, row['role'], set(row['configuration'].split('-')[1:]))
        except ValueError as exc:
            check("listener or store" in str(exc) and row['boot'] and row['inbox'] and
                  re.search(r'BPNode bound ingress 1980-.*\n1980-.*\n127\.0\.0\.1:\d+\n',
                            row['log']), 'unclassified startup')
            missed.append((row['trial'], row['case']))
    check(sorted(missed) == [(2, 'tcpcl'), (4, 'stcp'), (5, 'tcpcl')], 'split markers')
    clean = unpack(HERE/'reproductions.json.gz')
    check(len(clean) == 160 and all('worker_log' in r for r in clean), 'separate streams')
    short = []
    for first, final in zip(unpack(HERE/'short-delay.json.gz'), unpack(HERE/'pairs.json.gz'), strict=True):
        check(all(first[k] == final[k] for k in ('build','trial','configuration','module','core','delay_ms')),
              'delay inventory')
        check(digest(first['log'].encode('latin1')) == first['published_sha256'], 'early output')
        try:
            old.assess_sync.syncs(first)
        except ValueError as exc:
            check(str(exc) == 'injected duration', 'delay observation')
            short.extend((first['delay_ms'], ms) for ms in re.findall(
                r'\(DELAYED\) <([0-9.]+)>', first['syscalls']) if float(ms)*1000 < first['delay_ms']-1)
    check(short == [(40, '0.038353')], 'initial duration')


def windows(folder, observations):
    """Ensure each timed child ran with no competing staging flush from this scheduler."""
    with gzip.open(folder/'windows.jsonl.gz', 'rt') as handle:
        windows = list(map(json.loads, handle))
    last = 0
    for record, row in zip(windows, observations, strict=True):
        start, end = record['start'], record['end']
        timestamps = [round(float(line.split()[1])*1e9) for line in row['trace'].splitlines()]
        check(last <= start <= min(timestamps) <= max(timestamps) <= end and
              0 < len(record['spans']) <= record['slots'] <= 32, 'window bounds')
        last = end
        for begin, read_end, flush, done, length in record['spans']:
            check(start <= begin <= read_end <= flush <= done and last <= flush and
                  0 < length <= 262144, 'staging overlap')
            last = done
    return windows


def storage(dest):
    """Verify wire order, late refusal and measured storage times on every acquisition."""
    rows = []
    for file in ('observations.json.gz', 'trials.csv'):
        check((HERE/'sync'/file).read_bytes() == (HERE/'competition/first'/file).read_bytes(),
              'baseline cross-reference')
    binary, = {r['binary_sha256'] for r in read(HERE/'timing.csv')}
    for name in ('first', 'second', 'staging', 'host', '1', '2', '3'):
        folder = HERE/('scheduled' if name.isdigit() else 'competition')/name
        raw = unpack(folder/'observations.json.gz')
        if name.isdigit() or name == 'first':
            check(sync_trials.score(raw, binary) == (folder/'trials.csv').read_text(), 'full TCPCL run')
        if name.isdigit() or name in ('staging', 'host'):
            times = windows(folder, raw)
            if name.isdigit() or name == 'host':
                reader = json.loads((folder/'reader.json').read_text())
                passes = reader['passes']
                check(reader['request'] <= reader['acquired'] <= times[0]['start'] and
                      all(any(a < t['end'] and b > t['start'] and cpu > 0 for a,b,cpu in passes)
                          for t in times), 'no concurrent verification')
        else:
            writes = unpack(folder/'activity.json.gz')
        misses = []
        for row, (build, delay, trial) in zip(raw, sync_trials.plan(), strict=True):
            check((row['build'], row['delay'], row['attempt']) == (build, delay, trial)
                  and row['binary'] == (binary if build == 'after' else sync_trials.BEFORE), 'trial identity')
            result = sync_trials.measure(row)
            post = row['trace'].split('AF_INET')[-1]
            line = next(s for s in post.splitlines() if 'fsync(' in s)
            us = round(float(re.search(r'<([0-9.]+)>$', line)[1])*1e6)
            check(us >= delay*1000-1000, 'short injection')
            if build == 'after' and (result[-1] == 'ACK') != (delay < 750):
                check(result[-1] == 'EOF' and us > 750000, 'unexpected delivery miss')
                misses.append((trial, us))
            if name in ('first', 'second') and delay:
                entry = round(float(line.split()[1])*1e9)
                check(any(entry < b and a < entry+us*1000 for a,b,_ in writes), 'no concurrent write')
            rows.append([name, build, delay, trial, us, *result[5:]])
        check(misses == {'second': [(7,756558)], 'staging': [(6,794562)], 'host': [(7,757084)]}.get(name, []), 'trial history')
    save(dest/'storage.csv', 'series build delay_ms trial sync_us connect_ack_us refusal_us '
         'admission_us worker_us outcome', rows)


def workspace(dest):
    """Use the existing qualification gates against only the new acquisition."""
    with patch.object(suite, 'HERE', HERE):
        src = sources()
        with patch.object(old, 'HERE', HERE):
            old.gates(src['examples/cfs_bpnode_app.c'].decode(), dest)
            old.coverage_scope(dest)
            for stage in ('confirm1/summary', 'confirm2/summary'):
                def compare(path):
                    """Score each confirmation independently instead of pooling events."""
                    if path == HERE/'repeat/decisions.csv':
                        path = HERE/stage/'decisions.csv'
                    return read(path)

                with patch.object(baseline, 'read', compare):
                    old.coverage_scope(dest)
            old.coverage_delta(src, dest)
        with patch.multiple(baseline, HERE=HERE, assess_starts=old.assess_sync), \
             patch.object(old.check_boot, 'check_image', old.elf_sync.check_image), \
             patch.multiple(baseline.native, check_image=old.elf_sync.check_image,
                            CORE=bind.CORE, FLAGS=bind.FLAGS), \
             patch.object(suite.assess_starts, 'CORE', bind.CORE), \
             patch.multiple(old.assess_sync, CORE=bind.CORE, pairs=suite.check_pairs):
            baseline.boots(src, dest)
            suite.effects(src, dest)
        evidence.pressure(HERE, dest)


def references():
    """Require all current C profiles, controls, portable results and local Rust tests."""
    folder = HERE/'c-regression'
    cases = read(folder/'tests.csv')
    check(len({(r['profile'], r['suite'], r['case']) for r in cases}) == len(cases) == 778, 'C inventory')
    for name in ('tests.csv', 'alma.csv', 'controls.csv'):
        keys = {'tests.csv': ['profile','suite','case'], 'alma.csv': ['profile','case','exit'],
                'controls.csv': ['group','case','exit','valgrind_errors']}[name]
        def inventory(base):
            """Check every profile and label against the published baseline."""
            return Counter(tuple(row[k] for k in keys) for row in read(base/name))
        check(inventory(folder) == inventory(HERE.parent/'native-99/c-regression'), name)
    check(len(read(folder/'alma.csv')) == 383 and all(r['exit'] == '0' for r in read(folder/'alma.csv'))
          and digest((folder/'alma.csv').read_bytes()) == (folder/'wsl.sha256').read_text().strip(),
          'portable C callers')
    check(len(read(folder/'controls.csv')) == 31 and
          all(r['exit'] == r['valgrind_errors'] == '0' for r in read(folder/'controls.csv')), 'BSL')
    check([sum(int(r[k]) for r in read(HERE/'wsl-tests.csv')) for k in ('passed','failed','ignored')]
          == [636, 0, 5], 'WSL')
    check(not read(HERE/'run/clippy.csv') and len(read(HERE/'run/isolated.csv')) == 265, 'tool results')


def verify(write=False):
    """Rebuild each module's score and publish compact tables with a reproducible input manifest."""
    reports = HERE/'reports'
    if write:
        reports.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp)
        ltp(dest)
        startup_controls()
        storage(dest)
        references()
        workspace(dest)
        suite.gains.replay(HERE, dest)
        suite.ledger.ledger(HERE, dest)
        suite.recovery_ledger.ledger(HERE, dest)
        with patch.multiple(evidence.prior, validate=evidence.validate, check_repeats=evidence.trials):
            evidence.prior.ledger(HERE, dest)
        for name in ('ltp', 'storage', 'audit', 'burst', 'startup-times', 'timing-summary',
                     'paired', 'delay-trials', 'egress', 'remaining', 'concurrent', 'signal-outcomes'):
            table = dest/(name+'.csv')
            if write:
                shutil.copyfile(table, reports/table.name)
            check(table.read_bytes() == (reports/table.name).read_bytes(), name)
    files = sorted(p for p in HERE.rglob('*') if p.is_file() and '__pycache__' not in p.parts
                   and p.name not in ('SHA256SUMS', 'source.tar'))
    hashes = ''.join(f'{digest(p.read_bytes())}  {p.relative_to(HERE)}\n' for p in files)
    if write:
        (HERE/'SHA256SUMS').write_text(hashes)
    check((HERE/'SHA256SUMS').read_text() == hashes, 'receipt manifest')
    print('Verified all qualification inputs, per-image measurements and contention controls')


if __name__ == '__main__':
    verify(sys.argv[1:] == ['--write'])
