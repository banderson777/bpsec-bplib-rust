# SPDX-License-Identifier: Apache-2.0
"""Summarize two complete Cargo runs, resolved dependencies and Clippy diagnostics."""
import collections
import csv
import hashlib
import json
from pathlib import Path
import re
import sys


def check(ok, message):
    if not ok:
        raise ValueError(message)


def write(name, columns, rows):
    with (out / name).open('x', newline='') as f:
        w = csv.writer(f, lineterminator='\n')
        w.writerow(columns.split())
        w.writerows(rows)


def read_tests(file):
    data = file.read_text()
    check('FAILED' not in data and 'error:' not in data, file)
    groups = re.split(r'^ +Running (?:unittests )?(\S+) \(([^\n]+)\)$', data, flags=re.M)
    tests = collections.Counter()
    announced = 0
    for target, exe, body in zip(groups[1::3], groups[2::3], groups[3::3], strict=True):
        # Package disambiguates targets like src/lib.rs in different crates.
        pkg = re.search(r'/build/([^/]+)/[^/]+/out/', exe)
        package = pkg[1] if pkg else Path(exe).name.rsplit('-', 1)[0]
        # The supervised service can stop just before or just after
        # printing the numeric part of its final receive diagnostic.
        if target == 'tests/standalone.rs':
            # The supervised process can be stopped within its final diagnostic.
            # Separate only a prefix of this exact message followed by a complete result.
            body = re.sub(
                r'^receive [0-9]+: ([^\n]*?)(?=test recovery_checks::lunar_ingress_window_rolls_over_before_a_new_contact \.\.\. ok$)',
                lambda m: 'receive (interrupted)\n'
                if 'failed to fill whole buffer'.startswith(m[1]) else m[0], body, flags=re.M)
            body = re.sub(r'^receive (?:[0-9]+: )?(?=test [\w:]+ \.\.\. (?:ok|ignored)$)',
                          'receive (interrupted)\n', body, flags=re.M)
        # The cFE library writes directly to stdout, outside libtest capture.
        # Permit one exact diagnostic between a smoke test name and its
        # complete success line. Do not infer the outcome from the diagnostic.
        if target == 'examples/cfs_stcp_smoke.rs':
            body = re.sub(
                r'^(test (?:cfe_library_probe_reports_success|recovery_checks::loader_reports_output_failure) \.\.\. )'
                r'RUST_STCP: cFE library entry point passed framing self-check\nok$',
                r'\1ok', body, flags=re.M)
        announced += len(re.findall(r'^test \S+ \.\.\. ', body, re.M))
        outcomes = re.findall(r'^test (\S+) \.\.\. (ok|ignored)\b', body, re.M)
        sums = re.findall(r'^test result: ok\. (\d+) passed; 0 failed; (\d+) ignored;', body, re.M)
        check(sums and len(outcomes) == sum(int(p)+int(i) for p,i in sums), target)
        tests.update((package, target, name, outcome) for name, outcome in outcomes)
    check(tests and sum(tests.values()) == announced and not re.search(r'^test \S+ \.\.\. ', groups[0], re.M), file)
    return tests


def extra(file):
    data = file.read_text()
    counts = re.findall(r'^test result: ok\. (\d+) passed; 0 failed; 0 ignored;', data, re.M)
    check(counts and 'FAILED' not in data and 'error:' not in data, file)
    return sum(map(int, counts))


if __name__ == '__main__':
    root, out = map(Path, sys.argv[1:])
    out.mkdir()
    a, b = (read_tests(root / f'test{n}.log') for n in (1, 2))
    check(a == b, 'outcomes differ')
    write('tests.csv', 'package target name result executions_run1 executions_run2',
          [(*k, a[k], b[k]) for k in sorted(a)])
    meta = json.loads((root / 'meta.json').read_text())
    write('dependencies.csv', 'name version origin declared_license',
          sorted((p['name'], p['version'], p['source'] or 'local', p['license'] or 'review')
                 for p in meta['packages']))
    messages = [json.loads(line) for line in (root / 'clippy.jsonl').read_text().splitlines()]
    check(messages[-1] == {'reason': 'build-finished', 'success': True}, 'Clippy did not finish')
    diagnostics = []
    for m in messages:
        if m['reason'] != 'compiler-message':
            continue
        item = m['message']
        at = next(s for s in item['spans'] if s['is_primary'])
        diagnostics.append((item['level'], item['code']['code'], at['file_name'], at['line_start'],
                            item['message'], 'open'))
    write('clippy.csv', 'level rule file line finding disposition', sorted(diagnostics))
    write('runs.csv', 'log sha256 passed_events ignored_events', [
        (f.name, hashlib.sha256(f.read_bytes()).hexdigest(), ok, ignored)
        for f, ok, ignored in [
            *((root / f'test{i}.log', sum(v for k,v in results.items() if k[3]=='ok'),
               sum(v for k,v in results.items() if k[3]=='ignored')) for i,results in enumerate((a,b),1)),
            *((root / (n+'.log'), extra(root / (n+'.log')), 0) for n in ('doc','minimal'))]])
    (out/'toolchain.txt').write_bytes((root/'toolchain.txt').read_bytes())
