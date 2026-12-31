# SPDX-License-Identifier: Apache-2.0
"""Compare every serial outcome, including duplicate executions, with both default runs."""
from collections import Counter
import csv
import re
import hashlib
from pathlib import Path
import sys


def read_serial(text):
    """Use libtest's final unfiltered summary and explicit single-case child summaries.

    Native subprocesses write diagnostics between a test name and the status.
    Some intentionally stopped workers print only a start. Count a repeated
    name only with its own completed, filtered child summary.
    """
    if 'FAILED' in text or 'error:' in text:
        raise ValueError('failed command or test')
    groups = re.split(r'^ +Running (?:unittests )?(\S+) \(([^\n]+)\)$', text, flags=re.M)
    tests = Counter()
    summary = re.compile(r'^test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; '
                         r'0 measured; (\d+) filtered out; finished in [\d.]+s$', re.M)
    for target, exe, body in zip(groups[1::3], groups[2::3], groups[3::3], strict=True):
        pkg = re.search(r'/build/([^/]+)/[^/]+/out/', exe)
        package = pkg[1] if pkg else Path(exe).name.rsplit('-', 1)[0]
        totals = list(summary.finditer(body))
        names = set(re.findall(r'^test (\S+) \.\.\. ', body, re.M))
        ignored = set(re.findall(r'^test (\S+) \.\.\. ignored\b', body, re.M))
        if (not totals or totals[-1].groups() !=
                (str(len(names - ignored)), str(len(ignored)), '0') or
                body[totals[-1].end():].strip() or
                body.count('test result:') != len(totals)):
            raise ValueError(('serial totals', target))
        # A summary alone cannot replace a missing success marker.
        markers = re.findall(r'^(?:test \S+ \.\.\. )?ok$', body, re.M)
        if len(markers) != len(names - ignored) + len(totals) - 1:
            raise ValueError(('success lines', target, len(markers), len(names), len(totals)))
        for name in names:
            tests[package, target, name, 'ignored' if name in ignored else 'ok'] += 1
        for child in totals[:-1]:
            match = re.search(r'^test (\S+) \.\.\. ok\n\n\Z', body[:child.start()], re.M)
            if (not match or match[1] not in names - ignored or
                    child.groups() != ('1', '0', str(len(names) - 1))):
                raise ValueError(('nested outcome', target))
            tests[package, target, match[1], 'ok'] += 1
    if not tests:
        raise ValueError('missing serial tests')
    return tests


def compare(out):
    """Parse the original Cargo logs before writing the public, path-free ledger."""
    sys.path.insert(0, str(out / 'rust/docs/npr7150'))
    from collect import check, read_tests
    serial = read_serial((out / 'serial.log').read_text())
    for i in (1, 2):
        check(serial == read_tests(out / f'test{i}.log'), f'serial differs from run {i}')
    with (out / 'summary/serial.csv').open('x', newline='') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow(['package', 'target', 'name', 'result', 'executions'])
        writer.writerows((*k, count) for k, count in sorted(serial.items()))
    with (out / 'summary/test-logs.sha256').open('x') as hashes:
        for log in ('test1.log', 'test2.log', 'serial.log'):
            print(hashlib.sha256((out / log).read_bytes()).hexdigest(), log, sep='  ', file=hashes)
    print('Identical test inventory and outcomes across all three runs', len(serial))


if __name__ == '__main__':
    compare(Path(sys.argv[1]).resolve())
