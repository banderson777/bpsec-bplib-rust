# SPDX-License-Identifier: Apache-2.0
"""Replay the normal instrumented examples without modifying code or pooling observations."""
from concurrent.futures import ThreadPoolExecutor
import csv
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

BOUNDARY = 'egress::resilience_checks::packet_handoff_writer_selection'
CHAIN = 'secure_epp::tests::qualification::eight_record_signed_chain'
PAIR = ['602,1,0', '602,2,1']


def plan():
    """Keep one ledger entry per process, including the concurrent comparison."""
    return [(mode, i, test) for mode, count, test in
            [('serial', 50, BOUNDARY), ('parallel', 50, BOUNDARY), ('chain', 12, CHAIN)]
            for i in range(1, count+1)]


def check_boundary(events):
    """Both passes must reach automatic pacing with data, then take opposite outcomes."""
    observed = [e for e in events if e.split(',')[0] in ('600', '601', '602')]
    # The recorder suppresses repeated identical observations within a thread.
    if observed != ['600,2,0', '601,2,0', *PAIR]:
        raise ValueError(('boundary vector', observed))


def score(records):
    """Require each isolated witness pair separately. A live chain may split its batch."""
    if [(r['mode'],r['trial'],r['test']) for r in records] != plan():
        raise ValueError('trial inventory')
    binary, = {r['binary'] for r in records}
    if not re.fullmatch('[0-9a-f]{64}', binary):
        raise ValueError('binary identity')
    output = io.StringIO()
    rows = csv.writer(output, lineterminator='\n')
    rows.writerow(['mode','trial','false_events','true_events','paired','events_sha256','test_sha256'])
    for r in records:
        log = r['log']
        if (r['exit'] or log.splitlines().count('test '+r['test']+' ... ok') != 1
                or '1 passed; 0 failed; 0 ignored;' not in log):
            raise ValueError(('test result', r['mode'], r['trial']))
        events = r['events'].splitlines()
        values = [e for e in events if e.startswith('602,')]
        if not values or set(values)-set(PAIR):
            raise ValueError('invalid pacing observation')
        if r['test']==BOUNDARY:
            check_boundary(events)
        rows.writerow([r['mode'],r['trial'],*(values.count(e) for e in PAIR),
                       int(set(values)==set(PAIR)), hashlib.sha256(r['events'].encode()).hexdigest(),
                       hashlib.sha256(log.encode()).hexdigest()])
    return output.getvalue()


def run(out):
    """Use the unaltered primary probe executable and a new event file per invocation."""
    name, = re.findall(r'Running unittests examples/cfs_bpnode_app\.rs \(([^\n]+)\)',
                       (out/'probe.log').read_text())
    exe = Path(name).resolve()
    if not exe.is_relative_to(out/'probe-target') or not exe.name.startswith('cfs_bpnode_app-'):
        raise ValueError('probe executable')
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    work = out/'pacing'
    work.mkdir()
    settings = {k:v for k,v in os.environ.items() if not k.startswith(
        ('BPNODE_', 'RUST_BPNODE_', 'DTN_', 'QUAL_', 'RUST_TEST_', 'DECISION_FILE'))}

    def attempt(item):
        """Run only the named case. Isolate both SQLite work and the observation stream."""
        mode, trial, test = item
        with tempfile.TemporaryDirectory(dir=work) as temp:
            events = Path(temp)/'events'
            args = [exe,'--exact',test]
            if mode=='serial':
                args.append('--test-threads=1')
            result = subprocess.run(args, cwd=temp, env=dict(settings, DECISION_FILE=str(events), TMPDIR=temp),
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=150)
            return dict(mode=mode, trial=trial, test=test, binary=digest, exit=result.returncode,
                        events=events.read_text() if events.exists() else '',log=result.stdout.decode())

    tasks = plan()
    records = [attempt(t) for t in tasks if t[0]=='serial']
    with ThreadPoolExecutor(max_workers=4) as pool:
        records.extend(pool.map(attempt, [t for t in tasks if t[0]=='parallel']))
    records.extend(attempt(t) for t in tasks if t[0]=='chain')
    (work/'observations.json.gz').write_bytes(gzip.compress(json.dumps(records).encode(),mtime=0))
    if hashlib.sha256(exe.read_bytes()).hexdigest()!=digest:
        raise ValueError('changed executable')
    (work/'trials.csv').write_text(score(records))
    print(len(records), 'independent process results verified')


if __name__=='__main__':
    run(Path(sys.argv[1]).resolve())
