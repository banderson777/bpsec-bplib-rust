# SPDX-License-Identifier: Apache-2.0
"""Exercise the actual uninstrumented qualification binaries in fresh test processes."""
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

CASES = [
    ('lib', 'host_custody::tests::concurrent_protected_admissions_are_atomic', 100),
    ('cfs_bpnode_app', 'secure_epp::tests::protected_chain', 100),
    ('cfs_bpnode_app', 'secure_epp::tests::qualification::writer_queue_revalidates_before_arm', 25),
    ('cfs_bpnode_app', 'secure_epp::tests::qualification::recheck_age_at_writer_turn', 25),
]


def stress(out):
    """Retain the raw outcome of every attempt, including any failing invocation."""
    work = out / 'stress'
    work.mkdir()
    env = dict(os.environ, CARGO_TARGET_DIR=str(out/'cargo'), CARGO_NET_OFFLINE='true',
               CARGO_BUILD_JOBS='2', RUST_TEST_THREADS='1')
    result = subprocess.check_output([
        'cargo','test','--offline','--locked','--features','epp,ltp,spp,pq',
        '--lib','--example','cfs_bpnode_app','--no-run','--message-format=json'],
        cwd=out/'rust', env=env, text=True)
    bins = {}
    for item in map(json.loads,result.splitlines()):
        if item.get('executable') and item['profile']['test']:
            name = item['target']['name']
            bins['lib' if name == 'bpsec_bplib_rust' else name] = Path(item['executable'])
    failures = []
    with (work/'results.csv').open('x') as stream:
        rows = csv.writer(stream, lineterminator='\n')
        rows.writerow(['test','attempt','exit','result','binary_sha256','log_sha256'])
        for target, test, count in CASES:
            exe = bins[target]
            binary = hashlib.sha256(exe.read_bytes()).hexdigest()
            for i in range(1,count+1):
                check = subprocess.run([exe,'--exact',test,'--test-threads=1'],cwd=out/'rust',
                    env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=150)
                raw = check.stdout
                path = work / (test.split('::')[-1]+'-'+str(i)+'.log')
                path.write_bytes(raw)
                passed = (not check.returncode and ('test '+test+' ... ').encode() in raw
                          and b'1 passed; 0 failed; 0 ignored;' in raw
                          and not any(s in raw for s in (b'database is locked', b'FAILED', b'panicked at')))
                rows.writerow([test,i,check.returncode,'pass' if passed else 'fail',binary,
                               hashlib.sha256(raw).hexdigest()])
                stream.flush()
                if not passed:
                    failures.append(path.name)
            print(test,count,flush=True)
    if failures:
        raise SystemExit(str(failures))


if __name__=='__main__':
    stress(Path(sys.argv[1]).resolve())
