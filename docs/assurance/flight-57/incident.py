# SPDX-License-Identifier: Apache-2.0
"""Classify original test summaries independently of interleaved worker diagnostics."""
import hashlib
import json
from pathlib import Path
import re
import sys


def record(file, case):
    """Extract the terminal outcome and the minimum evidence required to review a lock failure."""
    raw = file.read_bytes()
    log = raw.decode()
    test = 'test secure_epp::tests::protected_chain ... '
    if log.count(test) != 1:
        raise ValueError(file)
    result = re.findall(r'^test result: (ok\.|FAILED\.) (\d+) passed; (\d+) failed;', log, re.M)
    successes = sum(int(n) for _,n,_ in result)
    failures = sum(int(n) for _,_,n in result)
    if not result or failures>1 or (case.startswith('trial') and failures+successes!=1):
        raise ValueError(file)
    detail = [line for line in log.splitlines() if 'database is locked' in line or
              'secure_epp_tests.rs:' in line or 'assertion failed: RustBpNode_StartIngress()' in line]
    if failures and not (test+'BPNode packet ingress: database is locked' in log and
                         'support/secure_epp_tests.rs:57:5' in log and
                         'assertion failed: RustBpNode_StartIngress()' in log):
        raise ValueError(file)
    if not failures and (detail or 'FAILED' in log or 'panicked at' in log):
        raise ValueError(file)
    return dict(case=case,sha256=hashlib.sha256(raw).hexdigest(),passed=successes,
                failed=failures,detail=detail)


if __name__=='__main__':
    out=Path(sys.argv[1])
    rows = []
    if (out/'serial-first.log').exists():
        rows.append(record(out/'serial-first.log','first'))
    rows.append(record(out/'serial.log','serial'))
    rows.extend(record(out/'stress'/f'{i}.log',f'trial-{i}') for i in range(1,26))
    print(json.dumps(rows,indent=1,sort_keys=True))
