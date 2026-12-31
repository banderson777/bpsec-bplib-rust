# SPDX-License-Identifier: Apache-2.0
"""Account separately for diagnostic locks and nonzero test exits."""
import csv
import hashlib
from pathlib import Path
import sys


def collect(root):
    """Join intermediate contention messages to their original test log hashes."""
    output = csv.writer(sys.stdout, lineterminator='\n')
    output.writerow(['attempt','locks','sha256'])
    for row in csv.DictReader((root/'results.csv').read_text().splitlines()):
        if row['result'] == 'fail' and row['exit'] == '0':
            log = (root / ('protected_chain-' + row['attempt'] + '.log')).read_bytes()
            digest = hashlib.sha256(log).hexdigest()
            n = log.count(b'Rust BPNode forward: database is locked')
            if (digest != row['log_sha256'] or n == 0 or log.count(b'database is locked') != n
                    or b'test result: ok. 1 passed;' not in log):
                raise ValueError(row)
            output.writerow([row['attempt'],n,digest])


if __name__ == '__main__':
    collect(Path(sys.argv[1]))
