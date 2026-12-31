# SPDX-License-Identifier: Apache-2.0
"""Keep the short TCPCL harness transcripts in ledger order, without test databases."""
import csv
import gzip
import json
from pathlib import Path
import sys


def write(folder, name, paths):
    """Hash comparisons in verify_admission.py require byte-exact UTF-8 content."""
    raw = json.dumps([path.read_bytes().decode() for path in paths]).encode()
    (folder/(name+'-logs.json.gz')).write_bytes(gzip.compress(raw, mtime=0))


def collect(before, after, folder):
    """Collect the designated controls from two private work areas."""
    for base, name in [(before, 'before'), (after, 'deadline')]:
        work = base/'deadline'
        write(folder, name, [work/f'{i}.log' for i in range(20)])
    rows = csv.DictReader((after/'signals.csv').read_text().splitlines())
    write(folder, 'signal', [after/'signals'/f"{row['attempt']}-{row['scenario']}.log" for row in rows])


if __name__ == '__main__':
    collect(*map(Path,sys.argv[1:]))
