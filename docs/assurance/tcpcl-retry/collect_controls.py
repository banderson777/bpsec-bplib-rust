# SPDX-License-Identifier: Apache-2.0
"""Package only the designated synthetic protocol transcripts for offline verification."""
import csv
import gzip
import json
from pathlib import Path
import shutil
import sys


def compress(path, files):
    """Preserve exact text with stable gzip timestamps in ledger order."""
    rows = [file.read_bytes().decode() for file in files]
    path.write_bytes(gzip.compress(json.dumps(rows).encode(), mtime=0))


def collect(out, folder):
    """Gather repeated cases without test databases, keys or executable images."""
    folder.mkdir()
    for name in ['early', '.']:
        source, dest = out/name, folder/name
        dest.mkdir(exist_ok=True)
        shutil.copyfile(source/'deadline/deadline.csv', dest/'deadline.csv')
        shutil.copyfile(source/'signals.csv', dest/'signals.csv')
        compress(dest/'deadline-logs.json.gz', [source/f'deadline/{i}.log' for i in range(20)])
        with (source/'signals.csv').open() as stream:
            paths = [source/'signals'/f"{row['attempt']}-{row['scenario']}.log"
                     for row in csv.DictReader(stream)]
        compress(dest/'signal-logs.json.gz',paths)
    (folder/'recovery').mkdir()
    shutil.copyfile(out/'recovery/signals.csv',folder/'recovery/signals.csv')
    with (out/'recovery/signals.csv').open() as stream:
        paths = [out/'recovery/signals'/f"{row['attempt']}-{row['scenario']}.log"
                 for row in csv.DictReader(stream)]
    compress(folder/'recovery/signal-logs.json.gz',paths)
    shutil.copyfile(out/'timed/timing.csv',folder/'timing.csv')
    compress(folder/'timing.json.gz',[out/f'timed/timings/{i}.log' for i in range(1,31)])
    (folder/'admission').mkdir()
    (folder/'admission/transcript.log').write_text(
        (out/'admission/transcript.log').read_text().strip()+'\n')
    (folder/'pacing').mkdir()
    for name in ['admission/linked.sha256','writer.json.gz','pressure.csv','quiet.csv',
                 'pacing/trials.csv','pacing/observations.json.gz']:
        shutil.copyfile(out/name,folder/name)
    shutil.copyfile(out/'stress/results.csv',folder/'stress.csv')
    compress(folder/'pressure-logs.json.gz',[out/f'stress/protected_chain-{i}.log' for i in range(1,101)])
    with (out/'quiet.csv').open() as stream:
        compress(folder/'quiet-logs.json.gz',
                 [out/'quiet'/f"{row['test'].split('::')[-1]}-{row['attempt']}.log"
                  for row in csv.DictReader(stream)])


if __name__=='__main__':
    collect(*(Path(arg).resolve() for arg in sys.argv[1:]))
