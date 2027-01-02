# SPDX-License-Identifier: Apache-2.0
"""Export bounded synthetic observations. Never archive keys, native databases or executable files."""
import gzip
import json
from pathlib import Path
import shutil
import sys


def pack(source, target, sort=False):
    """Preserve every record. Reorder complete image series only for the historic ledger."""
    records = [json.loads(line) for line in source.read_bytes().splitlines()]
    if sort:
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'native-99'))
        from fast import TARGETS
        names = [n for n, _, _ in TARGETS]
        records.sort(key=lambda r: (names.index(r['name']), r['trial']))
    target.write_bytes(gzip.compress(json.dumps(records, sort_keys=True, separators=(',', ':')).encode(),
                                      mtime=0))


def collect(root, dest):
    """Copy successful and negative controls, plus the unfiltered trace for each timed exchange."""
    dest.mkdir()
    pack(root/'cold.jsonl', dest/'cold.json.gz')
    pack(root/'ltp/trials.jsonl', dest/'ltp-repeat.json.gz', True)
    for name in ('ltp', 'tcpcl'):
        pack(root/name/'activity.jsonl', dest/(name+'-activity.json.gz'))
    shutil.copytree(root/'tcpcl/sync', dest/'sync')
    shutil.copyfile(root/'interleaved.json.gz', dest/'interleaved.json.gz')
    shutil.copyfile(root/'duration1/initial-delays.json.gz', dest/'short-delay.json.gz')


if __name__ == '__main__':
    collect(*map(Path, sys.argv[1:]))
