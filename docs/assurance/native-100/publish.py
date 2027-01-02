# SPDX-License-Identifier: Apache-2.0
"""Bind corrected release results to complete configuration records, with no event splicing."""
import csv
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import sys


def package(base, output):
    """Replace whole release records after remeasurement, retaining identities of both inventories."""
    output.mkdir()
    pin = base/'vmstage/pin'
    corrected = pin/'images'
    names = {path.stem for path in (pin/'interfaces').glob('*.json')}
    if len(names) != 46 or any(not n.startswith('release-') for n in names):
        raise ValueError('release census')
    for path in ['images.json.gz', 'relinked.csv', 'public/journals.json.gz']:
        shutil.copyfile(corrected/path, output/Path(path).name)
    original = json.load(gzip.open(base/'native.json.gz'))
    before = json.load(gzip.open(base/'images100/images.json.gz'))
    after = json.load(gzip.open(output/'images.json.gz'))
    with (output/'relinked-inputs.csv').open('x') as f:
        writer = csv.writer(f, lineterminator='\n')
        writer.writerow('configuration original_plain final_plain original_probe final_probe'.split())
        for label, folder in [('native','native'), ('interfaces','interfaces'), ('preflight','preflight'),
                              ('restored','restore'), ('routed','routed'), ('burst','multi'),
                              ('traffic','series/traffic'), ('final-traffic','series/final-traffic'),
                              ('protected','series/protected')]:
            records = json.load(gzip.open(base/(label+'.json.gz')))
            changes = {p.stem:json.loads(p.read_bytes()) for p in (pin/folder).glob('*.json')}
            if len(records) != 138 or set(changes) != names or not names <= records.keys():
                raise ValueError(label)
            records.update(changes)
            if label == 'native':
                for name in sorted(records):
                    a, b = before[name]['sha256'], after[name]['sha256']
                    c, d = original[name]['build']['sha256'], records[name]['build']['sha256']
                    if (a != b) != (name in names) or (c != d) != (name in names):
                        raise ValueError(name)
                    writer.writerow([name, a, b, c, d])
            raw = json.dumps(records, sort_keys=True, separators=(',', ':')).encode()
            (output/(label+'.json.gz')).write_bytes(gzip.compress(raw, mtime=0))
    with (output/'interrupted.sha256').open('x') as log:
        for file in ['pinrestart.log','pinseries.log','missed-path.log','variants.log','ordinary.log',
                     'primary.log','campaign.log','identities.log']:
            print(hashlib.sha256((base/file).read_bytes()).hexdigest(), file, sep='  ', file=log)


if __name__ == '__main__':
    package(*map(Path, sys.argv[1:]))
