# SPDX-License-Identifier: Apache-2.0
"""Check which decisions Rust removes under the CPU workspace configuration."""
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

# Physical attributes in the reviewed source. The batch module is gated in its parent.
# Tuple fields are the attribute line, gate and the decisions it governs.
RULES = [
    (100, 'gpu-gcm', [36]), (191, 'gpu-gcm', [37]), (221, 'gpu-gcm', [38]),
    (250, 'gpu-gcm', [39]), (270, 'gpu-gcm', [40]),
    (3073, '!tcpcl', [238]), (46, '!tcpcl', [273]),
    (203, 'gpu-gcm', [316]), (331, 'gpu-gcm', [324, 325]),
    (375, 'gpu-gcm', [328]), (750, 'gpu-gcm', [354, 355]), (1385, 'gpu-gcm', [399, 400]),
    (117, '!pause', [700]), (234, 'windows', [1068, 1069]),
    (16, '!pause', [1166, 1167]), (89, '!pause', [1172, 1173, 1174]),
    (109, '!pause', [1175]), (173, '!pause', [1180, 1181]), (84, '!pause', [1192]),
    (193, 'gpu', [1199, 1200]), (85, 'gpu', [1351, 1352, 1354, 1355, 1356, 1357, 1358,
                                           1360, 1361, 1362, 1364]),
    (215, 'gpu-gcm', [1369, 1370]), (271, 'gpu-gcm', [1371]), (67, 'windows', [1871, 1872]),
]
EXCLUDED = {i: (line, gate) for line, gate, ids in RULES for i in ids}
# One active control per file or declaring module plus all three cFS startup decisions.
# Check dependents first to avoid a library error suppressing their diagnostics.
CONTROLS = {'applications': [239, 240, 243, 278, 301, 695, 1046, 1170, 1193],
            'library': [1309, 1366, 1875], 'crypto': [41]}
FLAGS = ['--offline', '--locked', '--workspace', '--all-targets', '--features', 'epp,ltp,spp,pq']


def mark(root, sites, selected):
    """Insert markers at original byte offsets, including nested expressions, in disposable sources."""
    edits = {}
    for site in selected:
        row = sites[site]
        path = root / row['file']
        parts = edits.setdefault(path, [])
        parts.append((int(row['start']), f'({{compile_error!("probe-site-{site}"); ('.encode()))
        parts.append((int(row['end']), b')})'))
    originals = {}
    for path, changes in edits.items():
        data = originals[path] = path.read_bytes()
        for offset, addition in sorted(changes, reverse=True):
            data = data[:offset] + addition + data[offset:]
        path.write_bytes(data)
    return originals


def run(out):
    """Require a clean exclusion build and exact, intentional compiler errors for all controls."""
    work = out / 'exclusions'
    work.mkdir()
    src = work / 'rust'
    src.mkdir()
    for name in ['src', 'crypto', 'examples', 'tests', 'bpsec-kem', 'cuda-gcm']:
        shutil.copytree(out/'rust'/name, src/name, ignore=shutil.ignore_patterns('target'))
    for name in ['Cargo.toml', 'Cargo.lock']:
        shutil.copy(out/'rust'/name, src/name)
    with (out/'sites.csv').open() as f:
        sites = list(csv.DictReader(f))
    if len(sites) != 2038 or len(EXCLUDED) != 45:
        raise ValueError('unexpected site inventory')
    env = dict(os.environ, CARGO_TARGET_DIR=str(work/'target'), CARGO_BUILD_JOBS='1',
               CARGO_INCREMENTAL='0')
    env.pop('DECISION_FILE', None)
    ledger = []
    for phase, ids in [('excluded', sorted(EXCLUDED)), *CONTROLS.items()]:
        originals = mark(src, sites, ids)
        try:
            result = subprocess.run(['cargo', 'check', *FLAGS, '--keep-going', '--message-format=json'],
                                    cwd=src, env=env, capture_output=True, timeout=420)
            (work/(phase+'.jsonl')).write_bytes(result.stdout)
            (work/(phase+'.log')).write_bytes(result.stderr)
            errors = set()
            messages = [json.loads(line) for line in result.stdout.splitlines()]
            for entry in messages:
                msg = entry.get('message', {})
                if msg.get('level') != 'error':
                    continue
                match = re.fullmatch(r'probe-site-(\d+)', msg['message'])
                if not match:
                    raise ValueError(msg['message'])
                index = int(match[1])
                span, = [s for s in msg['spans'] if s['is_primary']]
                file = (src/span['file_name']).resolve().relative_to(src)
                if str(file) != sites[index]['file'] or span['line_start'] != int(sites[index]['line']):
                    raise ValueError((index, file, span['line_start']))
                errors.add(index)
            passed = phase == 'excluded'
            if (result.returncode != (0 if passed else 101) or not messages or
                    messages[-1] != {'reason': 'build-finished', 'success': passed} or
                    errors != (set() if passed else set(ids))):
                raise ValueError((phase, result.returncode, errors, result.stderr[-250:]))
            print(phase, len(ids), 'markers', len(errors), 'diagnosed', flush=True)
            for index in sorted(ids):
                row = sites[index]
                ledger.append((phase, index, row['file'], row['line'], result.returncode,
                               int(index in errors), hashlib.sha256(result.stdout).hexdigest()))
        finally:
            for path, data in originals.items():
                path.write_bytes(data)
    with (out/'summary/exclusions.csv').open('x') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow('phase site file line cargo_exit diagnosed log_sha256'.split())
        writer.writerows(ledger)
    meta = json.loads((out / 'meta.json').read_bytes())
    packages = {p['id']: p['name'] for p in meta['packages']}
    features = {packages[node['id']]: node['features'] for node in meta['resolve']['nodes']
                if packages[node['id']] in ('bpsec-bplib-rust', 'bpsec-crypto')}
    (out / 'summary/features.json').write_text(json.dumps(features, sort_keys=True, indent=2)+'\n')


if __name__ == '__main__':
    run(Path(sys.argv[1]).resolve())
