# SPDX-License-Identifier: Apache-2.0
"""Materialize committed objects in a new empty directory, independent of checkout filters."""
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import check_source


def check_evidence(folder, root, pin, count, submodules):
    """Reject inconsistent host receipts, a changed harness, or a truncated input census."""
    raw = gzip.decompress((folder/'source.json.gz').read_bytes())
    data = json.loads(raw)
    entries = data['inputs']
    commits = data['commits']
    if (len(entries)!=count or len({r['path'] for r in entries})!=count or
            commits.get('.')!=pin or len(commits)!=1+submodules):
        raise ValueError('input inventory')
    receipt = f'{pin} {count} {submodules} {hashlib.sha256(raw).hexdigest()}\n'
    for host in ['alma','wsl']:
        if (folder/(host+'.txt')).read_text()!=receipt:
            raise ValueError(host)
    for line in (folder/'overlay.sha256').read_text().splitlines():
        digest, name = line.split('  ',1)
        path = (root/name).resolve()
        if not path.is_relative_to(root.resolve()) or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
            raise ValueError(name)


def stage(root, folder, manifest):
    """Read each pinned repository in batches, verify IDs and modes, then verify raw bytes."""
    document = json.loads(gzip.decompress(manifest.read_bytes()))
    revisions, entries = check_source.collect(root)
    expected = [{k:v for k,v in r.items() if k!='sha256'} for r in document['inputs']]
    if revisions!=document['commits'] or expected!=entries:
        raise ValueError('check out the recorded commit and initialize all recursive submodules')
    folder.mkdir()
    groups = {k:[] for k in revisions}
    for item in entries:
        name = item['path']
        repo = max((k for k in revisions if k!='.' and name.startswith(k)), key=len, default='.')
        groups[repo].append(item)
    for repo, records in groups.items():
        if not records:
            continue
        with subprocess.Popen(['git','-C',root/repo,'cat-file','--batch'],
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE) as proc:
            for record in records:
                path = folder/record['path']
                path.parent.mkdir(parents=True,exist_ok=True)
                proc.stdin.write((record['blob']+'\n').encode())
                proc.stdin.flush()
                identity,kind,length = proc.stdout.readline().decode().split()
                if identity!=record['blob'] or kind!='blob':
                    raise ValueError(path)
                data = proc.stdout.read(int(length))
                if proc.stdout.read(1)!=b'\n':
                    raise ValueError('truncated Git object')
                if record['mode']=='120000':
                    path.symlink_to(data.decode())
                else:
                    with path.open('xb') as output:
                        output.write(data)
                    path.chmod(int(record['mode'][-3:],8))
            proc.stdin.close()
            if proc.wait():
                raise ValueError(repo)
    for record in document['inputs']:
        if check_source.fingerprint(folder,record)!=record['sha256']:
            raise ValueError(record['path'])
    print(revisions['.'],len(entries),'verified inputs')


if __name__=='__main__':
    stage(*(Path(p).resolve() for p in sys.argv[1:]))
