# SPDX-License-Identifier: Apache-2.0
"""Re-link the same two Rust modules per archive for byte-identical execution on WSL."""
import csv
import hashlib
import json
from pathlib import Path
import sys
import tarfile
import tempfile
from unittest.mock import patch

from bind import CORE, FLAGS, measure
from interfaces import require


def emit(core, flags, records, proof, output):
    """Export only files that reproduce the exact AlmaLinux interface-test digest."""
    name = records['name']
    expected = json.loads((proof/(name+'.json')).read_bytes())
    item = json.loads(records['record.json'])
    require(hashlib.sha256(records['rust.a']).hexdigest()==item['sha256'], name)
    with tempfile.TemporaryDirectory(dir=proof.parent) as tmp:
        root = Path(tmp)
        archive = root/'rust.a'
        archive.write_bytes(records.pop('rust.a'))
        for role in ('default','delivery'):
            image = measure.link.module(root, core, flags, archive, role, item, repeat=lambda *a:a[1])
            require(measure.link.digest(image)==expected[role]['module'], (name,role))
            output.add(image, arcname=f'{name}/{role}.so')
        output.add(proof/(name+'.json'),arcname=f'{name}/evidence.json')


def pack(core, flags, proof, package, target):
    """Stream an already checked archive using the original bounded archive reader."""
    require((measure.link.digest(core),measure.link.digest(flags))==(CORE,FLAGS),'cFE inputs')
    with tarfile.open(target, 'x:gz', compresslevel=1) as output:
        def capture(core, flags, dest, records):
            """Bind the stream from the measured archive to its exact native module."""
            emit(core,flags,records,proof,output)
        with tempfile.TemporaryDirectory(dir=proof.parent) as tmp, patch.object(measure.link,'capture',capture):
            measure.link.run(core,flags,Path(tmp),package)


def replay(root, runtime, ledger):
    """Use the Alma loader explicitly, without installing anything into the host system."""
    import subprocess
    from interfaces import HERE
    rows = []
    lib = runtime/'lib64'
    loader = [lib/'ld-linux-x86-64.so.2', '--library-path', lib, runtime/'bin/python3.12',
              '-BS', HERE/'interfaces.py']
    for path in sorted(root.glob('*/evidence.json')):
        item = json.loads(path.read_bytes())
        for role in ('default','delivery'):
            image = path.parent/(role+'.so')
            digest = measure.link.digest(image)
            expected = item[role]
            require(digest==expected['module'], 'module bytes')
            with tempfile.TemporaryDirectory() as cwd:
                log = Path(cwd)/'vectors'
                env = dict(PATH='/usr/bin:/bin', LC_ALL='C', PYTHONHOME=str(runtime),
                           DECISION_FILE=str(log))
                result = subprocess.check_output([*loader,image],cwd=cwd,env=env,timeout=40)
                require(json.loads(result)==expected['outcomes'], 'result mismatch')
                actual = measure.vectors(log)
                require(actual['events']==expected['events'], 'different interface paths')
                rows.append([path.parent.name,role,digest,actual['count'],actual['raw']])
    require(len(rows)==46, 'expected 23 pairs')
    with ledger.open('x') as dest:
        writer = csv.writer(dest, lineterminator='\n')
        writer.writerows(rows)


if __name__ == '__main__':
    {'pack':pack,'replay':replay}[sys.argv[1]](*(Path(p).resolve() for p in sys.argv[2:]))
