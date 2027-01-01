# SPDX-License-Identifier: Apache-2.0
"""Repeat the three interrupted LTP transfers. Never add these observations to MC/DC."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import time
from unittest.mock import patch

import forward

TARGETS = (('compact-ltp-pause-software','delivery'),('release-ltp-pause-software','default'),
           ('compact-ltp-software-tcpcl','default'))


def repeat(folder,series,output):
    """Use the original wrapper, packet plan, ports and timeouts in a fresh directory each time."""
    images = json.loads(gzip.decompress(series.read_bytes()))
    selected = {}
    for batch in [1,2]:
        index = 0
        with tarfile.open(folder/f'elf98{batch}.tgz','r|gz',bufsize=1048576) as package:
            for entry in package:
                name,item = Path(entry.name).parts
                if item=='evidence.json':
                    continue
                forward.require(item in ('default.so','delivery.so') and entry.isfile()
                                and 0<entry.size<=150000000,'image member')
                role = Path(item).stem
                if (name,role) in TARGETS:
                    raw = package.extractfile(entry).read()
                    sha = hashlib.sha256(raw).hexdigest()
                    forward.require(sha==images[name][role]['module'],'image drift')
                    port = 11004 + (batch-1)*750 + index*14
                    selected[name,role] = raw,sha,port
                index += 1
        forward.require(index==46,'batch size')
    forward.require(set(selected)==set(TARGETS),'incomplete subset')
    rows = []
    with patch.object(forward.recovery,'__file__',str(Path(forward.__file__).resolve())):
        for trial in range(1,11):
            for name,role in TARGETS:
                raw,sha,port = selected[name,role]
                with tempfile.TemporaryDirectory(dir=folder) as tmp:
                    root = Path(tmp).resolve()
                    image = root/'app.so'
                    image.write_bytes(raw)
                    image.chmod(0o400)
                    load = os.getloadavg()[0]
                    start = time.monotonic_ns()
                    result = forward.transfer(root,image,'ltp',port,None)
                    took = (time.monotonic_ns()-start)//1000
                    forward.require(forward.recovery.digest(image)==sha,'changed image')
                    rows.append(dict(name=name,wrapper=role,trial=trial,module=sha,port=port,
                                     elapsed_us=took,load=load,case=result))
                    print(name,role,trial,took,flush=True)
    with output.open('xb') as handle:
        handle.write(gzip.compress(json.dumps(rows,sort_keys=True).encode(),mtime=0))


if __name__=='__main__':
    repeat(*(Path(p).resolve() for p in sys.argv[1:]))
