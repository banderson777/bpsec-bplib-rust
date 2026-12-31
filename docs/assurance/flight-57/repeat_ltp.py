# SPDX-License-Identifier: Apache-2.0
"""Reboot the identical compact module with additional startup diagnostics enabled in the observer."""
import json
from pathlib import Path
import sys
import tarfile
import tempfile

from link import module
from boot import cases, digest, launch

NAME='compact-epp-ltp-software-spp-stcp-tcpcl'


def run(core,flags,archive,folder):
    """Require an identical module hash and a fresh cFE process and databases on every attempt."""
    prior=json.loads((folder/'data'/(NAME+'.json')).read_bytes())
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        work=Path(tmp)
        path=work/'rust.a'
        with tarfile.open(archive,'r|gz',bufsize=1048576) as tar:
            for entry in tar:
                if Path(entry.name)==Path(NAME)/'rust.a':
                    path.write_bytes(tar.extractfile(entry).read())
                    break
        if digest(path)!=prior['sha256']:
            raise ValueError('Rust archive')

        def trials(core,so,work):
            """Retain the packet settings with a fresh bound peer and bind all reruns to the same ELF identity."""
            identity=digest(so)
            if identity!=prior['delivery']['sha256']:
                raise ValueError('different module')
            rows=[]
            for i in range(50):
                for key,inputs in cases('delivery',['ltp']):
                    if key=='ltp':
                        observation=launch(core,so,work,inputs)
                        rows.append(dict(attempt=i+1,inputs=inputs,**observation))
            return dict(module=identity,attempts=rows)

        result=module(work,core,flags,path,'delivery',prior,trials)
        (folder/'retry.json').write_text(json.dumps(result,sort_keys=True)+'\n')


if __name__=='__main__':
    run(*(Path(p).resolve() for p in sys.argv[1:]))
