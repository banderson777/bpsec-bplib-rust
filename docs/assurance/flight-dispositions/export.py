# SPDX-License-Identifier: Apache-2.0
"""Export the small, non-sensitive portion of the two disposable build trees."""
import hashlib
import json
from pathlib import Path
import shutil
import sys

from bounds import read, require
from directed import cases


def export(source,dest):
    """Verify the live test executables, generated source and exact test logs before export."""
    dest.mkdir()
    for mode in ('plain','probe'):
        lab=source/mode
        output=dest/mode
        output.mkdir()
        digests={}
        for r in read(lab/'sources.csv'):
            require(hashlib.sha256((lab/'rust'/r['file']).read_bytes()).hexdigest()==r['sha256'],r['file'])
        logs=[]
        for r,(test,label,_,_) in zip(read(lab/'cases.csv'),cases(),strict=True):
            name=r['executable']
            if name not in digests:
                paths=[p for p in (lab/'target').rglob(name) if p.is_file()]
                require(len(paths)==1,(name,paths))
                exe=paths[0]
                digests[name]=hashlib.sha256(exe.read_bytes()).hexdigest()
            require(digests[name]==r['sha256'],name)
            raw=(lab/(test+'-'+label)/'test.log').read_bytes()
            require(hashlib.sha256(raw).hexdigest()==r['log_sha256'],test)
            logs.append(raw.decode())
        (output/'logs.json').write_text(json.dumps(logs,indent=2)+'\n')
        for file in ('cases.csv','sources.csv','inputs.csv'):
            shutil.copyfile(lab/file,output/file)


if __name__=='__main__':
    export(Path(sys.argv[1]),Path(sys.argv[2]))
