# SPDX-License-Identifier: Apache-2.0
"""Exercise the reported LTP failures in fresh node directories with only the observer changed."""
from pathlib import Path
import gzip
import hashlib
import json
import os
import sys
import tempfile
import time

import burst
from burst import require

TARGETS = [('compact-ltp-pause-software','delivery',11158),
           ('release-ltp-pause-software','default',11424),
           ('compact-ltp-software-tcpcl','default',11838)]


def run(folder,index,count,output):
    """Keep all attempts in order. Never discard failures or use repeat events for MC/DC."""
    name,role,port = TARGETS[index]
    image = (folder/name/(role+'.so')).resolve()
    cases = burst.HERE.parent/'native-98/burst.json.gz'
    identity = json.loads(gzip.decompress(cases.read_bytes()))[name][role]['module']
    require(hashlib.sha256(image.read_bytes()).hexdigest()==identity,'changed module')
    with output.open('x') as log:
        for trial in range(1,count+1):
            with tempfile.TemporaryDirectory(dir=folder) as tmp:
                sample = dict(trial=trial,name=name,wrapper=role,module=identity,port=port,
                              load=os.getloadavg()[0])
                start = time.monotonic_ns()
                try:
                    sample['case'] = burst.transfer(Path(tmp).resolve(),image,'ltp',port)
                except Exception as exc:
                    sample['failure'] = str(exc)
                    raise
                finally:
                    sample['elapsed_us'] = (time.monotonic_ns()-start)//1000
                    print(json.dumps(sample,sort_keys=True),file=log,flush=True)
    require(hashlib.sha256(image.read_bytes()).hexdigest()==identity,'changed image')


if __name__=='__main__':
    run(Path(sys.argv[1]),int(sys.argv[2]),int(sys.argv[3]),Path(sys.argv[4]))
