# SPDX-License-Identifier: Apache-2.0
"""Exercise the three Rust archives directly on WSL. This smoke test grants no flight ELF credit."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import sys
import tempfile

from fast import TARGETS
from burst import transfer, require
from forward import expected_rows, PAYLOADS


def series(target):
    """Keep all attempts per archive in a fresh file, on separate loopback ports."""
    name, _, port = target
    image = root/(name+'.so')
    sha = hashlib.sha256(image.read_bytes()).hexdigest()
    with (root/(name+'.jsonl')).open('x') as log:
        for trial in range(1,81):
            with tempfile.TemporaryDirectory(dir=root) as tmp:
                case = transfer(Path(tmp), image, 'ltp', port, runtime)
                results = {k:v['result'] for k,v in case.items()}
                print(json.dumps(dict(name=name,trial=trial,module=sha,results=results)),file=log,flush=True)
                require(set(results)=={'source','relay','sink'},'participants')
                for role,r in results.items():
                    require(r['rows']==expected_rows(role),'retirement')
                require(results['source']['external_reads']==[[0,0],[0,0]],'rollback')
                require(sorted(results['sink']['accepted'])==
                        sorted(hashlib.sha256(b).hexdigest() for b in PAYLOADS),'delivery')
                require(len(results['sink']['deferred'])==1,'refusal')
    require(hashlib.sha256(image.read_bytes()).hexdigest()==sha,'changed image')


if __name__=='__main__':
    root,runtime = [Path(p).resolve() for p in sys.argv[1:]]
    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(series,TARGETS))
