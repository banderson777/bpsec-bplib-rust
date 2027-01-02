# SPDX-License-Identifier: Apache-2.0
"""Export aggregate transfer evidence and the diagnostic timeline without paths or memory addresses."""
import gzip
import hashlib
import json
from pathlib import Path
import sys


def digest(path):
    """Bind a private input to its exported, reduced evidence."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def capture(base, destination):
    """Record every original failure, every unscored competition attempt and the three full runs."""
    def records(path):
        """Read a single ordered stream of supervisor outcomes."""
        return [json.loads(s) for s in path.read_text().splitlines()]

    legacy = dict(trace_sha256=digest(base/'early99/active.trace'),
                  module=digest(base/'early99/compact-ltp-pause-software/delivery.so'))
    for series in ('old', 'traced'):
        source = base/(series+'99.jsonl')
        legacy[series+'_sha256'] = digest(source)
        legacy[series] = []
        for i,(status,elapsed,load,events) in enumerate(records(source),1):
            workers = {v[1]:dict(seconds=v[0],exit=v[2],ready=v[3],complete=v[4],rows=v[5])
                       for v in events if len(v)==6 and isinstance(v[0],float)}
            legacy[series].append(dict(trial=i,status=status,elapsed=elapsed,load=load,workers=workers))
    (destination/'legacy.json').write_text(json.dumps(legacy,indent=1,sort_keys=True)+'\n')
    for dest,inputs in [('ltp-repeat',['fixed0.jsonl','fixed1.jsonl','fixed2.jsonl']),
                        ('partial',['initial/competition/fixed1.jsonl','initial/second/fixed1.jsonl'])]:
        data = [row for p in inputs for row in records(base/p)]
        output = json.dumps(data,sort_keys=True,separators=(',',':')).encode()
        (destination/(dest+'.json.gz')).write_bytes(gzip.compress(output,mtime=0))


if __name__=='__main__':
    capture(*(Path(p) for p in sys.argv[1:]))
