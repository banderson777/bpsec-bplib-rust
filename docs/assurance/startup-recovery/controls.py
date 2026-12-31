# SPDX-License-Identifier: Apache-2.0
"""Check each native configuration with marker offsets from the measured sources."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import sys

sys.path.insert(0, str(Path('docs/assurance/flight-57').resolve()))
from markers import lane, plan
from native_assessment import check, gaps, read


def run(inventory, out):
    """Reject drift in decision order or source expression before applying markers."""
    sites = read(inventory)
    prior = read(Path('docs/assurance/remaining-59/run/decisions.csv'))
    for new, old in zip(sites, prior, strict=True):
        check(all(new[k] == old[k] for k in ('id','file','kind','shape')), new)
        expr = Path(new['file']).read_bytes()[int(new['start']):int(new['end'])]
        if new['id'] == '918':
            check(expr == b'reliable()' and old['expression_sha256'] ==
                  'aacbfa1e80d4d22e82c9dff41c10099242789e99129ed8f584a2698b0648ce52',
                  'direct EPP clock selection')
        else:
            check(hashlib.sha256(expr).hexdigest() == old['expression_sha256'], new['id'])
    excluded = {int(r['id']) for r in gaps(prior).values()} - {238,243}
    check(len(excluded) == 44, 'exclusion list')
    jobs = list(plan().items())
    out.mkdir()
    with ThreadPoolExecutor(max_workers=3) as pool:
        tasks = [pool.submit(lane, out, profile, [(k,v) for k,v in jobs if v['profile']==profile],
                             sites, excluded) for profile in ('dev','release','compact')]
        for task in tasks:
            task.result()


if __name__ == '__main__':
    run(*(Path(arg).resolve() for arg in sys.argv[1:]))
