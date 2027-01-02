# SPDX-License-Identifier: Apache-2.0
"""Bounded, test-only startup perturbations for the exact release ELF that missed completion."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import patch

import cohort
from cohort import burst, forward, recovery, require
from fast import TARGETS


def child(image, mode, role):
    """Delay cold workers before opening any database. Leave all flight timers untouched."""
    spec = json.loads(Path('../control').read_bytes())
    if role in spec['delays']:
        time.sleep(spec['delays'][role])
    send = cohort.admit if spec['barrier'] else cohort.SEND
    with patch.object(forward, 'send', send):
        row = burst.worker(image, mode, role)
    Path(role+'.json').write_text(json.dumps(row))


def run(folder, dest):
    """Compare launch schedules, then force a genuine startup miss and require zero admission."""
    import gzip
    history = json.loads(gzip.decompress((cohort.HERE.parent/'native-98/burst.json.gz').read_bytes()))
    name, role, port = TARGETS[1]
    image = folder/name/(role+'.so')
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    require(digest == history[name][role]['module'], 'control image')
    original = recovery.launch
    delays = dict(relay=3.1, source=3.1)
    with dest.open('x') as log:
        for barrier, pauses in [(False, delays), (True, delays), (True, dict(sink=5.2))]:
            with tempfile.TemporaryDirectory(dir=dest.parent) as work:
                root = Path(work)
                spec = dict(delays=pauses, barrier=barrier, module=digest, launches={})
                (root/'control').write_text(json.dumps(spec))
                start = time.monotonic_ns()

                def launch(*args):
                    """Route only this test's children through the perturbation entry point."""
                    spec['launches'][args[2]] = time.monotonic_ns() - start
                    with patch.object(recovery, '__file__', str(Path(__file__).resolve())):
                        return original(*args)

                try:
                    with patch.object(recovery, 'launch', launch):
                        test = cohort.supervise if barrier else burst.transfer
                        spec['case'] = test(root, image, 'ltp', port)
                except ValueError as exc:
                    spec['error'] = str(exc)
                spec['duration_ns'] = time.monotonic_ns() - start
                spec['admission_released'] = (root/'admit').exists()
                spec['completed'] = sorted(p.parent.name for p in root.glob('*/complete'))
                print(json.dumps(spec, sort_keys=True), file=log, flush=True)
                if not barrier:
                    require('retirement' in spec.get('error', '') and 'sink' not in spec['completed'],
                            'expected sink expiration')
                elif 'sink' in pauses:
                    require('startup' in spec.get('error', '') and not spec['admission_released']
                            and 'source' not in spec['completed'], 'late listener admitted data')
                else:
                    require('case' in spec and spec['admission_released'], 'failed bounded startup')


if __name__ == '__main__':
    if sys.argv[1] == 'worker':
        child(*sys.argv[2:])
    else:
        run(*(Path(item).resolve() for item in sys.argv[1:]))
