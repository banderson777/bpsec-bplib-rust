# SPDX-License-Identifier: Apache-2.0
"""Keep bulk staging bounded during real durable LTP and TCPCL qualification on Linux."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import cohort
from fast import TARGETS
from cohort import require
sys.path.insert(0, str(cohort.HERE.parent/'tcpcl-retry'))
import sync_trials


@contextmanager
def reservation(folder, bulk=False):
    """Coordinate independent jobs in one private campaign. Never block a flight worker."""
    with (folder/'.qualification.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_SH if bulk else fcntl.LOCK_EX)
        yield


def background(output, archive):
    """Copy and check archive blocks in a ring. Limit dirty bytes and never catch up in bursts."""
    os.nice(5)
    block = 256 * 1024
    with tempfile.TemporaryFile(dir=output, buffering=0) as ring, archive.open('rb') as source, \
         (output/'activity.jsonl').open('x') as trace:
        i = 0
        while not (output/'stop').exists():
            data = source.read(block)
            if not data:
                require(source.tell() > 0, 'empty staging input')
                source.seek(0)
                continue
            start = time.time_ns()
            offset = i % 32 * block
            require(os.pwrite(ring.fileno(), data, offset) == len(data), 'short staging write')
            os.fdatasync(ring.fileno())
            copy = os.pread(ring.fileno(), len(data), offset)
            require(hashlib.sha256(copy).digest() == hashlib.sha256(data).digest(), 'bad staged block')
            print(json.dumps([start, time.time_ns(), len(data)]), file=trace, flush=True)
            i += 1
            # At most 4 MiB/s. A slow storage device lowers this rate automatically.
            time.sleep(.0625)


@contextmanager
def active(output, archive):
    """Prove that the competing writer is alive before and after the complete measured series."""
    with subprocess.Popen([sys.executable, '-B', __file__, 'stage', output, archive]) as proc:
        try:
            end = time.monotonic() + 5
            while not (output/'activity.jsonl').exists() or not (output/'activity.jsonl').stat().st_size:
                require(proc.poll() is None and time.monotonic() < end, 'staging startup')
                time.sleep(.005)
            yield
            require(proc.poll() is None, 'staging stopped early')
        finally:
            (output/'stop').touch(exist_ok=False)
            require(proc.wait(timeout=10) == 0, 'staging failure')


def repeat(folder, output):
    """Rerun every historical target, keeping all attempts including any unexpected stop."""
    import gzip
    history = json.loads(gzip.decompress((cohort.HERE.parent/'native-98/burst.json.gz').read_bytes()))
    with (output/'trials.jsonl').open('x') as log:
        for index in (1, 0, 2):
            name, role, port = TARGETS[index]
            image = folder/name/(role+'.so')
            digest = history[name][role]['module']
            require(hashlib.sha256(image.read_bytes()).hexdigest() == digest, 'image')
            for trial in range(1, 81):
                row = dict(name=name, wrapper=role, trial=trial, port=port, module=digest,
                           load=os.getloadavg()[0], timing={}, epoch_ns=time.time_ns())
                start = time.monotonic_ns()
                try:
                    with tempfile.TemporaryDirectory(dir=output) as root:
                        row['case'] = cohort.supervise(Path(root), image, 'ltp', port,
                                                       timing=row['timing'])
                except Exception as exc:
                    row['failure'] = str(exc)
                    raise
                finally:
                    row['elapsed_us'] = (time.monotonic_ns()-start)//1000
                    row['end_ns'] = time.time_ns()
                    print(json.dumps(row, sort_keys=True), file=log, flush=True)
            require(hashlib.sha256(image.read_bytes()).hexdigest() == digest, 'altered image')


def main(mode, root, *args):
    """Use the same root for bulk jobs and timing series. Acquire before starting any clock."""
    root = Path(root).resolve()
    if mode == 'bulk':
        with reservation(root, bulk=True):
            subprocess.run(args, check=True)
        return
    if mode == 'stage':
        return background(root, Path(args[0]))
    archive, *inputs = map(lambda x: Path(x).resolve(), args)
    require(mode in ('tcpcl', 'ltp') and archive.is_file(), 'usage')
    output = root/mode
    output.mkdir()
    with reservation(root), active(output, archive):
        if mode == 'ltp':
            repeat(*inputs, output)
        else:
            sync_trials.acquire(*inputs, output/'sync')


if __name__ == '__main__':
    main(*sys.argv[1:])
