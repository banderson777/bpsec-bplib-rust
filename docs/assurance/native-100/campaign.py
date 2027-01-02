# SPDX-License-Identifier: Apache-2.0
"""Run three complete TCPCL comparisons with controlled competing work."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import sys
import threading
import time

import reserved
from contention import require, reservation


def verify_archives(path, expected, stop):
    """Continuously read and hash a real staging archive. Reject any incomplete or altered pass."""
    passes = []
    while not stop.is_set():
        start = time.time_ns()
        cpu = time.thread_time_ns()
        digest = hashlib.sha256()
        with path.open('rb') as source:
            while block := source.read(1024 * 1024):
                digest.update(block)
        require(digest.hexdigest() == expected, 'competing archive changed')
        passes.append([start, time.time_ns(), time.thread_time_ns() - cpu])
    return passes


def run(root, archive, checksum, before, after):
    """Reserve the campaign before launching the timed jobs, while retaining real competing reads."""
    expected, filename = checksum.read_text().split()
    require(archive.name == filename and archive.stat().st_size > 0, 'staging archive identity')
    request = time.time_ns()
    with reservation(root), ThreadPoolExecutor(1) as pool:
        acquired = time.time_ns()
        output = root/'scheduled'
        output.mkdir()
        for i in range(1, 4):
            stop = threading.Event()
            reader = pool.submit(verify_archives, archive, expected, stop)
            folder = output/str(i)
            try:
                reserved.acquire(folder, archive, before, after)
            finally:
                stop.set()
                passes = reader.result()
                record = dict(archive=expected, size=archive.stat().st_size, passes=passes,
                              request=request, acquired=acquired, load=os.getloadavg()[0])
                (folder/'reader.json').write_text(json.dumps(record)+'\n')
                require(passes, 'no concurrent work')


if __name__ == '__main__':
    run(*(Path(p).resolve() for p in sys.argv[1:]))
