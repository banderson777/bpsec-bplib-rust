# SPDX-License-Identifier: Apache-2.0
"""Schedule competing archive writes outside the timed lifetime of a TCPCL retry."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch

from contention import reservation, require, sync_trials

BLOCK = 256 * 1024


def prefetch(source, slots, stop):
    """Read and hash up to a bounded ring's worth during the exchange. Stop at backpressure."""
    blocks = []
    while len(blocks) < slots:
        start = time.time_ns()
        data = source.read(BLOCK)
        if not data:
            source.seek(0)
            data = source.read(BLOCK)
        require(data, 'empty staging input')
        digest = hashlib.sha256(data).digest()
        blocks.append((data, digest, start, time.time_ns()))
        if stop.wait(.0625):
            break
    return blocks


def flush(file, blocks):
    """Keep each real write and its storage barrier. Refuse a short write or a readback mismatch."""
    spans = []
    for i, (data, expected, begin, read_end) in enumerate(blocks):
        offset = i * BLOCK
        start = time.time_ns()
        require(os.pwrite(file, data, offset) == len(data), 'short write')
        os.fdatasync(file)
        require(hashlib.sha256(os.pread(file, len(data), offset)).digest() == expected,
                'readback mismatch')
        spans.append([begin, read_end, start, time.time_ns(), len(data)])
    return spans


@contextmanager
def scheduled(root, archive, slots):
    """Reserve durable I/O per exchange, then commit the background batch before release."""
    require(1 <= slots <= 32, 'staging slots')
    with archive.open('rb') as source, tempfile.TemporaryFile(dir=root, buffering=0) as ring, \
         ThreadPoolExecutor(1) as pool, (root/'windows.jsonl').open('x') as trace:

        def invoke(*args, **kwargs):
            """Delegate the exact command and timeout once. Never retry or edit a test result."""
            stop = threading.Event()
            request = time.monotonic_ns()
            with reservation(root):
                waited = time.monotonic_ns() - request
                start = time.time_ns()
                pending = pool.submit(prefetch, source, slots, stop)
                try:
                    return subprocess.run(*args, **kwargs)
                finally:
                    end = time.time_ns()
                    stop.set()
                    blocks = pending.result()
                    # Remain exclusive during the drain so that another timed client cannot
                    # start early. That client's budget starts only after it owns the lock.
                    spans = flush(ring.fileno(), blocks)
                    print(json.dumps(dict(start=start, end=end, wait_ns=waited, slots=slots,
                                          spans=spans)), file=trace, flush=True)

        adapter = SimpleNamespace(run=invoke, PIPE=subprocess.PIPE, STDOUT=subprocess.STDOUT)
        with patch.object(sync_trials, 'subprocess', adapter):
            yield


def acquire(root, archive, before, after, slots=32):
    """Run the full alternating 35-trial plan with real SQLite and unchanged strace injection."""
    root.mkdir(exist_ok=True)
    with scheduled(root, archive, slots):
        sync_trials.acquire(before, after, root/'sync')


if __name__ == '__main__':
    acquire(*(Path(s).resolve() for s in sys.argv[1:5]),
            slots=int(sys.argv[5]) if len(sys.argv) == 6 else 32)
