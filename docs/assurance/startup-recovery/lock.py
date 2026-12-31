# SPDX-License-Identifier: Apache-2.0
"""Challenge unmodified cFE startup with a temporary writer on the incoming queue."""
from contextlib import contextmanager
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
from unittest.mock import patch

sys.path.insert(0, str(Path('docs/assurance/flight-57').resolve()))
import boot
import repeat_ltp


def exercise(core, module, tmp, inputs):
    """Reserve a rollback-journal writer before launch, then release it after 500 ms."""
    popen = subprocess.Popen
    times = {}

    @contextmanager
    def contested(*args, **kwargs):
        """Release the reservation before observing either readiness or refusal."""
        path = kwargs['cwd'] / 'rust-bpnode-in.db'
        db = sqlite3.connect(path)
        try:
            db.execute('BEGIN IMMEDIATE')
            with popen(*args, **kwargs) as proc:
                start = time.monotonic_ns()
                time.sleep(0.5)
                db.rollback()
                times['held_ms'] = (time.monotonic_ns() - start) // 1_000_000
                yield proc
        finally:
            db.close()

    with patch.object(boot.subprocess, 'Popen', contested):
        result = boot.launch(core, module, tmp, inputs)
    return dict(result, **times)


if __name__ == '__main__':
    # Use the standard relinker, hash comparison and 50 independent boot environments.
    with patch.object(repeat_ltp, 'launch', exercise):
        repeat_ltp.run(*(Path(v).resolve() for v in sys.argv[1:]))
