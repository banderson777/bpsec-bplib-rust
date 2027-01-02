# SPDX-License-Identifier: Apache-2.0
"""Exercise real flight workers with concurrent startup and an admission barrier."""
import json
import os
from pathlib import Path
import sys
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'native-99'))
import burst
from burst import forward, recovery, require
from forward import paths

STARTUP = 5
SEND = forward.send


def admit(call, mode):
    """Hold all admissions until the parent has observed every live worker's ready flag."""
    release = Path('../admit')
    end = time.monotonic() + STARTUP
    while not release.is_file():
        require(time.monotonic() < end, 'missing admission barrier')
        time.sleep(.002)
    return SEND(call, mode)


def check_ready(jobs, root, start, seen):
    """Refuse a dead or late child even if it left a ready flag behind."""
    for name, proc in jobs.items():
        status = proc.poll()
        require(status is None, (name, 'startup exit', status))
        if name not in seen and (root/name/'ready').is_file():
            seen[name] = time.monotonic_ns() - start
    require(time.monotonic_ns() - start < STARTUP * 10**9, ('startup', sorted(seen)))
    return len(seen) == len(jobs)


def supervise(root, image, mode, first, runtime=None, timing=None):
    """Bound all launches together. Keep stores on disk and verify again after shutdown."""
    for key, size in [('hop1', 64), ('hop2', 64), ('payload', 32)]:
        (root/key).write_bytes(os.urandom(size))
    plans = forward.plans(root, mode, first)
    jobs, result, seen = {}, {}, {}
    trace = timing if timing is not None else {}
    trace.update(ready_ns=seen, launch_ns={})
    try:
        start = time.monotonic_ns()
        # Charge even the slowest launch to the common six-second budget.
        end = start + paths.DEADLINE * 10**9
        with patch.object(recovery, '__file__', str(HERE/'cohort.py')):
            for role, options in plans.items():
                folder = root/role
                folder.mkdir()
                trace['launch_ns'][role] = time.monotonic_ns() - start
                jobs[role] = recovery.launch(image, mode, role, folder, options, runtime)
        while not check_ready(jobs, root, start, seen):
            time.sleep(.002)
        trace['release_ns'] = time.monotonic_ns() - start
        require(trace['release_ns'] < STARTUP * 10**9, 'startup deadline')
        (root/'admit').touch(exist_ok=False)
        stores = {}
        while time.monotonic_ns() < end:
            for name, proc in jobs.items():
                code = proc.poll()
                require(code is None, (mode, name, 'premature exit', code))
            if all((root/n/'complete').exists() for n in jobs):
                stores = {n: paths.state(root/n) for n in jobs}
                if all(stores[n] == forward.expected_rows(n) for n in jobs):
                    trace['drain_ns'] = time.monotonic_ns() - start
                    require(trace['drain_ns'] < paths.DEADLINE * 10**9, 'late retirement')
                    (root/'drained').touch(exist_ok=False)
                    break
            time.sleep(.005)
        require((root/'drained').is_file(), (mode, 'retirement', stores))
        for role, proc in jobs.items():
            obs = recovery.read(proc, root/role, role)
            require(paths.state(root/role) == stores[role], (role, 'state changed'))
            obs['result']['rows'] = stores[role]
            result[role] = obs
        return result
    finally:
        trace['exits'] = {n: p.poll() for n, p in jobs.items()}
        for proc in jobs.values():
            if proc.poll() is None:
                proc.kill()
            proc.wait()


def run(*args):
    """Retain the archived image checks, negative controls and event collector."""
    with patch.object(forward, 'transfer', supervise):
        burst.run(*args)


if __name__ == '__main__':
    if sys.argv[1] == 'worker':
        image, mode, role = sys.argv[2:]
        with patch.object(forward, 'send', admit):
            row = burst.worker(image, mode, role)
        Path(role+'.json').write_text(json.dumps(row))
    else:
        run(*(Path(p).resolve() for p in sys.argv[1:]))
