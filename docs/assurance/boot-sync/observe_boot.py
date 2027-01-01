# SPDX-License-Identifier: Apache-2.0
"""Record each real startup independently of the per-library aggregate."""
import argparse
import sqlite3
import elf_sync
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import selectors
import sys
import time
from unittest.mock import patch

sys.path.insert(0, str(Path('docs/assurance/flight-57').resolve()))
import boot
import link

READY = b'RUST_BPNODE: command pipe ready'
EXIT = b'Application RUST_BPNODE called CFE_ES_ExitApp'
CORE = b'entering OPERATIONAL state'
LIMIT_NS = 12_000_000_000


def waiting(pid):
    """Sample wait channels only on stalled polls. Task exit during a read is normal."""
    channels = Counter()
    for task in Path(f'/proc/{pid}/task').glob('*'):
        try:
            name = (task/'comm').read_text().strip()
            wait = (task/'wchan').read_text().strip()
        except OSError:
            continue
        channels[name+' '+wait] += 1
    return dict(channels)


def observe(proc, stage, row):
    """Keep the native readiness criteria and budget. Save even a partial observation."""
    raw = bytearray()
    start = time.monotonic_ns()
    row.update(start_ns=start, samples=[], decision_us=None, core_us=None)
    deadline = start + LIMIT_NS
    try:
        with selectors.DefaultSelector() as poll:
            poll.register(proc.stdout, selectors.EVENT_READ)
            while len(raw) < 1_000_000:
                left = deadline - time.monotonic_ns()
                if left <= 0:
                    break
                if not poll.select(min(0.2, left / 1e9)):
                    if len(row['samples']) < 60:
                        row['samples'].append([(time.monotonic_ns()-start)//1000, waiting(proc.pid)])
                    continue
                data = os.read(proc.stdout.fileno(), 65536)
                stamp = time.monotonic_ns()
                if not data or stamp > deadline:
                    break
                raw.extend(data)
                if b'Could not load file:' in raw or b'undefined symbol:' in raw:
                    raise ValueError('native loader failure')
                if row['decision_us'] is None and (READY in raw or EXIT in raw):
                    row['decision_us'] = (stamp-start)//1000
                if row['core_us'] is None and CORE in raw:
                    row['core_us'] = (stamp-start)//1000
                if CORE in raw and (READY in raw or EXIT in raw):
                    break
        row['alive'] = proc.poll() is None
        if not row['alive'] or CORE not in raw:
            raise ValueError('missing live operational core')
        if (READY in raw) == (EXIT in raw):
            raise ValueError('missing or conflicting application decision')
        row['outcome'] = 'ready' if READY in raw else 'refused'
    finally:
        worker=stage/'worker.log'
        if worker.exists():
            diagnostics=worker.read_bytes()
            row['worker_log']=diagnostics.decode('latin1')
            row['console_sha256']=hashlib.sha256(raw).hexdigest()
            raw.extend(b'\n'+diagnostics)
        row.update(end_ns=time.monotonic_ns(), startup=hashlib.sha256(raw).hexdigest(),
                   log=raw.decode('latin1'), boot=(stage/'rust-bpnode.db').is_file(),
                   inbox=(stage/'rust-bpnode-in.db').is_file())
    if row['outcome']=='ready':
        # Verify the era from an independent read-only connection before teardown.
        db=sqlite3.connect((stage/'rust-bpnode.db').as_uri()+'?mode=ro',uri=True,timeout=0)
        try:
            row['eras']=db.execute('SELECT id,value FROM node_boot_era').fetchall()
        finally:
            db.close()
    trace = [line for line in row['log'].splitlines() if any(s in line for s in (
        'Loading file: /cf/rust_bpnode_app.so, APP: RUST_BPNODE','BPNode bound ingress',
        'Rust BPNode startup counter:', 'BPNode packet ingress:', 'database is locked',
        'RUST_BPNODE:','Application RUST_BPNODE called CFE_ES_ExitApp','entering OPERATIONAL state',
        'Startup Sync failed'))]
    return dict(trace=trace, **{k:row[k] for k in ('startup','inbox','boot')})


def launch(core,module,tmp,inputs):
    """Keep worker diagnostics out of the ES console stream. Record both at decision time."""
    import shutil
    import subprocess
    import tempfile
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C','RUST_BPNODE_INGRESS_WORKERS':'1'}
    env.update({'RUST_BPNODE_'+k:v for k,v in inputs.items()})
    with tempfile.TemporaryDirectory(dir=tmp) as name:
        stage=Path(name)
        (stage/'cf').mkdir()
        os.link(module,stage/'cf/rust_bpnode_app.so')
        shutil.copyfile('examples/cfs_bpnode_app.scr',stage/'cf/cfe_es_startup.scr')
        shutil.copy2(core,stage/'core-cpu1')
        with (stage/'worker.log').open('xb') as worker, subprocess.Popen(
                ['unshare','--user','--map-current-user','--ipc','stdbuf','-oL','-eL','./core-cpu1'],
                cwd=stage,env=env,stdout=subprocess.PIPE,stderr=worker) as proc:
            try:
                return boot.observe(proc,stage)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        proc.kill()


def run(core, flags, folder, package, journal):
    """Use one process per batch. Inject observation only into this test process."""
    capture = link.capture
    module = link.module
    current = {}

    def inspect(work, *args):
        """Capture the instructions of the same file used for these boots."""
        image=module(work,*args)
        elf_sync.capture(work/'module.so', image)
        return image

    def record(core, flags, dest, records):
        """Bind the configuration before linking either wrapper."""
        current['configuration'] = records['name']
        return capture(core, flags, dest, records)

    def cases(role, features):
        """Retain live UDP reservations while naming the active challenge."""
        for case, inputs in boot.cases(role, features):
            current.update(role=role, case=case, inputs=inputs)
            yield case, inputs

    def monitor(proc, stage):
        """Publish one row before the standard launcher tears down its temporary tree."""
        row = dict(current, outcome='inconclusive')
        try:
            return observe(proc, stage, row)
        finally:
            output.write(json.dumps(row, separators=(',',':'))+'\n')
            output.flush()

    with journal.open('x') as output, patch.object(boot, 'observe', monitor), \
         patch.object(link,'launch',launch), patch.object(link, 'module', inspect), patch.object(link, 'capture', record), patch.object(link, 'cases', cases):
        link.run(core, flags, folder, package)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['core','flags','folder','package','journal']:
        parser.add_argument(name, type=Path)
    run(*(p.resolve() for p in vars(parser.parse_args()).values()))
