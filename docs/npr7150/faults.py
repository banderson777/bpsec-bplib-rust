# SPDX-License-Identifier: Apache-2.0
"""Repeat the contact and storage injections serially on a built test tree."""
from collections import Counter
import csv
import hashlib
import os
from pathlib import Path
import subprocess
import sys

from collect import check, read_tests

CASES = {
    'LTP15':'ltp::fault_stale_trigger_cannot_supply_missing_scope',
    'LTP16':'ltp::fault_dropped_data_requests_only_missing_range',
    'LTP17':'ltp::fault_window_loses_one_report',
    'LTP18':'fault_blackout_freezes_checkpoint_budget',
    'DB18':'fault_full_store_rolls_back_group_then_reopens',
    'DB19':'fault_release_statement_preserves_whole_batch',
    'DB20':'fault_admission_aborts_before_report_then_recovers',
}
REPEATS = 3


def expected():
    return Counter(('bpsec-bplib-rust', 'src/lib.rs' if name.startswith('ltp::')
                    else 'tests/fault_injection.rs', name, 'ok') for name in CASES.values())


def run(out):
    logs = out/'faults'
    logs.mkdir()
    cargo = ['cargo', 'test', '--offline', '--locked', '--features', 'epp,ltp,spp,pq']
    env = dict(os.environ, CARGO_TARGET_DIR=str(out/'cargo'))
    rows = []
    for i in range(1, REPEATS+1):
        log = logs/f'pass{i}.log'
        with log.open('xb') as f:
            for target in (['--lib', 'ltp::fault_'], ['--test', 'fault_injection']):
                subprocess.run(cargo+target+['--', '--test-threads=1'], check=True,
                               stdout=f, stderr=subprocess.STDOUT, env=env)
        observations = read_tests(log)
        check(observations == expected(), f'fault cases differ in {log}')
        rows.append([str(log.relative_to(out)), hashlib.sha256(log.read_bytes()).hexdigest(),
                     *[observations[key] for key in expected()]])
    with (out/'summary/faults.csv').open('x', newline='') as f:
        writer = csv.writer(f, lineterminator='\n')
        writer.writerow(['log','sha256',*CASES])
        writer.writerows(rows)


if __name__ == '__main__':
    run(Path(sys.argv[1]).resolve())
