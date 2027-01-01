# SPDX-License-Identifier: Apache-2.0
"""Require the full coalesced refusal with transfer ID 1. Separate fixture setup from TCPCL responses in the loopback busy case."""
import csv
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


def intervals(raw):
    """Use syscall entry timestamps. Unfinished sendto calls still have an entry."""
    marks = {}
    count = 0
    for row in raw.decode().splitlines():
        stamp = round(float(row.split()[1])*1e6)
        if 'connect(' in row and 'AF_INET' in row:
            marks['connect'] = stamp
        if 'fdatasync(' in row or 'fsync(' in row:
            if 'connect' not in marks:
                marks.setdefault('first_sync',stamp)
                count += 1
        match = re.search(r'sendto\(\d+, "([^"]+)"',row)
        if match:
            prefix = bytes.fromhex(match[1].replace('\\x',''))
            key = {b'\x01\x03'+(1).to_bytes(8,'big'):'initial',
                   b'\x03\x02'+(1).to_bytes(8,'big'):'refuse',
                   b'\x01\x03'+(2).to_bytes(8,'big'):'retry',
                   b'\x02\x03'+(2).to_bytes(8,'big'):'ack'}.get(prefix)
            if key:
                if key in marks:
                    raise ValueError(('duplicate',key))
                marks[key] = stamp
    names = ['first_sync','connect','initial','refuse','retry','ack']
    if list(marks)!=names or list(marks.values())!=sorted(marks.values()):
        raise ValueError(marks)
    return [count]+[marks[b]-marks[a] for a,b in zip(names,names[1:])]


def run(out):
    """Trace only the synthetic loopback protocol test and keep raw logs private."""
    binary = out/'measured-app'
    work = out/'timings'
    work.mkdir()
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    env = dict(os.environ, DTN_QUALIFY_SCENARIO='busy',
               RUST_BPNODE_ACCEPT_TRANSIT_CUSTODY='1', RUST_BPNODE_ROUTING_TABLE='routes')
    with (out/'timing.csv').open('x') as stream:
        w = csv.writer(stream,lineterminator='\n')
        w.writerow('trial elapsed_ms setup_syncs setup_us connect_to_first_us to_refusal_us until_retry_us to_ack_us binary_sha256 trace_sha256'.split())
        for i in range(1,31):
            path = work/f'{i}.log'
            with tempfile.TemporaryDirectory(dir=work) as folder:
                start = time.monotonic_ns()
                result = subprocess.run(['strace','-f','-ttt','-xx','-s','10','-e',
                        'trace=sendto,connect,fdatasync,fsync','-o',str(path),str(binary),
                        '--exact','qualification::bounded_duplex_and_return_path'],
                        cwd=folder,env=env,check=True,capture_output=True,timeout=60)
                elapsed = (time.monotonic_ns()-start)//1_000_000
            if b'1 passed; 0 failed;' not in result.stdout:
                raise ValueError(i)
            raw = path.read_bytes()
            w.writerow([i,elapsed,*intervals(raw),digest,hashlib.sha256(raw).hexdigest()])
            stream.flush()


if __name__=='__main__':
    run(Path(sys.argv[1]).resolve())
