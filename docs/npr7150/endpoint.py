# SPDX-License-Identifier: Apache-2.0
"""Exercise both full_endpoint processes on local STCP with fresh temporary keys."""
import csv
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import time


def exercise(executable, pipeline):
    with TemporaryDirectory(prefix='endpoint-') as tmp:
        root = Path(tmp)
        source, sink = (root/'nodes'/role for role in ('source', 'sink'))
        key = os.urandom(32)
        (root/'integrity.key').write_bytes(os.urandom(64))
        for node in (source, sink):
            node.mkdir(parents=True)
            (node/'video.key').write_bytes(key)
        incoming = source/'input'
        incoming.mkdir()
        # Cross one complete 16-frame window and send a short final group.
        session = os.urandom(16)
        records = []
        for i in range(19):
            data = bytes([i])*4096 if i < 18 else b''
            record = (b'BPD1' if data else b'BPE1') + session
            record += struct.pack('>5I', i, 0, int(bool(data)), 18, len(data)) + data
            records.append(record)
            (incoming/f'{i:08}.adu').write_bytes(record)
        env = {k:v for k,v in os.environ.items() if not k.startswith('BPNODE_')}
        if pipeline:
            env.update(BPNODE_STCP_WINDOW='16', BPNODE_STCP_PIPELINE='1')
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            address = '127.0.0.1:'+str(sock.getsockname()[1])
        children = []
        def wait(path):
            end = time.monotonic()+20
            while not path.is_file():
                if time.monotonic() >= end or any(c.poll() is not None for c in children):
                    raise RuntimeError(f'endpoint stopped or timed out waiting for {path.name}')
                time.sleep(0.02)
        try:
            for node in (sink, source):
                children.append(subprocess.Popen([executable,node.name,address,str(len(records))],
                                                  cwd=node,env=env))
                wait(node/'ready')
            (incoming/'release').touch()
            wait(sink/'output/complete')
            for i, expected in enumerate(records[:-1]):
                if (sink/f'receipts/{i:06}-00000.adu').read_bytes() != expected:
                    raise ValueError(f'receipt mismatch {i}')
                if (sink/f'output/ground-{i:06}.ts').read_bytes() != expected[40:]:
                    raise ValueError(f'payload mismatch {i}')
            if (sink/'output/complete').read_bytes() != records[-1]:
                raise ValueError('EOF mismatch')
        finally:
            for child in reversed(children):
                if child.poll() is None:
                    child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
        return ['pipeline' if pipeline else 'serial',18,4096,18*4096,18,1,'ok']


if __name__ == '__main__':
    binary = Path(sys.argv[1]).resolve(strict=True)
    results = [exercise(binary, p) for p in (False,True)]
    with Path(sys.argv[2]).open('x',newline='') as f:
        writer = csv.writer(f,lineterminator='\n')
        writer.writerow('mode records bytes_each payload_bytes receipts eof result'.split())
        writer.writerows(results)
