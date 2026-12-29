# SPDX-License-Identifier: Apache-2.0
"""Exercise real STCP endpoints with ephemeral keys, including a two-process restart."""
from contextlib import contextmanager
import csv
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import time


def environment():
    return {k:v for k,v in os.environ.items() if not k.startswith('BPNODE_')}


def provision(source, sink, session, pq):
    for node in source, sink:
        node.mkdir(parents=True)
    env = environment()
    if pq:
        env['BPNODE_DEMO_PQ'] = '1'
        for node in source, sink:
            (node/'session').write_bytes(session)
        for name, alg, private, public in [('sign','ML-DSA-65',source,sink),
                                           ('kem','ML-KEM-768',sink,source)]:
            path = private/(name+'.pem')
            subprocess.run(['openssl','genpkey','-algorithm',alg,'-out',path],
                           check=True,timeout=30)
            subprocess.run(['openssl','pkey','-in',path,'-pubout','-out',public/(name+'.pub')],
                           check=True,timeout=30)
    else:
        key = os.urandom(32)
        (source.parent.parent/'integrity.key').write_bytes(os.urandom(64))
        for node in source, sink:
            (node/'video.key').write_bytes(key)
    return env


@contextmanager
def transfer(executable, env, source, sink, count):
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
        for node in sink, source:
            (node/'ready').unlink(missing_ok=True)
            children.append(subprocess.Popen([executable,node.name,address,str(count)],
                                              cwd=node,env=env))
            wait(node/'ready')
        (source/'input/release').touch()
        yield wait
    finally:
        for child in reversed(children):
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def exercise(executable, mode):
    with TemporaryDirectory(prefix='endpoint-') as tmp:
        source, sink = (Path(tmp)/'nodes'/role for role in ('source','sink'))
        session = os.urandom(16)
        pq = mode == 'pq-restart'
        env = provision(source,sink,session,pq)
        if mode == 'pipeline':
            env.update(BPNODE_STCP_WINDOW='16', BPNODE_STCP_PIPELINE='1')
        incoming = source/'input'
        incoming.mkdir()
        records = []
        for i in range(19):
            data = bytes([i])*4096 if i < 18 else b''
            record = (b'BPD1' if data else b'BPE1') + session
            record += struct.pack('>5I', i, 0, int(bool(data)), 18, len(data)) + data
            records.append(record)
        # Withhold the suffix until both processes exit. A completed transfer
        # cannot satisfy the restart assertion using stale output.
        first = 0
        if pq:
            first = 3
            for i in range(first):
                (incoming/f'{i:08}.adu').write_bytes(records[i])
            with transfer(executable,env,source,sink,len(records)) as wait:
                wait(sink/'output/ground-000002.ts')
                if (sink/'output/complete').exists():
                    raise ValueError('premature EOF')
            package = (sink/'pq.package').read_bytes()
            if not package:
                raise ValueError('empty installed key package')
        for i in range(first,len(records)):
            (incoming/f'{i:08}.adu').write_bytes(records[i])
        with transfer(executable,env,source,sink,len(records)) as wait:
            wait(sink/'output/complete')
            if pq and (sink/'pq.package').read_bytes() != package:
                raise ValueError('installed package changed across restart')
            for i,expected in enumerate(records[:-1]):
                if (sink/f'receipts/{i:06}-00000.adu').read_bytes() != expected:
                    raise ValueError(f'receipt mismatch {i}')
                if (sink/f'output/ground-{i:06}.ts').read_bytes() != expected[40:]:
                    raise ValueError(f'payload mismatch {i}')
            if (sink/'output/complete').read_bytes() != records[-1]:
                raise ValueError('EOF mismatch')
        return [mode,18,4096,18*4096,18,1,'ok']


def reject_invalid(executable):
    with TemporaryDirectory(prefix='settings-') as tmp:
        for args,settings,reason in [
            ([],{},'usage:'),
            (['other','unused','1'],{},'usage:'),
            (['source','unused','0'],{},'invalid record count'),
            (['source','unused','4294967297'],{},'invalid record count'),
            ([],{'STCP_WINDOW':'8'},'WINDOW=16'),
            ([],{'STCP_PIPELINE':'1'},'requires BPNODE_STCP_WINDOW'),
            ([],{'STCP_WINDOW':'16','STCP_PIPELINE':'0'},'requires BPNODE_STCP_WINDOW'),
            ([],{'DEMO_PQ':'1','STCP_WINDOW':'16'},'requires provisioned keys'),
            ([],{'GCM_BATCH':'1'},'requires BPNODE_CUDA_GCM'),
            ([],{'GCM_BATCH':'0'},'requires BPNODE_CUDA_GCM'),
            ([],{'GCM_STREAMS':'2'},'requires BPNODE_GCM_BATCH'),
            ([],{'GCM_STREAMS':'3'},'requires BPNODE_GCM_BATCH'),
            ([],{'GCM_BATCH_SIZE':'16'},'batch limit requires'),
            ([],{'SEGMENT_BYTES':'0'},'invalid BPNODE_SEGMENT_BYTES'),
            ([],{'DEMO_PQ':'1','SEGMENT_BYTES':'4096'},'segment override requires'),
            ([],{'CUDA_GCM':'0'},'requires gpu-gcm'),
            ([],{'CUDA_GCM':'1'},'requires gpu-gcm'),
        ]:
            env = environment()
            env.update({'BPNODE_'+key:value for key,value in settings.items()})
            argv = ['sink','127.0.0.1:0','2'] if settings else args
            result = subprocess.run([executable,*argv],cwd=tmp,env=env,timeout=5,
                                    capture_output=True,text=True)
            if result.returncode != 1 or reason not in result.stderr or any(Path(tmp).iterdir()):
                raise ValueError((args,settings,reason,result.stderr))


if __name__ == '__main__':
    binary = Path(sys.argv[1]).resolve(strict=True)
    reject_invalid(binary)
    results = [exercise(binary, mode) for mode in ('serial','pipeline','pq-restart')]
    with Path(sys.argv[2]).open('x',newline='') as f:
        writer = csv.writer(f,lineterminator='\n')
        writer.writerow('mode records bytes_each payload_bytes receipts eof result'.split())
        writer.writerows(results)
