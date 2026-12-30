# SPDX-License-Identifier: Apache-2.0
"""Queue exactly sixteen authenticated endpoint records before opening the first."""
from contextlib import ExitStack, closing
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from endpoint import frame, provision


def stop(child):
    if child.poll() is None:
        child.terminate()
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


def trial(exe):
    with TemporaryDirectory(prefix='window-') as tmp, ExitStack() as services:
        source, sink = (Path(tmp)/'nodes'/role for role in ('source','sink'))
        session = os.urandom(16)
        settings = provision(source,sink,session,False)
        settings['BPNODE_STCP_WINDOW'] = '16'
        incoming = source/'input'
        incoming.mkdir()
        records = []
        for i in range(17):
            data = bytes([i])*4096 if i < 16 else b''
            record = (b'BPD1' if data else b'BPE1') + session
            record += struct.pack('>5I',i,0,int(bool(data)),16,len(data)) + data
            records.append(record)
            if i < 16:
                (incoming/f'{i:08}.adu').write_bytes(record)

        proxy = services.enter_context(closing(socket.socket()))
        proxy.bind(('127.0.0.1',0))
        proxy.listen(16)
        proxy.settimeout(8)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            target = sock.getsockname()
        for node, address in [(sink,target),(source,proxy.getsockname())]:
            env = settings.copy()
            if node == source:
                env['BPNODE_STCP_PIPELINE'] = '1'
            cmd = [exe,node.name,'%s:%d' % address,'17']
            child = subprocess.Popen(cmd,env=env,cwd=node)
            services.callback(stop,child)
            end = time.monotonic()+10
            while not (node/'ready').exists():
                if child.poll() is not None or time.monotonic() >= end:
                    raise RuntimeError('endpoint startup')
                time.sleep(0.01)
        (incoming/'release').touch()
        for start, width in [(0,16),(16,1)]:
            if start:
                temp = incoming/'last.tmp'
                temp.write_bytes(records[-1])
                temp.rename(incoming/'00000016.adu')
            with ExitStack() as batch:
                links = []
                for i in range(start,start+width):
                    src = batch.enter_context(closing(proxy.accept()[0]))
                    src.settimeout(8)
                    data = frame(src)
                    if data[4:20] != session[:8] + i.to_bytes(8,'big'):
                        raise ValueError('unexpected sequence')
                    dst = batch.enter_context(closing(socket.create_connection(target,timeout=8)))
                    links.append((src,dst,data))
                if start:
                    # Queue a short successor behind EOF. The sink must stop
                    # collecting at the ID-only frame and never acknowledge it.
                    tail = batch.enter_context(closing(socket.create_connection(target,timeout=8)))
                    tail.sendall(struct.pack('>I',16) + bytes(16))
                # Hold the head until all subsequent streams are already readable.
                for _,dst,data in reversed(links):
                    dst.sendall(data)
                for src,dst,data in links:
                    ack = frame(dst)
                    if ack != struct.pack('>I',20) + b'ACK1' + data[4:20]:
                        raise ValueError('unexpected receipt')
                    src.sendall(ack)
                if start and tail.recv(1):
                    raise ValueError('short successor was acknowledged')
        for i, record in enumerate(records[:-1]):
            if (sink/f'receipts/{i:06}-00000.adu').read_bytes() != record or (
                    sink/f'output/ground-{i:06}.ts').read_bytes() != record[40:]:
                raise ValueError('wrong record or publication')
        if (sink/'output/complete').read_bytes() != records[-1]:
            raise ValueError('missing EOF')


if __name__ == '__main__':
    trial(Path(sys.argv[1]).resolve(strict=True))
    print('Verified full receive window and EOF')
