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


def frame(link):
    def read(n):
        data = link.recv(n, socket.MSG_WAITALL)
        if len(data) != n:
            raise EOFError('short STCP transfer')
        return data

    header = read(4)
    size, = struct.unpack('>I', header)
    if not 16 <= size <= 65536:
        raise ValueError('unexpected STCP length')
    return header + read(size)


def check_replay(executable, env, sink, count, data, pq):
    """Replay the authentic image to a fresh sink with the same ephemeral keys."""
    with TemporaryDirectory(dir=sink.parent) as tmp:
        path = Path(tmp)
        for name in (('sign.pub','kem.pem','session') if pq else ('video.key',)):
            os.link(sink/name,path/name)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            target = sock.getsockname()
        settings = env.copy()
        if not pq:
            # Keep the first admission synchronous, with a mismatched EOF index.
            settings.update(BPNODE_STCP_WINDOW='16', BPNODE_STCP_PIPELINE='1',
                            BPNODE_TEST_RESET_FIRST_ACK='1')
        args = [executable,'sink','127.0.0.1:'+str(target[1]),str(count if pq else count+1)]
        with subprocess.Popen(args,cwd=path,env=settings) as child:
            try:
                end = time.monotonic()+10
                while not (path/'ready').exists():
                    if child.poll() is not None or time.monotonic() >= end:
                        raise RuntimeError('replay sink unavailable')
                    time.sleep(0.01)
                installed = None
                for _ in range(2):
                    with socket.create_connection(target,timeout=5) as link:
                        link.sendall(data)
                        if pq:
                            if frame(link) != struct.pack('>I',20)+b'ACK1'+data[4:20]:
                                raise ValueError('missing package ACK')
                            package = (path/'pq.package').read_bytes()
                            if not package or (installed is not None and installed != package):
                                raise ValueError('package replay changed session')
                            installed = package
                        elif (link.recv(1) or any((path/'receipts').iterdir())
                              or any((path/'output').iterdir()) or (path/'reset-ready').exists()):
                            raise ValueError('admitted wrong EOF index')
                if child.poll() is not None:
                    raise RuntimeError('replay sink exited')
            finally:
                child.terminate()


def lose_first_ack(executable, env, proxy, target, wait, sink, count):
    # The source sends serially. Reset both legs after durable publication,
    # then forward only real sink replies, checking the exact retry image.
    proxy.settimeout(15)
    original = None
    for attempt in range(count + 1):
        with proxy.accept()[0] as upstream, socket.create_connection(target, timeout=10) as link:
            upstream.settimeout(10)
            data = frame(upstream)
            if attempt == 1 and data != original:
                raise ValueError('retry changed the sealed frame')
            if attempt == 0:
                check_replay(executable, env, sink, count, data, False)
            link.sendall(data)
            if attempt == 0:
                wait(sink/'reset-ready')
                if not (sink/'output/ground-000000.ts').is_file():
                    raise ValueError('reset before publication')
                original = data
                for leg in link, upstream:
                    leg.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                continue
            reply = frame(link)
            if reply != struct.pack('>I', 20) + b'ACK1' + data[4:20]:
                raise ValueError('uncorrelated ACK')
            upstream.sendall(reply)


def check_package_conflict(executable, env, source, sink, target, count):
    """A second valid package cannot displace the installed session on restart."""
    installed = (sink/'pq.package').read_bytes()
    with TemporaryDirectory(dir=source.parent) as tmp, socket.socket() as server:
        fresh = Path(tmp)
        # One isolated test owner and the same ephemeral provisioning.
        # Start without any previous source package or store.
        for name in ('sign.pem','kem.pub','session'):
            os.link(source/name, fresh/name)
        (fresh/'input').mkdir()
        (fresh/'input/release').touch()
        server.bind(('127.0.0.1', 0))
        server.listen()
        server.settimeout(15)
        address = '127.0.0.1:'+str(server.getsockname()[1])
        with subprocess.Popen([executable,'source',address,str(count)],cwd=fresh,env=env) as child:
            try:
                with server.accept()[0] as upstream:
                    upstream.settimeout(10)
                    control = frame(upstream)
                    if control[12:20] != bytes([255])*8 or installed in control:
                        raise ValueError('expected a distinct BPK1 control record')
                    check_replay(executable, env, sink, count, control, True)
                    with socket.create_connection(target,timeout=10) as link:
                        link.sendall(control)
                        if link.recv(1):
                            raise ValueError('conflicting session package acknowledged')
            finally:
                if child.poll() is None:
                    child.terminate()
    if (sink/'pq.package').read_bytes() != installed:
        raise ValueError('conflicting session package installed')


@contextmanager
def transfer(executable, env, source, sink, count, reset=False):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        address = '127.0.0.1:'+str(sock.getsockname()[1])
    children = []
    proxy = None

    def wait(path):
        end = time.monotonic()+20
        while not path.is_file():
            if time.monotonic() >= end or any(c.poll() is not None for c in children):
                raise RuntimeError(f'endpoint stopped or timed out waiting for {path.name}')
            time.sleep(0.02)
    try:
        if reset:
            proxy = socket.socket()
            proxy.bind(('127.0.0.1', 0))
            proxy.listen()
        for node in sink, source:
            (node/'ready').unlink(missing_ok=True)
            settings, peer = env.copy(), address
            if reset and node == sink:
                settings.update(BPNODE_STCP_WINDOW='16', BPNODE_STCP_PIPELINE='1',
                                BPNODE_TEST_RESET_FIRST_ACK='1')
            if reset and node == source:
                peer = '127.0.0.1:'+str(proxy.getsockname()[1])
            children.append(subprocess.Popen([executable,node.name,peer,str(count)],
                                              cwd=node,env=settings))
            wait(node/'ready')
            if node == sink and (sink/'pq.package').is_file():
                check_package_conflict(executable,env,source,sink,
                                       ('127.0.0.1',int(address.split(':')[1])),count)
        (source/'input/release').touch()
        if reset:
            lose_first_ack(executable, env, proxy, ('127.0.0.1', int(address.split(':')[1])), wait, sink, count)
        yield wait
    finally:
        if proxy is not None:
            proxy.close()
        for child in reversed(children):
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def exercise(executable, mode, settings=None):
    with TemporaryDirectory(prefix='endpoint-') as tmp:
        source, sink = (Path(tmp)/'nodes'/role for role in ('source','sink'))
        session = os.urandom(16)
        pq = mode == 'pq-restart'
        env = provision(source,sink,session,pq)
        if settings:
            env.update(settings)
        if mode == 'pipeline':
            env.update(BPNODE_STCP_WINDOW='16', BPNODE_STCP_PIPELINE='1')
        incoming = source/'input'
        incoming.mkdir()
        size = int(env.get("BPNODE_SEGMENT_BYTES", "4096"))
        records = []
        for i in range(19):
            data = bytes([i])*size if i < 18 else b''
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
        with transfer(executable,env,source,sink,len(records),mode == 'ack-reset') as wait:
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
        return [mode,18,size,18*size,18,1,'ok']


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
    results = [exercise(binary, mode) for mode in ('serial','pipeline','pq-restart','ack-reset')]
    with Path(sys.argv[2]).open('x',newline='') as f:
        writer = csv.writer(f,lineterminator='\n')
        writer.writerow('mode records bytes_each payload_bytes receipts eof result'.split())
        writer.writerows(results)
