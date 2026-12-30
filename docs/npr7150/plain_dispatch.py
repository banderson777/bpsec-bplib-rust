# SPDX-License-Identifier: Apache-2.0
"""Exercise durable STCP dispatch in a separate build without PAUSE."""
from contextlib import closing, ExitStack
import gzip
import hashlib
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import time


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def pending(path):
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=1)) as db:
        return db.execute('SELECT frame FROM records WHERE frame IS NOT NULL').fetchall()


def stop(child):
    child.terminate()
    try:
        child.wait(timeout=3)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


def main(out):
    work = out/'plain'
    work.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith('BPNODE_')}
    env.update(CARGO_TARGET_DIR=str(work/'target'), CARGO_BUILD_JOBS='2',
               RUSTFLAGS='-A unused-parens', DECISION_FILE=str(work/'plain.log'))
    subprocess.run(['cargo', 'build', '--locked', '--offline', '--no-default-features',
                    '--features', 'software,stcp', '--bin', 'custody_node', '--bin', 'lunar_node'],
                   env=env, cwd=out/'probe', check=True)
    binary = work/'target/debug/custody_node'
    (work/'pause.conf').touch()
    summary = []
    window = {'BPNODE_STCP_WINDOW': '16'}
    pipe = {'BPNODE_STCP_PIPELINE': '1'}
    for name, options, args, error in [
            ('window', {'BPNODE_STCP_WINDOW': '1'}, [], 'invalid BPNODE_STCP_WINDOW'),
            ('pipeline', pipe, [], 'pipeline requires'),
            ('setting', dict(window, BPNODE_STCP_PIPELINE='0'), [], 'pipeline requires'),
            ('policy', {}, ['pause.conf'], 'PAUSE_CONFIG requires'),
            ('lunar', {}, [], 'pause.conf requires')]:
        cmd = ([binary.with_name('lunar_node'), 'run', '.', '0'] if name == 'lunar' else
               [binary, 'run', 'denied.db', '127.0.0.1:0', 'sink', *args])
        proc = subprocess.run(cmd, cwd=work, env=env | options, capture_output=True,
                              text=True, timeout=10)
        require(proc.returncode == 1 and error in proc.stderr and
                not list(work.glob('*.db')), (name, proc.stderr))
        summary.append(name + ' rejected before storage')
    # With no policy file the same build can serve an empty contact plan.
    lunar = work/'lunar'
    lunar.mkdir()
    (lunar/'links').touch()
    child = subprocess.Popen([binary.with_name('lunar_node'), 'run', '.', '0'],
                             cwd=lunar, env=env)
    try:
        until = time.monotonic() + 10
        while time.monotonic() < until:
            require(child.poll() is None, 'unexpected lunar exit')
            if (lunar/'store.db').exists():
                try:
                    if not pending(lunar/'store.db'):
                        break
                except sqlite3.OperationalError:
                    pass
            time.sleep(.05)
        else:
            raise TimeoutError('no lunar store')
    finally:
        stop(child)
    require(not pending(lunar/'store.db'), 'unexpected lunar work')
    summary.append('empty lunar plan opened without PAUSE')
    for mode, options in [('batch', {}), ('window', window), ('pipeline', pipe | window)]:
        root = work/mode
        root.mkdir()
        payload = mode.encode() * 1024
        key = bytes(range(16))
        (root/'input').write_bytes(payload)
        settings = env | options
        subprocess.run([binary, 'enqueue', 'src', key.hex(), 'input'], env=settings,
                       cwd=root, check=True, timeout=10)
        expected = [(key + payload,)]
        require(pending(root/'src') == expected, 'initial queue')
        with ExitStack() as children:
            peer = 'sink'
            destination = None
            for node in ['dst', 'mid', 'src']:
                with socket.socket() as sock:
                    sock.bind(('127.0.0.1', 0))
                    addr = '127.0.0.1:' + str(sock.getsockname()[1])
                if node == 'dst':
                    destination = ('127.0.0.1', int(addr.split(':')[1]))
                child = subprocess.Popen([binary, 'run', node, addr, peer], cwd=root, env=settings)
                children.callback(stop, child)
                peer = addr
                end = time.monotonic() + 15
                while time.monotonic() < end:
                    require(child.poll() is None, node + ' stopped')
                    if node != 'src':
                        try:
                            with socket.create_connection(('127.0.0.1', int(addr.split(':')[1])), .2):
                                break
                        except OSError:
                            pass
                    elif (not pending(root/'src') and pending(root/'dst') == expected
                          and not pending(root/'mid')):
                        break
                    time.sleep(.05)
                else:
                    raise TimeoutError(mode + ' ' + node)
            # A conflicting payload under an existing ID must never receive an ACK.
            with socket.create_connection(destination, 3) as link:
                conflict = key + b'conflicting payload'
                link.sendall(len(conflict).to_bytes(4, 'big') + conflict)
                link.shutdown(socket.SHUT_WR)
                require(link.recv(1) == b'', 'acknowledged conflicting duplicate')
        require(pending(root/'dst') == expected and not pending(root/'mid')
                and not pending(root/'src'), 'reopened queues')
        summary.append(mode + ' delivered exactly once and drained both senders and rejected conflicting replay')
    raw = (work/'plain.log').read_bytes()
    for file in [out/'sites.csv', work/'plain.log']:
        summary.append(hashlib.sha256(file.read_bytes()).hexdigest() + '  ' + file.name)
    (work/'plain.txt').write_text('\n'.join(summary) + '\n')
    (work/'plain.gz').write_bytes(gzip.compress(raw, mtime=0))


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve())
