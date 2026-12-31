# SPDX-License-Identifier: Apache-2.0
"""Exercise linked, uninstrumented BPNode modules in the native cFE core."""
import hashlib
import os
from pathlib import Path
import selectors
import shutil
import socket
import subprocess
import tempfile
import time


def digest(path):
    """Return the SHA-256 identity of a staged file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cases(role, features):
    """Challenge both identity choices, TLS preflight and every available packet mode."""
    listen = {'LISTEN':'127.0.0.1:0'}
    if role == 'default':
        yield 'ignored-listen', listen
        return
    yield 'idle', {}
    yield 'orphan', {'TCPCL_TLS_CA':'missing-ca.pem'}
    yield 'stcp', listen
    local = dict(listen,TCPCL_LOCAL_EID='ipn:20.0')
    yield 'tcpcl', dict(local,TCPCL_PEER_EID='ipn:10.0')
    yield 'partial', local
    if {'epp','ltp'}.intersection(features):
        with socket.socket(type=socket.SOCK_DGRAM) as peer:
            peer.bind(('127.0.0.1',0))
            endpoint = '127.0.0.1:'+str(peer.getsockname()[1])
            if 'epp' in features:
                # Direct EPP rejects port zero. Retain the peer throughout the trial.
                with socket.socket(type=socket.SOCK_DGRAM) as local:
                    local.bind(('127.0.0.1',0))
                    address = '127.0.0.1:'+str(local.getsockname()[1])
                yield 'epp', dict(LISTEN=address,PEER=endpoint,EPP='1')
            if 'ltp' in features:
                yield 'ltp', dict(listen,PEER=endpoint,LTP_ENGINE_ID='20',
                                  LTP_PEER_ID='10',LTP_PEER_IP='127.0.0.1')


def observe(proc, stage):
    """Wait for the application's decision and the core heartbeat before ending a trial."""
    raw = bytearray()
    with selectors.DefaultSelector() as poll:
        poll.register(proc.stdout, selectors.EVENT_READ)
        deadline = time.monotonic()+12
        while time.monotonic() < deadline and len(raw)<1_000_000:
            if not poll.select(0.2):
                continue
            data = os.read(proc.stdout.fileno(),65536)
            if not data:
                break
            raw.extend(data)
            if b'Could not load file:' in raw or b'undefined symbol:' in raw:
                raise ValueError(bytes(raw[-750:]))
            if (b'entering OPERATIONAL state' in raw and
                    (b'RUST_BPNODE: command pipe ready' in raw or
                     b'Application RUST_BPNODE called CFE_ES_ExitApp' in raw)):
                break
    if proc.poll() is not None or b'entering OPERATIONAL state' not in raw:
        raise ValueError(bytes(raw[-700:]))
    if (b'RUST_BPNODE: command pipe ready' in raw) == (b'Application RUST_BPNODE called CFE_ES_ExitApp' in raw):
        raise ValueError(bytes(raw[-750:]))
    log = raw.decode(errors='replace')
    matched = [line for line in log.splitlines() if any(s in line for s in (
        'Loading file: /cf/rust_bpnode_app.so, APP: RUST_BPNODE','BPNode bound ingress',
        'Rust BPNode startup counter:', 'BPNode packet ingress:', 'database is locked',
        'RUST_BPNODE:','Application RUST_BPNODE called CFE_ES_ExitApp','entering OPERATIONAL state'))]
    return dict(trace=matched, startup=hashlib.sha256(raw).hexdigest(),
                inbox=(stage/'rust-bpnode-in.db').is_file(), boot=(stage/'rust-bpnode.db').is_file())


def launch(core, module, tmp, inputs):
    """Give each trial a fresh filesystem, environment, IPC namespace and kernel-selected port."""
    env = {'PATH':'/usr/bin:/bin', 'LC_ALL':'C','RUST_BPNODE_INGRESS_WORKERS':'1'}
    env.update({'RUST_BPNODE_'+k:v for k,v in inputs.items()})
    with tempfile.TemporaryDirectory(dir=tmp) as name:
        stage = Path(name)
        (stage/'cf').mkdir()
        os.link(module,stage/'cf/rust_bpnode_app.so')
        shutil.copyfile('examples/cfs_bpnode_app.scr', stage/'cf/cfe_es_startup.scr')
        shutil.copy2(core, stage/'core-cpu1')
        with subprocess.Popen(['unshare','--user','--map-current-user','--ipc','stdbuf','-oL','-eL',
                               './core-cpu1'], cwd=stage, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as proc:
            try:
                return observe(proc, stage)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        proc.kill()
