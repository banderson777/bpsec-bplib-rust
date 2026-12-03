"""Generate and exercise a ten-process lunar DTN mission on loopback."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess as sp
import time
import zlib

from spacepackets.cfdp import ChecksumType, PduConfig, TransmissionMode
from spacepackets.cfdp.pdu import (EofPdu, FileDataParams, FileDataPdu, MetadataParams,
                                   MetadataPdu, PduFactory)
from spacepackets.util import ByteFieldU8

HERE = Path(__file__).resolve().parent
BIN = HERE.parents[1] / 'target/debug/lunar_node'
NAMES = ['astronaut', 'rover', 'instrument', 'surface', 'orbiter-a', 'orbiter-b',
         'white-sands', 'australia', 'aws', 'houston']


def node(run, number):
    """Resolve a stable node ID to its deployment directory."""
    return run / NAMES[number - 1]


def generate(run, cfg):
    """Create a fresh mission deployment with an independent private lab key."""
    for key, value in cfg.items():
        if type(value) is not int or value <= 0:
            raise ValueError(f'{key} needs a positive integer')
    for key in ('orbit_period_ms', 'rotation_period_ms'):
        if cfg[key] % 2:
            raise ValueError(f'{key} needs two equal integer halves')
    if cfg['cfdp_segment_bytes'] > 65000 or cfg['base_port'] + 13 > 65535:
        raise ValueError('CFDP segment or TCP port exceeds range')
    run.mkdir(mode=0o700, parents=True, exist_ok=False)
    (run / 'mission.json').write_text(json.dumps(cfg))
    (run / 'lab.key').write_bytes(secrets.token_bytes(32))
    (run / 'lab.key').chmod(0o600)
    links = [[] for _ in NAMES]
    edges = [(i, 4, 0, 0) for i in (1, 2, 3)]
    edges += [(4, i, cfg['orbit_period_ms'], i-5) for i in (5, 6)]
    edges += [(i, j, cfg['rotation_period_ms'], j-7) for i in (5, 6) for j in (7, 8)]
    edges += [(7, 9, 0, 0), (8, 9, 0, 0), (9, 10, 0, 0)]
    for k, (a, b, period, phase) in enumerate(edges):
        addr = f"127.0.0.1:{cfg['base_port'] + k}"
        windows = f' {period} {phase}' if period else ''
        if a in (5, 6):
            windows += f' {cfg["orbit_period_ms"]} {a-5}'
        links[a-1].append(f'out {b} {addr}{windows}')
        links[b-1].append(f'in {a} {addr}')
    for i, entries in enumerate(links, 1):
        path = node(run, i)
        path.mkdir()
        (path / 'links').write_text('\n'.join(entries))
        budget = cfg['surface_ingress_bytes_per_second'] if i == 4 else 104857600
        (path / 'pause.conf').write_text(
            f'enabled=true\nlocal_node={i}\nupstream_node=99\ndownstream_node=99\n'
            f'storage_bytes=268435456\nstorage_percent=90\ningress_bytes_per_second={budget}\n'
            f'ingress_percent=90\npause_seconds={cfg["pause_seconds"]}\n'
            f'max_pause_seconds={cfg["pause_seconds"]}\nencryption_key_file=../lab.key\n')


def produce(run, src, cfg):
    """Inject video immediately as FFmpeg emits it, or send one segmented CFDP file."""
    path = node(run, src)
    seq = 0

    def inject(payload, service):
        """Give each application payload its own sequenced BPv7 bundle."""
        nonlocal seq
        seq += 1
        stage = path / 'payload.tmp'
        stage.write_bytes(payload)
        sp.run([BIN, 'inject', path, str(src), str(seq), str(service), stage], check=True)

    if src == 1:
        name = 'astronaut.ts'
        with sp.Popen(['ffmpeg', '-nostdin', '-loglevel', 'error', '-re', '-f', 'lavfi',
                       '-i', 'testsrc2=size=160x120:rate=10', '-t', str(cfg['video_seconds']),
                       '-threads', '1', '-c:v', 'mpeg2video', '-f', 'mpegts', 'pipe:1'],
                      stdout=sp.PIPE) as video, (path / name).open('wb') as original:
            while chunk := video.stdout.read(cfg['video_chunk_bytes']):
                original.write(chunk)
                inject(chunk, 1)
            if video.wait() or not seq:
                raise RuntimeError('video source failed')
    else:
        name = 'telemetry.bin' if src == 2 else 'science.bin'
        size = cfg['telemetry_bytes' if src == 2 else 'science_bytes']
        data = os.urandom(size)
        (path / name).write_bytes(data)
        conf = PduConfig(ByteFieldU8(src), ByteFieldU8(10), ByteFieldU8(1),
                         TransmissionMode.UNACKNOWLEDGED)
        meta = MetadataParams(False, ChecksumType.CRC_32, size, name, name)
        inject(MetadataPdu(conf, meta).pack(), 2)
        step = cfg['cfdp_segment_bytes']
        for offset in range(0, size, step):
            inject(FileDataPdu(conf, FileDataParams(data[offset:offset+step], offset)).pack(), 2)
        inject(EofPdu(conf, zlib.crc32(data).to_bytes(4, 'big'), size).pack(), 2)
    return seq, name


def expect(condition, message):
    """Fail verification even when Python optimization is enabled."""
    if not condition:
        raise RuntimeError(message)


def deliver(run, expected):
    """Decode Houston bundles and reconstruct each transfer from receiver metadata."""
    groups = {i: {} for i in (1, 2, 3)}
    sink = node(run, 10)
    stage, payload = sink / 'wire.tmp', sink / 'payload.tmp'
    with sqlite3.connect(sink / 'store.db') as db:
        for (frame,) in db.execute('select frame from records'):
            stage.write_bytes(frame)
            src, seq, service = map(int, sp.check_output([BIN, 'extract', stage, payload]).split())
            expect(src in groups and service == (1 if src == 1 else 2), 'unexpected endpoint')
            groups[src][seq] = payload.read_bytes()
    out = sink / 'delivery'
    out.mkdir()
    hashes = {}
    for src, (count, name) in enumerate(expected, 1):
        parts = groups[src]
        expect(set(parts) == set(range(1, count+1)), 'missing or duplicate bundle sequence')
        if src == 1:
            data = b''.join(parts[i] for i in sorted(parts))
        else:
            pdus = [PduFactory.from_raw(raw) for raw in parts.values()]
            expect(all(p.source_entity_id.value == src and p.dest_entity_id.value == 10
                       and p.transaction_seq_num.value == 1 for p in pdus), 'wrong CFDP transaction')
            meta, = [p for p in pdus if isinstance(p, MetadataPdu)]
            eof, = [p for p in pdus if isinstance(p, EofPdu)]
            expect(meta.dest_file_name == name and meta.checksum_type == ChecksumType.CRC_32,
                   'unexpected metadata')
            buf = bytearray()
            for p in sorted((p for p in pdus if isinstance(p, FileDataPdu)), key=lambda p:p.offset):
                expect(p.offset == len(buf), 'CFDP gap or overlap')
                buf.extend(p.file_data)
            data = bytes(buf)
            expect(len(data) == meta.file_size == eof.file_size and
                   eof.file_checksum == zlib.crc32(data).to_bytes(4, 'big'), 'CFDP EOF mismatch')
        expect(data == (node(run, src) / name).read_bytes(), f'{name} differs at Houston')
        (out / name).write_bytes(data)
        hashes[name] = hashlib.sha256(data).hexdigest()
    return hashes


def exercise(run):
    """Supervise ten processes and verify paths, pause enforcement and delivered data."""
    cfg = json.loads((run / 'mission.json').read_text())
    epoch = int(time.time()*1000) + 1000
    children = []
    try:
        for i in reversed(range(1, 11)):
            path = node(run, i)
            expect(not (path / 'store.db').exists(), 'generate a fresh run for each test')
            with (path / 'events').open('w') as log:
                children.append(sp.Popen([BIN, 'run', path, str(epoch)], stdout=log, stderr=log))
        deadline = time.monotonic() + cfg['timeout_seconds']
        def healthy():
            """Detect node termination or expired scenario deadline."""
            expect(all(p.poll() is None for p in children), 'node exited; inspect events')
            expect(time.monotonic() < deadline, 'scenario timed out')
        while not all('ready' in (node(run,i)/'events').read_text() for i in range(1,11)):
            healthy()
            time.sleep(.02)
        with ThreadPoolExecutor(3) as pool:
            expected = list(pool.map(lambda src: produce(run, src, cfg), (1, 2, 3)))
        total = sum(n for n, _ in expected)
        while True:
            healthy()
            counts = []
            for i in range(1, 11):
                with sqlite3.connect(node(run,i)/'store.db') as db:
                    counts.append(db.execute('select count(frame) from records').fetchone()[0])
            if counts == [0]*9 + [total]:
                break
            time.sleep(.1)
        hashes = deliver(run, expected)
        hops, pauses = {}, 0
        for i in range(1, 11):
            path = node(run,i)
            routes = {int(f[1]):tuple(map(int,f[3:])) for f in
                      (line.split() for line in (path/'links').read_text().splitlines()) if f[0]=='out'}
            ready = {}
            for line in (path/'events').read_text().splitlines():
                if not line.startswith('sent '):
                    continue
                t, peer, hold = map(int,line.split()[1:])
                windows = routes[peer]
                for period, phase in zip(windows[::2], windows[1::2]):
                    expect(t%period//(period//2)==phase, 'dispatch outside contact')
                expect(t >= ready.get(peer,0), 'dispatch during pause')
                ready[peer] = t + hold*1000
                pauses += int(hold > 0)
                key = f'{i}->{peer}'
                hops[key] = hops.get(key,0)+1
        expect(pauses and all(f'{a}->{b}' in hops for a,b in
               [(4,5),(4,6),(7,9),(8,9)]), 'workload did not exercise required paths or pauses')
        report = dict(bundles=total, pauses=pauses, hops=hops, sha256=hashes)
        (run/'result.json').write_text(json.dumps(report,indent=2))
        print(json.dumps(report))
    finally:
        for child in children:
            child.terminate()
        for child in children:
            child.wait()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['generate','test'])
    parser.add_argument('directory',type=Path)
    parser.add_argument('--config',type=Path,default=HERE/'mission.json')
    args = parser.parse_args()
    if args.action == 'generate':
        generate(args.directory,json.loads(args.config.read_text()))
    else:
        exercise(args.directory)
