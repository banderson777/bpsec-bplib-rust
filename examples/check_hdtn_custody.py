"""Forward C BSL ciphertext through HDTN, then start custody at a keyless Rust cFS relay."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, closing

import cbor2


def stop(proc):
    """Reap only the child created by this run, also on a failed assertion."""
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def audit_relay_drain(runtime, subjects):
    """Check both relay queues after delivery without creating missing databases.

    Each subject leaves a replay identity. Retry state, retained wire copies,
    authorized offers and incomplete cross-store handoffs must all be gone.
    Read each database in one snapshot and report only counts, never key data.
    """
    audit = {}
    for name, filename in (("inbox", "rust-bpnode-in.db"), ("outbox", "rust-bpnode.db")):
        uri = (runtime / filename).resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.row_factory = sqlite3.Row
            counts = dict(db.execute("""
                SELECT count(*) AS identities, count(frame) AS frames,
                       (SELECT count(*) FROM custody_retry) AS retries,
                       (SELECT count(*) FROM custody_protected_wire) AS protected_copies,
                       (SELECT count(*) FROM custody_offer_peers) AS offers,
                       (SELECT count(*) FROM report_handoff) AS handoffs,
                       (SELECT count(*) FROM pending_acceptances) AS pending_acceptances
                FROM records
            """).fetchone())
        if counts["identities"] != subjects or any(
                value for key, value in counts.items() if key != "identities"):
            raise AssertionError(f"{name} failed custody drain for {subjects} subjects: {counts}")
        audit[name] = counts
    return audit


def main():
    """Build a native relay, capture real HDTN datagrams and check TCPCL custody drain."""
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('integration', 'build', 'hdtn'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    c, build, hdtn = (p.resolve() for p in (args.integration, args.build, args.hdtn))
    repo = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(c / 'demo'))
    from test_hdtn_ground import block_crc, configure, primary_crc, transform, wire
    with tempfile.TemporaryDirectory(prefix='rust-hdtn-custody-') as tmp, ExitStack() as stack:
        work = Path(tmp)
        lib = ctypes.CDLL(str(build / 'integration/libbplib_bsl_security.so'))
        lib.BPLib_BSL_SecurityInitWithIntegrity.argtypes = [ctypes.c_void_p] * 2
        lib.BPLib_BSL_SecurityTransform.argtypes = [ctypes.c_bool, ctypes.c_void_p, ctypes.c_size_t,
                                                    ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        aes, mac = os.urandom(32), os.urandom(64)
        if lib.BPLib_BSL_SecurityInitWithIntegrity(aes, mac):
            raise RuntimeError('BSL initialization failed')
        stack.callback(lib.BPLib_BSL_SecurityClose)
        (work / 'aes').write_bytes(aes)
        (work / 'mac').write_bytes(mac)
        configure(hdtn, work, True, False, aes, mac)
        binary = hdtn / 'build/module/hdtn_one_process/hdtn-one-process'
        log = stack.enter_context((work / 'station.log').open('wb'))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(('127.0.0.1', 4558))
            udp.settimeout(0.5)
            station = subprocess.Popen([binary, '--hdtn-config-file=hdtn.json', '--contact-plan-file=plan.json'],
                                       cwd=work, env=dict(os.environ, HDTN_SOURCE_ROOT=str(hdtn)), stdout=log, stderr=log)
            stack.callback(stop, station)
            stamp = time.time_ns() // 1000000 - 946684800000
            for seq in (1, 2):
                primary = primary_crc([7, 4, 0, [2, [50, 1]], [2, [10, 1]], [2, [10, 0]], [stamp, seq], 600000])
                ct = [13, 2, 0, 2, cbor2.dumps([seq, 123, [2, [10, 0]]]), b'']
                ct[-1] = block_crc(ct, 2)
                protected = transform(lib, True, wire([primary, ct, [1, 1, 0, 0, bytes([seq]) * 240]]))
                assert protected, 'C BSL failed to seal the subject'
                # HDTN uses type 13 for its priority extension. Start BPLib
                # hop-local custody at the HDTN-to-TCPCL adapter boundary.
                protected_primary, *canonical = cbor2.loads(protected)
                transit = wire([protected_primary, *(b for b in canonical if b[0] != 13)])
                for _ in range(30):
                    udp.sendto(transit, ('127.0.0.1', 4556))
                    try:
                        raw = udp.recv(17000)
                    except socket.timeout:
                        continue
                    blocks = cbor2.loads(raw)
                    if blocks[0] == primary:
                        assert blocks[1][0] == 6
                        assert blocks[2:] == [b for b in canonical if b[0] != 13]
                        ct[1] = max(b[1] for b in blocks[1:]) + 1
                        ct[-1] = block_crc(ct, 2)
                        blocks.insert(-1, ct)
                        (work / f'{seq}.cbor').write_bytes(wire(blocks))
                        break
                else:
                    raise RuntimeError('HDTN failed to forward the custody subject\n' + (work / 'station.log').read_text(errors='replace')[-3500:])
            # The same subject with its original, intact custody extension is
            # the negative control for HDTN's conflicting type-13 definition.
            udp.sendto(protected, ('127.0.0.1', 4556))
            try:
                udp.recv(17000)
            except socket.timeout:
                if 'malformed version 7 bundle' not in (work / 'station.log').read_text():
                    raise AssertionError('missing HDTN rejection evidence')
            else:
                raise AssertionError('HDTN type-13 handling changed; revisit the adapter boundary')
        flags = build / 'cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make'
        subprocess.run(['make', '-f', 'examples/Makefile.cfs', 'cfs_bpnode_app', f'CFE_FLAGS={flags}',
                        'BPNODE_FLAGS=-DRUST_BPNODE_SOURCE=20 -DRUST_BPNODE_DEST=50 -DRUST_BPNODE_DELIVERY_MID=0x19F1'], cwd=repo, check=True)
        runtime = work / 'relay'
        (runtime / 'cf').mkdir(parents=True)
        shutil.copy2(repo / 'target/rust_bpnode_app.so', runtime / 'cf')
        shutil.copy2(repo / 'examples/cfs_bpnode_app.scr', runtime / 'cf/cfe_es_startup.scr')
        with socket.socket() as reserved:
            reserved.bind(('127.0.0.1', 0))
            ingress = f'127.0.0.1:{reserved.getsockname()[1]}'
        client = subprocess.Popen(['cargo', 'test', '--locked', '--test', 'hdtn_native_custody', '--', '--ignored', '--nocapture'],
                                  cwd=repo, env=dict(os.environ, HDTN_CUSTODY_RUN=tmp, HDTN_CUSTODY_INGRESS=ingress))
        stack.callback(stop, client)
        deadline = time.monotonic() + 60
        while not (work / 'downstream').is_file() and client.poll() is None and time.monotonic() < deadline:
            time.sleep(0.025)
        if not (work / 'downstream').is_file():
            raise RuntimeError('TCPCL test peer failed to start')
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith('RUST_BPNODE_')}
        env = dict(
            clean_env,
            RUST_BPNODE_LISTEN=ingress,
            RUST_BPNODE_PEER=(work / 'downstream').read_text(),
            RUST_BPNODE_RELAY_NODE='50',
            RUST_BPNODE_ACCEPT_TRANSIT_CUSTODY='1',
            RUST_BPNODE_TRANSIT_DUPLEX_CCS='1',
            RUST_BPNODE_TCPCL_IN_PEER_EID='ipn:10.0',
            RUST_BPNODE_TCPCL_LOCAL_EID='ipn:20.0',
            RUST_BPNODE_TCPCL_PEER_EID='ipn:50.0',
            RUST_BPNODE_CUSTODY_RETRY_MS='1500',
            RUST_BPNODE_TCPCL_TIMEOUT_MS='5000',
        )
        corelog = stack.enter_context((work / 'core.log').open('w'))
        core = subprocess.Popen([build / 'install/cpu1/core-cpu1'], cwd=runtime, env=env, stdout=corelog, stderr=corelog)
        stack.callback(stop, core)
        if client.wait(30):
            raise RuntimeError((work / 'core.log').read_text(errors='replace')[-4000:])
        # The TCPCL peer checks the release while BPNode is alive. Reopen
        # the durable state after teardown as a separate restart boundary.
        if core.poll() is not None:
            raise RuntimeError('Rust BPNode exited before the drain audit')
        stop(core)
        print(json.dumps(dict(delivered=2, rust_drain=audit_relay_drain(runtime, 2))))


if __name__ == '__main__':
    main()
