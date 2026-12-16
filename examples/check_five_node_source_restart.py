"""Run protected custody from a restarted C source through HDTN and native Rust BPNode.

Nodes 1, 2, 3 and 5 run C BPNode. Node 4 is a keyless Rust cFS custodian.
Node 2 initially refuses durable storage, and the source is killed while the
two application records are outstanding. Source input stays gated after restart.
Node 4 then refuses a real SQLite write until C node 3 demonstrates retention.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading

import cbor2


def rows(database, sql):
    """Read committed Rust state without creating a missing database."""
    if not database.exists():
        return []
    with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)) as db:
        return db.execute(sql).fetchall()


def start_rust(stack, build, rust, listen, peer, upstream, local, downstream, retry_ms=1500, trace=False, session_bundles=1, ccs_format='ccsds',
               ingress_bundles=None, ingress_timeout_ms=None, rolling_window=None, egress_timeout_ms=None):
    """Build and launch one keyless native cFS custodian for adjacent C peers."""
    from test_hdtn_custody import stop_station
    (rust / 'cf').mkdir(parents=True)
    repo = Path(__file__).resolve().parents[1]
    flags = build / 'cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make'
    subprocess.run(['make', '-f', 'examples/Makefile.cfs', 'cfs_bpnode_app', f'CFE_FLAGS={flags}',
                    f'BPNODE_MODULE={rust}/cf/rust_bpnode_app.so',
                    f'BPNODE_FLAGS=-DRUST_BPNODE_SOURCE={local} -DRUST_BPNODE_DEST=50 -DRUST_BPNODE_DELIVERY_MID=0x19F1'],
                   cwd=repo, check=True)
    shutil.copy2(repo / 'examples/cfs_bpnode_app.scr', rust / 'cf/cfe_es_startup.scr')
    clean = {k: v for k, v in os.environ.items() if not k.startswith('RUST_BPNODE_')}
    env = dict(clean, RUST_BPNODE_LISTEN=f'127.0.0.1:{listen}',
               RUST_BPNODE_PEER=f'127.0.0.1:{peer}', RUST_BPNODE_RELAY_NODE='50',
               RUST_BPNODE_TCPCL_LOCAL_EID=f'ipn:{local}.0', RUST_BPNODE_TCPCL_PEER_EID=f'ipn:{downstream}.0',
               RUST_BPNODE_TCPCL_IN_PEER_EID=f'ipn:{upstream}.0', RUST_BPNODE_ACCEPT_TRANSIT_CUSTODY='1',
               RUST_BPNODE_CCS_FORMAT=ccs_format, RUST_BPNODE_TRANSIT_DUPLEX_CCS='1',
               RUST_BPNODE_CUSTODY_RETRY_MS=str(retry_ms),
               RUST_BPNODE_TCPCL_TIMEOUT_MS='5000', CFE_RAM_MOUNT='/ram4')
    if ccs_format == 'legacy':
        env['RUST_BPNODE_LEGACY_CCS_PEER'] = f'ipn:{upstream}.0'
    env['RUST_BPNODE_TCPCL_SESSION_BUNDLES'] = str(session_bundles)
    if rolling_window is not None:
        env['RUST_BPNODE_TCPCL_CUSTODY_WINDOW'] = str(rolling_window)
    if egress_timeout_ms is not None:
        env['RUST_BPNODE_TCPCL_EGRESS_TIMEOUT_MS'] = str(egress_timeout_ms)
    if ingress_bundles is not None:
        env['RUST_BPNODE_TCPCL_INGRESS_BUNDLES'] = str(ingress_bundles)
    if ingress_timeout_ms is not None:
        env['RUST_BPNODE_TCPCL_INGRESS_TIMEOUT_MS'] = str(ingress_timeout_ms)
    if trace:
        env['RUST_BPNODE_TCPCL_TRACE'] = '1'
    corelog = stack.enter_context((rust / 'core.log').open('wb'))
    # Keep cFE console writes out of Rust's stderr trace. A console line
    # inserted mid-record would corrupt timings and custody correlations.
    console = stack.enter_context((rust / 'console.log').open('wb')) if trace else corelog
    relay = subprocess.Popen([build / 'install/cpu1/core-cpu1'], cwd=rust, env=env,
                             stdout=console, stderr=corelog)
    stack.callback(stop_station, relay)
    return relay


def run(integration, build, hdtn, work, port, session_bundles):
    """Prove source restart, six-block relay admission and exactly-once publication."""
    sys.path.insert(0, str(integration / 'demo'))
    from check_hdtn_custody import audit_relay_drain
    from test_custody_edges import Lab
    from test_hdtn_custody import bridge, configure_route, stop_station, wait_station

    lab = Lab(work / 'lab', build, port, 150)
    rust = work / 'rust'
    inbox = rust / 'rust-bpnode-in.db'
    outbox = rust / 'rust-bpnode.db'
    station = work / 'station'
    station.mkdir()
    configure_route(hdtn, station, 60)
    with ExitStack() as stack:
        udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        udp.bind(('127.0.0.1', 4558))
        udp.settimeout(3)
        listener = stack.enter_context(socket.create_server(('127.0.0.1', port + 3)))
        log = stack.enter_context((station / 'hdtn.log').open('wb'))
        hdtn_process = subprocess.Popen(
            [hdtn / 'build/module/hdtn_one_process/hdtn-one-process', '--hdtn-config-file=hdtn.json',
             '--contact-plan-file=plan.json'], cwd=station, env=dict(os.environ, HDTN_SOURCE_ROOT=str(hdtn)),
            stdout=log, stderr=log)
        stack.callback(stop_station, hdtn_process)
        wait_station(hdtn_process, station / "hdtn.log")
        relay = start_rust(stack, build, rust, port + 24, port + 25, 30, 40, 50, session_bundles=session_bundles)
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=1))
        stop = threading.Event()
        adapter = pool.submit(bridge, listener, udp, port + 23, stop)
        stack.callback(stop.set)

        def wait(check, message):
            """Detect process or bridge failure while observing bounded native checkpoints."""
            def healthy():
                """Report the first failed external process instead of a generic timeout."""
                if relay.poll() is not None or hdtn_process.poll() is not None:
                    raise RuntimeError(f'native process exited before {message}')
                if adapter.done():
                    adapter.result()
                    raise RuntimeError(f'adapter closed before {message}')
                return check()
            return lab.wait(healthy, message)

        try:
            lab.start(3, port=port + 20)
            lab.start(2, BPNODE_DEMO_STORAGE_FAIL='1')
            lab.start(1)
            lab.gate.touch()
            refusal_log = lab.run / 'node2.log'
            wait(lambda: len(lab.held(1)) == 2 and 'Batch commit failed' in refusal_log.read_text(),
                 'source retained both records after downstream storage refusal')
            ids = lab.held(1)
            if lab.held(2):
                raise AssertionError('refusing receiver took custody')
            lab.no_delivery()
            # Keep files on disk, but forbid the application from submitting them again.
            lab.gate.unlink()
            source = lab.nodes.pop(1)
            source.kill()
            source.wait(5)
            if lab.held(1) != ids:
                raise AssertionError('source crash changed committed custody')
            lab.start(1)
            wait(lambda: 'recovered 2 custody records' in (lab.run / 'node1.log').read_text() and
                 lab.held(1) == ids, 'source recovered the original two identities')
            # Reject the durable Rust admission itself. Failed admission must leave
            # C node 3 responsible and create neither a replay identity nor a CCS.
            wait(lambda: inbox.exists() and rows(inbox, "SELECT name FROM sqlite_master WHERE name='records'"),
                 'Rust inbox schema ready')
            with closing(sqlite3.connect(inbox)) as db:
                db.execute("CREATE TRIGGER refuse_admission BEFORE INSERT ON records BEGIN "
                           "SELECT RAISE(ABORT, 'injected Rust custody storage refusal'); END")
                db.commit()
            with closing(lab.database(2, 'rw')) as db:
                db.execute('DROP TRIGGER demo_storage_full')
                db.commit()
            wait(lambda: len(lab.held(3)) == 2 and
                 'injected Rust custody storage refusal' in (rust / 'core.log').read_text(errors='replace'),
                 'Rust refused storage while C node 3 retained both subjects')
            held_at_rust_refusal = sorted(lab.held(3))
            for database, table in ((inbox, 'records'), (inbox, 'report_handoff'), (outbox, 'records')):
                if rows(database, f'SELECT count(*) FROM {table}') != [(0,)]:
                    raise AssertionError(f'partial admission after storage refusal in {database.name}/{table}')
            with closing(sqlite3.connect(inbox)) as db:
                db.execute('DROP TRIGGER refuse_admission')
                db.commit()
            # Keep the destination offline until the relay has durably accepted both transfers.
            wait(lambda: len(rows(outbox, 'SELECT frame FROM records WHERE frame IS NOT NULL')) == 2,
                 'two custodial subjects in the Rust outbox')
            identities = set()
            for (frame,) in rows(outbox, 'SELECT frame FROM records WHERE frame IS NOT NULL'):
                primary, *blocks = cbor2.loads(frame[16:])
                if sorted(b[0] for b in blocks[:-1]) != [6, 7, 11, 12, 12, 13] or blocks[-1][0] != 1:
                    raise AssertionError(f'unexpected blocks retained by Rust: {[b[0] for b in blocks]}')
                ct, = [b for b in blocks if b[0] == 13]
                if cbor2.loads(ct[4])[-1] != [2, [40, 0]]:
                    raise AssertionError('Rust did not assign local custody')
                identities.add(tuple(primary[6]))
            wait(lambda: all(not lab.held(n) for n in (1, 2, 3)), 'upstream custody release')
            lab.start(5, port=port + 20)
            wait(lambda: (lab.output / 'complete').is_file() and
                 all(not lab.held(n) for n in (1, 2, 3, 5)) and
                 rows(outbox, 'SELECT count(*),count(frame) FROM records') == [(2, 0)] and
                 rows(outbox, 'SELECT count(*) FROM custody_retry') == [(0,)] and
                 rows(inbox, 'SELECT count(*),count(frame) FROM records') == [(2, 0)] and
                 rows(inbox, 'SELECT count(*) FROM report_handoff') == [(0,)], 'delivery and five-node drain')
            lab.validate()
            stop.set()
            if set(adapter.result(6)) != identities or len(identities) != 2:
                raise AssertionError('HDTN and Rust observed different bundle identities')
            segment = (lab.output / 'ground-000000.ts').read_bytes()
            final_custody = [len(lab.held(n)) if n != 4 else
                             rows(outbox, 'SELECT count(frame) FROM records')[0][0] for n in range(1, 6)]
            if any(final_custody):
                raise AssertionError(f'custody reappeared after drain: {final_custody}')
            if lab.gate.exists():
                raise AssertionError('source feeder reopened during recovery')
            evidence = dict(rust_drain=audit_relay_drain(rust, len(identities)),
                            source_recovered_ids=sorted(ids), c3_held_at_rust_refusal=held_at_rust_refusal, source_feeder_gated=not lab.gate.exists(),
                            rust_custody_identities=sorted(identities), extension_types=[6, 7, 11, 12, 12, 13],
                            final_custody=final_custody, delivered_bytes=len(segment), sha256=hashlib.sha256(segment).hexdigest())
            (work / 'result.json').write_text(json.dumps(evidence, indent=2) + '\n')
            print(json.dumps(evidence))
        finally:
            stop.set()
            for n in sorted(lab.nodes):
                lab.stop(n)


def main():
    """Select built C and HDTN checkouts and an isolated evidence directory."""
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('integration', 'build', 'hdtn'):
        p.add_argument(name, type=Path)
    p.add_argument('--session-bundles', type=int, choices=range(1, 33), default=1)
    p.add_argument('--run-dir', type=Path)
    p.add_argument('--port-base', type=int, default=39230)
    args = p.parse_args()
    if not 1024 <= args.port_base <= 65510:
        p.error('port base must leave room for all five native contacts')
    work = args.run_dir.resolve() if args.run_dir else Path(tempfile.mkdtemp(prefix='rust-five-custody-'))
    if args.run_dir:
        work.mkdir(mode=0o700, parents=True)
    print(f'Evidence directory: {work}', flush=True)
    run(args.integration.resolve(), args.build.resolve(), args.hdtn.resolve(), work, args.port_base, args.session_bundles)


if __name__ == '__main__':
    main()
