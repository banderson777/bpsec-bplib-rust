"""Compare C and Rust relay 4 using the same native five-node feeder and sink.

Both arms start with a new queue, use the same protected application bytes and
burst, and require complete byte-checked delivery and durable custody drain.
The timer includes initial contact service after opening the source gate.
"""
import argparse
from contextlib import ExitStack
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from check_five_node_source_restart import rows, start_rust


def phase_totals(log):
    """Sum monotonic egress operation timings, counting failed attempts separately."""
    totals = {}
    offers = {}
    retry_gaps_us = []
    for line in log.read_text(errors='replace').splitlines():
        if line.startswith('TCPCL_TIME '):
            _, phase, outcome, elapsed = line.split()
            stat = totals.setdefault(phase, {}).setdefault(outcome, {'count': 0, 'total_us': 0})
            stat['count'] += 1
            stat['total_us'] += int(elapsed)
        elif line.startswith('TCPCL_CUSTODY offer '):
            _, _, subject, clock = line.split()
            now = int(clock)
            if subject in offers:
                retry_gaps_us.append(now - offers[subject])
            offers[subject] = now
    return {'phases': totals, 'distinct_offered': len(offers), 'repeat_offer_gaps_us': retry_gaps_us}


def process_usage(pid):
    """Read cumulative CPU ticks and instantaneous RSS for the native Linux relay."""
    with Path(f'/proc/{pid}/stat').open() as f:
        fields = f.read().rsplit(')', 1)[1].split()
    return int(fields[11]) + int(fields[12]), int(fields[21]) * os.sysconf('SC_PAGE_SIZE')


def check_rust_drain(folder):
    """Reject orphaned retention rows in either queue after delivery and drain."""
    for name in ('rust-bpnode.db', 'rust-bpnode-in.db'):
        db = folder / name
        if rows(db, 'PRAGMA quick_check') != [('ok',)]:
            raise AssertionError(f'failed SQLite quick_check on {name}')
        for table in ('custody_retry', 'report_handoff', 'custody_offer_peers',
                      'custody_protected_wire', 'pending_acceptances'):
            if rows(db, f'SELECT count(*) FROM {table}') != [(0,)]:
                raise AssertionError(f'undrained {table} on {name}')


def trial(args, work, implementation, segments):
    """Change only relay 4 and time publication from a common source-gate release."""
    from five_node import node_command, prepare, verify, wait_for_nodes
    from test_five_node import custody_count
    from test_hdtn_custody import stop_station

    work.mkdir()
    runtime = work / 'runtime'
    prepare(runtime, args.build, segments, 4096)
    gate = runtime / 'node1/input/release'
    gate.unlink()
    key = work / 'integrity.key'
    with os.fdopen(os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as keys:
        keys.write(os.urandom(64))
    c_nodes = {}
    rust = work / 'rust'
    with ExitStack() as stack:
        for node in (5, 4, 3, 2, 1):
            if node == 4 and implementation == 'rust':
                relay = start_rust(stack, args.build, rust, args.port_base + 4, args.port_base + 5,
                                   30, 40, 50, retry_ms=30000, trace=not args.no_trace, session_bundles=args.session_bundles,
                                   ccs_format=args.ccs_format, ingress_bundles=args.ingress_bundles,
                                   ingress_timeout_ms=args.ingress_timeout_ms,
                                   rolling_window=args.rolling_window, egress_timeout_ms=args.egress_timeout_ms)
                continue
            cmd, env = node_command(runtime, node, args.port_base)
            env = {k: v for k, v in env.items() if not k.startswith('BPNODE_DEMO_')}
            env.update(BPNODE_DEMO_NODE=str(node), BPNODE_DEMO_PORT_BASE=str(args.port_base))
            if node in (1, 5):
                env["BPNODE_DEMO_SECURITY_PROFILE"] = args.security_profile
                if args.security_profile == "experimental-combined":
                    env['BPNODE_DEMO_BIB_KEY_FILE'] = str(key)
            if implementation == "rust" and node == 3 and args.ccs_format == 'legacy':
                env['BPNODE_DEMO_LEGACY_CCS_PEER'] = '40'
            if node == 5 and args.drop_first_ccs:
                env['BPNODE_DEMO_DROP_CCS'] = '1'
            if node == 1:
                env.update(BPNODE_DEMO_FEED_GATE='1', BPNODE_DEMO_SOURCE_CUSTODY_WINDOW=str(args.window),
                           BPNODE_DEMO_FEED_BATCH=str(args.batch))
            with (work / f'node{node}.log').open('wb') as log:
                proc = subprocess.Popen(['stdbuf', '-oL', '-eL', *cmd], cwd=runtime / f'node{node}',
                                        env=env, stdout=log, stderr=subprocess.STDOUT)
            c_nodes[node] = proc
            stack.callback(stop_station, proc)
            wait_for_nodes({node: proc}, work)
        source_log = (work / 'node1.log').read_text()
        for setting in (f'source_custody_window={args.window}', f'feed_batch={args.batch}'):
            if setting not in source_log:
                raise RuntimeError(f'native feeder failed to apply {setting}')
        output = runtime / 'node5/output'
        observed = {}
        peak = [0]*5
        pid = (relay if implementation == 'rust' else c_nodes[4]).pid
        ticks, rss = process_usage(pid)
        current_ticks = ticks
        started = time.monotonic()
        gate.touch()
        custody = [None] * 5
        while True:
            elapsed = time.monotonic() - started
            if elapsed > args.timeout:
                # Retain partial performance evidence without classifying a
                # published payload as a successful custody drain.
                times = sorted(observed.values())
                (work / 'timeout.json').write_text(json.dumps(dict(
                    segments=args.segments, relay_cpu_seconds=(current_ticks-ticks)/os.sysconf('SC_CLK_TCK'),
                    relay_peak_rss_bytes=rss,
                    gate_to_publication_p95_seconds=(times[math.ceil(len(times)*.95)-1]
                                                     if len(times) == args.segments else None),
                    elapsed_seconds=elapsed, published=sorted(observed),
                    relay=implementation, security_profile=args.security_profile, ccs_format=args.ccs_format if implementation == "rust" else None,
                    complete=(output/"complete").exists(),
                    observed_peak_custody=peak, last_custody=custody), indent=2) + '\n')
                raise TimeoutError(f'{implementation}: {len(observed)} segments delivered; inspect {work}')
            if any(proc.poll() is not None for proc in c_nodes.values()) or (
                    implementation == 'rust' and relay.poll() is not None):
                raise RuntimeError(f'native process exited; inspect {work}')
            current_ticks, current_rss = process_usage(pid)
            rss = max(rss, current_rss)
            for f in output.glob('ground-*.ts'):
                observed.setdefault(f.name, elapsed)
            custody = [custody_count(runtime, n) if n in c_nodes else None for n in range(1, 6)]
            rust_drained = True
            if implementation == 'rust':
                counts = rows(rust/'rust-bpnode.db', 'SELECT count(*), count(frame) FROM records')
                if counts:
                    custody[3] = counts[0][1]
                rust_drained = (counts == [(args.segments+1, 0)] and
                                rows(rust/'rust-bpnode.db', 'SELECT count(*) FROM custody_retry') == [(0,)] and
                                rows(rust/'rust-bpnode-in.db', 'SELECT count(*),count(frame) FROM records') ==
                                [(args.segments+1, 0)] and
                                rows(rust/'rust-bpnode-in.db', 'SELECT count(*) FROM report_handoff') == [(0,)])
            peak = [max(v, c or 0) for v,c in zip(peak, custody)]
            if (output/'complete').exists() and len(observed) >= args.segments and custody == [0]*5 and rust_drained:
                # Charge the last inventory scan and keep validation outside the timed region.
                current_ticks, current_rss = process_usage(pid)
                rss = max(rss, current_rss)
                elapsed = time.monotonic() - started
                break
            time.sleep(.05)
        verify(runtime, 0)
        if implementation == 'rust':
            check_rust_drain(rust)
        for n in c_nodes:
            db = runtime / f'node{n}/bplib-storage.db'
            if rows(db, 'PRAGMA quick_check') != [('ok',)]:
                raise AssertionError(f'failed SQLite quick_check at C node {n}')
        expected = {f'ground-{i:06}.ts' for i in range(args.segments)}
        receipts = {f.name for f in (runtime/'node5/receipts').glob('*.adu')}
        if set(observed) != expected or receipts != {f'{i:06}-00000.adu' for i in range(args.segments)}:
            raise AssertionError('unexpected destination inventory')
        drops = (work/'node5.log').read_text(errors='replace').count('DEMO fault injection: dropped one CCS at node=5')
        if drops != int(args.drop_first_ccs):
            raise AssertionError(f'expected {int(args.drop_first_ccs)} dropped custody signal(s), saw {drops}')
        times = sorted(observed.values())
        return dict(relay=implementation, dropped_sink_signals=drops, segments=args.segments, custody_window=args.window, feeder_batch=args.batch,
                    ingress_bundles=(args.ingress_bundles or args.session_bundles) if implementation == 'rust' else None,
                    ingress_timeout_ms=(args.ingress_timeout_ms or 5000) if implementation == 'rust' else None,
                    rolling_window=args.rolling_window if implementation == 'rust' else None,
                    egress_timeout_ms=(args.egress_timeout_ms or 120000) if implementation == 'rust' and args.rolling_window else None,
                    rust_session_bundles=args.session_bundles if implementation == 'rust' else None,
                    security_profile=args.security_profile, ccs_format=args.ccs_format if implementation == "rust" else None,
                    relay_cpu_seconds=(current_ticks-ticks)/os.sysconf('SC_CLK_TCK'),
                    relay_peak_rss_bytes=rss, trace_enabled=implementation == 'rust' and not args.no_trace,
                    custody_retry_ms=30000, delivered_bytes=sum(f.stat().st_size for f in segments.iterdir()), drain_seconds=elapsed,
                    gate_to_publication_p95_seconds=times[math.ceil(len(times)*.95)-1],
                    rust_tcpcl_trace=phase_totals(rust/'core.log') if implementation == 'rust' and not args.no_trace else None,
                    observed_peak_custody=peak, final_custody=custody)


def main():
    """Generate a deterministic size mix, run both arms sequentially, and save results."""
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('integration', 'build'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--rolling-window', type=int, help='enable persistent Rust egress with 1 to 4096 unconfirmed offers')
    parser.add_argument('--egress-timeout-ms', type=int, help='absolute rolling session lifetime (default 120000 ms)')
    parser.add_argument('--session-bundles', type=int, choices=range(1, 33), default=8,
                        help='fixed offer cap without --rolling-window, also the default passive target')
    parser.add_argument('--ingress-bundles', type=int, help='Rust passive TCPCL burst, 1 to 4096')
    parser.add_argument('--ingress-timeout-ms', type=int, help='Rust absolute passive lifetime, keeping a 5000 ms exchange deadline')
    parser.add_argument('--segments', type=int, default=16)
    parser.add_argument('--window', type=int, default=32)
    parser.add_argument('--batch', type=int, default=8)
    parser.add_argument('--timeout', type=int, default=300)
    parser.add_argument('--port-base', type=int, default=39390)
    parser.add_argument('--drop-first-ccs', action='store_true', help='suppress one outbound custody signal at the C sink in each arm')
    parser.add_argument('--security-profile', choices=('bcb', 'experimental-combined'), default='bcb',
                        help='use BCB for strict runs, explicitly opt in to replay the two-BCB benchmark')
    parser.add_argument('--ccs-format', choices=('legacy', 'ccsds'), default='ccsds',
                        help='Rust upstream custody signal encoding. Select legacy only to reproduce the historical C triple.')
    parser.add_argument('--no-trace', action='store_true', help='disable Rust-only per-transfer timing for matched comparisons')
    parser.add_argument('--rust-first', action='store_true', help='reverse the order for a repeat')
    parser.add_argument('--run-dir', type=Path)
    args = parser.parse_args()
    if not ((args.rolling_window is None or 1 <= args.rolling_window <= 4096) and
            (args.egress_timeout_ms is None or (args.rolling_window and 1 <= args.egress_timeout_ms <= 4294967295)) and
            (args.ingress_bundles is None or 1 <= args.ingress_bundles <= 4096) and
            (args.ingress_timeout_ms is None or 1 <= args.ingress_timeout_ms <= 4294967295) and
            1 <= args.segments <= 100000 and 1 <= args.window and 1 <= args.batch and
            1024 <= args.port_base <= 65530 and args.timeout > 0):
        parser.error('invalid workload or port range')
    args.build = args.build.resolve()
    sys.path.insert(0, str(args.integration.resolve()/'demo'))
    work = args.run_dir.resolve() if args.run_dir else Path(tempfile.mkdtemp(prefix='native-relay-load-'))
    if args.run_dir:
        work.mkdir(mode=0o700, parents=True)
    print(f'Evidence directory: {work}', flush=True)
    segments = work/'segments'
    segments.mkdir()
    for i in range(args.segments):
        size = (1, 256, 1024, 4096)[i % 4]
        (segments/f'segment-{i:06}.ts').write_bytes(bytes((i+j)%256 for j in range(size)))
    results = []
    for implementation in (('rust', 'c') if args.rust_first else ('c','rust')):
        result = trial(args, work/implementation, implementation, segments)
        results.append(result)
        print(json.dumps(result), flush=True)
        (work/'results.json').write_text(json.dumps(results,indent=2)+'\n')


if __name__ == '__main__':
    main()
