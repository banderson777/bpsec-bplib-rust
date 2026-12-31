# SPDX-License-Identifier: Apache-2.0
"""Collect supplemental per-procedure paths after the main decision run."""
import csv
import gzip
import io
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'npr7150'))
from collect import check
from decisions import evaluate, witnesses

ROOT = Path(__file__).resolve().parents[1]/"npr7150"


def cases(traces):
    """Select exact test targets, including repeat schedules and endpoint drivers."""
    ids = [f'T{i}' for i in [394,450,*range(461,617)]]
    items = {r['id']:r for r in traces}
    # Cargo reports both library targets as src/lib.rs. Resolve the
    # workspace member before looking up the instrumented executable.
    selected = []
    for key in ids:
        item = items[key]
        prefix = 'crypto/' if item['package'] == 'bpsec-crypto' else ''
        selected.append((key, prefix + item['target'], item['name']))
    # Later reviews also replay the loader control,
    # four-byte frame boundary and all new CPU procedures from its own traces.
    if 'T625' in items:
        last = 637 if 'T637' in items else 633
        procedures = ['T366', 'T390', *(f'T{i}' for i in range(625,last+1))]
        if 'T646' in items:
            procedures.extend(['T382', 'T439', *(f'T{i}' for i in range(638,647))])
        if 'T648' in items:
            procedures.extend(['T455', 'T647', 'T648'])
        if 'T652' in items:
            procedures.extend(['T649', 'T650', 'T651', 'T652'])
        if 'T654' in items:
            procedures.extend(['T653', 'T654'])
        if 'T657' in items:
            procedures.extend(['T655', 'T656', 'T657'])
        for key in procedures:
            item = items[key]
            prefix = 'crypto/' if item['package'] == 'bpsec-crypto' else ''
            selected.append((key, prefix + item['target'], item['name']))
    stop, = [row for row in selected if row[2] == 'recovery::ingress_shutdown_and_rebind']
    # Explicit older-offer and empty-peer transitions must be reproducible.
    selected.extend((f'GROUP-{i}', items['T485']['target'], items['T485']['name'])
                    for i in range(2,11))
    selected.extend((('DB09' if i==1 else f'SINGLE-{i}'),items['DB09']['target'],items['DB09']['name'])
                    for i in range(1,11))
    # Keep both signed-chain schedules individually attributable.
    for key in ('T384','T411'):
        selected.extend((key if i == 1 else f'{key}-{i}', items[key]['target'],
                         items[key]['name']) for i in range(1,6))
    worker, = [row for row in selected if row[2].endswith('::idle_response_worker_stops_with_queue_connected')]
    selected.extend((f'REPLY-{i}',*worker[1:]) for i in range(2,11))
    # The test adapter uses the same source as the ordinary provider crate.
    selected.extend([
        ('T617','tests/endpoint_policy.rs','endpoint_policy_binds_both_nodes'),
        ('T618','tests/endpoint_policy.rs','transit_pair_is_pinned_before_admission'),
        ('T619','examples/cfs_bpnode_app.rs','configured_pairs::endpoint_identity_is_local_policy'),
        ('T620','bpsec-kem/src/lib.rs','qualification::provider_contract_and_recovery'),
        ('T621','crypto/src/lib.rs','bpk1::contract::reject_short_signatures_before_publication'),
        ('T622','src/lib.rs','bib::flight_checks::bind_primary_to_decoded_subject'),
        ('T623','examples/cfs_bpnode_app.rs','egress::graph_boundary::interrupted_dispatch_preserves_ownership'),
        ('T624','examples/cfs_bpnode_app.rs','egress::graph_boundary::expired_dispatch_sends_no_transfer'),
    ])
    return selected + [(f'STOP-{i}',*stop[1:]) for i in range(2,11)] + [
        *[(f'WINDOW-{i}','full_endpoint','sixteen queued transfers and EOF') for i in range(1,4)],
        ('ENDPOINT','full_endpoint','serial + pipeline + pq-restart + ack-reset'),
        *[(('BP11' if i==1 else f'LUNAR-{i}'),items['BP11']['target'],items['BP11']['name'])
          for i in range(1,11)]]


def summarize(sites, traces, events):
    """Recheck isolated observations independently of pooled witness selection."""
    # Source anchors for the two reviewed inventories. Each assertion below
    # still requires the corresponding location and observed paths.
    if any(r['id']=='T646' for r in traces):
        stop_line, response, reply_line, window, window_line = '3197', 936, '1635', 351, '733'
        # The handoff recheck moves the signed response loop by thirty-three lines.
        if any(r['id']=='T648' for r in traces):
            reply_line = '1668'
        if any(r['id']=='T652' for r in traces):
            stop_line = '3233'
        if any(r['id']=='T657' for r in traces):
            stop_line = '3258'
            # The TCPCL release helper moves the unchanged stop check.
            stop = sites[250]
            if (stop.get('start'), stop.get('end'), stop.get('expression_sha256')) == (
                    '114808', '114847', '6fbe87b2fe21077bcced1886857a51f360a5c0ac7350ccf3671aaf5327d44d39'):
                stop_line = '3285'
            # Splitting selection from timed custody arming moved the same
            # signed-response loop. Accept only the reviewed expression/span.
            row = sites[response]
            if (row.get('start'), row.get('end'), row.get('expression_sha256')) == (
                    '60225', '60282', '9f0b008ea70bd0292972dbdc8b5c2373238775b377173b1007955f9e30ef83ff'):
                reply_line = '1675'
        lunar, admission, group = 1196, 1525, 1535
    else:
        stop_line, response, reply_line, window, window_line = '3182', 935, '1620', 352, '725'
        lunar, admission, group = 1195, 1524, 1534
    counts = {}
    seen = {}
    exits = {}
    replies = {}
    entered = {}
    for key, index, bits, outcome in events:
        i, bits = int(index), int(bits)
        check(0 <= i < len(sites) and bits >= 0, 'unknown isolated observation')
        shape = sites[i]['shape']
        n = shape.count('x')
        check(n and not bits >> (2*n), 'invalid isolated vector size')
        v = ''.join('-01?'[(bits >> (2*j)) & 3] for j in range(n))
        check(evaluate(shape,v)==int(outcome), 'isolated result')
        if i == 250 and v == '0' and outcome == '1':
            exits[key] = exits.get(key,0) + 1
        if i == response and v == '1' and outcome == '1':
            entered[key] = entered.get(key,0)+1
        if i == response and v == '0' and outcome == '0':
            replies[key] = replies.get(key,0)+1
        seen.setdefault(key,{}).setdefault(i,set()).add(v)
        counts[key] = counts.get(key,0)+1
    out = io.StringIO()
    writer = csv.writer(out,lineterminator='\n')
    writer.writerow('trace target procedure events candidate_sites independent_conditions site_operands'.split())
    expected = cases(traces)
    check(set(seen)=={case[0] for case in expected}, 'isolated case inventory')
    for key,target,name in expected:
        if name == 'recovery::ingress_shutdown_and_rebind':
            # Each of two generations has two workers. Each branch exits its loop.
            check(sites[250]['file'] == 'examples/cfs_bpnode_app.rs' and
                  sites[250]['line'] == stop_line and sites[250]['shape'] == '!x' and
                  exits.get(key,0) >= 4, 'missing listener shutdown observation')
        candidate = [i for i in sorted(seen[key]) if sites[i]['scope']=='candidate']
        pairs = [f'{i}.{j+1}' for i in candidate
                 for j in sorted(witnesses(sites[i]['shape'],seen[key][i]))]
        if name.endswith('::idle_response_worker_stops_with_queue_connected'):
            check(sites[response]['file']=='examples/support/secure_epp.rs' and
                  sites[response]['line']==reply_line and sites[response]['shape']=='x' and
                  entered.get(key,0) >= 2 and replies.get(key,0) >= 2 and f'{response}.1' in pairs,
                  'missing signed response shutdown')
        if key.startswith('WINDOW-'):
            check(sites[window]['file'] == 'examples/full_endpoint.rs' and
                  sites[window]['line'] == window_line and f'{window}.1' in pairs,
                  'missing receive window boundary')
        if name == 'lunar_cli_delivers_over_contact_and_checks_crc':
            check(sites[lunar]['file']=='src/bin/lunar_node.rs' and
                  {f'{lunar}.1',f'{lunar}.2'} <= set(pairs), 'missing lunar hold or contact')
        writer.writerow([key,target,name,counts[key],len(candidate),len(pairs),' '.join(pairs)])
    # Check all ten staged-group passes separately so a fast-path-only run
    # cannot borrow its missing fallback path from a different execution.
    for i in range(1,11):
        key = 'T485' if i==1 else f'GROUP-{i}'
        single = 'DB09' if i==1 else f'SINGLE-{i}'
        # T485 deliberately stages two dispatches. Only DB09 exercises the
        # singleton guard. Never credit either procedure with the other's paths.
        group_paths = seen[key].get(group,set())
        single_paths = seen[single].get(group,set())
        check(sites[admission]['file']==sites[group]['file']=='src/host_custody.rs' and
              sites[admission]['shape']=='x' and sites[group]['shape']=='&&xxx' and
              set(witnesses('x',seen[key].get(admission,())))=={0} and
              {'10-', '110', '111'} <= group_paths and '0--' in single_paths and
              set(witnesses('&&xxx',group_paths | single_paths))=={0,1,2},
              'missing staged custody group path '+key)
    return out.getvalue()


def run(out, folder='isolated', trace_path=ROOT/'traces.csv'):
    """Build the probed targets and record event boundaries after each isolated exit."""
    work = out/folder
    work.mkdir()
    probe = out/'probe'
    raw = work/'events'
    env = dict(os.environ, DECISION_FILE=str(raw), CARGO_TARGET_DIR=str(out/'isolated'/'target'),
               CARGO_BUILD_JOBS='2', RUSTFLAGS='-A unused-parens')
    flags = ['--locked','--offline','--features','epp,ltp,spp,pq','--message-format=json']
    def build(*args):
        """Resolve Cargo executable paths by source target for this one probe tree."""
        result = subprocess.run(['cargo',*args,*flags],cwd=probe,env=env,check=True,
                                stdout=subprocess.PIPE,text=True)
        paths = {}
        for line in result.stdout.splitlines():
            obj = json.loads(line)
            # Integration tests also build non-test binaries at the same source path.
            if obj.get('executable') and (args[0] != 'test' or obj['profile']['test']):
                path = Path(obj['target']['src_path']).resolve().relative_to(probe.resolve())
                paths[str(path)] = obj['executable']
        return paths

    examples = ['full_endpoint', 'cfs_bpnode_app', 'cfs_stcp_app', 'host_bib',
                'cfs_stcp_peer', 'tcpcl_relay', 'cfs_stcp_smoke']
    targets = build('test', '--no-run', '--workspace', '--test', 'standalone', '--test', 'provider_contract', '--test', 'endpoint_policy', '--lib', '--bin', 'lunar_node', '--bin', 'custody_node',
                    *(arg for name in examples for arg in ('--example', name)))
    app = build('build','--example','full_endpoint')['examples/full_endpoint.rs']
    with trace_path.open() as f:
        traces = list(csv.DictReader(f))
    with (out/'summary/decisions.csv').open() as f:
        sites = list(csv.DictReader(f))
    output = io.StringIO()
    writer = csv.writer(output,lineterminator='\n')
    raw.touch(exist_ok=False)
    with raw.open() as stream:
        for key,target,name in cases(traces):
            if key == 'ENDPOINT':
                command = [sys.executable,str(ROOT/'endpoint.py'),app,str(work/'endpoint.csv')]
            elif key.startswith('WINDOW-'):
                command = [sys.executable,str(ROOT/'window.py'),app]
            else:
                command = [targets[target],'--exact',name,'--test-threads=1']
            log = work/(key+'.log')
            with log.open('x') as f:
                subprocess.run(command,cwd=probe,env=env,stdout=f,stderr=subprocess.STDOUT,
                               check=True,timeout=150)
            if key == 'ENDPOINT':
                check((work/'endpoint.csv').read_bytes()==(out/'summary/endpoint.csv').read_bytes(),key)
            elif key.startswith('WINDOW-'):
                check('Verified full receive window and EOF' in log.read_text(),key)
            else:
                check('test result: ok. 1 passed; 0 failed; 0 ignored;' in log.read_text(),key)
            # All subprocesses for this case have stopped before reading its suffix.
            for event in csv.reader(stream):
                writer.writerow([key,*event])
            print('passed',key,flush=True)
    data = output.getvalue()
    (work/'isolated.gz').write_bytes(gzip.compress(data.encode('ascii'),mtime=0))
    result = summarize(sites,traces,csv.reader(io.StringIO(data)))
    (work/'isolated.csv').write_text(result)


if __name__ == '__main__':
    run(Path(sys.argv[1]).resolve())
