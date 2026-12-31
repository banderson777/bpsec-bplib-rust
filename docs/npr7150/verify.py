# SPDX-License-Identifier: Apache-2.0
"""Check this evidence snapshot. Never assign mission applicability or approval."""
from reverse import reverse, key as test_key
import mcdc
import mission_drivers
import feature_witnesses
import faults
import decisions
import condition_delta
import isolate
import gpu
import gzip
import boundary
import feasibility
import variant
from rollup import summary as decision_summary
from comparison import compare
import argparse
import csv
import hashlib
import html
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parent
FILES = """README.md baseline.json matrix.csv roles.csv mission_drivers.py missions.json traces.csv records.csv changes.csv
dependencies.csv runs.csv tests.csv clippy.csv routes.csv mtls.txt toolchain.txt
collect.py verify.py rerun.sh coverage.sh analyze.sh screen.sh measure.py test_evidence.py mcdc.py mcdc.csv mcdc_vectors.csv
complexity/Cargo.toml complexity/Cargo.lock complexity/src/main.rs complexity.csv coverage.csv
instrumentation.csv llvm.txt reverse.csv reverse.py allocations.csv findings.csv qualify.sh extra.sh extra.sha256 repeat_cli.sh cli-repeats.sha256 faults.py faults.csv comparison.py comparison.csv endpoint.py endpoint.csv apps.sh probe.sh decisions.py decisions.csv
condition_delta.py condition_delta.csv priority.csv outside.csv outside_files.csv outside_paths.csv pilot.gz pilot.sha256 pilot_reference.gz
plain_dispatch.py plain.csv plain.gz plain.txt accelerator.sh accelerator.csv accelerator.gz accelerator.txt
feature_witnesses.py supplement.csv review.csv variant.py feasibility.py boundary.py boundary.rs boundary.csv boundary.gz reduced.csv reduced.gz window.py gpu.py gpu.sh cuda.gz cuda_host.txt cuda.txt cuda.csv cuda_decisions.csv isolate.py isolated.csv isolated.gz decision.sha256 observations.gz rollup.py decision_summary.csv complexity/src/decisions.rs complexity/src/runtime.in""".split()


def require(valid, detail):
    if not valid:
        raise ValueError(detail)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def rows(name):
    with (ROOT / name).open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def mapping(r):
    return (r['section'], r['id'], r['authority_A_to_E'], *(r[c] for c in 'ABCDE'),
            r['authority_F'], r['F'])


def check_appendix(path, matrix):
    """Match NASA Table 2 in a separately obtained NODIS HTML file."""
    page = path.read_text(encoding='utf-8')
    require('NPR 7150.2D' in page, 'wrong directive')
    table = page.split('Table 2. Requirements Mapping Matrix</b>', 1)[1].split('</table>', 1)[0]
    official = []
    for tr in re.findall('<tr[^>]*>(.*?)</tr>', table, re.S | re.I):
        cells = [' '.join(html.unescape(re.sub('<[^>]+>', ' ', td)).split())
                 for td in re.findall('<td[^>]*>(.*?)</td>', tr, re.S | re.I)]
        if cells and cells[1]:
            require(len(cells) == 12, 'unexpected NASA columns')
            official.append((cells[0], 'SWE-'+cells[1], *cells[3:9], *cells[10:]))
    require(official == list(map(mapping, matrix)), 'review Appendix C revision or parsing')


def check_mission_replays(replays):
    """Do not let the full run mask a missing per-procedure path."""
    observed = {row['trace']: set(row['site_operands'].split()) for row in replays}
    for label in ['BP11', *(f'LUNAR-{i}' for i in range(2, 11))]:
        require('1197.1' in observed.get(label, set()), 'wrong destination ' + label)
    require({'1183.1', '1183.2'} <= observed.get('T518', set()), 'alternate route identity')
    # The CLI may take the unavailable-provider path on development hosts.
    package = set('7.1 7.2 9.1 9.2 9.3 9.4 9.5 11.2 11.3 11.4 11.5 14.1 14.2 15.1 17.1 17.2'.split())
    require(package <= observed.get('T519', set()), 'key package replay and pinning')


def check_dispatch_replays(replays):
    expected = {
        'T538': '1577.1 1580.1 1586.1', 'T539': '1588.1', 'T541': '1456.1 1457.1 1464.1',
        'T542': '26.1 27.1 1366.1 1367.1', 'T547': '968.1', 'T549': '296.1 297.1',
        'T552': '696.1 697.1 698.1 705.1 705.2', 'T553': '733.1 734.1 734.2',
        'T554': '700.1', 'T555': '624.1 638.1', 'T559': '792.1 792.2 793.1',
        'T560': '792.1 792.2 793.1', 'T561': '1224.1', 'T562': '1231.1 1285.2 1286.2',
        'T564': '739.1',
    }
    observed = {r['trace']: set(r['site_operands'].split()) for r in replays}
    for label, pairs in expected.items():
        require(set(pairs.split()) <= observed.get(label, set()), 'dispatch replay '+label)


def check_recovery_replays(replays):
    # Require pairs achieved in one procedure here. Cross-test cases are
    # checked by reconstruction of the suite and its selected path ledger.
    expected = {
        'T568': '1075.1', 'T569': '1462.1', 'T570': '608.1', 'T571': '1189.1',
        'T572': '12.1', 'T573': '13.1', 'T574': '31.1 32.1 33.1 34.1',
        'T575': '1137.2', 'T576': '1357.1 1359.1', 'T577': '1260.1 1280.1',
        'T578': '299.1', 'T581': '669.2 686.1', 'T582': '724.1 724.2',
        'T583': '708.3 712.1 714.1 714.2 714.3 716.1 719.1 728.1 728.3 729.1',
        'T586': '699.2 702.2',
    }
    observed = {r['trace']: set(r['site_operands'].split()) for r in replays}
    for label, pairs in expected.items():
        require(set(pairs.split()) <= observed.get(label, set()), 'recovery replay '+label)


def check_resilience_replays(replays):
    # Require observed pairs in these specific tests. Pairs requiring
    # different procedures stay in the aggregate baseline comparison.
    expected = {
        'T587': '1329.1 1331.1', 'T590': '1916.1 1916.2',
        'T591': '996.1 996.2 998.1 1024.2', 'T596': '750.1 750.2',
        'T600': '723.1 732.1', 'T601': '554.2', 'T602': '554.2',
        'T603': '786.2', 'T604': '786.2', 'T605': '298.2',
    }
    observed = {r['trace']: set(r['site_operands'].split()) for r in replays}
    for label, pairs in expected.items():
        require(set(pairs.split()) <= observed.get(label, set()), 'resilience replay '+label)


def check_contact_replays(replays):
    # Require observed pairs in these specific tests. Pairs requiring
    # different procedures stay in the aggregate baseline comparison.
    expected = {
        'T608': '632.1 635.1', 'T609': '750.4', 'T610': '554.1', 'T611': '554.1',
        'T612': '786.1', 'T613': '786.1', 'T614': '298.1', 'T615': '1191.1',
    }
    observed = {r['trace']: set(r['site_operands'].split()) for r in replays}
    for label, pairs in expected.items():
        require(set(pairs.split()) <= observed.get(label, set()), 'contact replay '+label)


def verify(args):
    bundle = {name: (ROOT/name).read_bytes() for name in FILES}
    # A historical evidence export must package the exact tools that measured it.
    # A standalone export already has those bytes under their original names.
    if (ROOT/'historical').is_dir():
        for name in ('probe.sh', 'complexity/src/runtime.in'):
            bundle[name] = (ROOT/'historical'/(name+'.txt')).read_bytes()
    base = json.loads(bundle['baseline.json'])
    tar = ROOT / 'source.tar'
    if tar.is_file():
        raw = tar.read_bytes()
    else:
        raw = subprocess.check_output(['git', 'archive', '--format=tar', base['rust_commit']], cwd=ROOT.parents[1])
    require(digest(raw) == base['archive_tar_sha256'], 'wrong archive or Git archive format')
    bundle['source.tar'] = raw
    sums = ''.join(f'{digest(b)}  {name}\n' for name, b in sorted(bundle.items()))
    if tar.is_file():
        require((ROOT/'SHA256SUMS').read_text() == sums, 'package content changed')
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as tf:
        previous = tf.extractfile('docs/npr7150/complexity.csv').read().decode()
        before = list(csv.DictReader(io.StringIO(tf.extractfile('docs/npr7150/decisions.csv').read().decode())))
        previous_priority = list(csv.DictReader(io.StringIO(
            tf.extractfile('docs/npr7150/priority.csv').read().decode())))
        prior_tests = list(csv.DictReader(io.StringIO(tf.extractfile('docs/npr7150/tests.csv').read().decode())))
        for tool in ('probe.sh','variant.py','apps.sh','endpoint.py','window.py','gpu.sh','gpu.py','qualify.sh','coverage.sh','decisions.py',
                     'complexity/src/main.rs','complexity/src/decisions.rs','complexity/src/runtime.in'):
            require(tf.extractfile('docs/npr7150/'+tool).read()==bundle[tool],tool)
        files = {f.name for f in tf if f.isfile()}
        source = {p: tf.extractfile(p).read().decode().splitlines() for p in files if p.endswith('.rs')}
        require(digest(tf.extractfile('Cargo.lock').read()) == base['lock_sha256'], 'Cargo.lock')
    matrix = rows('matrix.csv')
    ids = {r['id'] for r in matrix}
    roles = rows('roles.csv')
    other = {r['id'] for r in roles}
    require(len(matrix) == len(ids) == 100 and len(roles) == len(other) == 30 and
            not ids.intersection(other), 'SWE inventory')
    require([sum(r[c] == 'X' for r in matrix) for c in 'ABCDEF'] == [100,100,92,64,12,65],
            'class markings')
    if args.appendix_c:
        check_appendix(args.appendix_c, matrix)
    records = rows('records.csv')
    keys = {r['key'] for r in records}
    require(len(keys) == len(records), 'duplicate record')
    for r in records:
        path = r['path']
        require(path in FILES or (path.startswith('source/') and path[7:] in files), path)
    for r in matrix:
        refs = set(r['records'].split())
        require(refs <= keys and r['evidence_state'] == ('Supporting' if refs else 'Open')
                and r['applicability'] == 'Pending' and not r['approval_reference'], r['id'])
    tests = rows('tests.csv')
    observed = set()
    for r in tests:
        key = r['package'], r['target'], r['name']
        require(r['result'] in ('ignored','ok') and r['executions_run1'] == r['executions_run2']
                and int(r['executions_run1']) > 0, key)
        if r['result'] == 'ok':
            observed.add(key)
    require(len(tests) == 617 and len(observed) == 612 and
            sum(r['result']=='ignored' for r in tests) == 5, 'test inventory')
    for run in rows('runs.csv')[:2]:
        require(int(run['passed_events']) ==
                sum(int(t['executions_run1']) for t in tests if t['result']=='ok') and
                run['ignored_events'] == '5', 'run counts')
    traces = rows('traces.csv')
    drivers = json.loads(bundle['missions.json'])
    mission_drivers.validate(drivers)
    require({t['id'] for t in traces if t['result']=='ignored'} ==
            {key for ids in drivers['drivers'].values() for key in ids}, 'ignored test drivers')
    inventory = {test_key(t):t['result'] for t in tests}
    require(len(traces)==len({r['id'] for r in traces})==len(tests)
            and {test_key(r):r['result'] for r in traces}==inventory
            and len(prior_tests)==606 and all(inventory.get(test_key(t))==t['result'] for t in prior_tests),
            'full trace inventory and outcome consistency')
    for r in traces:
        require(r['behavior'].strip() and r['implementation'] in files and set(r['SWE_links'].split()) <= ids and
                r['result'] in ('ok','ignored'), r['id'])
    decision_traces = [t for t in traces if 'SWE-219' in t['SWE_links'].split()]
    require(len(decision_traces) == 14 and
            {t['implementation'] for t in decision_traces} == mcdc.SOURCES and
            all(t['name'].split('::')[-1].startswith('mcdc_') for t in decision_traces),
            'MC/DC trace inventory')
    require(len(rows('mcdc_vectors.csv')) == 480 and len(rows('mcdc.csv')) == 106,
            'MC/DC measurement inventory')
    require(mcdc.evaluate(rows('mcdc_vectors.csv'),
                          {p:'\n'.join(source[p]) for p in mcdc.SOURCES}).encode()
            == bundle['mcdc.csv'], 'MC/DC witnesses do not match executions')
    injected = {t['id']:t['name'] for t in traces if t['name'].split('::')[-1].startswith('fault_')}
    require(injected == faults.CASES, 'fault regression inventory')
    repeats = rows('faults.csv')
    require(len(repeats) == faults.REPEATS, 'fault run count')
    for i, r in enumerate(repeats, 1):
        require(r['log'] == f'faults/pass{i}.log' and re.fullmatch('[a-f0-9]{64}', r['sha256'])
                and all(r[case]=='1' for case in faults.CASES), 'fault repetition')
    require({'ltp::mcdc_sender_decisions','ltp::mcdc_receive_decisions','transmission::mcdc_contact_decisions',
             'custody_cli_replays_and_drains_to_durable_sink',
             'lunar_cli_delivers_over_contact_and_checks_crc'} <=
            {t[2] for t in observed}, 'missing decision or standalone test')
    require(not rows('clippy.csv'), 'unresolved Clippy diagnostics')
    require([(r['log'], r['passed_events'], r['ignored_events']) for r in rows('runs.csv')] ==
            [('test1.log','617','5'),('test2.log','617','5'),('doc.log','3','0'),
             ('minimal.log','42','0')], 'unexpected run totals')
    require(len({test_key(t) for t in tests}) == len(tests), 'duplicate test identity')
    allocations = rows('allocations.csv')
    parents = {r['parent']: r for r in allocations}
    findings = rows('findings.csv')
    defects = {r['id'] for r in findings}
    commits = {r['commit'][:7] for r in rows('changes.csv')}
    require(len(parents) == len(allocations) == 11 and len(findings) == len(defects) == 5 and
            all(r['change'] in commits for r in findings), 'broken allocation or finding')
    coverage = rows('coverage.csv')
    covered = {r['file']: int(r['covered']) for r in coverage}
    require(len(covered) == len(coverage) == 77 and
            set(covered) == {p for p in files if p.endswith('.rs') and
                             p.startswith(('src/','crypto/src/','bpsec-kem/src/','examples/','cuda-gcm/'))},
            'source inventory')
    for r in coverage:
        lines = int(r['lines'])
        missing = set()
        for run in r['missed_lines'].split():
            bounds = list(map(int,run.split('-')))
            require(1 <= bounds[0] <= bounds[-1] <= len(source[r['file']]),run)
            missing.update(range(bounds[0],bounds[-1]+1))
        if r['file']=='src/bin/lunar_node.rs':
            require(int(r['covered']) >= 140 and missing.isdisjoint({73,159,161,162,163,282}),
                    'lunar retry lines')
        require(0 <= int(r['covered']) == lines-len(missing) and
                r['status'] == ('mapped' if lines else 'unmeasured'),r['file'])
    require(len(rows('instrumentation.csv')) == 4 and
            all(re.fullmatch('[0-9a-f]{64}',r['sha256']) for r in rows('instrumentation.csv')),
            'instrumentation hashes')
    require([line.split()[1] for line in bundle['extra.sha256'].decode().splitlines()
             if re.fullmatch(r'[a-f0-9]{64}  [a-z0-9.-]+',line)] ==
            ['check-stcp.log','check-tcpcl.log','check-epp.log','check-ltp.log','standalone-plain.log'],
            'missing extra run')
    repeat_logs = bundle['cli-repeats.sha256'].decode().splitlines()
    require(len(repeat_logs) == 10 and all(
        re.fullmatch(r'[0-9a-f]{64}  cli-repeats/pass' + str(i) + r'\.log', line)
        for i,line in enumerate(repeat_logs,1)), 'standalone CLI repetitions')
    require(rows('endpoint.csv') == [
        dict(mode=mode, records='18', bytes_each='4096', payload_bytes='73728',
             receipts='18', eof='1', result='ok') for mode in ('serial','pipeline','pq-restart','ack-reset')],
            'missing full endpoint delivery')
    sites = rows('decisions.csv')
    expected_logs = ['probe.log','sites.csv','observations.log','chain.csv',
                     'instrumented/chain.csv','probe/chain.csv']
    logs = bundle['decision.sha256'].decode().splitlines()
    require([line[66:] for line in logs if re.match('[0-9a-f]{64}  ',line)] == expected_logs
            and len(logs)==len(expected_logs), 'probe evidence digests')
    raw_sites = io.StringIO()
    writer = csv.writer(raw_sites,lineterminator='\n')
    writer.writerow(decisions.HEADER)
    writer.writerows([[s[k] for k in decisions.HEADER] for s in sites])
    require(len(sites)==2029 and digest(raw_sites.getvalue().encode())==logs[1][:64],
            'site manifest')
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:') as tf:
        src = {p:tf.extractfile(p).read() for p in {r['file'] for r in sites}}
    observations = gzip.decompress(bundle['observations.gz'])
    require(digest(observations)==logs[2][:64], 'unmatched observations')
    events = csv.reader(io.StringIO(observations.decode('ascii')))
    require(len(list(feasibility.review(sites)))==2,'coupled operand review')
    rendered = decisions.render(sites,events,src)
    require(rendered.encode()==bundle['decisions.csv'] and
            list(csv.DictReader(io.StringIO(rendered)))==sites and
            decision_summary(sites).encode()==bundle['decision_summary.csv'],
            'decision outcomes, pairs or summary')
    # The initial run showed a missing older-offer fallback. Recompute
    # differences on the matching site map without pooling observations.
    initial = gzip.decompress(bundle['pilot.gz'])
    manifest = bundle['pilot.sha256'].decode().splitlines()
    require(manifest[1]==logs[1] and manifest[2]==digest(initial)+'  observations.log',
            'initial probe provenance')
    pilot = decisions.render(sites,csv.reader(io.StringIO(initial.decode('ascii'))),src)
    reference = gzip.decompress(bundle['pilot_reference.gz'])
    require(digest(reference)=='6c85d28e3d160bc5c9de722f88b79f97dbae16ab4d04efe7d88cee254b5455dd',
            'historical repeat provenance')
    historical = decisions.render(sites,csv.reader(io.StringIO(reference.decode('ascii'))),src)
    change = condition_delta.compare(list(csv.DictReader(io.StringIO(pilot))),
                                     list(csv.DictReader(io.StringIO(historical))))
    transitions = {(r['site'],r['operand'],r['change']) for r in csv.DictReader(io.StringIO(change))
                   if r['change'] in ('gained','lost')}
    require(transitions=={('1517','1','gained'),('1527','3','gained'),('644','1','lost')},
            'initial to final probe differences')
    delta = condition_delta.compare(before,sites)
    require(delta.encode()==bundle['condition_delta.csv'] and
            list(csv.DictReader(io.StringIO(delta)))==rows('condition_delta.csv'),
            'condition movement')
    moved = rows('condition_delta.csv')
    require(len(moved)==2315 and sum(not r['previous_pair'] for r in moved)==144,
            'candidate baseline')
    require(sum(r['change']=='gained' for r in moved)==12 and not any(r['change']=='lost' for r in moved),
            'primary comparison to the published baseline')
    require(sites[1517]['status']==sites[1527]['status']=='complete', 'staged custody group coverage')
    events = csv.reader(io.StringIO(gzip.decompress(bundle['isolated.gz']).decode('ascii')))
    replay = isolate.summarize(sites,traces,events)
    require(replay.encode()==bundle['isolated.csv'] and
            list(csv.DictReader(io.StringIO(replay)))==rows('isolated.csv'),
            'isolated case summaries')
    device = gzip.decompress(bundle['cuda.gz'])
    manifest = bundle['cuda_host.txt'].decode().splitlines()
    require(logs[1][:64]+'  sites.csv' in manifest and
            digest(device)+'  events' in manifest and
            base['lock_sha256']+'  Cargo.lock' in manifest and
            'test qualification::gpu_configuration_boundaries ... ok' in manifest and
            'test qualification::gpu_group_rejects_unmatched_inputs ... ok' in manifest and
            'test qualification::gpu_open_stops_before_admission_on_invalid_group ... ok' in manifest,
            'CUDA run identity')
    cuda_ledger = gpu.ledger(sites,csv.reader(io.StringIO(device.decode('ascii'))),src)
    require(cuda_ledger.encode()==bundle['cuda_decisions.csv'] and
            list(csv.DictReader(io.StringIO(cuda_ledger))) == rows('cuda_decisions.csv'),
            'CUDA endpoint ledger')
    cuda_results = gpu.counters(bundle['cuda.txt'].decode())
    require(cuda_results.encode() == bundle['cuda.csv'] and
            list(csv.DictReader(io.StringIO(cuda_results)))==rows('cuda.csv'), 'CUDA execution counters')
    require(sites[1192]['file']=='src/bin/lunar_node.rs' and sites[1192]['shape']=='|xx'
            and sites[1192]['status']=='complete', 'lunar contact regression')
    events = csv.reader(io.StringIO(gzip.decompress(bundle['reduced.gz']).decode('ascii')))
    reduced = variant.ledger(sites,events,src)
    require(reduced.encode()==bundle['reduced.csv'] and
            list(csv.DictReader(io.StringIO(reduced)))==rows('reduced.csv'), 'STCP-only paths')
    events = csv.reader(io.StringIO(gzip.decompress(bundle['boundary.gz']).decode('ascii')))
    injected = boundary.ledger(sites,events,src)
    require(injected.encode()==bundle['boundary.csv'] and
            list(csv.DictReader(io.StringIO(injected)))==rows('boundary.csv'), 'boundary replay')
    priority = condition_delta.priority(moved,rows('isolated.csv'),rows('cuda_decisions.csv'),previous_priority,rows('reduced.csv'),rows('boundary.csv'))
    require(priority.encode()==bundle['priority.csv'] and
            list(csv.DictReader(io.StringIO(priority)))==rows('priority.csv'),
            'priority condition evidence')
    # Three pairs span procedures within one instrumented CPU configuration.
    expected = {('T464','257','1','0'), ('T467','257','2','1'),
                ('T466','888','6','0'), ('T467','888','10','1'),
                ('T466','941','6','0'), ('T467','941','10','1')}
    data = gzip.decompress(bundle['isolated.gz']).decode('ascii')
    require(expected <= set(map(tuple,csv.reader(io.StringIO(data)))), 'cross-test paths')
    outside = condition_delta.outside(moved,rows('isolated.csv'),rows('cuda_decisions.csv'),
                                      rows('reduced.csv'),sites,src)
    for name, text in [('outside.csv',outside),
                       ('outside_files.csv',condition_delta.by_file(moved,rows('outside.csv')))]:
        require(text.encode()==bundle[name] and list(csv.DictReader(io.StringIO(text)))==rows(name),
                'flight backlog reconciliation '+name)
    supplements = feature_witnesses.reproduce(bundle, sites, src, rows('outside.csv'))
    for name, text in supplements.items():
        require(text.encode()==bundle[name], 'separate build evidence '+name)
    check_dispatch_replays(rows('isolated.csv'))
    check_recovery_replays(rows('isolated.csv'))
    check_resilience_replays(rows('isolated.csv'))
    check_contact_replays(rows('isolated.csv'))
    selected = {r['trace'] for r in rows('isolated.csv')}
    previous_keys = {test_key(p) for p in prior_tests}
    added = [t for t in traces if test_key(t) not in previous_keys]
    require(len(added)==11 and all(t['result']=='ok' and t['id'] in selected and
            'contact_checks::' in t['name'] for t in added), 'new flight test isolation')
    check_mission_replays(rows('isolated.csv'))
    attribution = condition_delta.replay_paths(sites, rows('outside.csv'), csv.reader(io.StringIO(data)),
                                               {t['id'] for t in added})
    require(attribution.encode()==bundle['outside_paths.csv'] and
            list(csv.DictReader(io.StringIO(attribution)))==rows('outside_paths.csv'), 'replay attribution')
    # Keep prior guarantees while allowing a new choice of primary witness.
    former = {(p['site'],p['operand']) for p in previous_priority if p['current_pair']}
    reviewed = rows('priority.csv')
    retained = [r for r in reviewed if r['change']=='retained']
    require(len(former)==13 and {(r['site'],r['operand']) for r in retained}==former
            and {r['site'] for r in retained if not r['isolated_pairs']} <= {'257','888','941'}
            and sum(bool(r['stcp_build_pair']) and not r['current_pair'] for r in reviewed)==7,
            'priority replay regression')
    scores = rows('complexity.csv')
    require(len(scores) == 2122 and max(int(r['score']) for r in scores) == 15,
            'complexity inventory')
    prior = list(csv.DictReader(io.StringIO(previous)))
    require(prior == scores and
            compare(prior, scores).encode() == bundle['comparison.csv'], 'complexity comparison')
    ltp = [r for r in scores if r['file']=='src/ltp.rs']
    require(ltp and max(int(r['score']) for r in ltp) <= 15, 'LTP complexity')
    for r in scores:
        require(r['file'] in covered and 1 <= int(r['start']) <= int(r['end']) <= len(source[r['file']])
                and int(r['score']) > 0 and r['disposition'] ==
                ('review' if int(r['score'])>15 else 'screened'),r)
    require(set(parents) == {r['parent_requirement'] for r in traces} and
            defects == {r['defect_links'] for r in traces} - {'Pending'}, 'orphan finding or parent')
    for r in traces:
        require(r['parent_requirement'] in parents, r['id'])
        a = parents[r['parent_requirement']]
        path, line = r['test_source'].rsplit(':',1)
        require(a['review']=='Proposed' and a['hazard']==r['hazard_links'] and
                a['design']==r['design'] and covered[r['implementation']] > 0 and
                'SWE-052' in r['SWE_links'].split() and int(line)>0 and
                re.search(r'\bfn\s+'+re.escape(r['name'].split('::')[-1])+r'\s*\(',
                          source[path][int(line)-1]), r['id'])
    require(bundle['reverse.csv'] == reverse(rows).encode(), 'regenerate inverse trace index')
    routes = rows('routes.csv')
    require(len(routes) == len({(r['cla'],r['source'],r['sink']) for r in routes}) == 41 and
            all('Rust' in (r['source'],r['sink']) and r['status']=='pass' and
                r['payload_crc']=='48' and r['delivered']=='49' for r in routes), 'route evidence')
    require(bundle['mtls.txt'].count(b' rejected') == 9 and bundle['mtls.txt'].count(b'"ready"') == 3,
            'TLS controls')
    selected = [r for r in matrix if not args.software_class or r[args.software_class]=='X']
    count = sum(bool(r['records']) for r in selected)
    print(f'{len(selected)} rows in view, {count} supporting, {len(selected)-count} open. '
          'No approvals inferred.')
    candidate = [r for r in sites if r['scope']=='candidate']
    counts = [sum(int(r[k]) for r in candidate) for k in ('demonstrated','conditions')]
    print(f'Verified {len(observed)} distinct passes, 5 ignored, {len(traces)} traces, '
          f'5 driver-only passes, 106 scoped unit witnesses, {counts[0]}/{counts[1]} candidate condition pairs, 41 historical Rust routes.')
    if args.output:
        with ZipFile(args.output, 'x', compression=ZIP_DEFLATED) as z:
            for name, data in sorted(bundle.items()):
                z.writestr(name, data)
            z.writestr('SHA256SUMS', sums)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--appendix-c', type=Path, help='local NASA Appendix C HTML')
    parser.add_argument('--software-class', choices=list('ABCDEF'), help='view one class, no tailoring')
    parser.add_argument('--output', type=Path, help='new evidence ZIP with the tested source')
    verify(parser.parse_args())
