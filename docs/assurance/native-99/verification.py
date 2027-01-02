# SPDX-License-Identifier: Apache-2.0
"""Validate the fixed observer, same-image trials and focused pressure repetitions."""
from collections import defaultdict
import gzip
import json
from unittest.mock import patch

import burst_ledger as prior
from score_native import check, paths, save, unpack
from fast import TARGETS
from pressure import REQUIRED

original = prior.validate


def validate(mode, case):
    """Require both isolated snapshots, then reuse every payload and store invariant."""
    row = case['source']
    result = dict(row['result'])
    check(result.pop('external_reads') == [[0, 0], [0, 0]], 'missing rollback checks')
    original(mode, dict(case, source=dict(row, result=result)))


def trials(folder, dest, base, sites):
    """Use the historical binary and its own enabled sites for each of the 240 trials."""
    history = unpack(folder.parent/'native-98/native.json.gz')
    data = unpack(folder/'ltp-repeat.json.gz')
    order = [(n,role,port,i) for n,role,port in TARGETS for i in range(1,81)]
    check([(r['name'],r['wrapper'],r['port'],r['trial']) for r in data]==order, 'trial census')
    results = []
    for row in data:
        name, role = row['name'], row['wrapper']
        check(row['module']==history[name][role]['module'], 'original ELF')
        check(row['elapsed_us']>0 and row['load']>=0 and 'failure' not in row,'trial status')
        validate('ltp',row['case'])
        for item in row['case'].values():
            paths(item,sites,set(history[name]['sites']),defaultdict(set))
        results.append([name,role,row['trial'],row['module'],row['port'],row['elapsed_us'],row['load']])
    save(dest/'ltp-repeat.csv','configuration wrapper trial module_sha256 port elapsed_us load_1m',results)


def pressure(folder, dest):
    """Check every process separately. These observations do not change the workspace score."""
    summary = []
    for host in ['alma','wsl']:
        with gzip.open(folder/(host+'-pressure.jsonl.gz'),'rt') as stream:
            rows = [json.loads(s) for s in stream]
        check(len(rows)==100 and len({r['binary'] for r in rows})==1, 'pressure inventory')
        for i, row in enumerate(rows,1):
            check(row['trial']==i and row['workers']==(1 if i<=50 else 4),'trial order')
            counts = row['hits']
            check(REQUIRED<=counts.keys() and all(type(n) is int and n>0 for n in counts.values()),
                  'missing egress retry')
            check(set(counts)<=REQUIRED|{'635,9,1'}, 'unexpected bits')
            for key in ['events','binary']:
                check(len(bytes.fromhex(row[key]))==32,key)
            summary.append([host,i,row['workers'],*[counts[k] for k in sorted(REQUIRED)]])
    save(dest/'egress.csv','host trial workers retry_false retry_true either_true both_false',summary)


def diagnostics(folder):
    """Verify the two separate old-driver series and the process-level failure classification."""
    data = json.loads((folder/'legacy.json').read_text())
    for name,total,failed in [('old',80,[39,74,78]),('traced',7,[7])]:
        rows = data[name]
        check([r['trial'] for r in rows]==list(range(1,total+1)),name)
        check([r['trial'] for r in rows if r['status']!='pass']==failed,'reproduction')
        for r in rows:
            if r['trial'] in failed:
                workers = r['workers']
                check(workers['source']['exit']==-7 and not workers['source']['complete']
                      and all(w['ready'] for w in workers.values())
                      and all(workers[k]['exit'] is None for k in ('relay','sink')),'SIGBUS')
    check(data['trace_sha256']=='989f8a3776e87046ccc0dead0b6bb3464389176024f858a98de04cfa819748ad',
          'trace identity')
    check(data['module']==unpack(folder.parent/'native-98/native.json.gz')[TARGETS[0][0]]['delivery']['module'],
          'legacy module')


def prior_attempts(folder, dest):
    """Verify the shortened historical-image runs separately, including both failed attempts."""
    prior_image = unpack(folder.parent/'native-98/native.json.gz')
    name,role,port = TARGETS[1]
    rows = unpack(folder/'partial.json.gz')
    check(len(rows)==61,'incomplete run inventory')
    summary = []
    for series, group, failure in [(1,rows[:22],"('ltp', 'retirement', {})"),
                                    (2,rows[22:],"('ltp', 'sink', 'startup', None)")]:
        for trial,row in enumerate(group,1):
            check(row['trial']==trial and row['name']==name and row['wrapper']==role and
                  row['module']==prior_image[name][role]['module'] and row['port']==port,'repetition')
            if trial==len(group):
                check(row['failure']==failure and 'case' not in row,'unexpected failure mode')
            else:
                validate('ltp',row['case'])
                check('failure' not in row,'competing failure')
            summary.append([series,trial,row['elapsed_us'],row['load'],row.get('failure','pass')])
    save(dest/'partial.csv','series trial elapsed_us load_1m result',summary)


def competing_delays(folder, dest):
    """Recompute each unscored TCPCL trial and verify the two overruns against actual sync time."""
    import re
    import sync_trials
    results = []
    raw = unpack(folder/'sync/observations.json.gz')
    for series,attempt,seconds in [('initial',6,'0.789486'),('second',10,'1.457484')]:
        misses = []
        for sample,final in zip(unpack(folder/(series+'-sync.json.gz')),raw,strict=True):
            for field in ('build','binary','delay','attempt'):
                check(sample[field]==final[field],field)
            values = sync_trials.measure(sample)
            if sample['build']=='after' and sample['delay']<750 and values[-1]!='ACK':
                delayed = re.findall(r'fsync\(\d+\).*?\(DELAYED\) <([0-9.]+)>',sample['trace'])
                check(delayed and float(delayed[-1])>.750,'missing physical overrun')
                misses.append((sample['delay'],sample['attempt'],delayed[-1]))
            results.append([series,sample['build'],sample['delay'],sample['attempt'],values[-1],
                            values[7],values[8]])
        check(misses==[(685,attempt,seconds)],'storage trial drift')
    save(dest/'competing.csv','series build delay_ms attempt outcome admission_us worker_us',results)


def reference_checks(folder):
    """Require complete C and WSL inventories and compare the independent portable replay digest."""
    import csv
    import hashlib
    c = folder/'c-regression'
    def rows(path):
        """Keep the CSV headers explicit when reading the public receipts."""
        with path.open() as f:
            return list(csv.DictReader(f))
    tests = rows(c/'tests.csv')
    check(len({(r['profile'],r['suite'],r['case']) for r in tests})==len(tests)==778, 'C cases')
    replay = rows(c/'alma.csv')
    check(len(replay)==383 and all(r['exit']=='0' for r in replay),'portable callers')
    check(hashlib.sha256((c/'alma.csv').read_bytes()).hexdigest()==(c/'wsl.sha256').read_text().strip(),
          'portable replay')
    controls = rows(c/'controls.csv')
    check(len(controls)==31 and all(r['exit']==r['valgrind_errors']=='0' for r in controls),'controls')
    # The two command-line drivers had one extra final newline at acquisition.
    for line in (folder/'acquired.sha256').read_text().splitlines():
        digest,name = line.split('  ',1)
        check(name in {'pressure.py','direct.py'} and
              hashlib.sha256((folder/name).read_bytes()+b'\n').hexdigest()==digest,'driver bytes')
    smoke = unpack(folder/'wsl-direct.json.gz')
    check([(r['name'], r['trial']) for r in smoke]==
          [(name,i) for name,_,_ in sorted(TARGETS) for i in range(1,81)],'direct WSL census')
    for row in smoke:
        validate('ltp',{k:dict(result=v) for k,v in row['results'].items()})
    local = rows(folder/'wsl-tests.csv')
    check([sum(int(r[field]) for r in local) for field in ('passed','failed','ignored')]==[636,0,5],
          'local workspace')


def ledger(folder,dest):
    """Add the reader requirement to the existing independent same-ELF coverage reconstruction."""
    diagnostics(folder)
    pressure(folder,dest)
    competing_delays(folder,dest)
    prior_attempts(folder,dest)
    reference_checks(folder)
    with patch.multiple(prior, validate=validate, check_repeats=trials):
        prior.ledger(folder,dest)
