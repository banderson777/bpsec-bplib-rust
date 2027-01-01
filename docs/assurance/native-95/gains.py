# SPDX-License-Identifier: Apache-2.0
"""Replay baseline and extended MC/DC for each actual Rust module without pooling builds."""
import csv
from collections import defaultdict, Counter
import gzip
import io
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'flight-mcdc-94'))
from score_native import paths, pairs, check, save, score, unpack


def replay(folder, dest):
    """Reconstruct the baseline first, then add precisely the matching new interface events."""
    # The historical scorer reads its workspace comparator from repeat/.
    # Here the primary and both confirmations agree. The shorter repeat is
    # still fully audited by qualify_interfaces.py. It confers no ELF credit.
    with tempfile.TemporaryDirectory() as tmp:
        view = Path(tmp)
        for name in ['run', 'native.json.gz','images.json.gz','traffic.json.gz',
                     'final-traffic.json.gz','preflight.json.gz','protected.json.gz']:
            (view/name).symlink_to(folder/name)
        (view/'repeat').symlink_to(folder/'confirm1/summary')
        score(view,dest)
    with (folder/'run/sites.csv').open() as src:
        sites = list(csv.DictReader(src))
    names = ['native','traffic','final-traffic','protected','preflight','interfaces']
    native,first,second,protected,preflight,extended = [
        unpack(folder/(s+'.json.gz')) for s in names]
    check(native.keys()==extended.keys(), 'interface inventory')
    with (dest/'flight.csv').open() as src:
        baseline = {(r['configuration'],r['wrapper']):r for r in csv.DictReader(src)}
    with (folder/'wsl.csv').open() as src:
        records = list(csv.DictReader(src))
    wsl = {(r['configuration'],r['wrapper']):r for r in records}
    check(len(records)==276 and wsl.keys()==baseline.keys(), 'WSL inventory')
    buffer = io.StringIO()
    writer = csv.writer(buffer,lineterminator='\n')
    writer.writerow(['configuration','wrapper','site','operand','file','line','baseline',
                     'pair','left','right','fully_observed_pair'])
    totals, changes = [], Counter()
    for (name,role),original in sorted(baseline.items()):
        site_ids = set(native[name]['sites'])
        module = native[name][role]
        extra = extended[name][role]
        seen = defaultdict(set)
        for test in [*module['boots'].values(),module['abi'],preflight[name][role]]:
            paths(test,sites,site_ids,seen)
        for series in (first,second,protected):
            for case in series[name][role]['cases'].values():
                for side in case.values():
                    paths(side,sites,site_ids,seen)
        before = pairs(sites,seen)
        check(len(before)==int(original['plus_preflight']), 'baseline score')
        portable = wsl[name,role]
        check(module['module']==extra['module']==portable['module_sha256'], 'module provenance')
        check(extra['outcomes']==dict(clock_cases=18,route_cases=40,egress_cases=13,
                                      admission_cases=9), 'interface oracle inventory')
        check(int(portable['count'])==extra['count'] and portable['raw']==extra['raw'],
              ('WSL event stream', name, role))
        paths(extra,sites,site_ids,seen)
        after = pairs(sites,seen)
        complete = pairs(sites,{i:{v for v in values if '-' not in v} for i,values in seen.items()})
        total = int(original['operands'])
        check(before.keys()<=after.keys() and len(before)<len(after)<=total, (name,role))
        for i in sorted(site_ids):
            for j in range(sites[i]['shape'].count('x')):
                key = (i,j)
                site = sites[i]
                writer.writerow([name,role,i,j+1,site['file'],site['line'],int(key in before),
                                 int(key in after),*after.get(key,('','')),int(key in complete)])
                if key in after and key not in before:
                    changes[i,j] += 1
        totals.append([name,role,total,len(before),len(after),len(after)-len(before),total-len(after),
                       f'{100*len(after)/total:.3f}',len(complete),extra['count'],module['module']])
    save(dest/'gains.csv','configuration wrapper operands before after gain open percent '
         'fully_observed events module_sha256',totals)
    save(dest/'new-pairs.csv','site operand file line modules',
         [[i,j+1,sites[i]['file'],sites[i]['line'],n] for (i,j),n in sorted(changes.items())])
    (dest/'interface-effects.csv.gz').write_bytes(gzip.compress(buffer.getvalue().encode(),mtime=0))
    print('New condition identities',len(changes),'across',sum(changes.values()),'module instances')
