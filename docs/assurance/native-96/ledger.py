# SPDX-License-Identifier: Apache-2.0
"""Reconstruct native forwarding gains by image with an independent, same-ELF WSL replay."""
from collections import Counter, defaultdict
import csv
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys

import paths as trial
from score_native import check, pairs, paths, save, unpack


def validate(case, name, mode):
    """Check observable results independently of the live test's acceptance helper."""
    check((case['role'],case['mode'],case['era'])==(name,mode,1),'process identity')
    packet = mode in ('ltp','epp','spp')
    check(case['refused']==int(not packet and name=='sink'),'refusal count')
    payload = hashlib.sha256(b'Flight interface record\x00'+bytes(range(256))*5).hexdigest()
    check(case['published']==([payload,payload] if name=='sink' else []),'delivery digest')
    expected = None
    if packet:
        expected = [[int(name!='sink')]+[0]*6,[int(name!='source')]+[0]*6]
    check(case['rows']==expected,('pending custody',name))


def review(name,role,module,sites,enabled,series,seen,rows):
    """Validate all three roles for packet modes and both endpoints for stream modes."""
    modes = set(name.split('-')) & {'tcpcl','stcp','spp','ltp','epp'}
    check(modes,'no compiled transport')
    for host,records in series:
        check(set(records[name])=={'default','delivery'},name)
        entry = records[name][role]
        check(entry['module']==module and set(entry['cases'])==modes,(name,role,host))
    for mode in sorted(modes):
        expected = {'sink','source'}
        if mode in ('ltp','epp','spp'):
            expected.add('relay')
        for host,records in series:
            test = records[name][role]['cases'][mode]
            check(set(test)==expected,('missing role',mode))
            for side in sorted(expected):
                obs = test[side]
                validate(obs,side,mode)
                # Only AlmaLinux measurements may contribute to this flight score.
                paths(obs,sites,enabled,seen if host=='alma' else defaultdict(set))
                rows.append([name,role,module,mode,side,host,obs['count'],obs['raw']])


def ledger(folder,dest):
    """Score the complete baseline and then add only same-module target path events."""
    with (folder/'run/sites.csv').open() as handle:
        sites = list(csv.DictReader(handle))
    base,old,again,protected,preflight,api,alma,wsl = [
        unpack(folder/(k+'.json.gz')) for k in ('native','traffic','final-traffic','protected',
                                                'preflight','interfaces','routed','wsl-links')]
    check(set(alma)==set(base)==set(wsl) and len(base)==138,'routed image inventory')
    with (dest/'gains.csv').open() as handle:
        baseline = list(csv.DictReader(handle))
    check(len(baseline)==276 and {(r['configuration'],r['wrapper']) for r in baseline}==
          {(n,r) for n in base for r in ['default','delivery']},'baseline')
    rows,totals = [],[]
    out = io.StringIO()
    writer = csv.writer(out,lineterminator='\n')
    writer.writerow('configuration wrapper site operand file line before after left right complete_inputs'.split())
    changed = Counter()
    for record in baseline:
        name,role = record['configuration'],record['wrapper']
        module = base[name][role]
        enabled = set(base[name]['sites'])
        seen = defaultdict(set)
        for obs in [*module['boots'].values(),module['abi'],preflight[name][role],api[name][role]]:
            paths(obs,sites,enabled,seen)
        for group in [old,again,protected]:
            for endpoints in group[name][role]['cases'].values():
                for obs in endpoints.values():
                    paths(obs,sites,enabled,seen)
        before = pairs(sites,seen)
        check(len(before)==int(record['after']) and module['module']==record['module_sha256'],name)
        review(name,role,module['module'],sites,enabled,[('alma',alma),('wsl',wsl)],seen,rows)
        after = pairs(sites,seen)
        complete = pairs(sites,{i:{v for v in values if '-' not in v} for i,values in seen.items()})
        total = sum(sites[i]['shape'].count('x') for i in enabled)
        check(total==int(record['operands']) and before.keys()<=after.keys() and len(after)<=total,name)
        for i in sorted(enabled):
            site = sites[i]
            for j in range(site['shape'].count('x')):
                key = (i,j)
                writer.writerow([name,role,i,j+1,site['file'],site['line'],int(key in before),
                                 int(key in after),*after.get(key,('','')),int(key in complete)])
                if key in after and key not in before:
                    changed[key] += 1
        totals.append([name,role,total,len(before),len(after),len(after)-len(before),total-len(after),
                       f'{100*len(after)/total:.3f}',len(complete),module['module']])
    counts = Counter((host,mode) for _,_,_,mode,side,host,_,_ in rows if side=='sink')
    plan = dict(stcp=144,tcpcl=144,epp=192,ltp=144,spp=96)
    check(counts=={(h,m):n for h in ['alma','wsl'] for m,n in plan.items()},counts)
    check(len(changed)>0,'missing improvements')
    save(dest/'forwarding.csv','configuration wrapper operands before after gain open percent '
         'complete_inputs module_sha256',totals)
    save(dest/'transfers.csv','configuration wrapper module_sha256 mode role host events raw_sha256',rows)
    save(dest/'new-paths.csv','site operand file line modules',
         [[i,j+1,sites[i]['file'],sites[i]['line'],n] for (i,j),n in sorted(changed.items())])
    (dest/'forwarding-effects.csv.gz').write_bytes(gzip.compress(out.getvalue().encode(),mtime=0))
    print('Additional native conditions',len(changed),'module instances',sum(changed.values()))
