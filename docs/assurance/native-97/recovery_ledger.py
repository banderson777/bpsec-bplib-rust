# SPDX-License-Identifier: Apache-2.0
"""Reconstruct restart and configuration gains by image with an independent, same-ELF WSL replay."""
from collections import Counter, defaultdict
import csv
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys

from functools import lru_cache
from tempfile import TemporaryDirectory
from unittest.mock import patch
import guards
import ledger as prior
from score_native import check, pairs, paths, save, unpack


@lru_cache(maxsize=None)
def expected(name):
    """Recreate the per-build inventory without opening sockets or writing in the source tree."""
    with TemporaryDirectory() as temp, patch.object(Path,'cwd',return_value=Path(temp)):
        for role in ['source','relay','sink']:
            (Path(temp)/role).mkdir()
        cases = list(guards.cases(set(name.split('-'))))
    answers = {key:accepted for key,_,_,accepted in cases}
    check(len(answers)==len(cases),'duplicate configuration')
    return answers


def validate(mode,case):
    """Compare the committed frame across two processes and require durable release at every hop."""
    packet = mode in ('epp','ltp','spp')
    roles = {'prepare','source','sink'}
    if packet:
        roles.add('relay')
    check(set(case)==roles,('incomplete transfer',mode))
    frame = case['prepare']['result']['frame']
    check(len(frame)==64 and len(bytes.fromhex(frame))==32,'source frame')
    check(case['prepare']['result']==dict(frame=frame,era=1),'unexpected initial state')
    payload = hashlib.sha256(b'Flight interface record\x00'+bytes(range(256))*5).hexdigest()
    for role in roles-{'prepare'}:
        row = dict(era=2 if role=='source' else 1,
                   published=[payload,payload] if role=='sink' else [])
        if role=='source':
            row['frame'] = frame
            if not packet:
                row['forwarded'] = 1
        if packet:
            row['rows'] = [[int(role!='sink')]+[0]*6,[int(role!='source')]+[0]*6]
        check(case[role]['result']==row,('recovery state',mode,role))


def review(name,role,module,sites,enabled,series,seen,rows):
    """Recheck both hosts independently and award coverage only to AlmaLinux events."""
    modes = set(name.split('-')) & {'tcpcl','stcp','spp','ltp','epp'}
    plan = expected(name)
    probes,traffic = defaultdict(set),defaultdict(set)
    for host,records in series:
        check(set(records[name])=={'default','delivery'},name)
        entry = records[name][role]
        cases = entry['cases']
        check(entry['module']==module and set(cases)==modes|{'guard'},(name,role,host))
        actual = cases['guard']['result']
        check(actual==plan and all(type(v) is bool for v in actual.values()),'configuration drift')
        jobs = [('guard','guard',cases['guard'])]
        for mode in sorted(modes):
            validate(mode,cases[mode])
            jobs.extend((mode,key,row) for key,row in sorted(cases[mode].items()))
        for mode,side,obs in jobs:
            target = probes if mode=='guard' else traffic
            paths(obs,sites,enabled,target if host=='alma' else defaultdict(set))
            rows.append([name,role,module,mode,side,host,obs['count'],obs['raw']])

    contributions = []
    for group in (probes,traffic):
        # Compare each addition to the identical starting set. Some witnesses
        # need both sets, while other operands can be demonstrated either way.
        augmented = {i:seen.get(i,set())|group.get(i,set()) for i in seen.keys()|group.keys()}
        contributions.append(pairs(sites,augmented))
    for group in (probes,traffic):
        for i,values in group.items():
            seen[i].update(values)
    return contributions


def ledger(folder,dest):
    """Score the complete baseline and then add only same-module target path events."""
    with (folder/'run/sites.csv').open() as handle:
        sites = list(csv.DictReader(handle))
    base,old,again,protected,preflight,api,alma,wsl = [
        unpack(folder/(k+'.json.gz')) for k in ('native','traffic','final-traffic','protected',
                                                'preflight','interfaces','routed','wsl-links')]
    replay = [(h,unpack(folder/(p+'restored.json.gz'))) for h,p in [('alma',''),('wsl','wsl-')]]
    check(all(set(data)==set(base) for _,data in replay),'restart inventory')
    check(set(alma)==set(base)==set(wsl) and len(base)==138,'routed image inventory')
    with (dest/'forwarding.csv').open() as handle:
        baseline = list(csv.DictReader(handle))
    check(len(baseline)==276 and {(r['configuration'],r['wrapper']) for r in baseline}==
          {(n,r) for n in base for r in ['default','delivery']},'baseline')
    rows,totals,split = [],[],[]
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
        prior.review(name,role,module['module'],sites,enabled,[('alma',alma),('wsl',wsl)],seen,[])
        before = pairs(sites,seen)
        check(len(before)==int(record['after']) and module['module']==record['module_sha256'],name)
        probes,traffic = review(name,role,module['module'],sites,enabled,replay,seen,rows)
        after = pairs(sites,seen)
        p = probes.keys()-before.keys()
        t = traffic.keys()-before.keys()
        gain = after.keys()-before.keys()
        check((p|t)<=gain,'attribution')
        split.append([name,role,len(p-t),len(t-p),len(p&t),len(gain-(p|t))])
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
    check(len(rows)==2*(2592+276),'worker count')
    save(dest/'configurations.csv','configuration wrapper settings accept reject',
         [[r['configuration'],r['wrapper'],len(plan),sum(plan.values()),len(plan)-sum(plan.values())]
          for r in baseline for plan in [expected(r['configuration'])]])
    check(len(changed)>0,'missing improvements')
    save(dest/'attribution.csv','configuration wrapper guard_only transfer_only either both_required',split)
    save(dest/'recovery.csv','configuration wrapper operands before after gain open percent '
         'complete_inputs module_sha256',totals)
    save(dest/'restart-inventory.csv','configuration wrapper module_sha256 mode role host events raw_sha256',rows)
    save(dest/'new-recovery.csv','site operand file line modules',
         [[i,j+1,sites[i]['file'],sites[i]['line'],n] for (i,j),n in sorted(changed.items())])
    (dest/'restart-effects.csv.gz').write_bytes(gzip.compress(out.getvalue().encode(),mtime=0))
    print('New restart/configuration conditions',len(changed),'module instances',sum(changed.values()))
