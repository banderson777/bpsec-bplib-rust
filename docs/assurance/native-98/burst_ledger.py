# SPDX-License-Identifier: Apache-2.0
"""Reconstruct admission and forwarding gains by image with an independent, same-ELF WSL replay."""
from collections import Counter, defaultdict
import csv
import gzip
import hashlib
import io
from functools import lru_cache
import forward
import recovery_ledger
import ledger as prior
from score_native import check, pairs, paths, save, unpack


@lru_cache(maxsize=None)
def expected(name):
    """Regenerate each enabled configuration control without starting any workers."""
    cases = list(forward.controls(name))
    answers = {key:accepted for key,_,_,accepted in cases}
    check(len(answers)==len(cases),'duplicate configuration')
    return answers


def validate(mode,case):
    """Reject partial commits, missed callbacks, duplicate deliveries and unreleased custody."""
    roles = {'source','sink'}
    if mode=='ltp':
        roles.add('relay')
    check(mode in {'ltp','epp'} and set(case)==roles,('incomplete transfer',mode))
    expected_data = [hashlib.sha256(data).hexdigest() for data in
                     (b'\x00',bytes(range(256))*7,b'after\x00handoff'*19)]
    for role in roles:
        result = case[role]['result']
        wanted = dict(mode=mode,role=role,
                      rows=[[0 if role=='sink' else 3]+[0]*6,[0 if role=='source' else 3]+[0]*6])
        if role=='source':
            wanted['rollback'] = [0,0]
        if role=='sink':
            data,held = result['accepted'],result['deferred']
            check(isinstance(data,list) and sorted(data)==sorted(expected_data) and
                  isinstance(held,list) and len(held)==1 and held[0] in data,'publication')
            wanted.update(accepted=data,deferred=held)
        check(result==wanted,('custody state',mode,role))


def review(name,role,module,sites,enabled,series,seen,rows):
    """Recheck both hosts independently and award coverage only to AlmaLinux events."""
    modes = set(name.split('-')) & {'ltp','epp'}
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


def check_repeats(folder,dest,base,sites):
    """Inspect all recovered payloads and custody states without crediting a single extra pair."""
    from confirm_ltp import TARGETS
    rows = unpack(folder/'ltp-repeat.json.gz')
    check([(row['name'],row['wrapper'],row['trial']) for row in rows]==
          [(name,role,i) for i in range(1,11) for name,role in TARGETS],'LTP repeat inventory')
    summary = []
    ports = {}
    for row in rows:
        name,role,port = row['name'],row['wrapper'],row['port']
        check(row['module']==base[name][role]['module'] and 11004<=port<12500
              and ports.setdefault((name,role),port)==port,'LTP repeat identity')
        check(row['elapsed_us']>0 and row['load']>=0,'LTP repeat observation')
        validate('ltp',row['case'])
        for item in row['case'].values():
            paths(item,sites,set(base[name]['sites']),defaultdict(set))
        summary.append([name,role,row['trial'],row['module'],port,row['elapsed_us'],row['load']])
    check(len(set(ports.values()))==3,'distinct repeat ports')
    save(dest/'ltp-repeat.csv','configuration wrapper trial module_sha256 port elapsed_us load_1m',summary)


def ledger(folder,dest):
    """Score the complete baseline and then add only same-module target path events."""
    with (folder/'run/sites.csv').open() as handle:
        sites = list(csv.DictReader(handle))
    base,old,again,protected,preflight,api,alma,wsl = [
        unpack(folder/(k+'.json.gz')) for k in ('native','traffic','final-traffic','protected',
                                                'preflight','interfaces','routed','wsl-links')]
    check_repeats(folder,dest,base,sites)
    replay = [(h,unpack(folder/(p+'restored.json.gz'))) for h,p in [('alma',''),('wsl','wsl-')]]
    check(all(set(data)==set(base) for _,data in replay),'restart inventory')
    extra = [(h,unpack(folder/(p+'burst.json.gz'))) for h,p in [('alma',''),('wsl','wsl-')]]
    check(all(set(data)==set(base) for _,data in extra),'forwarding inventory')
    check(set(alma)==set(base)==set(wsl) and len(base)==138,'routed image inventory')
    with (dest/'recovery.csv').open() as handle:
        baseline = list(csv.DictReader(handle))
    check(len(baseline)==276 and {(r['configuration'],r['wrapper']) for r in baseline}==
          {(n,r) for n in base for r in ['default','delivery']},'baseline')
    rows,totals,split,files = [],[],[],[]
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
        recovery_ledger.review(name,role,module['module'],sites,enabled,replay,seen,[])
        before = pairs(sites,seen)
        check(len(before)==int(record['after']) and module['module']==record['module_sha256'],name)
        probes,traffic = review(name,role,module['module'],sites,enabled,extra,seen,rows)
        after = pairs(sites,seen)
        p = probes.keys()-before.keys()
        t = traffic.keys()-before.keys()
        gain = after.keys()-before.keys()
        check((p|t)<=gain,'attribution')
        split.append([name,role,len(p-t),len(t-p),len(p&t),len(gain-(p|t))])
        complete = pairs(sites,{i:{v for v in values if '-' not in v} for i,values in seen.items()})
        total = sum(sites[i]['shape'].count('x') for i in enabled)
        check(total==int(record['operands']) and before.keys()<=after.keys() and len(after)<=total,name)
        scopes = defaultdict(Counter)
        for i in sorted(enabled):
            site = sites[i]
            for j in range(site['shape'].count('x')):
                key = (i,j)
                writer.writerow([name,role,i,j+1,site['file'],site['line'],int(key in before),
                                 int(key in after),*after.get(key,('','')),int(key in complete)])
                scopes[site['file']].update(operands=1,before=int(key in before),after=int(key in after),
                                            complete=int(key in complete))
                if key in after and key not in before:
                    changed[key] += 1
        check(sum(r['operands'] for r in scopes.values())==total and
              sum(r['after'] for r in scopes.values())==len(after),'scope reconciliation')
        for file,r in sorted(scopes.items()):
            files.append([name,role,file,r['operands'],r['before'],r['after'],r['after']-r['before'],
                          r['operands']-r['after'],r['complete']])
        totals.append([name,role,total,len(before),len(after),len(after)-len(before),total-len(after),
                       f'{100*len(after)/total:.3f}',len(complete),module['module']])
    counts = Counter((host,mode) for _,_,_,mode,side,host,_,_ in rows if side=='sink')
    plan = dict(epp=192,ltp=144)
    check(counts=={(h,m):n for h in ['alma','wsl'] for m,n in plan.items()},counts)
    check(len(rows)==2*(816+276),'worker count')
    save(dest/'burst-controls.csv','configuration wrapper settings accept reject',
         [[r['configuration'],r['wrapper'],len(plan),sum(plan.values()),len(plan)-sum(plan.values())]
          for r in baseline for plan in [expected(r['configuration'])]])
    check(len(changed)>0,'missing improvements')
    save(dest/'burst-attribution.csv','configuration wrapper guard_only transfer_only either both_required',split)
    save(dest/'burst-by-file.csv','configuration wrapper file operands before after gain open complete_inputs',files)
    save(dest/'burst.csv','configuration wrapper operands before after gain open percent '
         'complete_inputs module_sha256',totals)
    save(dest/'burst-inventory.csv','configuration wrapper module_sha256 mode role host events raw_sha256',rows)
    save(dest/'new-burst.csv','site operand file line modules',
         [[i,j+1,sites[i]['file'],sites[i]['line'],n] for (i,j),n in sorted(changed.items())])
    (dest/'burst-effects.csv.gz').write_bytes(gzip.compress(out.getvalue().encode(),mtime=0))
    print('New admission and forwarding conditions',len(changed),'module instances',sum(changed.values()))
