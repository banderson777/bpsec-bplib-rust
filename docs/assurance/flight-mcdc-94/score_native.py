# SPDX-License-Identifier: Apache-2.0
"""Score the two wrapper images separately with no cross-configuration credits."""
import csv
import gzip
import io
from collections import defaultdict,Counter
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'npr7150'))
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'flight-57'))
import decisions
from native_assessment import check,hashed,save,unpack


def paths(data,sites,enabled,seen):
    """Validate exact operand evaluation and final decision value before merging a test."""
    check(hashed(data['raw']) and data['count']>=len(data['events'])>0,'missing events')
    check(sorted(set(data['events']))==data['events'],'duplicate path')
    for line in data['events']:
        i,bits,result=map(int,line.split(','))
        check(i in enabled,('absent marker',i))
        shape=sites[i]['shape']
        width=shape.count('x')
        check(0<=bits<4**width,'width')
        vector=''.join('-01?'[(bits>>(2*j))&3] for j in range(width))
        check(decisions.evaluate(shape,vector)==result,('invalid result',line))
        seen[i].add(vector)


def pairs(sites,seen):
    """Use the existing short-circuit rules. Save the actual two vectors for every claim."""
    return {(i,j):pair for i,values in seen.items()
            for j,pair in decisions.witnesses(sites[i]['shape'],values).items()}


def score(folder,dest):
    """Bind the exact probe ELF to the native feature plan and publish all remaining effects."""
    with (folder/'run/sites.csv').open() as stream:
        sites=list(csv.DictReader(stream))
    matrix,images,traffic=[unpack(folder/(k+'.json.gz')) for k in ('native','images','traffic')]
    final=unpack(folder/'final-traffic.json.gz')
    preflight=unpack(folder/'preflight.json.gz')
    check(preflight.keys()==matrix.keys()==final.keys(),'repeat inventories')
    overrides=[]
    protected=unpack(folder/'protected.json.gz')
    check(protected.keys()==matrix.keys(),'protected inventory')
    check(matrix.keys()==images.keys()==traffic.keys() and len(matrix)==138,'image inventory')
    with (folder/'repeat/decisions.csv').open() as stream:
        supporting={(int(row['id']),int(w.split(':')[0])-1) for row in csv.DictReader(stream)
                    if row['scope']=='candidate' for w in row['witnesses'].split()}
    rows=[]
    counts=Counter()
    ledger=io.StringIO()
    writer=csv.writer(ledger,lineterminator='\n')
    writer.writerow(['configuration','wrapper','site','operand','stage','left','right','workspace_replay_pair'])
    for name,trial in sorted(matrix.items()):
        ref=images[name]
        build=trial['build']
        for k in ('command','profile','target','selections','resolved','flags','openssl_cfg','options'):
            check(ref[k]==build[k],(name,k))
        enabled=set(trial['sites'])
        check(trial['sites']==sorted(enabled) and all(0<=i<len(sites) and 'x' in sites[i]['shape']
              for i in enabled),'archive marker set')
        operands=[(i,j) for i in sorted(enabled) for j in range(sites[i]['shape'].count('x'))]
        for role in ('default','delivery'):
            tested=trial[role]
            actual=traffic[name][role]
            check(hashed(tested['module']) and actual['sha256']==tested['module']
                  and tested['module']!=ref[role]['sha256'],'image mismatch')
            seen=defaultdict(set)
            check(tested['boots'].keys()==ref[role]['boots'].keys(),'case inventory')
            for case,data in tested['boots'].items():
                expected='ready' if ref[role]['boots'][case]['boot'] else 'refused'
                check(data['outcome']==expected and hashed(data['startup']),(name,case))
                counts[expected]+=1
                paths(data,sites,enabled,seen)
            boots=pairs(sites,seen)
            paths(tested['abi'],sites,enabled,seen)
            abi=pairs(sites,seen)
            modes=set(build['flags']) & {'epp','stcp','tcpcl','ltp'}
            check(modes==actual['cases'].keys(),('transport inventory',name))
            for mode,case in sorted(actual['cases'].items()):
                check(case.keys()=={'Ingress','Egress'},mode)
                counts[mode]+=1
                for data in case.values():
                    paths(data,sites,enabled,seen)
            repeated=final[name][role]
            check(repeated['sha256']==tested['module'] and repeated['cases'].keys()==modes,'repeat')
            for mode,case in sorted(repeated['cases'].items()):
                check(case.keys()=={'Ingress','Egress'},mode)
                for data in case.values():
                    paths(data,sites,enabled,seen)
            transport=pairs(sites,seen)
            secure=protected[name][role]
            check(secure['sha256']==tested['module'],'protected image mismatch')
            secured=set(build['flags']) & {'epp','spp','ltp'}
            check(secured==secure['cases'].keys(),('protected inventory',name))
            for mode,case in sorted(secure['cases'].items()):
                check(case.keys()=={'Ingress','Egress'},mode)
                counts['protected_'+mode]+=1
                for data in case.values():
                    paths(data,sites,enabled,seen)
            packets=pairs(sites,seen)
            guard=preflight[name][role]
            expected={'idle':True,'partial':False,'tcpcl':'tcpcl' in modes,'stcp':'stcp' in modes}
            for k in ('TCPCL_TLS_CA','TCPCL_SESSION_BUNDLES','CCS_FORMAT','TCPCL_TIMEOUT_MS',
                      'SOURCE_NODE','EPP','LTP_UNKNOWN','LTP_PEER_IP','EPP_BCB_KEY_FILE','SPP_CONTACTS'):
                expected[k]=False
            if 'tcpcl' in modes:
                expected.update({'passive-0':False,'passive-1':True,'passive-33':True,
                                 'passive-4096':True,'passive-4097':False,
                                 'passive-timeout':False,'fair-inbox':False})
            check(guard['module']==tested['module'] and guard['outcomes']==expected,'ingress oracle')
            paths(guard,sites,enabled,seen)
            check(len(guard['outcomes'])==14+7*int('tcpcl' in modes),'preflight count')
            all_pairs=pairs(sites,seen)
            feature_sites=set(operands)-supporting
            check(feature_sites==({(243,0)} if 'tcpcl' in modes else {(238,0),(243,0)}),name)
            for key in sorted(feature_sites):
                variable=key[0]==238 or len(modes & {'tcpcl','stcp'})==1
                check((key in all_pairs)==variable,('reduced build witness',name,role,key))
                kind='variable' if variable else ('both compiled' if 'tcpcl' in modes else 'neither compiled')
                if not variable:
                    check(seen[key[0]]==({'1'} if 'tcpcl' in modes else {'0'}),'constant evidence')
                overrides.append([name,role,str(key[0])+'.1',kind,int(key in boots),int(key in all_pairs),
                                  ' '.join(sorted(seen[key[0]])),'pending'])
            complete=pairs(sites,{i:{v for v in values if '-' not in v} for i,values in seen.items()})
            for key in operands:
                stage='startup' if key in boots else 'ABI' if key in abi else (
                    'transfer' if key in transport else 'protected' if key in packets else
                    'preflight' if key in all_pairs else 'open')
                proof=boots.get(key,abi.get(key,transport.get(key,packets.get(key,all_pairs.get(key,('',''))))))
                writer.writerow([name,role,key[0],key[1]+1,stage,*proof,int(key in supporting)])
            n=len(operands)
            p=len(all_pairs)
            rows.append([name,role,len(enabled),n,len(boots),len(abi),len(transport),len(packets),p,n-p,f'{100*p/n:.3f}',
                         len(complete),len(supporting.intersection(operands)),
                         ' '.join(sorted(modes)),build['sha256'],tested['module']])
    check(len(rows)==276 and counts['ready']==588 and counts['refused']==408 and counts==Counter(ready=588,refused=408,stcp=144,tcpcl=144,ltp=144,epp=192,
          protected_ltp=144,protected_epp=192,protected_spp=96),
          counts)
    check(len(overrides)==408 and sum(r[5] for r in overrides)==276,'variable reduced conditions')
    save(dest/'reduced-flight.csv','configuration wrapper condition kind cfe_pair api_or_cfe_pair paths review',
         overrides)
    print('Instrumented native checks',dict(counts))
    save(dest/'flight.csv','configuration wrapper decisions operands startup plus_abi plus_traffic plus_protected plus_preflight open '
         'percent complete_inputs workspace_replay_only_context transports archive_sha256 module_sha256',rows)
    (dest/'flight-effects.csv.gz').write_bytes(gzip.compress(ledger.getvalue().encode(),mtime=0))
