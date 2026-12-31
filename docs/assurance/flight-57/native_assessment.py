# SPDX-License-Identifier: Apache-2.0
"""Reconstruct native applicability without importing the earlier disposition or build model."""
from collections import Counter, defaultdict
import csv
import gzip
import hashlib
import json
from pathlib import Path
import re

ANOMALY = 'compact-epp-ltp-software-spp-stcp-tcpcl'
FIRST_EXIT = 'cb5e39711f4b1535b7e585429cfbcab32aa283415bb36b026f89c7b10380a44b'
ROLES = ('default','delivery')
APP = 'examples/cfs_bpnode_app.rs'
FLAGS = '76b2163e7a45d385f67e80315224e877c94a225bcb6bd5f7f1d627b951c0f662'
CORE = 'fdfe52f8f522947dfd25b47333f1940400e0bc6a8b28e8f96e4ff09d8d24a8a3'
OTHER = {'examples/cfs_stcp_app.rs','examples/full_endpoint.rs','examples/support/live_relay.rs',
         'examples/support/video_sink.rs','src/bin/custody_node.rs','src/bin/lunar_node.rs'}


def check(ok, label):
    """Fail on missing or ambiguous evidence even with optimized Python."""
    if not ok:
        raise ValueError(str(label))


def read(file):
    """Read one named ledger without implicit numeric conversions."""
    with file.open(newline='') as stream:
        return list(csv.DictReader(stream))


def save(file, header, rows):
    """Generate a stable review table for comparison with previously published bytes."""
    with file.open('w',newline='') as stream:
        output=csv.writer(stream,lineterminator='\n')
        output.writerow(header.split())
        output.writerows(rows)


def unpack(path):
    """Decode the compressed JSON evidence without executing any target program."""
    return json.loads(gzip.decompress(path.read_bytes()))


def hashed(value):
    """Require a complete SHA-256 fingerprint, never a short display value."""
    return re.fullmatch('[0-9a-f]{64}',value) is not None


def gaps(rows):
    """Reconstruct missing operands from each individually credited candidate effect."""
    result={}
    for i,r in enumerate(rows):
        check(int(r['id'])==i, 'site order')
        if r['scope']!='candidate':
            continue
        credited={int(w.split(':')[0]) for w in r['witnesses'].split()}
        for k in range(1,int(r['conditions'])+1):
            if k not in credited:
                result[f'{i}.{k}']=r
    check(len(result)==57 and len({r['id'] for r in result.values()})==46,'gap population')
    return result


def configs():
    """Derive the quotient of native switch settings, including SPP's EPP dependency."""
    groups=defaultdict(list)
    for profile in ('dev','release','compact'):
        for mask in range(64):
            flags={name for bit,name in enumerate(('pause','spp','epp','ltp','tcpcl','stcp'))
                   if mask & (1<<bit)}
            if not flags-{'pause'}:
                continue
            if 'spp' in flags:
                flags.add('epp')
            groups[profile+'-'+'-'.join(sorted(flags|{'software'}))].append(f'{profile}-{mask:06b}')
    check(len(groups)==138 and sum(map(len,groups.values()))==186,'enumeration')
    return groups


def check_build(name, row, selections, sources, markers, missing):
    """Tie the linked artifact to its actual Rust dependency closure and compiler controls."""
    profile,*features = name.split('-')
    appflags=sorted(features+['native-node'])
    check(row['profile']==profile and row['selections']==selections and row['flags']==features and
          row['target']=='cfs_bpnode_app' and row['resolved']==dict(cfs_bpnode_app=appflags,
          bpsec_bplib_rust=appflags,bpsec_crypto=['software']),('cargo features',name))
    options=row['options']
    check(options['opt_level']=={'dev':'0','release':'3','compact':'s'}[profile]
          and options['debug_assertions']==(profile=='dev') and not options['test'],('profile',name))
    argv=row['command']
    check(argv[:4]==['cargo','build','--locked','--no-default-features'] and
          argv[-4:]==['--profile',profile,'--example','cfs_bpnode_app'] and
          {f for i,w in enumerate(argv) if w=='--features' for f in argv[i+1].split(',')}==set(features)
          and 'osslconf="OPENSSL_NO_EC2M"' in row['openssl_cfg'] and 'ossl350' in row['openssl_cfg'],
          ('target configuration',name))
    check(row['core_sha256']==CORE and row['flags_sha256']==FLAGS and
          row['script_sha256']==hashlib.sha256(sources['examples/cfs_bpnode_app.scr']).hexdigest() and
          all(hashed(row[k]) for k in ('cargo','sha256','deps')),('inputs',name))
    deps=set(row['sources'])
    check({APP,'crypto/src/software.rs','src/relay_store.rs','src/combined.rs'} <= deps <= set(sources)
          and not deps.intersection(OTHER|{'src/bundle/batch.rs'}),('source closure',name))
    absent=sorted({int(r['id']) for r in missing.values()}-{238,243})
    for phase in ('absent','active'):
        r=markers[name+'-'+phase]
        controls=phase=='active'
        expected=([243] if 'tcpcl' in features else [238,243]) if controls else []
        check(r['phase']==phase and r['config']==name and r['markers']==absent+([238,243] if controls else [])
              and r['errors']==expected and r['exit']==(101 if controls else 0)
              and hashed(r['digest']),('compiler controls',name,phase))


def check_case(case, b, role, feats):
    """Infer the required behavior independently from the captured cFE environment and logs."""
    inputs=b['inputs']
    listen={'LISTEN':'127.0.0.1:0'}
    local=dict(listen,TCPCL_LOCAL_EID='ipn:20.0')
    basic={'idle':{},'ignored-listen':listen,'orphan':{'TCPCL_TLS_CA':'missing-ca.pem'},
           'partial':local,'stcp':listen,'tcpcl':dict(local,TCPCL_PEER_EID='ipn:10.0')}
    if case in basic:
        check(inputs==basic[case],('challenge input',case))
    else:
        for k in ('LISTEN','PEER'):
            ip,port=inputs[k].split(':')
            check(ip=='127.0.0.1' and int(k=='PEER' or case=='epp')<=int(port)<=65535,('endpoint',k))
        actual={k:v for k,v in inputs.items() if k not in ('LISTEN','PEER')}
        check(inputs['PEER']!=inputs['LISTEN'] and actual==({'EPP':'1'} if case=='epp' else
              dict(LTP_ENGINE_ID='20',LTP_PEER_ID='10',LTP_PEER_IP='127.0.0.1')),('packet',case))
    trace='\n'.join(b['trace'])
    ready=trace.count('RUST_BPNODE: command pipe ready')
    exit_app=trace.count('Application RUST_BPNODE called CFE_ES_ExitApp')
    bound=re.findall(r'BPNode bound ingress 127\.0\.0\.1:(\d+)',trace)
    expected=case in ('ignored-listen','idle') or case in feats
    if b['startup']==FIRST_EXIT:
        check(role=='delivery' and case=='ltp' and (ready,exit_app)==(0,1) and not bound
              and b['boot'] and b['inbox'] and 'Loading file: /cf/rust_bpnode_app.so, APP: RUST_BPNODE' in trace
              and 'entering OPERATIONAL state' in trace,'unexpected exit evidence')
        return 'unexpected-exit'
    check(hashed(b['startup']) and trace.count('Loading file: /cf/rust_bpnode_app.so, APP: RUST_BPNODE')==1
          and trace.count('entering OPERATIONAL state')==1 and (ready,exit_app)==(int(expected),int(not expected))
          and 'egress initialization failed' not in trace,('app outcome',role,case,trace))
    check(b['boot']==expected and b['inbox']==(case in feats)
          and len(bound)==int(expected and case in ('stcp','tcpcl'))
          and all(0<int(p)<=65535 for p in bound),('listener or store',role,case))
    return 'ready' if ready else 'refused'


def check_image(name,role,obj):
    """Check native entry, actual call targets, loader dependencies and positive and negative boots."""
    feats=set(name.split('-')[1:])
    check(hashed(obj['sha256']) and hashed(obj['link']) and obj['size']>0 and
          {'RustBpNode_AppMain','RustBpNode_StartIngress','RustBpNode_StopIngress'}<=set(obj['api'])
          and {'libcrypto.so.3','libc.so.6'}<=set(obj['needed']) and
          not any('cuda' in x for x in obj['needed']),('ELF',name,role))
    enabled=role=='delivery'
    check(obj['defines']==('-DRUST_BPNODE_ADU_MID=0x19F0 -DRUST_BPNODE_DELIVERY_MID=0x19F1 '
                            '-DRUST_BPNODE_SOURCE=42 -DRUST_BPNODE_DEST=43' if enabled else ''),
          ('wrapper',name,role))
    start,size,kind,entry=obj['symbol'].split()
    check(kind=='T' and entry=='RustBpNode_AppMain',('entry',name))
    calls=[]
    for line in obj['calls']:
        address=int(line.split(':')[0],16)
        check(int(start,16)<=address<int(start,16)+int(size,16),('call range',name))
        match=re.search(r'\bcall\w*\s+[0-9a-f]+ <RustBpNode_(\w+)(?:@plt)?>$',line)
        check(match,('call',name,line))
        calls.append(match[1])
    check(calls==['StartEgress']+(['StartIngress','StopIngress','StopIngress'] if enabled else []),
          ('call sites',name,role,calls))
    required=({'idle','stcp','tcpcl','partial','orphan'}|({'ltp','epp'}&feats)
              if enabled else {'ignored-listen'})
    check(set(obj['boots'])==required,('boot inventory',name,role))
    return {case:check_case(case,b,role,feats) for case,b in obj['boots'].items()}


def assess(gap, file, config, role):
    """Compute the applicability from the target, feature closure and the entry point."""
    flags=set(config.split('-')[1:])
    if file in OTHER:
        return 'other-target','different-program'
    if file=='src/relay_store.rs':
        return 'windows-gated','non-Windows'
    if file in {'src/bundle/batch.rs','crypto/src/software.rs','src/combined.rs'}:
        return 'gpu-gated','no-GPU'
    check(file==APP and gap in ('238.1','243.1'),('unexpected native condition',gap))
    if gap=='238.1':
        if 'tcpcl' in flags:
            return 'tcpcl-gated','TCPCL-enabled'
        expected, verdict='target-test','orphan-refusal'
    else:
        count=len(flags & {'stcp','tcpcl'})
        expected=('constant-refuse','target-test','constant-accept')[count]
        verdict=('reject-both','single-stream','accept-both')[count]
    return expected, ('no-ingress-call' if role=='default' else verdict)


def derive(folder,dest,report,prior,sources):
    """Compare a fresh assessment to prior proposals only after native evidence is checked."""
    missing=gaps(report)
    evidence=unpack(folder/'images.json.gz')
    markers=unpack(folder/'markers.json.gz')
    builds=configs()
    check(set(builds)==set(evidence) and len(markers)==276,'artifact inventory')
    relink=read(folder/'relinked.csv')
    check(len(relink)==372 and
          {(r['selection'],r['wrapper'],r['configuration'],r['sha256']) for r in relink}==
          {(s,role,k,evidence[k][role]['sha256']) for k,v in builds.items() for s in v for role in ROLES},
          'alias relink identity')
    previous={(r['selection'],r['condition']):r['action'] for r in prior if r['condition'] in missing}
    check(len(previous)==10602,'prior scope')
    register,images,boots=[],[],[]
    for name,selections in sorted(builds.items()):
        item=evidence[name]
        check_build(name,item,selections,sources,markers,missing)
        check(item['default']['sha256']!=item['delivery']['sha256'],('same wrapper',name))
        for role in ROLES:
            obj=item[role]
            outcomes=check_image(name,role,obj)
            images.append([name,' '.join(selections),role,item['sha256'],obj['sha256'],obj['size'],
                           len(outcomes),sum(v=='ready' for v in outcomes.values()),' '.join(obj['needed'])])
            for case,outcome in sorted(outcomes.items()):
                b=obj['boots'][case]
                boots.append([name,role,case,outcome,int(b['inbox']),int(b['boot']),b['startup']])
            for gap,r in missing.items():
                predicted,status=assess(gap,r['file'],name,role)
                for selection in selections:
                    check(previous[selection,gap]==predicted,('disagreement',selection,gap))
                    register.append([selection,role,gap,name,predicted,status,'pending'])
    check([r[:3] for r in boots if r[3]=='unexpected-exit']==[[ANOMALY,'delivery','ltp']],
          'unresolved boot must stay visible')
    retries=unpack(folder/'retry.json.gz')
    check(retries['module']==evidence[ANOMALY]['delivery']['sha256'] and
          [b['attempt'] for b in retries['attempts']]==list(range(1,51)), 'repeat identity')
    for b in retries['attempts']:
        check(check_case('ltp',b,'delivery',{'ltp'})=='ready','LTP repeat')
    check(len(boots)==996 and len(register)==21204,'matrix size')
    tally=Counter((r[1],r[5]) for r in register)
    save(dest/'counts.csv','wrapper disposition assignments',
         [(*k,v) for k,v in sorted(tally.items())])
    save(dest/'register.csv','selection wrapper condition configuration prior_action assessment approval',register)
    save(dest/'modules.csv','configuration selections wrapper archive_sha256 module_sha256 bytes boots ready needed',images)
    save(dest/'boots.csv','configuration wrapper case outcome inbox boot_db trace_sha256',boots)
    print('Linked modules',len(images),'cFE boots',len(boots),Counter(r[3] for r in boots))
