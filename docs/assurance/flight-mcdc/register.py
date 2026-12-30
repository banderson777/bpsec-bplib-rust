# SPDX-License-Identifier: Apache-2.0
"""Build-specific engineering dispositions. No code path signs or waives a record."""
from collections import Counter
from builds import choices, SWITCHES
from oracle import read, require, save

ACTIONS = {
    'other-target': ('Different executable or lab adapter',
        'Confirm exclusion from the mission link map and command manifest. Reopen if packaged or reused.'),
    'gpu-gated': ('GPU feature absent from this native target',
        'Confirm CPU-only dependency graph and linked objects. Reopen for gpu or gpu-gcm.'),
    'windows-gated': ('Windows helper on Linux target',
        'Check target triple and object map. Require filesystem retest if ported.'),
    'tcpcl-gated': ('TCPCL replaces the disabled-transport guard',
        'Check the selected TLS implementation and its tests in the actual image.'),
    'stream-gated': ('No stream transport compiled',
        'Confirm listener and worker exclusion in the linked image and exercise packet intake.'),
    'constant-accept': ('Both stream selectors compiled',
        'Prove the unsupported-stream outcome is deactivated for both identity choices. Retest after selection changes.'),
    'constant-refuse': ('Neither stream selector compiled',
        'Prove both stream choices are rejected and packet ingress bypasses this check in the delivered build.'),
    'prior-guard': ('TCPCL validates the same option before this guard',
        'Confirm stable configuration and trace the earlier refusal at site 239. Review redundancy and any required deviation.'),
    'target-test': ('Missing target-specific test evidence',
        'Execute both controls in the selected linked build with reviewed inputs and retain the exact-build traces.'),
    'fault-test': ('Controlled fault evidence only',
        'Reproduce with an approved target fault method. Review injection fidelity and cleanup independently.'),
}
CASES = {
    '76.1': ('Concurrent retirement while expiring unrouted data','pending_recheck',
             'Retire the second row between read and claim. Require no second retirement or publication.'),
    '238.1': ('Unsupported TLS options could be ignored','base / tls',
              'Accept the clear configuration. Reject an orphan TLS setting without opening a listener.'),
    '240.1': ('Accepting excess session work','limits / count',
              'Accept 32 bundles. Reject 33 before startup, holding the other settings valid.'),
    '240.3': ('Timeout truncation during configuration','limits / timeout',
              'Accept 4294967295 ms and reject 4294967296 ms with earlier guards clear.'),
    '243.1': ('Fallback to a different stream protocol','base / identity',
              'Select both absent and valid TCPCL identities. Accept exactly the compiled transport.'),
    '247.1': ('A blocking listener could prevent shutdown','startup_rollback',
              'Fail nonblocking setup. Require no live receiver, successful restart and a reusable port.'),
    '248.1': ('Failed second worker leaves first worker running','startup_rollback',
              'Fail worker two after worker one starts. Confirm rollback, two-worker restart and port reuse.'),
}


def disposition(r,s):
    """Conservatively retain any source path without an explicit target or feature exclusion."""
    key=r['site']+'.'+r['operand']
    name=r['file']
    if name=='src/relay_store.rs':
        return 'windows-gated'
    if name in ('crypto/src/software.rs','src/bundle/batch.rs','src/combined.rs'):
        return 'gpu-gated'
    if name in ('examples/cfs_stcp_app.rs','examples/support/live_relay.rs',
                'examples/support/video_sink.rs','src/bin/custody_node.rs','src/bin/lunar_node.rs',
                'examples/full_endpoint.rs'):
        return 'other-target'
    require(name=='examples/cfs_bpnode_app.rs' and key in CASES,key)
    streams=int(s['STCP'])+int(s['TCPCL'])
    if key=='238.1' and s['TCPCL']=='1':
        return 'tcpcl-gated'
    if key in ('240.1','240.3') and s['TCPCL']=='1':
        return 'prior-guard'
    if key=='243.1':
        return ('constant-refuse','target-test','constant-accept')[streams]
    if key in ('247.1','248.1') and not streams:
        return 'stream-gated'
    return 'fault-test' if key in ('76.1','247.1','248.1') else 'target-test'


def generate(base, measured, out):
    """Bind all 66 operands to all supported native switch selections and record review scope."""
    builds=read(measured/'builds.csv')
    modules=read(measured/'modules.csv')
    sites=read(base/'decisions.csv')
    gaps=read(base/'supplemental.csv')
    require(len(gaps)==len({(r['site'],r['operand']) for r in gaps})==66,'gap inventory')
    linked={r['selection']:r for r in modules}
    require(len(modules)==3 and set(linked)=={'dev-110001','release-111111','compact-010000'} and
            all(int(r['bytes'])>0 and len(r['sha256'])==64 and r['entry']=='RustBpNode_AppMain'
                for r in modules),'module identity')
    matrix=[]
    counts=[]
    register=[]
    choices_seen=set()
    for b,(profile,features,config,expected) in zip(builds,choices(),strict=True):
        name=profile+'-'+''.join(features.values())
        require(all(b[k]==features[k] for k in SWITCHES) and b['selection']==name and
                b['configuration']==config and b['profile']==profile and
                b['features'].split()==sorted(expected+['native-node']) and
                b['status']=='checked' and b['warnings']=='0' and len(b['log_sha256'])==64,name)
        choices_seen.add(config)
        policy=[disposition(r,features) for r in gaps]
        totals=Counter(policy)
        counts.append([name,config,linked.get(name,{}).get('sha256',''),*[totals[k] for k in ACTIONS]])
        for r,code in zip(gaps,policy):
            matrix.append([name,r['site']+'.'+r['operand'],code,'pending'])
    require(len(choices_seen)==138 and len(matrix)==12276,'configuration coverage')
    for i,r in enumerate(gaps):
        key=r['site']+'.'+r['operand']
        site=sites[int(r['site'])]
        require(site['file']==r['file'] and site['line']==r['line'] and
                1<=int(r['operand'])<=int(site['conditions']),key)
        risk,test,acceptance=CASES.get(key,('Potential scope change',r['build'],
                                           'Verify exclusion or allocate tests if included.'))
        c=Counter(item[2] for item in matrix[i::66])
        register.append([key,r['file'],r['line'],site['expression_sha256'],r['build'],r['pair'],
                         risk,test,acceptance,*[c[k] for k in ACTIONS]])
    save(out/'actions.csv','code basis required_evidence',[[k,*v] for k,v in ACTIONS.items()])
    save(out/'by-build.csv','selection configuration linked_sha256 '+' '.join(ACTIONS),counts)
    save(out/'register.csv','condition file line expression_sha256 supporting_build supporting_pair '
         'risk procedure acceptance '+' '.join(ACTIONS),register)
    save(out/'dispositions.csv','selection condition disposition review',matrix)
    print('Build dispositions',Counter(r[2] for r in matrix))
