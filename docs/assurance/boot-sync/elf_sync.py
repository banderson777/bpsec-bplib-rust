# SPDX-License-Identifier: Apache-2.0
"""Inspect cFE entry and startup worker separately in each native module."""
import re
from subprocess import check_output


def capture(module, image):
    """Record actual instructions including the function pointer passed to pthread_create."""
    def code(start,end):
        """Disassemble only the address interval in the loaded executable."""
        return check_output(['objdump','-d','--start-address='+str(start),
                            '--stop-address='+str(end),module],text=True).splitlines()

    start,size=[int(x,16) for x in image['symbol'].split()[:2]]
    main=code(start,start+size)
    site,=[i for i,line in enumerate(main) if '<pthread_create@plt>' in line]
    # Compact modules strip static symbols. Use the real x86-64 third
    # argument at the call and the return immediately preceding AppMain.
    pointer,=[s.strip() for s in main[site-3:site] if re.search(r'\blea\s+.*,%rdx\s+#',s)]
    address=int(pointer.split('#')[1].split()[0],16)
    if not start-256<address<start:
        raise ValueError(pointer)
    backend=code(address,start)
    image['worker']=f'{address:x} {start-address:x}'
    image['return']=backend[-1].strip()
    for key,body in [('main_calls',main),('worker_calls',backend)]:
        image[key]=[s.strip() for s in body if s.strip()==pointer or re.search(
            r'\bcall\w*\s+.*<(?:pthread_create|pthread_join|CFE_ES_RunLoop|OS_TaskDelay|'
            r'RustBpNode_(?:(?:Start|Stop)(?:Ingress|Egress)|AdvanceBootEra))(?:@plt)?>$',s)]


def targets(entry,lines,worker):
    """Reject foreign, reordered and duplicate call addresses and wrong thread targets."""
    start,size=[int(x,16) for x in entry.split()[:2]]
    previous=start-1
    calls=[]
    for line in lines:
        address=int(line.split(':')[0],16)
        if not previous<address<start+size:
            raise ValueError(('call bounds',line))
        previous=address
        target=re.search(r'\bcall\w*\s+[0-9a-f]+ <(\w+)(?:@plt)?>$',line)
        if target:
            calls.append(target[1])
        elif re.search(r'\blea\w*\s+.*,%rdx\s+#\s+([0-9a-f]+) <[^>]+>$',line) and \
             int(line.split('#')[1].split()[0],16)==int(worker.split()[0],16):
            calls.append('&InitializeBackend')
        else:
            raise ValueError(('unexpected instruction',line))
    return calls


def check_image(name,role,obj):
    """Retain entry, feature, dependency, transport cleanup and all existing boot checks."""
    from native_assessment import check, check_case, hashed
    feats=set(name.split('-')[1:])
    check(hashed(obj['sha256']) and hashed(obj['link']) and obj['size']>0 and
          {'RustBpNode_AppMain','RustBpNode_StartIngress','RustBpNode_StopIngress',
           'RustBpNode_StartEgress','RustBpNode_StopEgress','RustBpNode_AdvanceBootEra'}<=set(obj['api'])
          and {'libcrypto.so.3','libc.so.6'}<=set(obj['needed']) and
          not any('cuda' in x for x in obj['needed']),('ELF',name,role))
    enabled=role=='delivery'
    check(obj['defines']==('-DRUST_BPNODE_ADU_MID=0x19F0 -DRUST_BPNODE_DELIVERY_MID=0x19F1 '
                            '-DRUST_BPNODE_SOURCE=42 -DRUST_BPNODE_DEST=43' if enabled else ''),
          ('wrapper',name,role))
    main,worker=obj['symbol'],obj['worker']
    check(main.split()[2:]==['T','RustBpNode_AppMain'] and
          sum(int(x,16) for x in worker.split())==int(main.split()[0],16) and
          re.fullmatch(r'[0-9a-f]+:\s+c3\s+ret',obj['return']) and
          int(obj['return'].split(':')[0],16)+1==int(main.split()[0],16),('entry',name))
    stop=(['RustBpNode_StopIngress'] if enabled else [])+['RustBpNode_StopEgress']
    start=['RustBpNode_StartEgress']+(['RustBpNode_StartIngress'] if enabled else [])
    check(targets(worker,obj['worker_calls'],worker)==start+['RustBpNode_AdvanceBootEra'],
          ('backend',name,role))
    check(targets(main,obj['main_calls'],worker)==['&InitializeBackend','pthread_create',
          'OS_TaskDelay','CFE_ES_RunLoop','pthread_join','CFE_ES_RunLoop']+stop+
          ['CFE_ES_RunLoop']+stop,('control',name,role))
    check(obj['calls']==[s for s in obj['main_calls'] if 'RustBpNode_StopIngress' in s],
          ('ingress cleanup',name,role))
    required=({'idle','stcp','tcpcl','partial','orphan'}|({'ltp','epp'}&feats)
              if enabled else {'ignored-listen'})
    check(set(obj['boots'])==required,('boot inventory',name,role))
    return {case:check_case(case,b,role,feats) for case,b in obj['boots'].items()}
