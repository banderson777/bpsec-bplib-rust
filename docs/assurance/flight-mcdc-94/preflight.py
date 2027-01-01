# SPDX-License-Identifier: Apache-2.0
"""Exercise every variable native occurrence of the reduced-build preflight conditions."""
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'boot-sync'))


def challenges(features):
    """Include each stream identity and independent invalid settings with no peer traffic."""
    listen={'LISTEN':'127.0.0.1:0'}
    yield 'idle',{},True
    for key,value in [('TCPCL_TLS_CA','missing-ca.pem'),('TCPCL_SESSION_BUNDLES','33'),
                      ('CCS_FORMAT','legacy'),('TCPCL_TIMEOUT_MS','4294967296'),
                      ('SOURCE_NODE','42'),('EPP','2'),('LTP_UNKNOWN','1'),
                      ('LTP_PEER_IP','127.0.0.1'),('EPP_BCB_KEY_FILE','missing-bcb'),
                      ('SPP_CONTACTS','missing-contacts')]:
        yield key,{key:value},False
    if 'tcpcl' in features:
        for count in (0,1,33,4096,4097):
            yield f'passive-{count}',{'TCPCL_INGRESS_BUNDLES':str(count)},1<=count<=4096
        yield 'passive-timeout',{'TCPCL_INGRESS_TIMEOUT_MS':'4294967296'},False
        yield 'fair-inbox',{'TCPCL_FAIR_INBOX':'2'},False
    yield 'partial',dict(listen,TCPCL_LOCAL_EID='ipn:43.0'),False
    yield 'stcp',listen,'stcp' in features
    yield 'tcpcl',dict(listen,TCPCL_LOCAL_EID='ipn:43.0',TCPCL_PEER_EID='ipn:42.0'),'tcpcl' in features


def invoke(module,features):
    """Clear the test environment after every invocation. Join workers before changing it."""
    lib=c.CDLL(module,mode=os.RTLD_LAZY|os.RTLD_LOCAL)
    start=lib.RustBpNode_StartIngress
    stop=lib.RustBpNode_StopIngress
    start.argtypes=stop.argtypes=[]
    start.restype=c.c_bool
    stop.restype=None
    results={}
    for key,settings,expected in challenges(features):
        with patch.dict(os.environ,{'RUST_BPNODE_'+k:v for k,v in settings.items()}):
            actual=start()
            stop()
            if actual!=expected:
                raise ValueError((key,actual,expected))
            results[key]=actual
    print(json.dumps(results))


def capture(core,flags,dest,records):
    """Keep the direct interface challenge separate from cFE wrapper reachability."""
    from measure import link,vectors
    item=json.loads(records['record.json'])
    if hashlib.sha256(records['rust.a']).hexdigest()!=item['sha256']:
        raise ValueError(records['name'])
    result={}
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        root=Path(tmp)
        archive=root/'rust.a'
        archive.write_bytes(records.pop('rust.a'))
        for role in ('default','delivery'):
            module=link.module(root,core,flags,archive,role,item,repeat=lambda *args:args[1])
            with tempfile.TemporaryDirectory(dir=root) as job:
                events=Path(job)/'vectors'
                env=dict(PATH='/usr/bin:/bin',LC_ALL='C',DECISION_FILE=str(events),
                         RUST_BPNODE_INGRESS_WORKERS='1')
                outcomes=subprocess.check_output([sys.executable,'-B',__file__,str(module),
                                    ','.join(item['flags'])],env=env,cwd=job)
                result[role]=dict(module=link.digest(module),outcomes=json.loads(outcomes),**vectors(events))
    dest.write_text(json.dumps(result,sort_keys=True)+'\n')
    print(records['name'],flush=True)


if __name__=='__main__':
    if len(sys.argv)==3:
        invoke(sys.argv[1],set(sys.argv[2].split(',')))
    else:
        from measure import link
        with patch.object(link,'capture',capture):
            link.run(*(Path(p).resolve() for p in sys.argv[1:]))
