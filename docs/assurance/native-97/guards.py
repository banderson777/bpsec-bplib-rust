# SPDX-License-Identifier: Apache-2.0
"""Run flight safety checks through the actual linked entry points, without test-only Rust features."""
import ctypes as c
import os
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'native-96'))
import paths
from paths import require, U32, U64


def api(image):
    """Keep one module resident until its last worker has stopped."""
    lib = c.CDLL(image, mode=os.RTLD_LAZY | os.RTLD_LOCAL)

    def function(name, result, *args):
        """Bind the exported C ABI before its first call."""
        sym = getattr(lib, 'RustBpNode_'+name)
        sym.argtypes = args
        sym.restype = result
        return sym

    return function


def profiles(mode):
    """Build role-specific settings using distinct endpoint and custody keys."""
    root = Path.cwd()
    links = [f'127.0.0.1:{19000+i}' for i in range(4)]
    return {r:paths.settings(root,mode,r,links) for r in paths.roles(mode)}


def cases(features):
    """Yield independent role, queue, key and return-route controls with expected decisions."""
    listen = dict(LISTEN='127.0.0.1:0')
    pair = dict(TCPCL_LOCAL_EID='ipn:43.0',TCPCL_PEER_EID='ipn:42.0')
    yield 'plain-route',{},(42,43),True
    yield 'bad-listen',dict(LISTEN='invalid'),'Ingress',False
    yield 'identity-only',dict(listen,TCPCL_PEER_EID='ipn:42.0'),'Ingress',False
    yield 'no-return',dict(pair,PEER='127.0.0.1:1',ACCEPT_TRANSIT_CUSTODY=1),'Egress',False
    for mode in sorted(features & {'stcp','tcpcl'}):
        base = listen if mode=='stcp' else listen|pair
        yield mode+'-listener',base,'Ingress',True
        yield mode+'-absent-key',dict(base,TCPCL_IN_BCB_KEY_FILE='absent'),'Ingress',False
        yield mode+'-short-key',dict(base,TCPCL_IN_BCB_KEY_FILE='short'),'Ingress',False
    for mode in sorted(features & {'ltp','epp','spp'}):
        prefix = 'LTP_' if mode=='ltp' else 'EPP_'
        plans = profiles(mode)
        src, relay, dst = [plans[r] for r in ['source','relay','sink']]
        for role,local in [('source',42),('relay',44),('sink',43)]:
            for node,last,ok in [(local,43,True),(50,43,False),(local,50,role=='sink')]:
                yield f'{mode}-{role}-{node}-{last}',plans[role],(node,last),ok
        for field,val in [('RELAY_NODE',42),('RELAY_NODE',43),('UPSTREAM_NODE',44),
                          ('UPSTREAM_NODE',43),('ROLE','other')]:
            yield f'{mode}-{field}-{val}',relay|{prefix+field:val},(44,43),False
        for field in ['BCB_KEY_FILE','DOWNSTREAM_BIB_KEY_FILE']:
            yield mode+'-missing-'+field,{k:v for k,v in src.items() if k!=prefix+field},'Ingress',False
        for name,plan in [('payload-at-relay',relay|{prefix+'BCB_KEY_FILE':'payload'}),
                          ('conflicting-custody',dict(dst,ACCEPT_LOCAL_CUSTODY=1)),
                          ('wrong-transport',dict(src,TCPCL_BCB_KEY_FILE='payload')),
                          ('loop',dict(dst,PEER=dst['LISTEN'])),
                          ('wildcard',dict(src,LISTEN='0.0.0.0:19000')),
                          ('empty-port',dict(src,PEER='127.0.0.1:0')),
                          ('bad-peer',dict(src,PEER='invalid')),
                          ('multicast',dict(dst,PEER='224.0.0.1:19002')),
                          ('broadcast',dict(dst,LISTEN='255.255.255.255:19003'))]:
            yield mode+'-'+name,plan,'Ingress',False
        if mode=='ltp':
            for k,value in [('DOWNSTREAM_NODE',42),('DOWNSTREAM_NODE',44),('DOWNSTREAM_NODE',46)]:
                yield f'ltp-next-{value}',dict(relay,LTP_UPSTREAM_NODE=46)|{prefix+k:value},(44,43),False
            for role,key,values in [
                ('sink','REPLY_BATCH',['0','33','+3']),('source','REPLY_BATCH',['2']),
                ('sink','REPLY_WAIT_MS',['4']),('sink','REPLY_QUEUE',['0','1025','+1',' 8']),
                ('source','REPLY_QUEUE',['2']),('source','HANDOFF_MS',['1']),
                ('relay','HANDOFF_MS',['51','+1']),('relay','RELEASE_WAIT_US',['1001','-1']),
                ('sink','RELEASE_WAIT_US',['1']),('relay','REFUSED_MS',['251','+1']),
                ('sink','REFUSED_MS',['1']),('source','REFUSED_MS',['1']),
                ('relay','UPSTREAM_PEER_ID',['802','803']),('source','PEER_ID',['801']),
                ('relay','PEER_IP',['127.0.0.2']),('source','UPSTREAM_PEER_ID',['804'])]:
                for value in values:
                    yield f'ltp-{role}-{key}-{value}',plans[role]|{prefix+key:value},'Ingress',False
            yield 'wait-high',dict(dst,LTP_REPLY_BATCH=8,LTP_REPLY_WAIT_MS=101),'Ingress',False
            yield 'no-handoff',dict(relay,LTP_HANDOFF_MS=0,LTP_RELEASE_WAIT_US=1),'Ingress',False
            yield 'both-adapters',dict(relay,EPP_ROLE='relay'),'Ingress',False


def guard(image, configuration):
    """Check each rejected plan without a running worker or persistent configuration change."""
    call = api(image)
    for name,n in [('short',31),('hop1',64),('hop2',64),('payload',32)]:
        Path(name).write_bytes(os.urandom(n))
    for role in ['source','relay','sink']:
        Path(role).mkdir()
    route = call('PacketRoute',c.c_bool,U64,U64)
    result = {}
    for ident,settings,op,expected in cases(set(configuration.split('-'))):
        env = {'RUST_BPNODE_'+k:str(v) for k,v in settings.items()}
        with patch.dict(os.environ,env):
            if isinstance(op,tuple):
                accepted = route(*op)
            else:
                start = call('Start'+op,c.c_bool)
                try:
                    accepted = start()
                    if accepted:
                        require(not start(),('duplicate listener',ident))
                finally:
                    call('Stop'+op,None)()
            require(accepted==expected and ident not in result,(ident,accepted,expected))
            result[ident] = accepted
    return result
