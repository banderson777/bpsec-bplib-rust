# SPDX-License-Identifier: Apache-2.0
"""Pair two isolated native module instances on loopback for every compiled core transport."""
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

PAYLOAD=b'Flight interface check\x00'+bytes(range(256))*5


def require(value,operation):
    """Stop on the first unexpected native result."""
    if not value:
        raise ValueError(operation)


def drained(folder,source):
    """Read both queues independently after acceptance, including the durable retry state."""
    for file,n in [('rust-bpnode.db',int(source)),('rust-bpnode-in.db',int(not source))]:
        if not (folder/file).is_file():
            return False
        db=sqlite3.connect((folder/file).as_uri()+'?mode=ro',uri=True,timeout=1)
        try:
            row=db.execute("""SELECT COUNT(*),COUNT(frame),(SELECT count(*) FROM custody_retry),
                (SELECT count(*) FROM custody_offer_peers),(SELECT count(*) FROM custody_protected_wire),
                (SELECT count(*) FROM report_handoff),(SELECT count(*) FROM pending_acceptances)
                FROM records""").fetchone()
            if row!=(n,0,0,0,0,0,0):
                return False
        finally:
            db.close()
    return True


def endpoint(module,direction):
    """Run just one real Rust worker role, without any cFE emulation."""
    lib=c.CDLL(module,mode=os.RTLD_LAZY|os.RTLD_LOCAL)
    u64=c.c_uint64

    def call(name,kind,*types):
        """Bind one of the native exports with its exact calling convention."""
        fn=getattr(lib,'RustBpNode_'+name)
        fn.restype=kind
        fn.argtypes=types
        return fn

    require(call('AdvanceBootEra',c.c_uint32)()==1,'startup counter')
    secure='RUST_BPNODE_SOURCE_NODE' in os.environ
    if secure:
        require(call('LoadRoutes',c.c_uint32)() in (1,3),'contact mask')
        require(call('StartIngress',c.c_bool)(),'protected ingress')
        require(call('StartEgress',c.c_bool)(),'protected egress')
    else:
        require(call('Start'+direction,c.c_bool)(),'worker '+direction)
    deadline=time.monotonic()+6
    try:
        if direction=='Egress':
            admit=call('Admit',c.c_bool,c.c_char_p,c.c_size_t,u64,u64)
            require(admit(PAYLOAD,len(PAYLOAD),42,43),'admission')
            if not secure:
                sent=call('Forwarded',c.c_uint32)
                while not sent() and time.monotonic()<deadline:
                    time.sleep(.005)
                require(sent()==1,'forwarding')
        else:
            seen=[]
            signature=c.CFUNCTYPE(c.c_int,c.c_void_p,c.c_size_t)

            @signature
            def publish(address,length):
                """Refuse publication once, then accept exactly one retried copy."""
                seen.append(c.string_at(address,length))
                return int(len(seen)==2)

            deliver=call('Deliver',c.c_int,u64,signature)
            Path('ready').touch()
            while time.monotonic()<deadline:
                result=deliver(43,publish)
                require(result>=0,'delivery failure')
                if result==1:
                    break
                time.sleep(.005)
            require(seen==[PAYLOAD,PAYLOAD] and deliver(43,publish)==0 and len(seen)==2,
                    ('publication',list(map(len,seen))))
        if secure:
            Path('done').touch()
            peer=Path('../drained')
            while not peer.exists() and time.monotonic()<deadline:
                time.sleep(.005)
            require(peer.exists(),'custody release')
    finally:
        for worker in (('Egress','Ingress') if secure else (direction,)):
            call('Stop'+worker,None)()


def transfer(work,module,mode):
    """Run the original native exports in fresh processes with private durable stores."""
    from measure import vectors
    result={}
    protocol=socket.SOCK_STREAM if mode in ('tcpcl','stcp') else socket.SOCK_DGRAM
    with socket.socket(type=protocol) as a,socket.socket(type=protocol) as b:
        for sock in a,b:
            sock.bind(('127.0.0.1',0))
        addresses=['127.0.0.1:'+str(sock.getsockname()[1]) for sock in (a,b)]
    if PROTECTED:
        for name,size in [('hop',64),('payload',32)]:
            (work/name).write_bytes(os.urandom(size))
    processes=[]
    try:
        for i,side in enumerate(('Ingress','Egress')):
            folder=work/side
            folder.mkdir()
            env=dict(PATH='/usr/bin:/bin',LC_ALL='C',DECISION_FILE=str(folder/'events'),
                     RUST_BPNODE_INGRESS_WORKERS='1')
            if i==0 or mode=='epp':
                env['RUST_BPNODE_LISTEN']=addresses[i]
            if i==1 or mode=='epp':
                env['RUST_BPNODE_PEER']=addresses[1-i]
            if mode=='tcpcl':
                env.update(RUST_BPNODE_TCPCL_LOCAL_EID=f'ipn:{43-i}.0',
                           RUST_BPNODE_TCPCL_PEER_EID=f'ipn:{42+i}.0')
            elif mode=='epp':
                env.update(RUST_BPNODE_EPP='1')
            elif mode=='ltp':
                env.update(RUST_BPNODE_LTP_ENGINE_ID=str(43-i),RUST_BPNODE_LTP_PEER_ID=str(42+i),
                           RUST_BPNODE_LTP_PEER_IP='127.0.0.1',RUST_BPNODE_LTP_MAX_SEGMENT_BYTES='256')
            if PROTECTED:
                env.update(RUST_BPNODE_LISTEN=addresses[i],RUST_BPNODE_PEER=addresses[1-i],
                           RUST_BPNODE_CUSTODY_RETRY_MS='1000',RUST_BPNODE_SOURCE_NODE='42',
                           RUST_BPNODE_DESTINATION_NODE='43')
                prefix='RUST_BPNODE_LTP_' if mode=='ltp' else 'RUST_BPNODE_EPP_'
                env[prefix+'ROLE']='source' if i else 'destination'
                env[prefix+'BCB_KEY_FILE']=str(work/'payload')
                env[prefix+('DOWNSTREAM' if i else 'UPSTREAM')+'_BIB_KEY_FILE']=str(work/'hop')
                if mode=='spp':
                    (folder/'contacts').write_text(f'0 {addresses[i]} {addresses[1-i]} 123 0\n')
                    env['RUST_BPNODE_SPP_CONTACTS']=str(folder/'contacts')
            proc=subprocess.Popen([sys.executable,'-B',__file__,str(module),side],cwd=folder,env=env)
            processes.append(proc)
            if not i:
                deadline=time.monotonic()+5
                while not (folder/'ready').exists():
                    require(proc.poll() is None and time.monotonic()<deadline,'listener')
                    time.sleep(.005)
        if PROTECTED:
            # Only the independent supervisor may open the workers' WAL databases.
            deadline=time.monotonic()+6
            while time.monotonic()<deadline and all(p.poll() is None for p in processes):
                if all((work/n/'done').exists() for n in ('Ingress','Egress')) and \
                        drained(work/'Egress',True) and drained(work/'Ingress',False):
                    (work/'drained').touch()
                    break
                time.sleep(.005)
        codes=[p.wait(timeout=12) for p in processes]
        require(codes==[0,0],(mode,codes))
        for side in ('Ingress','Egress'):
            result[side]=vectors(work/side/'events')
    finally:
        for proc in processes:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    return result


def capture(core,flags,dest,records):
    """Relink each probe exactly as for the cFE run and collect independent transport cases."""
    import link
    item=json.loads(records['record.json'])
    require(hashlib.sha256(records['rust.a']).hexdigest()==item['sha256'],'archive')
    result={}
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        root=Path(tmp)
        archive=root/'rust.a'
        archive.write_bytes(records.pop('rust.a'))
        for role in ('delivery','default'):
            image=link.module(root,core,flags,archive,role,item,repeat=lambda *args:args[1])
            result[role]=dict(sha256=link.digest(image),cases={})
            modes={'epp','spp','ltp'} if PROTECTED else {'stcp','tcpcl','ltp','epp'}
            for mode in sorted(set(item['flags']) & modes):
                print(records['name'],role,mode,flush=True)
                with tempfile.TemporaryDirectory(dir=root) as folder:
                    result[role]['cases'][mode]=transfer(Path(folder),image,mode)
    dest.write_text(json.dumps(result,sort_keys=True)+'\n')


if __name__=='__main__':
    if len(sys.argv)==3:
        endpoint(*sys.argv[1:])
    else:
        PROTECTED=sys.argv[-1]=='--protected'
        if PROTECTED:
            sys.argv.pop()
        from measure import link
        with patch.object(link,'capture',capture):
            link.run(*(Path(p).resolve() for p in sys.argv[1:]))
