# SPDX-License-Identifier: Apache-2.0
"""Exercise native policy selection, transactional admission and custody forwarding."""
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'native-97'))
import recovery
from guards import api, paths, require, U32, U64

# Small, segmented and single-octet payloads make order and truncation observable.
PAYLOADS = (b'\x00', bytes(range(256))*7, b'after\x00handoff'*19)
PACKETS = {'ltp','epp'}


class Record(c.Structure):
    """Borrowed, naturally aligned Rust SourceAdu. Retain the backing bytes until return."""
    _fields_ = [('data',c.c_char_p),('length',c.c_size_t)]


def grouped(call,items,src=42,dst=43):
    """Call the synchronous group ABI with a complete and fully backed descriptor array."""
    fn = call('AdmitGroup',c.c_bool,c.POINTER(Record),c.c_size_t,U64,U64)
    array = (Record*len(items))(*(Record(b,len(b)) for b in items))
    return fn(array,len(items),src,dst)


def controls(name):
    """Build the expected configuration decisions only for compiled transports."""
    peer = dict(PEER='127.0.0.1:1')
    for field,value in [('CCS_FORMAT','bad'),('TCPCL_TIMEOUT_MS','4294967296'),
                        ('CUSTODY_RETRY_MS','4294967296'),('ROUTING_TABLE','absent')]:
        yield field,{field:value},'Egress',False
    yield 'out-invalid-peer',dict(PEER='invalid-peer'),'Egress',False
    features = set(name.split('-'))
    # No mode selects STCP. Its worker starts before attempting a connection.
    # Test packet-specific peer constraints only with an explicit packet plan.
    if 'stcp' in features:
        yield 'stream-worker',peer,'Egress',True
    if 'tcpcl' in features:
        tcp = dict(peer,TCPCL_LOCAL_EID='ipn:42.0',TCPCL_PEER_EID='ipn:43.0')
        for field,value in [('TCPCL_CUSTODY_WINDOW','bad'),('TCPCL_EGRESS_TIMEOUT_MS','bad'),
                            ('TCPCL_REDIAL_MS','4294967296'),('ACCEPT_TRANSIT_CUSTODY','1'),
                            ('TCPCL_BCB_KEY_FILE','absent'),('TCPCL_SESSION_BUNDLES','0')]:
            yield field,tcp|{field:value},'Egress',False
        yield 'duplex',dict(tcp,ACCEPT_TRANSIT_CUSTODY=1,TRANSIT_DUPLEX_CCS=1),'Egress',True
        yield 'non-tcp-window',dict(peer,TCPCL_CUSTODY_WINDOW=2,TCPCL_EGRESS_TIMEOUT_MS=1000),'Egress',False
    for mode in sorted(features & PACKETS):
        prefix = mode.upper()+'_'
        links = [f'127.0.0.1:{18800+i}' for i in range(4)]
        src,hop,sink = [paths.settings(Path.cwd(),mode,k,links) for k in ('source','relay','sink')]
        for value in ['127.0.0.1:0','0.0.0.0:1']:
            yield mode+'-out-'+value,src|{'PEER':value},'Egress',False
        for role,plan,suffix,value in [
            ('source',src,'UPSTREAM_NODE',45),('sink',sink,'UPSTREAM_NODE',45),
            ('source',src,'UPSTREAM_BIB_KEY_FILE','hop1'),('sink',sink,'DOWNSTREAM_BIB_KEY_FILE','hop2'),
            ('hop',hop,'UPSTREAM_LISTEN',links[0]),('hop',hop,'UPSTREAM_LISTEN',links[2]),
            ('hop',hop,'UPSTREAM_LISTEN',links[3]),('hop',hop,'UPSTREAM_PEER',links[2]),
            ('hop',hop,'UPSTREAM_PEER',links[3]),('hop',hop,'UPSTREAM_LISTEN','bad')]:
            yield f'{mode}-{role}-{suffix}-{value}',plan|{prefix+suffix:value},'Ingress',False
        for field in ['UPSTREAM_LISTEN','UPSTREAM_PEER','UPSTREAM_BIB_KEY_FILE','DOWNSTREAM_BIB_KEY_FILE']:
            yield mode+'-absent-'+field,{k:v for k,v in hop.items() if k!=prefix+field},'Ingress',False
        for field in ['ACCEPT_TRANSIT_CUSTODY','TRANSIT_DUPLEX_CCS','TRANSIT_RETRY_BCB_KEY_FILE',
                      'TCPCL_IN_BCB_KEY_FILE','ROUTING_TABLE','RELAY_NODE','ALT_RELAY_NODE']:
            yield mode+'-cross-'+field,src|{field:'1'},'Ingress',False
        for field,bound in [('SQL_ADMIT_GROUP',64),('SQL_RELEASE_GROUP',32)]:
            for v in ['0',str(bound+1),'+1',' 1']:
                yield f'{mode}-{field}-{v}',src|{field:v},'Ingress',False
            yield f'{mode}-{field}-role',hop|{field:2},'Ingress',False
        if mode=='epp':
            for key,value in [('ENGINE_ID',801),('PEER_ID',802),('PEER_IP','127.0.0.1')]:
                yield 'epp-foreign-'+key,src|{'LTP_'+key:value},'Ingress',False
            yield 'epp-single',src,'group-disabled',False
        if mode=='ltp':
            src = dict(src,SQL_ADMIT_GROUP=3,SQL_RELEASE_GROUP=3)
            for field in ['ENGINE_ID','PEER_ID','PEER_IP']:
                yield 'ltp-absent-'+field,{k:v for k,v in src.items() if k!='LTP_'+field},'Ingress',False
            for field,value in [('MAX_ACTIVE_SESSIONS',0),('MAX_SEGMENT_BYTES',0),
                                ('SUSPEND_ON_CONTACT_LOSS',2),('MAX_RETRIES','+3')]:
                yield 'ltp-option-'+field,src|{'LTP_'+field:value},'Ingress',False
            for settings in [dict(LTP_TX_WINDOW=0),dict(LTP_TX_WINDOW=9),dict(LTP_TX_WINDOW='+2'),
                             dict(LTP_TX_BPS=1),dict(LTP_TX_WINDOW=2,LTP_TX_BPS=0),
                             dict(LTP_TX_WINDOW=2,LTP_TX_BPS='bad')]:
                yield 'window-'+str(settings),src|settings,'Egress',False
            for k in ['empty','over-abi','over-policy','empty-tail','wrong-source','wrong-dest',
                      'oversize','zero-life','bad-life','relay-admission']:
                yield k,hop if k=='relay-admission' else src,k,False


def decisions(image,name):
    """Keep each invalid plan isolated. Stop any start attempt before the next setting."""
    for file,n in [('payload',32),('hop1',64),('hop2',64)]:
        Path(file).write_bytes(os.urandom(n))
    call = api(image)
    result = {}
    for label,settings,op,expected in controls(name):
        env = {'RUST_BPNODE_'+k:str(v) for k,v in settings.items()}
        if op in ('zero-life','bad-life'):
            env['RUST_BPNODE_ADU_LIFETIME_MS'] = '0' if op=='zero-life' else 'bad'
        with patch.dict(os.environ,env):
            if op in ('Ingress','Egress'):
                try:
                    actual = call('Start'+op,c.c_bool)()
                finally:
                    call('Stop'+op,None)()
            else:
                test = {'empty':(), 'over-abi':(b'x',)*65, 'over-policy':(b'x',)*4,
                        'empty-tail':(b'a',b''), 'oversize':(b'a',b'b'*17001)}
                actual = grouped(call,test.get(op,(b'x',)),50 if op=='wrong-source' else 42,
                                 50 if op=='wrong-dest' else 43)
        require(actual is expected and label not in result,(name,label,actual,expected))
        result[label] = actual
    return result



def counts():
    """Use a second connection to catch a partial commit, including retired rows."""
    with sqlite3.connect('file:rust-bpnode.db?mode=ro',uri=True,timeout=1) as db:
        return list(db.execute('SELECT COUNT(*),COUNT(frame) FROM records').fetchone())


def send(call,mode):
    """Reject a record whose protected representation exceeds the limit, then reuse the source."""
    admit = call('Admit',c.c_bool,c.c_char_p,c.c_size_t,U64,U64)
    oversized = b'x'*17000
    require(counts()==[0,0],'source not empty')
    if mode=='ltp':
        # The second record fits the input limit but not the encoded, protected frame.
        # A successful first encoding must not create a separately committed prefix.
        require(not grouped(call,(PAYLOADS[0],oversized)),'oversized group accepted')
    else:
        require(not admit(oversized,len(oversized),42,43),'oversized admission')
        for src,dst in [(47,43),(42,47)]:
            require(not admit(b'x',1,src,dst),'wrong endpoint')
    after = counts()
    require(after==[0,0],'partial admission')
    if mode=='ltp':
        require(grouped(call,PAYLOADS),'group failed')
    else:
        for payload in PAYLOADS:
            require(admit(payload,len(payload),42,43),'EPP admission')
    return after


def publish(call,end):
    """Retain one deferred publication and compare the exact multiset on the application side."""
    signature = c.CFUNCTYPE(c.c_int,c.c_void_p,c.c_size_t)
    deliver = call('Deliver',c.c_int,U64,signature)
    accepted,deferred = [],[]

    @signature
    def callback(address,size):
        """First return backpressure. Later calls accept one full record at a time."""
        value = hashlib.sha256(c.string_at(address,size)).hexdigest()
        if not deferred:
            deferred.append(value)
            return 0
        accepted.append(value)
        return size

    while time.monotonic()<end and len(accepted)<len(PAYLOADS):
        rc = deliver(43,callback)
        require(rc>=0,'application delivery')
        if not rc:
            time.sleep(.004)
    require(sorted(accepted)==sorted(hashlib.sha256(b).hexdigest() for b in PAYLOADS)
            and len(deferred)==1 and deferred[0] in accepted,'missing or duplicate payload')
    require(deliver(43,callback)==0,'extra publication')
    return dict(accepted=accepted,deferred=deferred)


def worker(image,mode,role):
    """Run the native workers until every participant reports durable retirement."""
    call = api(image)
    require(call('AdvanceBootEra',U32)()==1,'unexpected era')
    require(call('LoadRoutes',U32)() in (1,3),'routing')
    if role=='relay':
        require(not any(k.endswith('_BCB_KEY_FILE') for k in os.environ),'relay payload key')
    opened = []
    try:
        for direction in ['Ingress','Egress']:
            require(call('Start'+direction,c.c_bool)(),(mode,role,direction))
            opened.append(direction)
        Path('ready').touch()
        end = time.monotonic()+paths.DEADLINE
        result = dict(mode=mode,role=role)
        if role=='source':
            result['rollback'] = send(call,mode)
        if role=='sink':
            result.update(publish(call,end))
        Path('complete').touch()
        while not Path('../drained').exists() and time.monotonic()<end:
            time.sleep(.005)
        require(Path('../drained').exists(),(mode,role,'drain'))
        return result
    finally:
        for direction in reversed(opened):
            call('Stop'+direction,None)()


def plans(root,mode,first):
    """Give EPP one protected hop. LTP uses two authenticated hops and a bounded sender."""
    links = [f'127.0.0.1:{first+i}' for i in range(4)]
    nodes = ['sink','source'] if mode=='epp' else ['sink','relay','source']
    result = {n:paths.settings(root,mode,n,links) for n in nodes}
    if mode=='epp':
        for n in nodes:
            del result[n]['EPP_RELAY_NODE']
        result['source']['PEER'] = links[3]
        result['sink'].update(PEER=links[0],EPP_UPSTREAM_BIB_KEY_FILE=root/'hop1')
    else:
        result['source'].update(SQL_ADMIT_GROUP=3,SQL_RELEASE_GROUP=3,
                                LTP_TX_WINDOW=2,LTP_TX_BPS=4000000)
        result['relay'].update(LTP_HANDOFF_MS=0,LTP_REPLY_QUEUE=3,LTP_REPLY_BATCH=3,LTP_REPLY_WAIT_MS=2)
        result['sink'].update(LTP_REPLY_QUEUE=3,LTP_REPLY_BATCH=3,LTP_REPLY_WAIT_MS=2)
    return result


def expected_rows(role):
    """Every node must keep the expected history and release all six kinds of pending state."""
    return [[0 if role=='sink' else 3]+[0]*6,[0 if role=='source' else 3]+[0]*6]


def transfer(root,image,mode,first,runtime):
    """Start downstream first. Check both stores before and after joining the workers."""
    for key,n in [('hop1',64),('hop2',64),('payload',32)]:
        (root/key).write_bytes(os.urandom(n))
    jobs = {}
    result = {}
    try:
        for role,settings in plans(root,mode,first).items():
            folder = root/role
            folder.mkdir()
            jobs[role] = recovery.launch(image,mode,role,folder,settings,runtime)
            end = time.monotonic()+5
            while not (folder/'ready').exists():
                code = jobs[role].poll()
                require(code is None and time.monotonic()<end,(mode,role,'startup',code))
                time.sleep(.005)
        end = time.monotonic()+paths.DEADLINE
        stores = {}
        while time.monotonic()<end and all(p.poll() is None for p in jobs.values()):
            if all((root/n/'complete').exists() for n in jobs):
                stores = {n:paths.state(root/n) for n in jobs}
                if all(stores[n]==expected_rows(n) for n in jobs):
                    (root/'drained').touch()
                    break
            time.sleep(.005)
        require((root/'drained').exists(),(mode,'retirement',stores))
        for role,proc in jobs.items():
            obs = recovery.read(proc,root/role,role)
            require(paths.state(root/role)==stores[role],(mode,role,'state changed'))
            obs['result']['rows'] = stores[role]
            result[role] = obs
        return result
    finally:
        for proc in jobs.values():
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def exercise(name,image,root,port,runtime):
    """Verify configuration controls for every wrapper and traffic for every enabled packet mode."""
    print(name,recovery.digest(image),flush=True)
    # Reuse the checked archive reader and clean process launcher with this
    # worker entry point. Reserve a disjoint set of test-only loopback ports.
    with patch.object(recovery,'__file__',str(Path(__file__).resolve())):
        folder = root/'guard'
        folder.mkdir()
        guard = recovery.launch(image,name,'guard',folder,{},runtime)
        evidence = {'guard':recovery.read(guard,folder,'guard')}
        for mode in sorted(PACKETS.intersection(name.split('-'))):
            folder = root/mode
            folder.mkdir()
            evidence[mode] = transfer(folder,image,mode,port-9000+(4 if mode=='ltp' else 0),runtime)
    return evidence



if __name__=='__main__':
    if sys.argv[1]=='worker':
        image,mode,role = sys.argv[2:]
        record = decisions(image,mode) if role=='guard' else worker(image,mode,role)
        Path(role+'.json').write_text(json.dumps(record))
    else:
        with patch.object(recovery,'exercise',exercise):
            recovery.run(*(Path(p).resolve() for p in sys.argv[1:]))
