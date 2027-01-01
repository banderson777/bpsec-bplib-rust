# SPDX-License-Identifier: Apache-2.0
"""Exercise the native receive, forwarding and authenticated custody paths on loopback."""
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'native-95'))
sys.path.insert(0, str(HERE.parent/'flight-57'))
from interfaces import require, U32, U64

REFUSED = b'Application refusal control'
ADU = b'Flight interface record\x00' + bytes(range(256))*5
MODES = {'ltp','epp','spp','stcp','tcpcl'}
PACKET = {'ltp','epp','spp'}
DEADLINE = 6


def roles(mode):
    """Order workers downstream first so no bundle is sent before its listener is ready."""
    return ['sink','relay','source'] if mode in PACKET else ['sink','source']


def settings(root, mode, name, links):
    """Bind independent hop keys, engine numbers and contact rows to the role's actual sockets."""
    relay = name == 'relay'
    source = name == 'source'
    folder = root/name
    options = {'INGRESS_WORKERS':1}
    if mode not in PACKET:
        options['PEER' if source else 'LISTEN'] = links[0]
        if mode == 'tcpcl':
            options.update(TCPCL_LOCAL_EID='ipn:42.0' if source else 'ipn:43.0',
                           TCPCL_PEER_EID='ipn:43.0' if source else 'ipn:42.0')
        return options
    i = ['source','relay','sink'].index(name)
    options.update(SOURCE_NODE=42, DESTINATION_NODE=43, CUSTODY_RETRY_MS=1000,
                   LISTEN=links[(0,2,3)[i]], PEER=links[(1,3,2)[i]])
    prefix = 'LTP_' if mode=='ltp' else 'EPP_'
    options[prefix+'ROLE'] = ['source','relay','destination'][i]
    options[prefix+'RELAY_NODE'] = 44
    if i:
        options[prefix+'UPSTREAM_BIB_KEY_FILE'] = root/f'hop{i}'
    if i<2:
        options[prefix+'DOWNSTREAM_BIB_KEY_FILE'] = root/f'hop{i+1}'
    if relay:
        options[prefix+'UPSTREAM_LISTEN'] = links[1]
        options[prefix+'UPSTREAM_PEER'] = links[0]
    else:
        options[prefix+'BCB_KEY_FILE'] = root/'payload'
    if mode == 'ltp':
        options.update(LTP_ENGINE_ID=801+i, LTP_PEER_ID=(802,803,802)[i],
                       LTP_PEER_IP='127.0.0.1', LTP_MAX_SEGMENT_BYTES=512,
                       LTP_CHECKPOINT_TIMEOUT_MS=1000, LTP_REPORT_TIMEOUT_MS=1000)
        if relay:
            options.update(LTP_UPSTREAM_PEER_ID=801)
    elif mode == 'spp':
        path = folder/'contacts'
        rows = [f"0 {options['LISTEN']} {options['PEER']} {123 if source else 124} 0"]
        if relay:
            rows.append(f'1 {links[1]} {links[0]} 123 0')
        path.write_text('\n'.join(rows)+'\n')
        options['SPP_CONTACTS'] = path
    else:
        options['EPP'] = 1
    return options


def receive(call, deadline, stream):
    """Exercise deferred publication, a reentrant poll and acceptance with no duplicate release."""
    signature = c.CFUNCTYPE(c.c_int, c.c_void_p, c.c_size_t)
    deliver = call('Deliver', c.c_int, U64, signature)
    seen, nested, refused = [], [], []

    @signature
    def publish(address, length):
        """Record observations outside ctypes exception handling and retry the first offer."""
        payload = c.string_at(address,length)
        if stream and payload == REFUSED:
            refused.append(payload)
            return -1
        seen.append(payload)
        if len(seen) == 1:
            nested.append(deliver(43,publish))
            return 0
        return length

    while time.monotonic() < deadline:
        result = deliver(43,publish)
        if result < 0:
            require(stream and result == -1 and refused == [REFUSED], 'unexpected refusal')
            continue
        if result:
            require(result == len(ADU),'wrong publication result')
            break
        time.sleep(.004)
    require(deliver(43,publish)==0 and seen==[ADU,ADU] and nested==[0],
            ('publication',list(map(len,seen)),nested))
    require(refused == ([REFUSED] if stream else []), 'missing application refusal')
    return [hashlib.sha256(p).hexdigest() for p in seen]


def worker(image, mode, name):
    """Call the exported functions from one actual module in one private node directory."""
    lib = c.CDLL(image,mode=os.RTLD_LAZY|os.RTLD_LOCAL)

    def call(symbol, result, *args):
        """Specify each native parameter and result before its first use."""
        function = getattr(lib,'RustBpNode_'+symbol)
        function.argtypes, function.restype = args, result
        return function

    require(call('AdvanceBootEra',U32)()==1,'unexpected era')
    if mode in PACKET:
        require(call('LoadRoutes',U32)() in (1,3),'route mask')
        directions = ['Ingress','Egress']
    else:
        directions = ['Egress' if name=='source' else 'Ingress']
    if name=='relay':
        require(not any(k.endswith('_BCB_KEY_FILE') for k in os.environ),'relay payload key')
    started = []
    try:
        for direction in directions:
            require(call('Start'+direction,c.c_bool)(),(mode,name,direction))
            started.append(direction)
        Path('ready').touch()
        deadline = time.monotonic()+DEADLINE
        published = []
        if name=='source':
            admit = call('Admit',c.c_bool,c.c_char_p,c.c_size_t,U64,U64)
            if mode not in PACKET:
                require(admit(REFUSED,len(REFUSED),42,43),'refusal control admission')
            require(admit(ADU,len(ADU),42,43),'admission')
            if mode not in PACKET:
                # Peer publication can precede local completion. Require both
                # counters within the existing exchange deadline before shutdown.
                forwarded = call('Forwarded',U32)
                while forwarded()<2 and time.monotonic()<deadline:
                    time.sleep(.004)
                require(forwarded()==2,'stream forwarding count')
        elif name=='sink':
            published = receive(call,deadline,mode not in PACKET)
        result = dict(role=name,mode=mode,published=published,era=1,
                      refused=int(name=='sink' and mode not in PACKET))
        Path('result').write_text(json.dumps(result))
        while not Path('../drained').exists() and time.monotonic()<deadline:
            time.sleep(.005)
        require(Path('../drained').exists(),(mode,name,'drain'))
        if mode not in PACKET and name=='source':
            require(call('Forwarded',U32)()==2, 'stream forwarding count')
    finally:
        for direction in reversed(started):
            call('Stop'+direction,None)()


def state(folder):
    """Read queue and ownership state on independent read-only connections."""
    result = []
    for db in ('rust-bpnode.db','rust-bpnode-in.db'):
        path = folder/db
        if not path.is_file():
            return None
        con = sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=1)
        try:
            row = con.execute("""SELECT COUNT(*),COUNT(frame),(SELECT COUNT(*) FROM custody_retry),
                (SELECT COUNT(*) FROM custody_offer_peers),(SELECT COUNT(*) FROM custody_protected_wire),
                (SELECT COUNT(*) FROM report_handoff),(SELECT COUNT(*) FROM pending_acceptances)
                FROM records""").fetchone()
            result.append(list(row))
        finally:
            con.close()
    return result


def released(rows, name):
    """Require surviving bundle history and no outstanding frame, retry, offer or acceptance."""
    return (rows is not None and len(rows)==2 and
            all(len(row)==7 and row[0]>=0 and row[1:]==[0]*6 for row in rows)
            and [row[0] for row in rows]=={'source':[1,0],'relay':[1,1],'sink':[0,1]}[name])


def transfer(root, image, mode, base, runtime=None):
    """Keep every worker alive until the sink delivers and both forwarding stores drain."""
    from measure import vectors
    nodes = roles(mode)
    links = [f'127.0.0.1:{base+j}' for j in range(4)]
    if mode in PACKET:
        for key,length in [('payload',32),('hop1',64),('hop2',64)]:
            (root/key).write_bytes(os.urandom(length))
    processes = {}
    stores = {}
    try:
        for name in nodes:
            folder = root/name
            folder.mkdir()
            env = dict(PATH='/usr/bin:/bin',LC_ALL='C',DECISION_FILE=str(folder/'events'))
            env.update({'RUST_BPNODE_'+k:str(v) for k,v in settings(root,mode,name,links).items()})
            cmd = [sys.executable]
            if runtime:
                lib = runtime/'lib64'
                cmd = [lib/'ld-linux-x86-64.so.2','--library-path',lib,runtime/'bin/python3.12']
                env['PYTHONHOME'] = str(runtime)
            proc = subprocess.Popen([*cmd,'-BS',__file__,'worker',image,mode,name],cwd=folder,env=env)
            processes[name] = proc
            limit = time.monotonic()+5
            while not (folder/'ready').exists():
                require(proc.poll() is None and time.monotonic()<limit, (mode,name,'startup'))
                time.sleep(.005)
        end = time.monotonic()+DEADLINE
        while time.monotonic()<end and all(p.poll() is None for p in processes.values()):
            if all((root/n/'result').is_file() for n in nodes):
                if mode in PACKET:
                    stores = {n:state(root/n) for n in nodes}
                if all(released(row,n) for n,row in stores.items()):
                    (root/'drained').touch()
                    break
            time.sleep(.005)
        codes = [p.wait(timeout=12) for p in processes.values()]
        require(not any(codes),(mode,codes,stores))
        answer = {}
        for name in nodes:
            row = json.loads((root/name/'result').read_bytes())
            if mode in PACKET:
                require(state(root/name)==stores[name],(name,'changed after close'))
            answer[name] = dict(**row,rows=stores.get(name),**vectors(root/name/'events'))
        return answer
    finally:
        for process in processes.values():
            if process.poll() is None:
                process.kill()
                process.wait()


def run(package, proof, dest, runtime=None):
    """Measure one bounded 23-archive batch and refuse to replace any completed role."""
    batch = int(package.stem[-1])
    require(1<=batch<=6 and 32000<=int(Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split()[0]),
            'dedicated port range unavailable')
    dest.mkdir(parents=True,exist_ok=True)
    count = 0
    with tarfile.open(package,'r|gz',bufsize=1048576) as archive:
        for entry in archive:
            name, filename = Path(entry.name).parts
            require(entry.isfile() and name.replace('-','').isalnum() and
                    filename in ('default.so','delivery.so','evidence.json') and
                    0<entry.size<=150000000,'unexpected archive entry')
            if filename=='evidence.json':
                continue
            role = Path(filename).stem
            record = dest/(name+'.json')
            data = json.loads(record.read_bytes()) if record.exists() else {}
            expected = json.loads((proof/record.name).read_bytes())[role]['module']
            start = 27000+(batch-1)*750+count*14
            count += 1
            raw = archive.extractfile(entry).read()
            require(hashlib.sha256(raw).hexdigest()==expected,(name,role,'digest'))
            if role in data:
                require(data[role]['module']==expected,'different completed image')
                continue
            cases = {}
            with tempfile.TemporaryDirectory(dir=dest) as tmp:
                image = Path(tmp).resolve()/'app.so'
                image.write_bytes(raw)
                image.chmod(0o400)
                modes = sorted(MODES.intersection(name.split('-')))
                for mode in modes:
                    print(name,role,mode,flush=True)
                    with tempfile.TemporaryDirectory(dir=tmp) as work:
                        cases[mode] = transfer(Path(work).resolve(),image,mode,
                            start+{'ltp':0,'epp':4,'spp':8,'stcp':12,'tcpcl':13}[mode],runtime)
                require(hashlib.sha256(image.read_bytes()).hexdigest()==expected,'changed module')
            data[role] = dict(module=expected,cases=cases)
            record.write_text(json.dumps(data,sort_keys=True)+'\n')
    require(count==46,'incomplete archive')


if __name__=='__main__':
    if sys.argv[1]=='worker':
        worker(*sys.argv[2:])
    else:
        run(*(Path(p).resolve() for p in sys.argv[1:]))
