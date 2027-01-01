# SPDX-License-Identifier: Apache-2.0
"""Exercise the exported flight ABI on a freshly linked ELF in a private directory."""
import ctypes as c
from datetime import date
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'flight-mcdc-94'))
U64 = c.c_uint64
U32 = c.c_uint32
I64 = c.c_int64


class Identity(c.Structure):
    """The four naturally aligned words returned only after durable admission."""
    _fields_ = [(k, U64) for k in ('node', 'service', 'created', 'sequence')]


def require(predicate, name):
    """Keep the oracle enabled under optimized Python."""
    if not predicate:
        raise ValueError(name)


def settings(**values):
    """Scope deployment variables to one synchronous operation or stopped worker."""
    return patch.dict(os.environ, {'RUST_BPNODE_'+k: str(v) for k, v in values.items()})


def clock_cases(call):
    """Check calendar and clock rollover independently with Gregorian dates."""
    correlate = call('Correlation', I64, c.c_bool, *([I64]*5))
    vectors = [(2000, 1, 0), (2000, 366, 86399999), (2004, 366, 1),
               (1900, 365, 5), (2100, 365, 3), (1, 1, 0), (9999, 365, 7)]
    for y, day, ms in vectors:
        days = (date(y, 1, 1)-date(2000, 1, 1)).days+day-1
        require(correlate(True, 13, 5, y, day, ms) == days*86400000+ms+8, (y,day,ms))
    invalid = [(0,1,0), (10000,1,0), (2000,0,0), (2000,367,0), (1900,366,0),
               (2001,366,0), (2000,1,-1), (2000,1,86400000)]
    for y, day, ms in invalid:
        require(correlate(True, 13, 5, y, day, ms) == 0, (y,day,ms))
    for valid, host, mono in [(False,10,1), (True, -(2**63),1), (True,2**63-1,0)]:
        require(correlate(valid,host,mono,2000,1,1) == 0, 'clock validity/overflow')
    return len(vectors)+len(invalid)+3


def route_cases(call):
    """Check half-open windows, graph identity, capacity, conflict and reset behavior."""
    load = call('LoadRoutes', U32)
    clear = call('StopEgress', None)
    dest = call('ContactDestination', U64, U32, U32, U64)
    contacts = call('SetContacts', None, U32)
    schedule = call('SetSchedule', None, U64, U64, U64, U64)
    for mask in (0,0,1,2,3,0xffffffff):
        contacts(mask)
    for end in (50,50,60,0):
        schedule(1,end,5,90)
    one = 'ipn:12.0 127.0.0.1:4021 transit 40'
    two = 'ipn:13.0 127.0.0.1:4022 transit 40'
    full = '\n'.join(f'ipn:{i}.0 127.0.0.1:{4000+i} send {i}' for i in range(1,33))
    window = one+' 1 10\n'
    graph = 'cgr 11\n'+one
    invalid = ['# comment', 'x'*65537, 'cgr 0', 'link 1 2', 'cgr 3\ncgr 3\n'+one,
               one+' 1 1', one+' 2 1', one+' 0 z', one+' -1 1', one+' 0',
               one.replace('12.0','0.0'), one.replace('12.0','12.1'),
               one.replace('4021','0'), one.replace('127.0.0.1','0.0.0.0'),
               one.replace('transit','other'), one.replace(' 40',' 0'),
               one+'\n'+two, window+two+' 9 20', window+two.replace('transit','send')+' 10 20',
               window+two.replace('13.0','12.0')+' 10 20',
               window+two.replace('4022','4021')+' 10 20', full+'\n'+two,
               graph+' 0 10', 'cgr 11\nlink broken\n'+one]
    valid = [(one,1,40), (window+two+' 10 20',3,40), (window+one+' 10 20',1,40),
             (one+',41',1,40), (full,0xffffffff,1), (graph,1,40)]
    path = Path('contacts')
    require(load()==3 and dest(0,0,9)==9, 'initial legacy')
    with settings(ROUTING_TABLE=path, TCPCL_LOCAL_EID='ipn:11.0'):
        require(load()==0, 'absent file')
        for i, text in enumerate(invalid):
            path.write_text(text)
            require(load()==0, ('bad route',i))
        path.write_text(graph)
        with settings(TCPCL_LOCAL_EID='ipn:12.0'):
            require(load()==0, 'wrong graph root')
        for key in ('PEER','TCPCL_PEER_EID','RELAY_NODE','ALT_PEER','TCPCL_ALT_PEER_EID',
                    'ALT_NEXT_DESTINATION','ALT_RELAY_NODE'):
            with settings(**{key:'1'}):
                require(load()==0, key)
        for text, mask, first in valid:
            path.write_text(text)
            require(load()==mask and load()==mask, ('route mask',mask))
            require(dest(0,0,7)==first and dest(32,0,7)==0 and dest(0,999,7)==0, 'destinations')
            if mask==3:
                require(dest(1,0,7)==40, 'handover')
            if text.endswith(',41'):
                require(dest(0,1,7)==41, 'multi destination')
            clear()
            require(dest(0,0,9)==9, 'unpublish')
    return len(invalid)+len(valid)+10


def egress_cases(call):
    """Run the real egress entry point, including rejection before worker creation."""
    start, stop = call('StartEgress', c.c_bool), call('StopEgress', None)
    bad = [dict(CCS_FORMAT='bad'), dict(TCPCL_TIMEOUT_MS=2**32), dict(CUSTODY_RETRY_MS=2**32),
           dict(LUNAR_PAIR='bad'), dict(ROUTING_TABLE='missing'), dict(PEER='invalid'),
           dict(ACCEPT_TRANSIT_CUSTODY=1), dict(LTP_ENGINE_ID=0), dict(LTP_ENGINE_ID=10),
           dict(EPP=2), dict(EPP=1), dict(PEER='127.0.0.1:1',EPP=1,
              TCPCL_LOCAL_EID='ipn:10.0',TCPCL_PEER_EID='ipn:20.0')]
    for config in [*bad, {}]:
        with settings(**config):
            try:
                require(start() == (not config), ('egress',config))
            finally:
                stop()
    return len(bad)+1


def admission_cases(call):
    """Check write failure, identity ownership, valid size limits and persistent row count."""
    admit = call('AdmitWithIdentity', c.c_bool, c.c_char_p, c.c_size_t, U64, U64, c.POINTER(Identity))
    buf = b'X'*65537
    path = Path('rust-bpnode.db')
    identity = Identity(17,18,19,20)
    sentinel = bytes(identity)
    # An unavailable queue must fail without publishing an identity.
    path.mkdir()
    try:
        require(not admit(buf,1,42,43,c.byref(identity)), 'unavailable storage')
    finally:
        path.rmdir()
    for length, env in [(0,{}), (65537,{}), (32,dict(EXPIRATION_REPORT_NODE=0)),
                        (32,dict(ADU_LIFETIME_MS=0)), (32,dict(ADU_LIFETIME_MS='x'))]:
        with settings(**env):
            require(not admit(buf,length,42,43,c.byref(identity)), 'invalid admission')
    require(bytes(identity)==sentinel and not path.exists(), 'identity before commit')
    require(call('AdvanceBootEra', U32)()==1, 'first boot')
    ids = set()
    for length in [1, 65536]:
        with settings(EXPIRATION_REPORT_NODE=20, ADU_LIFETIME_MS=60000):
            require(admit(buf,length,42,43,c.byref(identity)), ('admit',length))
        require((identity.node,identity.service)==(42,1) and identity.created>0, 'identity')
        ids.add(identity.sequence)
    require(len(ids)==2 and admit(buf,50,42,43,None), 'sequence and optional identity')
    db = sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)
    try:
        require(db.execute('SELECT COUNT(*), COUNT(frame) FROM records').fetchone()==(3,3),
                'durable rows')
    finally:
        db.close()
    return 9


def invoke(path):
    """Collect an outcome for each independent group in a new process."""
    lib = c.CDLL(path, mode=os.RTLD_LAZY|os.RTLD_LOCAL)

    def call(name, result, *args):
        """Bind only the documented C ABI types."""
        fn = getattr(lib, 'RustBpNode_'+name)
        fn.argtypes, fn.restype = args, result
        return fn

    outcomes = {fn.__name__:fn(call) for fn in (clock_cases, route_cases, egress_cases, admission_cases)}
    print(json.dumps(outcomes,sort_keys=True))


def capture(core, flags, dest, records):
    """Verify the input pair and relink both wrappers before recording real execution vectors."""
    from measure import link, vectors
    item = json.loads(records['record.json'])
    for member, field in [('rust.a','sha256'), ('rust.d','deps')]:
        require(hashlib.sha256(records[member]).hexdigest()==item[field],member)
    result = {}
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        root = Path(tmp)
        archive = root/'rust.a'
        archive.write_bytes(records.pop('rust.a'))
        for role in ('default','delivery'):
            module = link.module(root, core, flags, archive, role, item, repeat=lambda *args:args[1])
            with tempfile.TemporaryDirectory(dir=root) as directory:
                events = Path(directory)/'vectors'
                env = dict(PATH='/usr/bin:/bin', LC_ALL='C', DECISION_FILE=str(events))
                outcome = subprocess.check_output([sys.executable,'-B',__file__,str(module)],
                                                  env=env, cwd=directory, timeout=40)
                result[role] = dict(module=link.digest(module), outcomes=json.loads(outcome), **vectors(events))
    dest.write_text(json.dumps(result,sort_keys=True)+'\n')
    print(records['name'],flush=True)


if __name__ == '__main__':
    if len(sys.argv)==2:
        invoke(sys.argv[1])
    else:
        from measure import link
        with patch.object(link,'capture',capture):
            link.run(*(Path(p).resolve() for p in sys.argv[1:]))
