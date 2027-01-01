# SPDX-License-Identifier: Apache-2.0
"""Compare the real T462 loopback processes with matched SQLite sync delays on AlmaLinux."""
import csv
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

TEST = 'qualification::bounded_duplex_and_return_path'
BEFORE = '7768bc70eb92f8b1bc903d76ac1a2bbfedb289934b71bf7fe67394fe049e92ab'


def plan():
    """Alternate first mover within each pair. Keep a genuine late control separate."""
    for delay, count in [(0,6),(685,10),(800,3)]:
        for i in range(1,count+1):
            order = ['before','after'] if i%2 else ['after','before']
            for build in (order if delay!=800 else ['after']):
                yield build,delay,i


def digest(data):
    """Return a stable identity for the process or an exact transcript."""
    return hashlib.sha256(data).hexdigest()


def acquire(before,after,out,baseline=BEFORE):
    """Run only T462's busy child in fresh directories with production timing limits."""
    out.mkdir()
    binaries = {'before':before,'after':after}
    hashes = {k:digest(path.read_bytes()) for k,path in binaries.items()}
    if hashes['before']!=baseline or hashes['after']==baseline:
        raise ValueError('wrong measured binaries')
    env = {k:v for k,v in os.environ.items() if not k.startswith(
        ('BPNODE_', 'RUST_BPNODE_', 'DTN_', 'RUST_TEST_', 'DECISION_FILE'))}
    env.update(DTN_QUALIFY_SCENARIO='busy',RUST_BPNODE_ACCEPT_TRANSIT_CUSTODY='1',
               RUST_BPNODE_ROUTING_TABLE='routes')
    results = []
    for build,delay,i in plan():
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            trace=Path(tmp)/'syscalls'
            cmd=['strace','-f','-ttt','-T','-xx','-s','10','-e',
                 'trace=connect,sendto,fsync,fdatasync,setsockopt','-o',str(trace)]
            if delay:
                cmd+=['-e',f'inject=fsync:delay_enter={delay}ms:when=1']
            cmd+=[str(binaries[build]),'--exact',TEST,'--nocapture']
            result=subprocess.run(cmd,cwd=tmp,env=env,stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT,timeout=40)
            record=dict(build=build,delay=delay,attempt=i,binary=hashes[build],
                        exit=result.returncode,trace=trace.read_text(),log=result.stdout.decode())
            results.append(record)
            print(build,delay,i,result.returncode,flush=True)
    if hashes!={k:digest(path.read_bytes()) for k,path in binaries.items()}:
        raise ValueError('changed binary')
    (out/'observations.json.gz').write_bytes(gzip.compress(json.dumps(results).encode(),mtime=0))
    (out/'trials.csv').write_text(score(results,hashes['after'],baseline))


def measure(row):
    """Read syscall entry times. Never assign pre-connect setup time to the exchange."""
    marks={}
    fsyncs=[]
    sends=[]
    wire=[]
    for line in row['trace'].splitlines():
        fields=line.split()
        t=round(float(fields[1])*1e6)
        if 'connect(' in line and 'AF_INET' in line:
            marks['connect']=t
        if 'connect' not in marks:
            continue
        if 'fsync(' in line or 'fdatasync(' in line:
            fsyncs.append((t,'DELAYED' in line))
        m=re.search(r'sendto\(\d+, "([^"]+)"(?:\.\.\.)?, (\d+),',line)
        if not m:
            continue
        prefix=bytes.fromhex(m[1].replace('\\x',''))
        length=int(m[2])
        sends.append(length)
        wire.append(prefix)
        tag={b'\x01\x03'+(1).to_bytes(8,'big'):'initial',
             b'\x01\x03'+(2).to_bytes(8,'big'):'retry',
             b'\x02\x03'+(2).to_bytes(8,'big'):'ack'}.get(prefix)
        if prefix.startswith(b'\x03\x02'):
            tag='refusal'
        if tag:
            if tag in marks:
                raise ValueError(('duplicate',tag))
            marks[tag]=t
    old=row['build']=='before'
    ack='ack' in marks
    expected=([6,6,21,8,4,21,8,4,80,2,8,22,58] if old else [6,6,33,33,80,10,80])
    if sends!=expected+([18] if ack else []):
        raise ValueError(('write sequence',sends))
    if not old and wire[5]!=b'\x03\x02'+(1).to_bytes(8,'big'):
        raise ValueError('refused transfer')
    if old and wire[10]!=(1).to_bytes(8,'big'):
        raise ValueError('original refusal')
    ordered=[marks[k] for k in ['connect','initial','refusal','retry']]
    sync,delayed=fsyncs[0]
    if (ordered!=sorted(ordered) or sync<ordered[-1] or delayed!=bool(row['delay'])
            or (ack and marks['ack']<sync)):
        raise ValueError('retry sync order')
    log=row['log']
    if TEST not in log:
        raise ValueError('wrong process')
    if ack:
        if row['exit'] or '1 passed; 0 failed;' not in log:
            raise ValueError('unverified ACK')
    elif row['exit']!=101 or 'UnexpectedEof' not in log or '0 passed; 1 failed;' not in log:
        raise ValueError('unexpected trial failure')
    measured=['','','']
    if old and not ack and 'cfs_bpnode_app.rs:8508:34' not in log:
        raise ValueError('failure site')
    if not old:
        m=re.search(r'retry refusal_us=Some\((\d+)\) admission_us=Some\((\d+)\) end_us=(\d+) receiver=(.+)',log)
        if not m or 'retry pending=false sender=' not in log:
            raise ValueError('durable custody state')
        measured=list(map(int,m.groups()[:3]))
        if measured!=sorted(measured):
            raise ValueError('worker event order')
        if ack:
            if m[4]!='Ok(58)' or 'retry pending=false sender=Ok(' not in log:
                raise ValueError('retry completion')
        elif 'TimedOut' not in m[4] or measured[1]<750000:
            raise ValueError('late admission')
    return [len(sends),marks['initial']-marks['connect'],marks['refusal']-marks['initial'],
            marks['retry']-marks['refusal'],sync-marks['retry'],
            marks['ack']-marks['connect'] if ack else '',*measured,'ACK' if ack else 'EOF']


def score(records,after,baseline=BEFORE):
    """Keep every paired run. Fail for a missing ACK in the revised nominal/delay cases."""
    out=io.StringIO()
    writer=csv.writer(out,lineterminator='\n')
    writer.writerow('build delay_ms attempt writes connect_to_initial_us to_refusal_us until_retry_us retry_to_sync_us connect_to_ack_us refusal_us admission_us worker_us outcome trace_sha256 log_sha256'.split())
    for row,case in zip(records,plan(),strict=True):
        if (row['build'],row['delay'],row['attempt'])!=case:
            raise ValueError('trial inventory')
        if row['binary']!=(baseline if case[0]=='before' else after):
            raise ValueError('binary identity')
        data=measure(row)
        if (case[0]=='after' and (data[-1]=='ACK')!=(case[1]<750)) or (not case[1] and data[-1]!='ACK'):
            raise ValueError(('unexpected outcome',case,data))
        writer.writerow([*case,*data,digest(row['trace'].encode()),digest(row['log'].encode())])
    return out.getvalue()


if __name__=='__main__':
    acquire(*(Path(arg).resolve() for arg in sys.argv[1:]))
