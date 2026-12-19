"""Launch twenty independent Rust BPNode processes and measure their contact-plan run."""
import argparse
import csv
import hashlib
import json
import os
import math
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import time
from geometry import LANES, NAMES, windows

ROOT=Path(__file__).resolve().parents[2]
EPOCH=946684800000


def compile_host(tcpcl_only=False):
    """Locate Cargo's optimized native-worker test executable without guessing its hash."""
    cmd=['cargo','test','--locked','--release','--example','cfs_bpnode_app','--no-run','--message-format=json']
    if tcpcl_only:
        cmd.extend(['--no-default-features','--features','software,tcpcl'])
    output=subprocess.check_output(cmd,cwd=ROOT,text=True)
    return next(r['executable'] for r in map(json.loads,output.splitlines()) if r.get('executable'))


def plans(start,seconds,scale,redundant=False):
    """Build one directed contact graph and each node's permitted next hops."""
    policies={n:{} for n in NAMES}
    for lane in LANES:
        for a,b in zip(lane,lane[1:]):
            policies[a].setdefault(b,set()).add(lane[-1])
        # MOC returns a separately routed custody signal to its cloud custodian.
        policies[lane[-1]][lane[-2]]={lane[-2]}
    if redundant:
        for a in range(10,14):
            policies[a]={b:{a+40} for b in range(20,24)}
        for a in range(20,24):
            policies[a]={b:set(range(50,54)) for b in (30,31)}
        policies[23][40]=set(range(50,54))
        for a in (30,31):
            policies[a]={b:set(range(50,54)) for b in range(40,44)}
        for a in range(40,44):
            policies[a]={60:{50,52},61:{51,53}}
    edges={}
    for a, peers in policies.items():
        for b in list(peers):
            contact=windows(a,b,start,seconds,scale)
            if contact:
                edges[a,b]=contact
            elif redundant:
                del peers[b]
            else:
                raise ValueError(f'no contact for {a} to {b} in test horizon')
        if not peers:
            raise ValueError(f'no onward contact for {a} in test horizon')
    return policies,edges


def inventory(folder):
    """Read durable payload, retry, handoff, and authorized-offer counts from both queues."""
    result=[0]*4
    for path in folder.glob('rust-bpnode*.db'):
        with sqlite3.connect(f'file:{path}?mode=ro',uri=True) as db:
            row=db.execute('SELECT count(frame),(SELECT count(*) FROM custody_retry),'
                           '(SELECT count(*) FROM report_handoff),(SELECT count(*) FROM custody_offer_peers) FROM records').fetchone()
        result=[a+b for a,b in zip(result,row)]
    return result


def resources(pid,folder):
    """Sample process CPU ticks/RSS and SQLite file lengths including WAL and SHM."""
    stat=Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()
    return ((int(stat[11])+int(stat[12]))/os.sysconf('SC_CLK_TCK'),
            int(stat[21])*os.sysconf('SC_PAGE_SIZE'),
            sum(p.stat().st_size for p in folder.glob('rust-bpnode*.db*') if p.is_file()))


def expected(node,seq,size):
    """Independent oracle for the Rust source's application payload."""
    if size == 1:
        return bytes([(node+seq)&255])
    return node.to_bytes(8,'big')+seq.to_bytes(8,'big')+bytes((node+seq+i)%256 for i in range(16,size))


def validate_memory(memory, payload_bytes):
    """Fail before building or starting workers if the fixture cannot fit."""
    if memory is None:
        return
    if not 65536 <= memory <= 2 * sys.maxsize + 1:
        raise ValueError("memory budget must be at least 65536 and fit the worker platform")
    # Include host framing. Passing this check does not guarantee concurrency.
    if (payload_bytes + 256) * 4 > memory - min(memory // 8, 65536):
        raise ValueError("memory budget too small for the configured payload plus framing")


def run(args):
    """Start all roles, collect synchronized samples, verify every payload and wait for drain."""
    # Historical fixed-phase replay drivers provide a no-argument host factory.
    tcpcl_only=getattr(args,'tcpcl_only',False)
    memory=getattr(args,'memory_bytes',None)
    validate_memory(memory,args.bytes)
    exe=compile_host(True) if tcpcl_only else compile_host()
    pages=getattr(args,'db_max_pages',None)
    replay=getattr(args,'replay_seconds',None)
    root=args.directory.resolve()
    root.mkdir(parents=True,exist_ok=False)
    policies,edges=plans(0,args.hours*3600,args.scale,args.redundant)
    start=round(time.time()*1000)-EPOCH+2000
    links=''.join(f'link {a} {b} {start+x} {start+y} 100000000 {owlt}\n' for (a,b),ws in edges.items() for x,y,owlt in ws)
    sockets={}
    hosts={}
    logs={}
    folders={n:root/name for n,name in NAMES.items()}
    keys={n:os.urandom(32) for n in range(10,14)}
    for n in NAMES:
        sock=socket.socket()
        sock.bind(('127.0.0.1',0))
        sockets[n]=sock
    addr={n:f'127.0.0.1:{s.getsockname()[1]}' for n,s in sockets.items()}
    try:
        for n,folder in folders.items():
            folder.mkdir()
            routes=f'cgr {n}\n'
            policy='send' if n<20 or 50<=n<=53 else 'transit'
            for b,dests in policies[n].items():
                routes+=f'ipn:{b}.0 {addr[b]} {policy} '+','.join(map(str,sorted(dests)))+'\n'
            if len(routes+links)>65536:
                raise ValueError('contact plan exceeds native 64 KiB limit; shorten the horizon')
            (folder/'routes').write_text(routes+links)
            upstream=[a for a,peers in policies.items() if n in peers]
            env={k:v for k,v in os.environ.items() if not k.startswith(('RUST_BPNODE_','BPNODE_'))}
            # Deliberately do not inherit a workstation policy or lab keys.
            if memory is not None:
                env['RUST_BPNODE_MEMORY_BYTES']=str(memory)
            if pages is not None:
                env['RUST_BPNODE_DB_MAX_PAGES']=str(pages)
            if replay is not None:
                env['RUST_BPNODE_REPLAY_SECONDS']=str(replay)
            env.update(LAB_NODE=str(n),LAB_COUNT=str(args.count),LAB_SIZE=str(args.bytes),
                       RUST_BPNODE_TCPCL_LOCAL_EID=f'ipn:{n}.0', RUST_BPNODE_LISTEN=addr[n],
                       RUST_BPNODE_ROUTING_TABLE='routes',RUST_BPNODE_ACCEPT_TRANSIT_CUSTODY='1',
                       RUST_BPNODE_TRANSIT_DUPLEX_CCS='1',RUST_BPNODE_TCPCL_TIMEOUT_MS='3000',RUST_BPNODE_TCPCL_TRACE='1',
                       RUST_BPNODE_TCPCL_SESSION_BUNDLES=str(args.session_bundles),
                       RUST_BPNODE_CUSTODY_RETRY_MS='5000',BPNODE_WORKER_SLEEP_MS='5',
                       RUST_BPNODE_TCPCL_IN_PEER_EID=f'ipn:{upstream[0] if upstream else n}.0')
            if len(upstream)>1:
                env['RUST_BPNODE_TCPCL_EXTRA_IN_PEER_EIDS']=','.join(f'ipn:{a}.0' for a in upstream[1:])
            if n in keys or n-40 in keys:
                source=n if n in keys else n-40
                with open(os.open(folder/'key',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as f:
                    f.write(keys[source])
                env['RUST_BPNODE_LUNAR_PAIR']=str(source-9)
                if n==source:
                    env['RUST_BPNODE_TCPCL_BCB_KEY_FILE']='key'
                else:
                    env.update(RUST_BPNODE_TCPCL_IN_BCB_KEY_FILE='key',RUST_BPNODE_ACCEPT_LOCAL_CUSTODY='1')
            logs[n]=open(folder/'host.log','w')
            sockets[n].close()
            hosts[n]=subprocess.Popen([exe,'--ignored','--exact','constellation_host::run_node','--nocapture'],
                                     cwd=folder,env=env,stdout=logs[n],stderr=subprocess.STDOUT)
        def alive():
            for n,p in hosts.items():
                if p.poll() is not None:
                    raise RuntimeError(f'{NAMES[n]} exited {p.returncode}: {(folders[n]/"host.log").read_text()[-1000:]}')
        limit=time.monotonic()+20
        while not all((p/'ready').exists() for p in folders.values()):
            alive()
            if time.monotonic()>limit:
                raise TimeoutError('node startup')
            time.sleep(.05)
        began=time.monotonic()
        observed={}
        for n in keys:
            (folders[n]/'go').touch()
        base={n:resources(p.pid,folders[n])[0] for n,p in hosts.items()}
        peak={n:[0,0,0] for n in hosts}
        with (root/'samples.csv').open('w') as f:
            writer=csv.writer(f)
            writer.writerow(['elapsed_s','node','cpu_s','rss_bytes','sqlite_bytes','pending','retries','handoffs','offers'])
            while True:
                alive()
                elapsed=time.monotonic()-began
                drained=True
                for n,p in hosts.items():
                    cpu,rss,db=resources(p.pid,folders[n])
                    q=inventory(folders[n])
                    drained &= not any(q)
                    peak[n]=list(map(max,peak[n],[rss,db,q[0]]))
                    writer.writerow([round(elapsed,3),n,round(cpu-base[n],3),rss,db,*q])
                for n in range(50,54):
                    for path in (folders[n]/'received').glob('*.bin'):
                        observed.setdefault(path,time.monotonic()-began)
                delivered=len(observed)
                elapsed=time.monotonic()-began
                if drained and delivered==4*args.count:
                    break
                if elapsed > args.hours*3600/args.scale+12:
                    raise TimeoutError(f'{delivered}/{4*args.count} delivered; inspect {root}')
                time.sleep(.2)
        cpus={n:resources(p.pid,folders[n])[0]-base[n] for n,p in hosts.items()}
        for folder in folders.values():
            (folder/'stop').touch()
        for n,p in hosts.items():
            if p.wait(timeout=12):
                raise RuntimeError(f'{NAMES[n]} shutdown')
        summary=[]
        manifest=[]
        for n,folder in folders.items():
            if any(inventory(folder)):
                raise AssertionError(f'{NAMES[n]} custody after shutdown')
            with (folder/'transfers.csv').open() as f:
                rows=list(csv.DictReader(f))
            sums=[sum(int(r[k]) for r in rows) for k in ['in_count','out_count','in_bytes','out_bytes','rejected']]
            phases = {'queue_select': [], 'egress_ack': []}
            for line in (folder/'host.log').read_text().splitlines():
                parts = line.split()
                if len(parts)==4 and parts[0]=='TCPCL_TIME' and parts[1] in phases and parts[2]=='ok':
                    phases[parts[1]].append(int(parts[3])/1000)
            def p95(phase):
                values = sorted(phases[phase])
                return round(values[math.ceil(.95*len(values))-1],3) if values else None
            usage={}
            if memory is not None:
                with (folder/'memory.csv').open() as fh:
                    row,=csv.DictReader(fh)
                usage={f'memory_{k}':int(v) for k,v in row.items()}
                if not 0<=usage['memory_peak_bytes']<=memory or usage['memory_current_bytes']:
                    raise AssertionError(f'invalid memory reservation totals at {n}: {usage}')
            summary.append(dict(**usage,node=NAMES[n],ack_p95_ms=p95('egress_ack'),
                                queue_select_p95_ms=p95('queue_select'),rx=sums[0],tx=sums[1],rx_bytes=sums[2],tx_bytes=sums[3],
                                rx_KiB_s=round(sums[2]/elapsed/1024,2),tx_KiB_s=round(sums[3]/elapsed/1024,2),
                                rejected=sums[4],cpu_s=round(cpus[n],2),rss_peak_MiB=round(peak[n][0]/1048576,2),
                                sqlite_peak_KiB=round(peak[n][1]/1024),queue_peak=peak[n][2]))
            if sums[4] or (not args.redundant and not (sums[0] or sums[1])):
                raise AssertionError(f'no traffic or rejected transfer at {n}: {sums}')
        for source in keys:
            dest=source+40
            for seq in range(args.count):
                p=folders[dest]/'received'/f'{source}-{seq}.bin'
                data=p.read_bytes()
                if data!=expected(source,seq,args.bytes):
                    raise AssertionError(f'incorrect delivery {p}')
                manifest.append(dict(source=source,dest=dest,seq=seq,sha256=hashlib.sha256(data).hexdigest(),
                                     seconds_since_start=round(observed[p],3)))
        (root/'result.json').write_text(json.dumps(dict(elapsed_s=round(elapsed,3),bundles=len(manifest),
            payload_bytes=args.bytes,session_bundles=args.session_bundles,scale=args.scale,horizon_hours=args.hours,outstanding=0,
            db_max_pages=pages,replay_seconds=replay,tcpcl_only=tcpcl_only,memory_bytes=memory,
            routing="redundant" if args.redundant else "coverage",nodes=summary,deliveries=manifest),indent=2))
        print(root/'result.json')
    finally:
        for sock in sockets.values():
            sock.close()
        for p in hosts.values():
            if p.poll() is None:
                p.kill()
            p.wait()
        for f in logs.values():
            f.close()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--count',type=int,default=12)
    parser.add_argument('--bytes',type=int,default=8192)
    parser.add_argument('--session-bundles',type=int,choices=range(1,33),default=1,help='maximum transfers per TCPCL session')
    parser.add_argument('--memory-bytes',type=int,help='shared transfer workspace bytes per node (minimum 65536)')
    parser.add_argument('--db-max-pages',type=int,help='SQLite main-image page ceiling per queue')
    parser.add_argument('--replay-seconds',type=int,help='retain released identities for at least this many wall seconds')
    parser.add_argument('--tcpcl-only',action='store_true',help='build workers with only TCPCL, excluding STCP and Pause')
    parser.add_argument('--redundant',action='store_true',help='enable alternative orbital and ground contacts for CGR')
    parser.add_argument('--hours',type=int,default=30)
    parser.add_argument('--scale',type=int,default=1500)
    args=parser.parse_args()
    try:
        validate_memory(args.memory_bytes,args.bytes)
    except ValueError as error:
        parser.error(str(error))
    for limit in [args.db_max_pages,args.replay_seconds]:
        if limit is not None and not 1<=limit<=4294967295:
            parser.error('storage settings must be positive unsigned 32-bit values')
    if min(args.hours,args.count,args.scale)<1 or not 16<=args.bytes<=16000:
        parser.error('positive hours/count/scale and 16..16000 payload bytes required')
    run(args)
