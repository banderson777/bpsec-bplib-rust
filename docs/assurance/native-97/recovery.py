# SPDX-License-Identifier: Apache-2.0
"""Prove durable source recovery after process exit on the same native modules as live traffic."""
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

from guards import api, guard, paths, require, U32, U64
from measure import vectors


def digest(path):
    """Bind the before and after observations to the actual linked binary."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pending():
    """Read the committed outbound frame from a separate read-only connection."""
    with sqlite3.connect('file:rust-bpnode.db?mode=ro', uri=True, timeout=1) as db:
        rows = db.execute('SELECT frame FROM records WHERE frame IS NOT NULL').fetchall()
        require(len(rows)==1 and len(rows[0][0])>=len(paths.ADU),'pending frame')
        return hashlib.sha256(rows[0][0]).hexdigest()


def worker(image, mode, role):
    """Admit only in the first process. Recovery must use the durable frame as its sole input."""
    if role=='guard':
        return guard(image,mode)
    call = api(image)
    era = call('AdvanceBootEra',U32)()
    if role=='prepare':
        require(era==1,'initial boot')
        admit = call('Admit',c.c_bool,c.c_char_p,c.c_size_t,U64,U64)
        require(admit(paths.ADU,len(paths.ADU),42,43),'admission')
        return dict(era=era,frame=pending())
    require(era==(2 if role=='source' else 1),('reopen',role,era))
    record = dict(era=era,published=[])
    if role=='source':
        record['frame'] = pending()
    if mode in paths.PACKET:
        require(call('LoadRoutes',U32)() in (1,3),'route mask')
        directions = ['Ingress','Egress']
        if role=='relay':
            require(not any(k.endswith('_BCB_KEY_FILE') for k in os.environ),'relay payload key')
    else:
        directions = ['Egress' if role=='source' else 'Ingress']
    started = []
    try:
        for name in directions:
            require(call('Start'+name,c.c_bool)(),(mode,role,name))
            started.append(name)
        Path('ready').touch()
        end = time.monotonic()+paths.DEADLINE
        if role=='sink':
            record['published'] = paths.receive(call,end,False)
        if role=='source' and mode not in paths.PACKET:
            forwarded = call('Forwarded',U32)
            while forwarded()<1 and time.monotonic()<end:
                time.sleep(.004)
            require(forwarded()==1,'forwarded')
            record['forwarded'] = forwarded()
        Path('complete').touch()
        while not Path('../drained').exists() and time.monotonic()<end:
            time.sleep(.005)
        require(Path('../drained').exists(),(mode,role,'drain'))
    finally:
        for name in reversed(started):
            call('Stop'+name,None)()
    return record


def launch(image, mode, role, folder, settings, runtime):
    """Give each invocation its own event file, working directory and clean environment."""
    env = dict(PATH='/usr/bin:/bin',LC_ALL='C',DECISION_FILE=str(folder/(role+'.events')))
    env.update({'RUST_BPNODE_'+key:str(v) for key,v in settings.items()})
    cmd = [sys.executable]
    if runtime:
        lib = runtime/'lib64'
        cmd = [lib/'ld-linux-x86-64.so.2','--library-path',lib,runtime/'bin/python3.12']
        env['PYTHONHOME'] = str(runtime)
    return subprocess.Popen([*cmd,'-BS',__file__,'worker',image,mode,role],cwd=folder,env=env)


def read(proc, folder, role):
    """Require a clean exit before taking observations from disk."""
    try:
        require(proc.wait(timeout=15)==0,('child',role))
        row = json.loads((folder/(role+'.json')).read_bytes())
        return dict(result=row,**vectors(folder/(role+'.events')))
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def transfer(root, image, mode, first, runtime):
    """Reopen after complete source-process exit, verify delivery, then verify durable release."""
    names = paths.roles(mode)
    links = [f'127.0.0.1:{first+i}' for i in range(4)]
    for key,n in [('hop1',64),('hop2',64),('payload',32)]:
        (root/key).write_bytes(os.urandom(n))
    plans = {}
    for name in names:
        (root/name).mkdir()
        options = paths.settings(root,mode,name,links)
        if mode=='tcpcl':
            options.update(SOURCE_NODE=42,DESTINATION_NODE=43)
            key = 'TCPCL_BCB_KEY_FILE' if name=='source' else 'TCPCL_IN_BCB_KEY_FILE'
            options[key] = root/'payload'
        if mode=='ltp' and name!='source':
            options.update(LTP_REPLY_QUEUE=8,LTP_REPLY_BATCH=4,LTP_REPLY_WAIT_MS=0)
        plans[name] = options
    source = root/'source'
    first_boot = launch(image,mode,'prepare',source,plans['source'],runtime)
    answer = {'prepare':read(first_boot,source,'prepare')}
    procs = {}
    stores = {}
    try:
        for name in names:
            proc = launch(image,mode,name,root/name,plans[name],runtime)
            procs[name] = proc
            end = time.monotonic()+5
            while not (root/name/'ready').exists():
                require(proc.poll() is None and time.monotonic()<end,(mode,name,'startup'))
                time.sleep(.005)
        end = time.monotonic()+paths.DEADLINE
        while time.monotonic()<end and all(p.poll() is None for p in procs.values()):
            if all((root/name/'complete').exists() for name in names):
                if mode in paths.PACKET:
                    stores = {n:paths.state(root/n) for n in names}
                if all(paths.released(state,n) for n,state in stores.items()):
                    (root/'drained').touch()
                    break
            time.sleep(.005)
        for role,proc in procs.items():
            answer[role] = read(proc,root/role,role)
            if mode in paths.PACKET:
                require(paths.state(root/role)==stores[role],('changed after close',role))
                answer[role]['result']['rows'] = stores[role]
        require(answer['source']['result']['frame']==answer['prepare']['result']['frame'],'lost frame')
        return answer
    finally:
        for proc in procs.values():
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def exercise(name, image, root, port, runtime):
    """Run preflight separately from each enabled transport. Keep only verified results."""
    check = root/'guard'
    check.mkdir()
    results = {'guard':read(launch(image,name,'guard',check,{},runtime),check,'guard')}
    for mode in sorted(paths.MODES.intersection(name.split('-'))):
        print(name,mode,flush=True)
        folder = root/mode
        folder.mkdir()
        results[mode] = transfer(folder,image,mode,port+{'ltp':0,'epp':4,'spp':8,'tcpcl':12,'stcp':13}[mode],runtime)
    return results


def run(package, proof, dest, runtime=None):
    """Stream a trusted batch, checking the image digest against the earlier ABI measurement."""
    batch = int(package.stem[-1])
    require(1<=batch<=6 and int(Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split()[0])>=32000,
            'loopback range')
    dest.mkdir(parents=True,exist_ok=True)
    count = 0
    with tarfile.open(package,'r|gz',bufsize=1048576) as archive:
        for entry in archive:
            name,filename = Path(entry.name).parts
            require(entry.isfile() and name.replace('-','').isalnum() and
                    filename in ('default.so','delivery.so','evidence.json') and
                    0<entry.size<=150000000,'unexpected entry')
            if filename=='evidence.json':
                continue
            role = Path(filename).stem
            record = dest/(name+'.json')
            evidence = json.loads(record.read_bytes()) if record.exists() else {}
            expected = json.loads((proof/record.name).read_bytes())[role]['module']
            first = 20000 + (batch-1)*750 + count*14
            count += 1
            raw = archive.extractfile(entry).read()
            require(hashlib.sha256(raw).hexdigest()==expected,(name,role,'image mismatch'))
            if role in evidence:
                require(evidence[role]['module']==expected,'changed image')
                continue
            with tempfile.TemporaryDirectory(dir=dest) as temp:
                root = Path(temp).resolve()
                image = root/'app.so'
                image.write_bytes(raw)
                image.chmod(0o400)
                cases = exercise(name,image,root,first,runtime)
                require(digest(image)==expected,'loaded image changed')
                evidence[role] = dict(module=expected,cases=cases)
                tmp = root/'finished'
                tmp.write_text(json.dumps(evidence,sort_keys=True)+'\n')
                tmp.replace(record)
    require(count==46,'incomplete batch')


if __name__=='__main__':
    if sys.argv[1]=='worker':
        result = worker(*sys.argv[2:])
        Path(sys.argv[4]+'.json').write_text(json.dumps(result))
    else:
        run(*(Path(p).resolve() for p in sys.argv[1:]))
