"""Replay fixed-phase runs using unchanged native hosts and the same validation code."""
import hashlib, os, sys, time, json, platform, subprocess
from pathlib import Path
from types import SimpleNamespace
d=Path(__file__).resolve().parent
src=d/'source/examples/constellation'
sys.path.insert(0,str(src))
import geometry
source=(src/'scenario.py').read_text()
anchor='        began=time.monotonic()'
source=source.replace('EPOCH+2000','EPOCH+4000').replace('keys={n:os.urandom(32)',"keys={n:hashlib.sha256(f'local benchmark fixture {n}'.encode()).digest()")
source=source.replace(anchor,'''        target=(start+EPOCH-1000)/1000
        delay=target-time.time()
        if delay<=0:
            raise RuntimeError("startup missed controlled release")
        time.sleep(max(0,delay-.035))
        while time.time()<target:
            pass
        release=time.time()
        if abs(release-target)>.010:
            raise RuntimeError("missed release phase by more than 10 ms")
        (root/'phase.json').write_text(json.dumps(dict(plan_dtn_ms=start, release_dtn_ms=release*1000-EPOCH, phase_error_ms=1000*(release-target), load=os.getloadavg())))
'''+anchor)
ns=dict(__file__=str(src/'scenario.py'),__name__='controlled')
exec(compile(source,str(src/'scenario.py'),'exec'),ns)
original=ns['plans']
def plans(*args):
    policies,edges=original(*args)
    if mode.startswith('open-'):
        edge=tuple(map(int,mode.split('-')[1:]))
        edges[edge]=[(0, round(hours*3600000/1500), edges[edge][0][2])]
    return policies,edges
ns['plans']=plans
for arg in sys.argv[1:]:
    label,limit=arg.split(':')
    assert limit in ('1','4')
    total,mode=1024,'timed'
    hours=72
    rev='node'
    assert int(total)%4==0
    ns['compile_host']=lambda: str(d/(rev+'-host'))
    directory=d/label
    for attempt in range(4):
        try:
            ns['run'](SimpleNamespace(directory=directory,count=int(total)//4,bytes=8192,hours=hours,scale=1500,redundant=False,session_bundles=int(limit)))
            break
        except RuntimeError as e:
            prelaunch = "RustBpNode_StartEgress() && RustBpNode_StartIngress()" in str(e) and not (directory/"phase.json").exists() and not list(directory.glob("*/go"))
            if not prelaunch and "controlled release" not in str(e) and "release phase" not in str(e):
                raise
            directory.rename(directory.with_name(label+'-no-injection-'+str(attempt)))
            if attempt==3:
                raise
    r=json.loads((directory/'result.json').read_text())
    print(label,r['elapsed_s'],r['bundles'],r['outstanding'],flush=True)
