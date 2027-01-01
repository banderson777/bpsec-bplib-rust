# SPDX-License-Identifier: Apache-2.0
"""Collect independent per-image vectors on the native reference platform."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'boot-sync'))
import observe_boot as observer
import boot
import link
import native_assessment as native


def vectors(path):
    """Take the exact set of observed paths. Never complete a skipped operand."""
    lines=path.read_text().splitlines()
    if not lines or not all(re.fullmatch('[0-9]+,[0-9]+,[01]',s) for s in lines):
        raise ValueError('invalid decision file')
    return dict(raw=boot.digest(path),count=len(lines),events=sorted(set(lines)))


def exercise(core,module,work,role,item):
    """Collect real ES decisions before adding an independent host ABI challenge."""
    result=dict(module=boot.digest(module),boots={})
    original=subprocess.Popen
    for name,inputs in boot.cases(role,item['flags']):
        path=work/(role+'-'+name+'.csv')
        row={}

        def spawn(*args,**kwargs):
            """Preserve the launch environment and pass the unique probe output path."""
            kwargs['env']['DECISION_FILE']=str(path)
            return original(*args,**kwargs)

        with patch.object(subprocess,'Popen',spawn), patch.object(boot,'observe',
                lambda proc,stage:observer.observe(proc,stage,row)):
            case=observer.launch(core,module,work,inputs)
        outcome=native.check_case(name,dict(inputs=inputs,**case),role,set(item['flags']))
        if row['outcome']!=outcome or (outcome=='ready' and row['eras']!=[(1,1)]):
            raise ValueError((outcome,row.get('eras')))
        result['boots'][name]=dict(startup=case['startup'],outcome=outcome,**vectors(path))
    with tempfile.TemporaryDirectory(dir=work) as fresh:
        path=Path(fresh)/'abi.csv'
        subprocess.run([sys.executable,'-B',str(HERE/'abi.py'),str(module)],cwd=fresh,
                       env=dict(PATH='/usr/bin:/bin',LC_ALL='C',DECISION_FILE=str(path)),check=True)
        result['abi']=vectors(path)
    if result['module']!=boot.digest(module):
        raise ValueError('image changed')
    return result


def measure(core,flags,dest,records):
    """Bind each marker inventory and vector set to its own native archive and ELF."""
    item=json.loads(records['record.json'])
    for name,key in [('rust.a','sha256'),('rust.d','deps')]:
        if hashlib.sha256(records[name]).hexdigest()!=item[key]:
            raise ValueError(name)
    sites=sorted(set(map(int,re.findall(rb'DTN_EFFECT_([0-9]{4})_END',records['rust.a']))))
    if not sites or boot.digest(core)!=native.CORE or boot.digest(flags)!=native.FLAGS:
        raise ValueError('invalid mission inputs')
    result=dict(sites=sites,build=item)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        work=Path(tmp)
        archive=work/'rust.a'
        archive.write_bytes(records.pop('rust.a'))
        for role in ('default','delivery'):
            result[role]=link.module(work,core,flags,archive,role,item,
                                     repeat=lambda *args:exercise(*args,role,item))
    dest.write_text(json.dumps(result,sort_keys=True)+'\n')
    print(records['name'],len(sites),flush=True)


if __name__=='__main__':
    with patch.object(link,'capture',measure):
        link.run(*(Path(p).resolve() for p in sys.argv[1:]))
