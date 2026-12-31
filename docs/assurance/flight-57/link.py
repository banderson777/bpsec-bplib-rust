# SPDX-License-Identifier: Apache-2.0
"""Use the native mission flags to link prebuilt static archives and boot cFE on AlmaLinux."""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
from boot import cases, digest, launch

DEFINES = ('-DRUST_BPNODE_ADU_MID=0x19F0 -DRUST_BPNODE_DELIVERY_MID=0x19F1 '
           '-DRUST_BPNODE_SOURCE=42 -DRUST_BPNODE_DEST=43')


def text(*command):
    """Stop on a failed build or tool invocation."""
    return subprocess.check_output(command, text=True)


def module(work, core, flags, archive, role, item, repeat=None):
    """Run only the actual compiler and linker step from the pinned mission recipe."""
    profile = item['profile']
    dest = work/'module.so'
    settings = item['selections'][0].split('-')[1]
    switches = ['BPNODE_'+key+'='+val for key,val in zip(
        ('STCP','TCPCL','LTP','EPP','SPP','PAUSE'), settings, strict=True)]
    defines = DEFINES if role=='delivery' else ''
    recipe = text('make','-n','-f','examples/Makefile.cfs','cfs_bpnode_app','CFE_FLAGS='+str(flags),
                  'CARGO=cargo','RUST_TARGET_DIR='+str(work),'BPNODE_PROFILE='+profile,
                  'BPNODE_MODULE='+str(dest),'BPNODE_FLAGS='+defines,*switches)
    rust, link = recipe.replace(chr(92)+'\n',' ').splitlines()
    if shlex.split(rust) != item['command']+['--target-dir',str(work)]:
        raise ValueError(rust)
    argv = shlex.split(link)
    lib = work/('debug' if profile=='dev' else profile)/'examples/libcfs_bpnode_app.a'
    if argv[0] not in ('cc','gcc','/usr/bin/cc','/usr/bin/gcc') or str(lib) not in argv:
        raise ValueError(argv)
    if not lib.exists():
        lib.parent.mkdir(parents=True)
        os.link(archive,lib)
    subprocess.run(argv,check=True)
    names = [s.split()[-1] for s in text('nm','-D','--defined-only',dest).splitlines() if s.strip()]
    symbol, = [s for s in text('nm','-DS',dest).splitlines() if s.endswith(' T RustBpNode_AppMain')]
    start, size = [int(x,16) for x in symbol.split()[:2]]
    calls = [s.strip() for s in text('objdump','-d','--start-address='+str(start),
                                    '--stop-address='+str(start+size),dest).splitlines()
             if re.search(r'\bcall\w*\s+.*<RustBpNode_(?:StartIngress|StartEgress|StopIngress)(?:@plt)?>',s)]
    linked = sorted(re.findall(r'NEEDED.*?\[(.*?)\]',text('readelf','-Wd',dest)))
    result = dict(sha256=digest(dest), size=dest.stat().st_size, defines=defines,
                  link=hashlib.sha256(link.replace(str(work),'WORK').encode()).hexdigest(),
                  api=sorted(n for n in names if n.startswith('RustBpNode_')),
                  needed=linked, symbol=symbol, calls=calls, boots={})
    if repeat is not None:
        return repeat(core, dest, work)
    for key, inputs in cases(role,item['flags']):
        result['boots'][key] = dict(inputs=inputs, **launch(core,dest,work,inputs))
    if result['sha256'] != digest(dest):
        raise ValueError('changed module')
    return result


def capture(core, flags, dest, records):
    """Bind compiler dependencies, flags and both modules to the measured archive."""
    name = records['name']
    item = json.loads(records['record.json'])
    for file,key in [('rust.a','sha256'),('rust.d','deps')]:
        if hashlib.sha256(records[file]).hexdigest() != item[key]:
            raise ValueError((name,key))
    deps = shlex.split(records['rust.d'].decode().split(': ',1)[1])
    root, = [p[:-len('examples/cfs_bpnode_app.rs')] for p in deps if p.endswith('/examples/cfs_bpnode_app.rs')]
    item['sources'] = sorted(str(Path(f).relative_to(root)) for f in deps)
    item['flags_sha256'] = digest(flags)
    item['core_sha256'] = digest(core)
    item['script_sha256'] = digest(Path('examples/cfs_bpnode_app.scr'))
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        work = Path(tmp)
        archive = work/'rust.a'
        archive.write_bytes(records.pop('rust.a'))
        for role in ('default','delivery'):
            item[role] = module(work,core,flags,archive,role,item)
    dest.write_text(json.dumps(item,sort_keys=True,indent=1)+'\n')
    print(name, ' '.join(k+'='+str(int(b['inbox'])) for k,b in item['delivery']['boots'].items()),flush=True)


def run(core, flags, out, package):
    """Stream the three expected files per configuration without extracting arbitrary paths."""
    out.mkdir(exist_ok=True)
    with tarfile.open(package,'r|gz',bufsize=1024*1024) as stream:
        current = {}
        for entry in stream:
            parts = Path(entry.name).parts
            if (len(parts)!=2 or not re.fullmatch('[a-z0-9-]+',parts[0]) or
                    parts[1] not in ('rust.a','record.json','rust.d') or not entry.isfile() or
                    not 0 < entry.size <= 150_000_000):
                raise ValueError(entry.name)
            name, key = parts
            if current.setdefault('name',name) != name or key in current:
                raise ValueError(entry.name)
            current[key] = stream.extractfile(entry).read()
            if len(current)==4:
                dest = out/(name+'.json')
                if dest.exists():
                    raise FileExistsError(dest)
                capture(core,flags,dest,current)
                current = {}
        if current:
            raise ValueError('incomplete archive')


if __name__ == '__main__':
    run(*(Path(p).resolve() for p in sys.argv[1:]))
