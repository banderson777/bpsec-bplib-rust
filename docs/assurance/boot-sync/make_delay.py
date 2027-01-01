# SPDX-License-Identifier: Apache-2.0
"""Relink the two reference configurations without executing additional matrix cases."""
import json
from pathlib import Path
import shutil
import sys
import tarfile
from delay_pairs import NAMES
from observe_boot import boot, link


def build(core, flags, folder, packages):
    """Use the same make command and validate the actual archive bytes."""
    missing=set(NAMES)
    for package in packages:
        if not missing:
            break
        with tarfile.open(package,'r|gz',bufsize=1048576) as tar:
            for entry in tar:
                parts=Path(entry.name).parts
                if len(parts)!=2 or parts[0] not in missing:
                    continue
                name, member=parts
                work=folder/str(NAMES.index(name)+2)
                work.mkdir(exist_ok=True)
                if member not in ('rust.a','record.json','rust.d') or not entry.isfile():
                    raise ValueError(entry.name)
                with (work/member).open('xb') as f:
                    shutil.copyfileobj(tar.extractfile(entry),f)
                lib=work/'rust.a'
                info=work/'record.json'
                if not lib.exists() or not info.exists():
                    continue
                item=json.loads(info.read_bytes())
                if boot.digest(lib)!=item['sha256']:
                    raise ValueError(name)

                def save(core, module, work):
                    """Retain each wrapper for the corresponding paired measurement."""
                    dest=work/(role+'.so')
                    module.rename(dest)
                    print(name,boot.digest(dest),flush=True)

                for role in ('default','delivery'):
                    link.module(work,core,flags,lib,role,item,save)
                missing.remove(name)
                lib.unlink()
                if not missing:
                    return
    if missing:
        raise ValueError(sorted(missing))


if __name__=='__main__':
    core,flags,folder,*packages=map(Path,sys.argv[1:])
    build(core.resolve(),flags.resolve(),folder.resolve(),packages)
