# SPDX-License-Identifier: Apache-2.0
"""Check tracked bytes against Git object IDs, recursively including gitlinks."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys


def fingerprint(root,record):
    """Check bytes, file mode and link targets without following links."""
    path=root/record['path']
    mode=path.lstat().st_mode
    if stat.S_ISLNK(mode):
        actual='120000'
        data=os.fsencode(os.readlink(path))
    elif stat.S_ISREG(mode):
        actual='100755' if mode&0o111 else '100644'
        data=path.read_bytes()
    else:
        raise ValueError(path)
    identity=hashlib.sha1(('blob %d\0'%len(data)).encode()+data).hexdigest()
    if actual!=record['mode'] or record['blob']!=identity:
        raise ValueError(('Git object mismatch',path,record['mode'],actual,record['blob'],identity))
    return hashlib.sha256(data).hexdigest()


def collect(root,prefix=''):
    """Enumerate the committed tree, requiring every nested checkout to be at its gitlink."""
    def git(*args):
        """Run Git at the current recursion level."""
        return subprocess.check_output(['git','-C',root,*args])
    revision=git('rev-parse','HEAD').decode().strip()
    entries=[]
    revisions={prefix or '.':revision}
    for line in git('ls-tree','-rz',revision).split(b'\0'):
        if not line:
            continue
        head,path=line.decode().split('\t',1)
        mode,kind,oid=head.split()
        if kind=='commit':
            nested,files=collect(root/path,prefix+path+'/')
            if nested[prefix+path+'/']!=oid:
                raise ValueError(path)
            revisions.update(nested)
            entries.extend(files)
        elif kind=='blob':
            entries.append(dict(path=prefix+path,mode=mode,blob=oid))
        else:
            raise ValueError(kind)
    return revisions,entries


def verify(root,manifest,create):
    """Write a canonical file list on the build host or verify it on an independent host."""
    if create:
        revisions,entries=collect(root)
        for entry in entries:
            entry['sha256']=fingerprint(root,entry)
        manifest.write_text(json.dumps(dict(commits=revisions,inputs=entries),sort_keys=True,
                                       separators=(',',':'))+'\n')
    document=json.loads(manifest.read_bytes())
    for entry in document['inputs']:
        if fingerprint(root,entry)!=entry['sha256']:
            raise ValueError(entry['path'])
    print(document['commits']['.'],len(document['inputs']),len(document['commits'])-1,
          hashlib.sha256(manifest.read_bytes()).hexdigest(),flush=True)


if __name__=='__main__':
    verify(Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3:]==['--create'])
