# SPDX-License-Identifier: Apache-2.0
"""Replay the make recipe for every switch alias, requiring the same ELF bytes."""
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

KEYS='STCP TCPCL LTP EPP SPP PAUSE'.split()


def replay(folder,flags,package,writer):
    """Use a prebuilt Rust library and the normal C compilation and link commands."""
    with tarfile.open(package,'r|gz',bufsize=1048576) as stream:
        for entry in stream:
            parts=Path(entry.name).parts
            if len(parts)!=2 or parts[1]!='rust.a':
                continue
            record=json.loads((folder/'data'/(parts[0]+'.json')).read_bytes())
            with tempfile.TemporaryDirectory(dir=folder) as tmp:
                profile=record['profile']
                dest=Path(tmp)/('debug' if profile=='dev' else profile)/'examples'
                dest.mkdir(parents=True)
                library=dest/'libcfs_bpnode_app.a'
                library.write_bytes(stream.extractfile(entry).read())
                if hashlib.sha256(library.read_bytes()).hexdigest()!=record['sha256']:
                    raise ValueError('Rust archive')
                for selection in record['selections']:
                    switches=selection.split('-')[1]
                    for role in ['default','delivery']:
                        module=dest/(role+'.so')
                        command=['make','--silent','-f','examples/Makefile.cfs','cfs_bpnode_app',
                                 'CARGO=/usr/bin/true','RUST_TARGET_DIR='+tmp,'CFE_FLAGS='+str(flags),
                                 'BPNODE_MODULE='+str(module),'BPNODE_PROFILE='+profile,
                                 'BPNODE_FLAGS='+record[role]['defines']]
                        command += ['BPNODE_'+k+'='+v for k,v in zip(KEYS,switches,strict=True)]
                        subprocess.run(command,check=True)
                        actual=hashlib.sha256(module.read_bytes()).hexdigest()
                        if actual!=record[role]['sha256']:
                            raise ValueError((selection,role,actual))
                        writer.writerow([selection,role,parts[0],actual])


if __name__=='__main__':
    folder,flags,output,*packages=map(Path,sys.argv[1:])
    with output.open('x',newline='') as stream:
        w=csv.writer(stream,lineterminator='\n')
        w.writerow(['selection','wrapper','configuration','sha256'])
        for package in packages:
            replay(folder,flags,package,w)
            stream.flush()
