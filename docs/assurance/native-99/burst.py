# SPDX-License-Identifier: Apache-2.0
"""Run native multi-record qualification with process-isolated SQLite observation."""
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'native-98'))
import forward
import observe
from forward import require, recovery


def reader_command():
    """Use the same Python runtime and SQLite on AlmaLinux and in the portable WSL replay."""
    runtime = os.environ.get('PYTHONHOME')
    if runtime:
        folder = Path(runtime)
        lib = folder/'lib64'
        python = [lib/'ld-linux-x86-64.so.2','--library-path',lib,folder/'bin/python3.12']
    else:
        python = [sys.executable]
    return [*python,'-BS',HERE/'reader.py']


def external_counts():
    """Check a fresh interpreter's identity, clean exit and complete result. Never fall back."""
    env = {key:os.environ[key] for key in ('PATH','LC_ALL','PYTHONHOME') if key in os.environ}
    with subprocess.Popen(reader_command(),env=env,stdout=subprocess.PIPE) as child:
        result,_ = child.communicate()
        require(child.returncode==0,('source observer',child.returncode))
        sample = json.loads(result)
        require(sample['pid']==child.pid and child.pid!=os.getpid(),'observer identity')
        values = sample['counts']
        require(isinstance(values,list) and len(values)==2 and
                all(type(n) is int and n>=0 for n in values),'observer result')
        return values


def worker(image,mode,role):
    """Run the same flight calls. Forbid any Python database open in a native worker."""
    readings = []

    def record():
        """Retain both snapshots so the verifier can require the precondition and rejection."""
        counts = external_counts()
        readings.append(counts)
        return counts

    with patch.object(forward.sqlite3,'connect',side_effect=AssertionError('in-process SQLite')), \
         patch.object(forward,'counts',record):
        if role=='guard':
            return forward.decisions(image,mode)
        result = forward.worker(image,mode,role)
    if role=='source':
        require(readings==[[0,0],[0,0]],'missing rejection snapshots')
        result['external_reads'] = readings
    return result


def transfer(root,image,mode,first,runtime=None):
    """Use the original transfer observer and deadlines for a single controlled repetition."""
    with patch.object(recovery,'__file__',str(Path(__file__).resolve())):
        return forward.transfer(root,image,mode,first,runtime)


def run(*args):
    """Keep the previous archive, hash, deadline and failure checks, directing child launches here."""
    with patch.object(forward,'__file__',str(Path(__file__).resolve())):
        observe.run(*args)


if __name__=='__main__':
    if sys.argv[1]=='worker':
        image,mode,role = sys.argv[2:]
        Path(role+'.json').write_text(json.dumps(worker(image,mode,role)))
    else:
        run(*(Path(p).resolve() for p in sys.argv[1:]))
