# SPDX-License-Identifier: Apache-2.0
"""Run two plain and one protected series on immutable copies of the exact probe ELFs."""
from contextlib import contextmanager
import json
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from unittest.mock import patch

from interfaces import require
import traffic

STAGES = ('traffic','final-traffic','protected')


@contextmanager
def diagnostic():
    """Record startup time and child status on a failure without altering any deadline."""
    started = time.monotonic()
    original = subprocess.Popen
    children = []

    class Child(original):
        """Capture status immediately before the standard supervisor terminates a worker."""

        def kill(self):
            """Keep pre-cleanup state available when transfer() exits exceptionally."""
            self.before = self.poll()
            return super().kill()

    def spawn(*args, **kw):
        """Record only the two local endpoint handles."""
        proc = Child(*args, **kw)
        children.append(proc)
        return proc

    with patch.object(subprocess,'Popen',spawn):
        try:
            yield
        except Exception:
            print('seconds',time.monotonic()-started,'status',
                  [getattr(p,'before',p.returncode) for p in children],flush=True)
            raise


@contextmanager
def port_block(batch):
    """Assign different loopback ports to every endpoint below Linux's ephemeral range.

    The original supervisor closes its validation sockets before starting the
    child. Reserving port zero there allowed the kernel to reuse the address
    for unrelated outbound traffic. A collision here aborts the trial.
    """
    low = int(Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split()[0])
    start = 20000 + 1100*(batch-1)
    require(1<=batch<=6 and start+1100<=low, 'qualification port block')
    numbers = iter(range(start,start+1100))
    original = socket.socket

    class Loopback(original):
        """Keep the actual socket and only change the supervisor's port allocation."""

        def bind(self, address):
            """Exercise real binds on both ports before handing them to the native processes."""
            require(address==('127.0.0.1',0), 'unexpected supervisor address')
            super().bind((address[0],next(numbers)))

    with patch.object(socket,'socket',Loopback):
        yield


def run(folder, package, stages):
    """Stream bounded modules into unique paths. No second link or reuse of a live pathname."""
    from measure import link
    require(set(stages)<=set(STAGES) and len(stages)==len(set(stages))>0, 'stage inventory')
    for stage in stages:
        (folder/stage).mkdir(parents=True,exist_ok=True)
    with tarfile.open(package,'r|gz',bufsize=1024*1024) as tar:
        done = set()
        for member in tar:
            name, file = Path(member.name).parts
            require(member.isfile() and 0<member.size<=150_000_000 and
                    name.replace('-','').isalnum() and file in ('default.so','delivery.so','evidence.json'),
                    member.name)
            if file=='evidence.json':
                continue
            role = Path(file).stem
            require((name,role) not in done, 'duplicate image')
            done.add((name,role))
            proof = json.loads((folder.parent/'interfaces'/(name+'.json')).read_bytes())
            digest = proof[role]['module']
            with tempfile.TemporaryDirectory(dir=folder) as tmp:
                image = Path(tmp)/file
                image.write_bytes(tar.extractfile(member).read())
                image.chmod(0o400)
                require(link.digest(image)==digest, (name,role))
                for stage in stages:
                    traffic.PROTECTED = stage=='protected'
                    modes = {'epp','spp','ltp'} if traffic.PROTECTED else {'stcp','tcpcl','epp','ltp'}
                    destination = folder/stage/(name+'.json')
                    data = json.loads(destination.read_bytes()) if destination.exists() else {}
                    require(role not in data, 'refuse to replace a completed role')
                    cases = {}
                    for mode in sorted(modes.intersection(name.split('-'))):
                        print(stage,name,role,mode,flush=True)
                        with tempfile.TemporaryDirectory(dir=tmp) as job, diagnostic():
                            cases[mode] = traffic.transfer(Path(job),image,mode)
                    require(link.digest(image)==digest,'image changed')
                    data[role] = dict(sha256=digest,cases=cases)
                    destination.write_text(json.dumps(data,sort_keys=True)+'\n')
        require(len(done)==46,'incomplete batch')


if __name__=='__main__':
    archive = Path(sys.argv[2]).resolve()
    with port_block(int(archive.stem[-1])):
        run(Path(sys.argv[1]).resolve(),archive,sys.argv[3:])
