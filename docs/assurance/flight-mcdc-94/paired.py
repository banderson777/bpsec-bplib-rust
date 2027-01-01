# SPDX-License-Identifier: Apache-2.0
"""Prevent ETXTBSY in the concurrent startup harness by staging the core once."""
import os
from pathlib import Path
import shutil
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'boot-sync'))
import paired_cases
from observe_boot import boot
from native_assessment import CORE,check


def run(core,folder,destination):
    """Use the same read-only executable inode for every isolated cFE process on one mount."""
    with tempfile.TemporaryDirectory(dir=folder) as private:
        executable=Path(private)/'core'
        shutil.copy2(core,executable)
        executable.chmod(0o500)
        check(boot.digest(executable)==CORE,'unexpected core')

        def stage(src,dst):
            """Link only the verified cFE executable. Keep databases and tables private."""
            check(src==executable and dst.name=='core-cpu1','unexpected staging request')
            os.link(src,dst)
            return dst

        with patch.object(shutil,'copy2',stage):
            paired_cases.run(executable,folder,destination)
        check(boot.digest(executable)==CORE,'changed core')


if __name__=='__main__':
    run(*(Path(p).resolve() for p in sys.argv[1:]))
