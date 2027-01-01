# SPDX-License-Identifier: Apache-2.0
"""Finish staging both private cFE executables before either thread can fork."""
from pathlib import Path
import shutil
import sys
import threading
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'boot-sync'))
import paired_cases

CORE = 'e66f6bf686830de913edb3031806a82555e14b812d205fc2aef75f969b700c43'


class Staging:
    """Delegate script copying and synchronize only the final core copy in boot.launch."""
    copyfile = staticmethod(shutil.copyfile)

    def __init__(self):
        """Keep the existing 15-second pair alignment bound separate from the observer."""
        self.arrivals = 0
        self.ready = threading.Barrier(2)

    def copy2(self,source,target):
        """Close both writers and verify each copy before either child inherits descriptors."""
        result = shutil.copy2(source,target)
        if target.name!='core-cpu1' or paired_cases.boot.digest(target)!=CORE:
            self.ready.abort()
            raise ValueError('unexpected cFE core')
        if self.ready.wait(timeout=15)==0:
            self.arrivals += 1
        return result


def run(core,modules,dest):
    """Exercise the original pairs and observers, with one pre-launch barrier per pair."""
    staging = Staging()
    with patch.object(paired_cases.boot,'shutil',staging):
        paired_cases.run(core,modules,dest)
    if staging.arrivals!=80:
        raise ValueError(('incomplete staging',staging.arrivals))
    print('Verified both private executables before each of 80 paired launches')


if __name__=='__main__':
    run(*(Path(p).resolve() for p in sys.argv[1:]))
