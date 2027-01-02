# SPDX-License-Identifier: Apache-2.0
"""Give synchronized cFE pairs the ordinary matrix's separate worker and ES streams."""
from pathlib import Path
import shutil
import sys
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'native-98'))
import paired
import observe_boot


def run(core, modules, destination):
    """Keep the hash-checked staging barrier, private IPC, observer bound and teardown checks."""
    staging = paired.Staging()
    # observe_boot.launch imports shutil locally. Retain the original copy function for
    # the staging wrapper and scope the replacement to this dedicated pair-runner process.
    original = SimpleNamespace(copy2=shutil.copy2)
    with patch.object(paired, 'shutil', original), patch.object(shutil, 'copy2', staging.copy2), \
         patch.object(paired.paired_cases.boot, 'launch', observe_boot.launch):
        paired.paired_cases.run(core, modules, destination)
    if staging.arrivals != 80:
        raise ValueError(('paired staging count', staging.arrivals))


if __name__ == '__main__':
    run(*(Path(p).resolve() for p in sys.argv[1:]))
