# SPDX-License-Identifier: Apache-2.0
"""Apply explicit, build-specific input pins to the original measurement or startup driver."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'flight-mcdc-94'))
import measure
import paired

CORE = 'e66f6bf686830de913edb3031806a82555e14b812d205fc2aef75f969b700c43'
FLAGS = '7eaa3efaa90a4e409c59179160739a48ad869901a5bb0a514cf35864b012b669'


def main(action, core, flags, dest, package):
    """Reject other cores or compile flags before reading the challenge inputs."""
    if measure.boot.digest(core) != CORE or measure.boot.digest(flags) != FLAGS:
        raise ValueError('reference cFE build changed')
    if action == 'boot':
        with measure.patch.multiple(measure.native, CORE=CORE, FLAGS=FLAGS), \
                measure.patch.object(measure.link, 'capture', measure.measure):
            measure.link.run(core, flags, dest, package)
    elif action == 'concurrent':
        with measure.patch.object(paired, 'CORE', CORE):
            paired.run(core, dest, package)
    else:
        raise ValueError(action)


if __name__ == '__main__':
    main(sys.argv[1], *(Path(p).resolve() for p in sys.argv[2:]))
