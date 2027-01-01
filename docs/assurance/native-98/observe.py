# SPDX-License-Identifier: Apache-2.0
"""Record child status on failure before teardown. Run the original workers and deadlines."""
from pathlib import Path
import sys
from unittest.mock import patch

import forward


def run(*args):
    """Log only process and completion state. Never copy key material or suppress an error."""
    original = forward.require

    def observe(condition,label):
        """Take one parent snapshot only if the original check is about to fail."""
        if not condition and sys._getframe(1).f_code is forward.transfer.__code__:
            state = sys._getframe(1).f_locals
            for name,proc in state['jobs'].items():
                folder = state['root']/name
                print(name,'exit',proc.poll(),'ready',(folder/'ready').exists(),
                      'complete',(folder/'complete').exists(),file=sys.stderr)
        original(condition,label)

    with patch.object(forward,'require',observe), patch.object(forward.recovery,'exercise',forward.exercise):
        forward.recovery.run(*args)


if __name__=='__main__':
    run(*(Path(p).resolve() for p in sys.argv[1:]))
