# SPDX-License-Identifier: Apache-2.0
"""Run the two plain and one protected transfer suites beside the native restart suite."""
from contextlib import contextmanager
from pathlib import Path
import socket
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'native-95'))
import transfers


def ports(batch):
    """Reserve one logical interval per batch, below burst, restart, routed and ephemeral ports."""
    low = int(Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split()[0])
    if not 1 <= batch <= 6 or low < 32000:
        raise ValueError('invalid batch or ephemeral range')
    first = 4000 + (batch-1)*1100
    return range(first, first+1100)


@contextmanager
def endpoints(batch):
    """Change only the ephemeral port requests made by this supervisor. Keep real bind errors."""
    numbers = iter(ports(batch))

    class Endpoint(socket.socket):
        """Use one distinct assigned port per probe without rewriting any worker traffic."""

        def bind(self, address):
            """Refuse unexpected addresses and never search for a replacement port on failure."""
            if address != ('127.0.0.1', 0):
                raise ValueError(address)
            super().bind((address[0], next(numbers)))

    with patch.object(socket, 'socket', Endpoint):
        yield


if __name__ == '__main__':
    destination, package = (Path(s).resolve() for s in sys.argv[1:])
    with endpoints(int(package.stem[-1])):
        transfers.run(destination, package, transfers.STAGES)
