# SPDX-License-Identifier: Apache-2.0
"""Test port isolation in a dedicated interpreter so historical module names cannot collide."""
import socket
import sys
import unittest

from pathlib import Path

HERE = Path(__file__).resolve().parent
for folder in ('boot-sync', 'flight-57', 'flight-mcdc-94'):
    sys.path.append(str(HERE.parent/folder))
import lanes


class Allocation(unittest.TestCase):
    """Check the six production qualification batches without sending any packets."""

    def test_disjoint(self):
        """Exclude burst, restart and routed ranges, including the original collision at 20000."""
        numbers = [p for i in range(1, 7) for p in lanes.ports(i)]
        self.assertEqual(len(set(numbers)), 6600)
        self.assertTrue(all(1024 <= p < 11000 for p in numbers))

    def test_busy_port_fails(self):
        """An occupied UDP port must fail the transfer, with no fallback to a new port."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy:
            busy.bind(('127.0.0.1', 0))
            port = busy.getsockname()[1]
            from unittest.mock import patch
            with patch.object(lanes, 'ports', return_value=[port]), lanes.endpoints(1):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as endpoint:
                    with self.assertRaises(OSError):
                        endpoint.bind(('127.0.0.1', 0))

    def test_batch_bounds(self):
        """Reject off-by-one inputs before selecting an endpoint."""
        for batch in (0, 7):
            with self.assertRaises(ValueError):
                lanes.ports(batch)


if __name__ == '__main__':
    unittest.main()
