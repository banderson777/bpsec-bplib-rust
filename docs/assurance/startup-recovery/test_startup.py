# SPDX-License-Identifier: Apache-2.0
"""Check evidence integrity and challenge cases where an incomplete result might look successful."""
import unittest
import verify_startup as v


class Recovery(unittest.TestCase):
    """Read each challenge from the archived observations, independent of any live host."""

    def test_complete_campaign(self):
        """Recompute archived results and compare every table, source pin and manifest entry."""
        v.verify()

    def test_missing_stress_attempt(self):
        """A dropped trial must invalidate the inventory."""
        rows = v.read(v.HERE/'stress.csv')
        with self.assertRaisesRegex(ValueError,'stress inventory'):
            v.trials(rows[:-1])

    def test_diagnostic_without_test_failure(self):
        """Even a zero process exit cannot clear a recorded forwarding lock."""
        rows = v.read(v.HERE/'stress.csv')
        rows[100]['result'] = 'fail'
        with self.assertRaisesRegex(ValueError,'stress outcome'):
            v.trials(rows)

    def test_module_substitution(self):
        """Do not accept a reboot of the old image as a test of the new one."""
        data = v.unpack(v.HERE/'before-lock.json.gz')
        with self.assertRaisesRegex(ValueError,'boot identity'):
            v.challenge(data,v.unpack(v.HERE/'after-lock.json.gz')['module'],50,True,49)

    def test_short_lock(self):
        """All contested boots must have held the inbox for the requested minimum."""
        data = v.unpack(v.HERE/'after-lock.json.gz')
        data['attempts'][0]['held_ms'] = 499
        with self.assertRaisesRegex(ValueError,'writer duration'):
            v.challenge(data,data['module'],50,True,0)

    def test_without_command_pipe(self):
        """A running cFE core alone cannot demonstrate that BPNode started."""
        data = v.unpack(v.HERE/'after-lock.json.gz')
        trial = data['attempts'][0]
        trial['trace'] = [s for s in trial['trace'] if 'command pipe ready' not in s]
        with self.assertRaisesRegex(ValueError,'app outcome'):
            v.challenge(data,data['module'],50,True,0)

    def test_old_failure_preserved(self):
        """Reject the matched baseline if a reviewer drops the diagnostic from an exit."""
        data = v.unpack(v.HERE/'before-lock.json.gz')
        trial = next(r for r in data['attempts'] if any('database is locked' in s for s in r['trace']))
        trial['trace'] = [s for s in trial['trace'] if 'database is locked' not in s]
        with self.assertRaises(ValueError):
            v.challenge(data,data['module'],50,True,49)


if __name__ == '__main__':
    unittest.main()
