# SPDX-License-Identifier: Apache-2.0
"""Check evidence integrity and challenge cases where an incomplete result might look successful."""
import unittest
import verify_admission as v


class Admission(unittest.TestCase):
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
        data = v.unpack(v.STARTUP/'before-lock.json.gz')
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

    def test_preserve_eof(self):
        """A prior failure cannot be reported as a clean run."""
        rows = v.read(v.HERE/'before.csv')
        rows[1].update(exit='0',observed='pass')
        with self.assertRaisesRegex(ValueError,'deadline comparison'):
            v.deadlines(rows,rows[0]['binary_sha256'],True)

    def test_release_before_success(self):
        """Fail if the challenged process could have outlived the held writer."""
        rows = v.read(v.HERE/'deadline.csv')
        rows[1]['elapsed_ms']='1200'
        with self.assertRaisesRegex(ValueError,'deadline comparison'):
            v.deadlines(rows,rows[0]['binary_sha256'],False)

    def test_missing_busy_retry(self):
        """Omitting even one refusal and retry invalidates the evidence."""
        rows = v.read(v.HERE/'signals.csv')
        with self.assertRaisesRegex(ValueError,'signal inventory'):
            v.signals(rows[1:],rows[0]['binary_sha256'])

    def test_early_ack(self):
        """A success ACK before the retry invalidates a busy wire trace."""
        trace = v.unpack(v.HERE/'timing.json.gz')[0].encode()
        bad = trace.replace(rb'\x03\x02"',rb'\x02\x03"')
        self.assertNotEqual(trace,bad)
        with self.assertRaises(ValueError):
            v.intervals(bad)

    def test_skipped_late_case(self):
        """An expired-commit challenge must include the full injected delay."""
        rows = v.read(v.HERE/'signals.csv')
        next(r for r in rows if r['scenario']=='late')['elapsed_ms']='12'
        with self.assertRaisesRegex(ValueError,'signal result'):
            v.signals(rows,rows[0]['binary_sha256'])


if __name__ == '__main__':
    unittest.main()
