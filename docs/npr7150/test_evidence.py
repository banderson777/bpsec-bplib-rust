# SPDX-License-Identifier: Apache-2.0
"""Check that an internally inconsistent ledger cannot be packaged."""
from contextlib import redirect_stdout
from io import StringIO
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import mcdc
import decisions
import condition_delta
import isolate
import verify
from measure import ranges, lcov
from pathlib import Path
from tempfile import TemporaryDirectory


class EvidenceTests(unittest.TestCase):
    def validate(self):
        with redirect_stdout(StringIO()):
            verify.verify(SimpleNamespace(appendix_c=None, software_class='A', output=None))

    def test_replay_cannot_exchange_lost_condition_for_a_gain(self):
        site = dict(file='relay.rs', line='10', site='42')
        retained = dict(site, operand='1', previous_pair='00/10', current_pair='01/11')
        gained = dict(site, operand='2', previous_pair='', current_pair='00/01')
        condition_delta.require_retained([retained, gained])
        with self.assertRaisesRegex(ValueError, r'relay\.rs:10 \(42\.1\)'):
            condition_delta.require_retained([dict(retained, current_pair=''), gained])

    def test_smoke_diagnostic_needs_a_complete_result_and_matching_target(self):
        from collect import read_tests
        target = 'examples/cfs_stcp_smoke.rs'
        name = 'cfe_library_probe_reports_success'
        diagnostic = 'RUST_STCP: cFE library entry point passed framing self-check'
        start = f'     Running unittests {target} (/target/smoke-abc)\n'
        end = '\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n'
        valid = start + f'test {name} ... {diagnostic}\nok' + end
        with TemporaryDirectory() as tmp:
            path = Path(tmp)/'smoke.log'
            path.write_text(valid)
            self.assertEqual(read_tests(path), {('smoke', target, name, 'ok'): 1})
            for bad in (valid.replace('\nok\n', '\n'), valid.replace('\nok\n', '\nFAILED\n'),
                        valid.replace(diagnostic, 'unexpected'), valid.replace(name, 'other'),
                        valid.replace(target, 'examples/cfs_stcp_peer.rs'),
                        valid.replace('\nok\n', '\nignored\n'), valid.replace('\nok\n', '\nok extra\n'),
                        valid.replace(diagnostic, diagnostic+'\n'+diagnostic)):
                path.write_text(bad)
                with self.assertRaises(ValueError):
                    read_tests(path)

    def test_interrupted_diagnostic_does_not_hide_outcome(self):
        from collect import read_tests
        start = '     Running tests/standalone.rs (/target/rust-123)\n'
        end = '\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n'
        outcome = 'test recovery_checks::lunar ... ok'
        with TemporaryDirectory() as tmp:
            path = Path(tmp)/'test.log'
            for prefix in ('', 'receive ', 'receive 1: '):
                path.write_text(start + prefix + outcome + end)
                self.assertEqual(read_tests(path), {
                    ('rust', 'tests/standalone.rs', 'recovery_checks::lunar', 'ok'): 1})
                self.assertEqual(path.read_text(), start + prefix + outcome + end)
            for bad in ['receive x: '+outcome, 'receive '+outcome+' extra',
                        'unknown: '+outcome, 'receive 1: test lunar ... FAILED',
                        'receive 1: test lunar ...', 'receive 1: '+outcome+' incomplete',
                        outcome+'\n'+outcome]:
                path.write_text(start + bad + end)
                with self.assertRaises(ValueError):
                    read_tests(path)

    def test_workspace_library_replays_use_the_correct_target(self):
        cases = {key: target for key, target, _ in isolate.cases(verify.rows('traces.csv'))}
        self.assertEqual(cases['T565'], 'src/lib.rs')
        for key in ('T572', 'T573', 'T574'):
            self.assertEqual(cases[key], 'crypto/src/lib.rs')

    def test_review_cannot_import_unrelated_pairs(self):
        import feature_witnesses
        sample = verify.rows('supplement.csv')[0]
        for records in [[dict(sample, operand='999')], [sample, sample]]:
            with self.assertRaisesRegex(ValueError, 'unmatched supplemental'):
                feature_witnesses.review(verify.rows('outside.csv'), records)

    def test_recovery_replay_requires_all_permissions_and_reconnect_paths(self):
        cases = verify.rows('isolated.csv')
        verify.check_recovery_replays(cases)
        for key, pair in [('T574', '33.1'), ('T583', '714.2'), ('T586', '702.2')]:
            changed = [dict(r, site_operands=r['site_operands'].replace(pair, ''))
                       if r['trace'] == key else r for r in cases]
            with self.assertRaisesRegex(ValueError, key):
                verify.check_recovery_replays(changed)

    def test_resilience_replay_cannot_borrow_another_procedures_pair(self):
        cases = verify.rows('isolated.csv')
        verify.check_resilience_replays(cases)
        for key, pair in [('T591', '996.2'), ('T596', '750.2'), ('T600', '723.1'),
                          ('T601', '554.2'), ('T604', '786.2')]:
            changed = [dict(r, site_operands=' '.join(
                item for item in r['site_operands'].split() if item != pair))
                       if r['trace'] == key else r for r in cases]
            with self.assertRaisesRegex(ValueError, key):
                verify.check_resilience_replays(changed)

    def test_contact_replay_cannot_borrow_another_procedures_pair(self):
        cases = verify.rows('isolated.csv')
        verify.check_contact_replays(cases)
        for key, pair in [('T608', '635.1'), ('T610', '554.1'), ('T615', '1191.1')]:
            changed = [dict(r, site_operands=' '.join(
                item for item in r['site_operands'].split() if item != pair))
                       if r['trace'] == key else r for r in cases]
            with self.assertRaisesRegex(ValueError, key):
                verify.check_contact_replays(changed)

    def test_missing_dispatch_replay(self):
        checks = verify.rows('isolated.csv')
        verify.check_dispatch_replays(checks)
        for name in ['T538', 'T552', 'T555', 'T561', 'T564']:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, name):
                verify.check_dispatch_replays([r for r in checks if r['trace'] != name])

    def test_separate_builds_cannot_complete_one_another(self):
        import feature_witnesses
        rows = [{'file': 'x', 'site': '1', 'operand': '1', 'current_pair': ''}]
        feature = dict(file='x', id='1', conditions='1', demonstrated='0', witnesses='', paths='0=0')
        other = dict(feature, paths='1=1')
        result = feature_witnesses.supplement(rows, [feature], [other])
        self.assertEqual(len(result.splitlines()), 1)
        feature.update(demonstrated='1', witnesses='1:0/1', paths='0=0 1=1')
        result = feature_witnesses.supplement(rows, [feature], [other])
        self.assertEqual(result.splitlines()[1], 'x,1,1,,0/1,')

    def test_external_driver_evidence(self):
        import json
        import mission_drivers
        for fault in ['delivery', 'repeat', 'drain', 'epp', 'wal']:
            data = json.loads((verify.ROOT/'missions.json').read_bytes())
            items = data['network']['deliveries']
            if fault == 'delivery':
                items[0]['sha256'] = '0'*64
            elif fault == 'repeat':
                items[0] = items[1]
            elif fault == 'drain':
                data['hdtn']['rust_drain']['outbox']['offers'] = 1
            elif fault == 'epp':
                data['mixed'].remove('relay')
            else:
                data['upgrade'].pop()
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                mission_drivers.validate(data)

    def test_review_snapshot(self):
        self.validate()

    def test_mcdc_requires_a_single_changed_input_and_changed_result(self):
        self.assertIsNone(mcdc.witness({0:0, 3:1}, 1))
        self.assertIsNone(mcdc.witness({0:0, 1:0}, 1))
        self.assertEqual(mcdc.witness({0:1, 1:0}, 1), (0,1))

    def test_mcdc_rejects_incomplete_and_repeated_vectors(self):
        rows = verify.rows('mcdc_vectors.csv')
        for invalid in (rows[1:], rows+[rows[0]]):
            with self.assertRaises(ValueError):
                mcdc.evaluate(invalid, {})

    def test_reject_bad_width(self):
        rows = verify.rows('mcdc_vectors.csv')
        self.assertEqual({len(r['inputs']) for r in rows}, {3, 4, 5, 6})
        for width in range(3, 7):
            row = next(r for r in rows if len(r['inputs']) == width)
            with self.subTest(width=width), self.assertRaisesRegex(ValueError, 'width'):
                mcdc.evaluate([dict(row, inputs='0'+row['inputs'])], {})

    def test_evaluated_conditions_only(self):
        self.assertEqual(decisions.witnesses('&x|xx', {'0--','100','101','11-'}),
                         {0:('0--','101'),1:('100','11-'),2:('100','101')})
        self.assertEqual(decisions.witnesses('|&xx&xx', {'1010','0-11'}), {})
        self.assertEqual(decisions.evaluate('|&xx!x','0-0'), 1)

    def test_reject_impossible_paths(self):
        for vector in ('-1','00','1-', '01', '11-', '1?'):
            with self.subTest(vector=vector), self.assertRaises(ValueError):
                decisions.evaluate('&xx',vector)

    def test_reject_fabricated_events(self):
        site = dict(zip(decisions.HEADER, ('0','src/x.rs','1','1','0','4','if','&xx')))
        for event in ((0, 0, 0), (1, 1, 0), (0, 10, 0), (0, 26, 1), (0, 3, 0)):
            with self.subTest(event=event), self.assertRaises(ValueError):
                decisions.render([site],[event],{'src/x.rs':b'a&&b'})

    def test_delta_distinguishes_loss_and_gain(self):
        site = dict(zip(decisions.HEADER, ('0','src/x.rs','1','1','0','4','if','&xx')))
        site.update(scope='candidate', expression_sha256='same', conditions='2',
                    status='partial', demonstrated='1', witnesses='1:0-/11')
        other = dict(site,witnesses='2:10/11')
        result = condition_delta.compare([site],[other])
        self.assertIn(',lost,',result)
        self.assertIn(',gained,',result)
        for mutant in [dict(other,expression_sha256='different'),
                       dict(other,witnesses='3:10/11'),dict(other,shape='|xx')]:
            with self.assertRaises(ValueError):
                condition_delta.compare([site],[mutant])

    def test_priority_keeps_feature_builds_separate(self):
        previous = [dict(site='2', operand='1')]
        delta = [dict(site='2',operand='1',file='example',line='10',column='2',previous_pair='',
                      change='open',current_pair='',current_status='one-sided')]
        cuda = [dict(id='2', conditions='1', demonstrated='1', witnesses='1:0/1')]
        with patch.object(condition_delta, 'PRIORITY', {'example': 1}):
            table = condition_delta.priority(delta, [], cuda, previous)
            self.assertEqual(table.splitlines()[1:], ['example,10,2,2,1,open,,one-sided,,0/1,,'])
            with self.assertRaisesRegex(ValueError,'prior review inventory'):
                condition_delta.priority(delta, [], cuda, previous*2)

    def test_cross_procedure_paths_are_not_single_test_pairs(self):
        sites = [dict(conditions='2')]
        gaps = [dict(site='0',operand='1',current_pair='0-/11')]
        events = [('A','0','1','0'), ('B','0','10','1'), ('C','0','10','1')]
        self.assertEqual(condition_delta.replay_paths(sites,gaps,events,{'A','B'}).splitlines()[1],
                         '0,1,0-,A,11,B,')
        events.append(('A','0','10','1'))
        self.assertEqual(condition_delta.replay_paths(sites,gaps,events,{'A','B'}).splitlines()[1],
                         '0,1,0-,A,11,A B,A')

    def test_backlog_is_frozen_before_gains_and_losses(self):
        rows = verify.rows('condition_delta.csv')
        with self.assertRaisesRegex(ValueError, 'changed outside inventory'):
            condition_delta.outside([r for r in rows if r['previous_pair']], [], [], [], [], {})
        initial = verify.rows('outside.csv')
        self.assertEqual({(r['site'],r['operand']) for r in initial},
                         {(r['site'],r['operand']) for r in rows if not r['previous_pair']
                          and r['file'] not in condition_delta.PRIORITY})
        with self.assertRaisesRegex(ValueError, 'inconsistent coverage'):
            condition_delta.by_file(rows, initial[1:])

    def test_repeated_input_review_rejects_inconsistent_evidence(self):
        import feasibility
        sites = verify.rows('decisions.csv')
        sites[811]['paths'] += ' 000-010-=1'
        with self.assertRaisesRegex(ValueError,'observed path contradicts'):
            list(feasibility.review(sites))

    def test_lunar_contact_alone_is_insufficient(self):
        name = 'lunar_cli_delivers_over_contact_and_checks_crc'
        with patch.object(isolate,'cases',return_value=[('BP11','tests/standalone.rs',name)]):
            events = [('BP11','1192','5','0'),('BP11','1192','2','1')]
            with self.assertRaisesRegex(ValueError, 'missing lunar hold'):
                isolate.summarize(verify.rows('decisions.csv'),[],events)

    def test_no_credit_for_missing_replay(self):
        with self.assertRaisesRegex(ValueError,'isolated case inventory'):
            isolate.summarize([],verify.rows('traces.csv'),[])

    def test_shutdown_needs_four_exits(self):
        sites = verify.rows('decisions.csv')
        traces = verify.rows('traces.csv')
        observations = [(key, '251', '1', '1') for key,_,_ in isolate.cases(traces)]
        with self.assertRaisesRegex(ValueError,'listener shutdown'):
            isolate.summarize(sites,traces,observations)

    def test_response_worker_requires_both_generations(self):
        traces = verify.rows('traces.csv')
        observations = [(key,'251','1','1') for key,_,_ in isolate.cases(traces)
                        for _ in range(4)]
        observations.extend([('T450','932','1','0'),('T450','932','2','1')])
        with self.assertRaisesRegex(ValueError, 'signed response shutdown'):
            isolate.summarize(verify.rows('decisions.csv'),traces,observations)

    def test_every_group_replay_requires_the_older_offer(self):
        import csv
        import gzip
        for name, site in [('GROUP-7','1517'), ('GROUP-7','1527'), ('SINGLE-7','1527')]:
            with self.subTest(name=name,site=site), gzip.open(verify.ROOT/'isolated.gz','rt') as f:
                stream = (row for row in csv.reader(f) if row[:2] != [name,site])
                with self.assertRaisesRegex(ValueError,'missing staged custody group path GROUP-7'):
                    isolate.summarize(verify.rows('decisions.csv'),verify.rows('traces.csv'),stream)

    def test_mission_replays_cannot_borrow_another_tests_witnesses(self):
        for name, missing in [('T518', '1183.1'), ('T518', '1183.2'), ('T519', '17.2'),
                              ('BP11', '1197.1'), ('LUNAR-8', '1197.1')]:
            rows = verify.rows('isolated.csv')
            row, = [r for r in rows if r['trace'] == name]
            pairs = row['site_operands'].split()
            pairs.remove(missing)
            row['site_operands'] = ' '.join(pairs)
            with self.subTest(trace=name, missing=missing), self.assertRaises(ValueError):
                verify.check_mission_replays(rows)

    def test_window_requires_both_outcomes(self):
        sites = verify.rows('decisions.csv')
        traces = verify.rows('traces.csv')
        observations = [(key, '251', '1', '1') for key,_,_ in isolate.cases(traces)
                        for _ in range(4)]
        for key,_,name in isolate.cases(traces):
            if name.endswith('::idle_response_worker_stops_with_queue_connected'):
                observations.extend([(key,'932','1','0')]*2+[(key,'932','2','1')]*2)
        observations.append(('WINDOW-1', '353', '2', '1'))
        with self.assertRaisesRegex(ValueError,'receive window boundary'):
            isolate.summarize(sites,traces,observations)

    def test_shared_module_paths(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            listing = root / 'lines.info'
            helper = f'SF:{root}/tests/support/mcdc.rs\nDA:1,1\n'
            alias = f'SF:{root}/src/../tests/support/mcdc.rs\nDA:1,1\n'
            measured = f'SF:{root}/src/ltp.rs\nDA:1,2\n'
            listing.write_text(helper + alias + measured)
            self.assertEqual(lcov(listing, root, {'src/ltp.rs'}), {'src/ltp.rs':{1:2}})
            listing.write_text(measured + measured)
            with self.assertRaises(ValueError):
                lcov(listing, root, {'src/ltp.rs'})

    def test_ranges_include_ends(self):
        self.assertEqual(ranges({9,3,5,1,2,6}), '1-3 5-6 9')
        self.assertEqual(ranges(set()), '')

    def test_cuda_requires_device_work_and_replay(self):
        log = (verify.ROOT/'cuda.txt').read_text()
        for original, replacement in [
            ('CUDA_SPLITS rx=3', 'CUDA_SPLITS rx=0'),
            ('CUDA_GCM replay=0\n', ''),
            ('CUDA_LAUNCHES tx=38', 'CUDA_LAUNCHES tx=0'),
        ]:
            self.assertIn(original, log)
            with self.subTest(original=original), self.assertRaises(ValueError):
                verify.gpu.counters(log.replace(original, replacement))

    def test_reject_bad_ledger(self):
        original = verify.rows
        for file, field, value in [
            ('traces','parent_requirement','unallocated'),
            ('traces','hazard_links','unreviewed'),
            ('traces','SWE_links','SWE-999'),
            ('traces','result','ignored'),
            ('cuda','rx_splits','12'),
            ('cuda_decisions','shape','bogus'),
            ('priority','change','incorrect'),
            ('outside','current_pair','fabricated'),
            ('outside_files','gained','incorrect'),
            ('outside_paths','left_traces','invented'),
            ('condition_delta','change','fabricated'),
            ('isolated','trace','absent'),
            ('reduced','paths','bad'),
            ('boundary','paths','bad'),
            ('decisions','shape','|xx'),
            ('decisions','paths','0=0'),
            ('decisions','witnesses','1:1/1'),
            ('traces','name','no_such_test'),
            ('traces','test_source','src/lib.rs:1'),
            ('traces','behavior',''),
            ('tests','result','ignored'),
            ('endpoint','receipts','17'),
            ('faults','LTP15','0'),
            ('faults','DB20','0'),
            ('mcdc_vectors','result','1'),
            ('complexity','disposition','review'),
            ('complexity','score','16'),
            ('complexity','score','2'),
            ('coverage','covered','999999'),
            ('matrix','approval_reference','self-certified'),
        ]:
            def change(name):
                rows = original(name)
                if name == file+'.csv':
                    rows[0][field] = value
                return rows
            with self.subTest(file=file, field=field), patch.object(verify,'rows',change):
                with self.assertRaises(ValueError):
                    self.validate()


if __name__ == '__main__':
    unittest.main()
