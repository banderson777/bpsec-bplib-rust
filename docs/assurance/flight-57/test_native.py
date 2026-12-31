# SPDX-License-Identifier: Apache-2.0
"""Exercise the immutable campaign and reject misleading release evidence."""
import unittest

import native_assessment as n
import verify_native as v


class FlightReview(unittest.TestCase):
    """Run each perturbation against a fresh in-memory copy of the retained records."""

    def setUp(self):
        """Select the compact module that saw an unexpected exit and its two aliases."""
        self.name=n.ANOMALY
        self.row=n.unpack(v.HERE/'images.json.gz')[self.name]
        self.module=self.row['delivery']
        self.markers=n.unpack(v.HERE/'markers.json.gz')
        self.gaps=n.gaps(n.read(v.BASE/'run/decisions.csv'))

    def check_build(self):
        """Re-evaluate the selected profile against a fresh copy of the pinned source."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            _,sources=v.source(v.Path(tmp))
            n.check_build(self.name,self.row,n.configs()[self.name],sources,self.markers,self.gaps)

    def test_campaign(self):
        """Replay both acquisitions, all modules, repeat challenges and tables."""
        v.verify()

    def test_missing_alias(self):
        """Retain the SPP selections even when they map to the same archive."""
        self.row['selections'].pop()
        with self.assertRaisesRegex(ValueError,'cargo features'):
            self.check_build()

    def test_wrong_platform(self):
        """Reject a host OpenSSL build offered as a target build."""
        self.row['openssl_cfg'].remove('osslconf="OPENSSL_NO_EC2M"')
        with self.assertRaisesRegex(ValueError,'target configuration'):
            self.check_build()

    def test_compiled_other_program(self):
        """Reopen a disposition if the compiler now sees the other program."""
        self.row['sources'].append('src/bin/custody_node.rs')
        with self.assertRaisesRegex(ValueError,'source closure'):
            self.check_build()

    def test_control_missing(self):
        """Require a positive diagnostic even when every absence probe succeeds."""
        self.markers[self.name+'-active']['errors']=[]
        with self.assertRaisesRegex(ValueError,'compiler controls'):
            self.check_build()

    def test_gate_changed(self):
        """A native TCPCL-enabled build must still omit the disabled-TCPCL guard."""
        self.markers[self.name+'-active']['errors']=[238,243]
        with self.assertRaisesRegex(ValueError,'compiler controls'):
            self.check_build()

    def test_export_only(self):
        """A symbol in the exported API cannot stand in for a call from AppMain."""
        self.module['calls']=[s for s in self.module['calls'] if 'StartEgress' in s]
        with self.assertRaisesRegex(ValueError,'call sites'):
            n.check_image(self.name,'delivery',self.module)

    def test_core_operational_alone(self):
        """A surviving cFE core does not prove an application reached readiness."""
        b=self.module['boots']['tcpcl']
        b['trace']=[s for s in b['trace'] if 'command pipe ready' not in s]
        with self.assertRaisesRegex(ValueError,'app outcome'):
            n.check_image(self.name,'delivery',self.module)

    def test_partial_identity(self):
        """A partial TCPCL identity must fail without a listener or fallback."""
        self.module['boots']['partial']['inbox']=True
        with self.assertRaisesRegex(ValueError,'listener or store'):
            n.check_image(self.name,'delivery',self.module)

    def test_anomaly_is_not_acceptance(self):
        """Do not convert the unexpected exit to success because the databases exist."""
        states=n.check_image(self.name,'delivery',self.module)
        self.assertEqual(states['ltp'],'unexpected-exit')
        self.module['boots']['ltp']['trace'].append('RUST_BPNODE: command pipe ready')
        with self.assertRaisesRegex(ValueError,'exit evidence'):
            n.check_image(self.name,'delivery',self.module)

    def test_alias_relink(self):
        """Every switch alias must reproduce the recorded wrapper image."""
        rows=n.read(v.HERE/'relinked.csv')
        booted={(r['configuration'],r['wrapper']):r['module_sha256']
                for r in n.read(v.HERE/'modules.csv')}
        self.assertEqual(len(rows),372)
        self.assertTrue(all(r['sha256']==booted[r['configuration'],r['wrapper']] for r in rows))

    def test_unapproved(self):
        """All configuration-specific dispositions still require release authority."""
        records=n.read(v.HERE/'register.csv')
        self.assertEqual(len({(r['selection'],r['wrapper'],r['condition']) for r in records}),21204)
        self.assertEqual({r['approval'] for r in records},{'pending'})

    def test_selector(self):
        """Check the four capability cases against the actual observed stream outcomes."""
        images=n.unpack(v.HERE/'images.json.gz')
        seen=set()
        for image in images.values():
            for alias in image['selections']:
                stcp,tcpcl=alias.split('-')[1][:2]
                for name,bit in [('stcp',stcp),('tcpcl',tcpcl)]:
                    self.assertEqual(image['delivery']['boots'][name]['inbox'],bit=='1')
                seen.add(stcp+tcpcl)
        self.assertEqual(seen,{'00','01','10','11'})
