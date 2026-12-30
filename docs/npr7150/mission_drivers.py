# SPDX-License-Identifier: Apache-2.0
"""Extract public observations from four successful private mission drivers."""
import hashlib
import json
from pathlib import Path
import sys


def check(valid, detail):
    if not valid:
        raise ValueError(detail)


def validate(data):
    check(data['drivers'] == {'hdtn': ['T264'], 'upgrade': ['T074', 'T328'],
                              'direct': ['T030'], 'constellation': ['T003']}, 'external IDs')
    check(set(data['logs']) == set(data['drivers']) and all(
        len(value) == 64 and len(bytes.fromhex(value)) == 32 for value in data['logs'].values()
    ), 'private driver hashes')
    check(data['hdtn']['delivered'] == 2, 'HDTN delivery')
    for store in ['inbox', 'outbox']:
        check(data['hdtn']['rust_drain'][store] == dict(
            identities=2, frames=0, retries=0, protected_copies=0, offers=0,
            handoffs=0, pending_acceptances=0), 'HDTN restart drain')
    check(data['mixed'] == ['endpoints', 'relay', 'source', 'sink'], 'mixed EPP roles')
    check(data['upgrade'] == ['existing_custody_database', 'tests::old_wal_tcpcl'], 'WAL recovery')
    network = data['network']
    check(network['tcpcl_only'] is True and network['session_bundles'] == 4
          and network['payload_bytes'] == 8192 and network['outstanding'] == 0
          and network['bundles'] == len(network['deliveries']) == 48, 'constellation delivery')
    nodes = network['nodes']
    check(len(nodes) == len({n['node'] for n in nodes}) == 20 and all(
        n['rejected'] == 0 and n['rx']+n['tx'] > 0 for n in nodes), 'constellation node activity')
    expected = {(node, node+40, seq) for node in range(10, 14) for seq in range(12)}
    for item in network['deliveries']:
        node, seq = item['source'], item['seq']
        key = node, item['dest'], seq
        check(key in expected, 'unexpected or repeated delivery')
        expected.remove(key)
        frame = (node.to_bytes(8, 'big') + seq.to_bytes(8, 'big') +
                 bytes((node+seq+i) % 256 for i in range(16, 8192)))
        check(hashlib.sha256(frame).hexdigest() == item['sha256'], 'application digest')
    check(not expected, 'incomplete manifest')


def collect(root):
    drivers = {'hdtn': ['T264'], 'upgrade': ['T074', 'T328'],
               'direct': ['T030'], 'constellation': ['T003']}
    check((root/'results').read_text().splitlines() == [k+' PASS' for k in drivers], 'exit status')
    logs = {k: (root/(k+'.log')).read_bytes() for k in drivers}
    lines = {k: raw.decode(errors='replace').splitlines() for k, raw in logs.items()}
    check('test hdtn_through_native_custody ... ok' in lines['hdtn'], 'native custody')
    data = dict(drivers=drivers, logs={k: hashlib.sha256(raw).hexdigest() for k, raw in logs.items()},
                hdtn=json.loads(lines['hdtn'][-1]), network=json.loads((root/'network/result.json').read_text()),
                upgrade=[case for case in ['existing_custody_database', 'tests::old_wal_tcpcl']
                         if f'test {case} ... ok' in lines['upgrade']],
                mixed=[role for role in ['endpoints', 'relay', 'source', 'sink']
                       if f'PASS: Rust {role} with C peers, signed custody, exact delivery and zero outstanding custody (direct EPP)' in lines['direct']])
    validate(data)
    return data


if __name__ == '__main__':
    print(json.dumps(collect(Path(sys.argv[1])), indent=2))
