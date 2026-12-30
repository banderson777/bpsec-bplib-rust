# SPDX-License-Identifier: Apache-2.0
"""Reconstruct separate feature ledgers. Never pair observations across builds."""
import csv
import gzip
import hashlib
import io
from pathlib import Path

import condition_delta
import decisions


def ledger(sites, events, sources):
    rows = csv.DictReader(io.StringIO(decisions.render(sites, events, sources)))
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=rows.fieldnames, lineterminator='\n')
    writer.writeheader()
    writer.writerows(r for r in rows if r['paths'])
    return out.getvalue()


def supplement(outside, accelerator, plain):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator='\n')
    writer.writerow('file site operand primary_pair accelerator_pair plain_pair'.split())
    maps = [{(r['file'], r['id'], str(i)): pair for r in data
             for i, pair in condition_delta.pairs(r).items()} for data in (accelerator, plain)]
    for row in outside:
        key = row['file'], row['site'], row['operand']
        extra = [pairs.get(key, '') for pairs in maps]
        if any(extra):
            writer.writerow([*key, row['current_pair'], *extra])
    return out.getvalue()


# Review work for the sites still lacking pairs. The site map and expressions
# are checked by verify.py before this list is used. No category waives a gap.
FOLLOW_UP = [
    ('Provider contract', '1 2 4 5 6 8 10 41',
     'Check provider errors and output lengths with a qualified test double. Keep production key validation.'),
    ('Feature selection', '274 605 694 1166 1472',
     'Review the selected Cargo features. A compile-time Boolean cannot change within one executable.'),
    ('Platform', '1064 1065 1862 1863',
     'Exercise file identity and durable replacement on Windows. Linux cannot execute these branches.'),
    ('Platform', '1324',
     'Repeat scalar and hardware CRC checks on a host without SSE4.2 and keep separate ledgers.'),
    ('Storage', '652 1605 1916 1921',
     'Reproduce directory creation races and publication errors on a disposable filesystem. Verify retained data.'),
    ('Contact recovery', '298 554 663 699 702 723 724 732 786',
     'Test remaining listener errors and expired waits. Check pending custody and bounded exit after each.'),
    ('Worker lifecycle', '592 606 622 625 634 637 747 750',
     'Control startup failure or stop timing. Require joined workers and pending data on reopen.'),
    ('Backpressure', '615 632 635 646 996',
     'Coordinate a held reservation and its release during active dispatch. Verify no premature release.'),
    ('Socket readiness', '993 1022 1024 1076 1077 1180 1191 1455',
     'Exercise buffered replies and OS errors separately. Distinguish retry from shutdown and hard failure.'),
    ('Routing', '998 999 1038',
     'Check changing contacts and age-sensitive offers against the selected route and window.'),
    ('Earlier validation', '284 585 759 1119 1130 1160 1205 1232 1235 1238 1244 1283 1289 1329 1331 1401 1402',
     'Trace earlier validation and canonicalization. Require a reachable input or an independently reviewed invariant.'),
    ('Fixture invariant', '290 300 791 792 793',
     'Compare the fixed fixture and derived values. Assess whether a different outcome requires a faulty dependency.'),
    ('Memory bound', '1377',
     'Compare the configured maximum with the 32-bit frame length before considering a large allocation.'),
    ('Device behavior', '1343 1350 1361 1363',
     'Review device discovery, input guards and result counts. Test backend errors in a dedicated build.'),
]


def review(outside, extra):
    """Keep feature observations and planned work distinct from primary gains."""
    actions = {site: (group, action) for group, sites, action in FOLLOW_UP for site in sites.split()}
    # These tests reach a check that precedes the remaining operand.
    # Keep the downstream condition open even when rejection was correct.
    actions.update({
        '759': ('Earlier validation', 'Check Ipn::administrative_uri rejecting node zero before route validation.'),
        '1238': ('Earlier validation', 'T588 stops at parse_blocks in plain mode. Review custody exclusion before delivery_age.'),
        '1402': ('Earlier validation', 'T589 rejects trailing age bytes during administrative extension validation. Review decoder ordering.'),
        '993': ('Socket readiness', 'T591 exercises readable reverse traffic. Exercise TLS plaintext already buffered before busy retry.'),
        '750': ('Worker lifecycle', 'T596 covers two receive policies. Exercise a poll failure in the active receive loop before pacing.'),
    })
    def key(r):
        return r['file'], r['site'], r['operand']
    measured = {key(r): r for r in extra}
    if len(measured) != len(extra) or not measured.keys() <= {key(r) for r in outside}:
        raise ValueError('unmatched supplemental condition')
    out = io.StringIO()
    writer = csv.writer(out, lineterminator='\n')
    writer.writerow(['file', 'line', 'site', 'operand', 'primary', 'review', 'next_check'])
    for row in outside:
        feature = measured.get(key(row), {})
        if row['current_pair']:
            disposition = 'Primary', 'Retain the primary pair and inspect procedure attribution.'
        elif feature.get('accelerator_pair'):
            disposition = 'WSL accelerator', 'Confirm applicability of the GPU build to the mission.'
        elif feature.get('plain_pair'):
            disposition = 'AlmaLinux STCP', 'Confirm applicability of the build without PAUSE to the mission.'
        else:
            disposition = actions[row['site']]
        writer.writerow([row[k] for k in ['file', 'line', 'site', 'operand', 'change']] + list(disposition))
    return out.getvalue()

def reproduce(bundle, sites, sources, outside):
    result = {}
    parsed = []
    for name in ['accelerator', 'plain']:
        raw = gzip.decompress(bundle[name+'.gz'])
        lines = bundle[name+'.txt'].decode().splitlines()
        if lines[-2:] != [bundle['decision.sha256'].decode().splitlines()[1],
                          hashlib.sha256(raw).hexdigest()+'  '+name+'.log']:
            raise ValueError(name+' event or site digest')
        if name == 'plain':
            expected = [k+' rejected before storage'
                        for k in ['window', 'pipeline', 'setting', 'policy', 'lunar']]
            expected.append('empty lunar plan opened without PAUSE')
            expected += [k+' delivered exactly once and drained both senders and rejected conflicting replay'
                         for k in ['batch', 'window', 'pipeline']]
        else:
            expected = ['test bundle::batch::tests::'+k+' ... ok' for k in [
                'batch_wire_matches_scalar_in_input_order',
                'receive_fallback_preserves_cpu_checks_and_resets_backend_flag',
                'receive_rejects_corruption_before_returning_any_bundle',
                'receive_single_and_group_match_scalar_across_every_tile_tail',
                'singleton_encode_skips_gather_after_batch_and_matches_scalar',
                'tile_remainders_match_serial_for_every_tail']]
            expected += ['test accelerator_batch_limits_preserve_scalar_results ... ok',
                         'test combined_c_and_python_fixtures_and_cpu_roundtrip ... ok',
                         'test grouped_combined_preserves_order_and_rejects_tampering ... ok',
                         'oversize encoded frame rejected before storage',
                         'stored 2 bundles using CUDA CRC-16']
        if lines[:-2] != expected:
            raise ValueError(name+' procedure inventory')
        text = ledger(sites, csv.reader(io.StringIO(raw.decode('ascii'))), sources)
        result[name+'.csv'] = text
        parsed.append(list(csv.DictReader(io.StringIO(text))))
    result['supplement.csv'] = supplement(outside, *parsed)
    result['review.csv'] = review(outside, list(csv.DictReader(io.StringIO(result['supplement.csv']))))
    return result


if __name__ == '__main__':
    root = Path(__file__).resolve().parent
    data = {p.name: p.read_bytes() for p in root.iterdir() if p.name in {
        'accelerator.gz', 'accelerator.txt', 'plain.gz', 'plain.txt', 'decision.sha256'}}
    sites = condition_delta.load(root/'decisions.csv')
    sources = {r['file'] for r in sites}
    for path, body in reproduce(data, sites, {p: (root.parent.parent/p).read_bytes() for p in sources},
                                condition_delta.load(root/'outside.csv')).items():
        (root/path).write_text(body)
