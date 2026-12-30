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
            expected += ['test combined_c_and_python_fixtures_and_cpu_roundtrip ... ok',
                         'test grouped_combined_preserves_order_and_rejects_tampering ... ok',
                         'stored 2 bundles using CUDA CRC-16']
        if lines[:-2] != expected:
            raise ValueError(name+' procedure inventory')
        text = ledger(sites, csv.reader(io.StringIO(raw.decode('ascii'))), sources)
        result[name+'.csv'] = text
        parsed.append(list(csv.DictReader(io.StringIO(text))))
    result['supplement.csv'] = supplement(outside, *parsed)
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
