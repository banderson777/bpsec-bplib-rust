# SPDX-License-Identifier: Apache-2.0
"""Summarize the decision ledger without extending the measurement boundary."""
import csv
import io
from pathlib import Path
from collections import defaultdict


def summary(rows):
    grouped = defaultdict(list)
    for r in rows:
        grouped[r['scope'], r['file']].append(r)
    out = io.StringIO()
    writer = csv.writer(out,lineterminator='\n')
    writer.writerow(('scope file boolean_sites complete partial one_sided unobserved '
                     'patterns conditions demonstrated missing compound_inputs compound_pairs').split())
    for (scope, path), group in sorted(grouped.items()):
        cases = [r for r in group if int(r['conditions'])]
        compound = [r for r in cases if int(r['conditions']) > 1]
        conditions, pairs = totals(cases)
        writer.writerow([scope, path, len(cases),
                         *(sum(r['status']==s for r in cases)
                           for s in ('complete','partial','one-sided','unobserved')),
                         len(group)-len(cases),conditions,pairs,conditions-pairs,*totals(compound)])
    return out.getvalue()


def totals(rows):
    return [sum(int(r[key]) for r in rows) for key in ('conditions','demonstrated')]


if __name__ == '__main__':
    root = Path(__file__).resolve().parent
    with (root/'decisions.csv').open() as f:
        (root/'decision_summary.csv').write_text(summary(csv.DictReader(f)))
