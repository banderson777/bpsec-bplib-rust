# SPDX-License-Identifier: Apache-2.0
"""File-level comparison using the same ranking convention in both runs."""
import csv
from collections import defaultdict
import io


def compare(before, after):
    def grouped(rows):
        groups = defaultdict(list)
        for row in rows:
            groups[row['file']].append(row)
        return groups

    prior, current = grouped(before), grouped(after)
    if prior.keys() != current.keys():
        raise ValueError('review new or removed source files')
    buf = io.StringIO()
    out = csv.writer(buf, lineterminator='\n')
    out.writerow('file before_over_15 after_over_15 before_max after_max before_bodies after_bodies '
                 'before_decisions after_decisions prior_review_symbols'.split())
    for path in sorted(prior):
        old, new = prior[path], current[path]
        flagged = [r for r in old if int(r['score']) > 15]
        scores = [[int(r['score']) for r in group] for group in (old, new)]
        out.writerow([path, len(flagged), sum(n > 15 for n in scores[1]),
                      *map(max, scores), len(old), len(new),
                      *(sum(s)-len(s) for s in scores),
                      ' '.join(f"{r['symbol']}@{r['start']}={r['score']}" for r in flagged)])
    return buf.getvalue()
