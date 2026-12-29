# SPDX-License-Identifier: Apache-2.0
"""Compute the inverse links and retain explicit gaps, including ignored tests."""
import collections
import csv
import io
from pathlib import Path


def key(r):
    return '|'.join(r[k] for k in ('package','target','name'))


def reverse(rows):
    links = collections.defaultdict(list)
    for r in rows('tests.csv'):
        links['test',key(r)]
    for r in rows('coverage.csv'):
        if r['scope'] != 'test-only':
            links['code',r['file']]
    for r in rows('traces.csv'):
        for kind,field in [('parent','parent_requirement'),('hazard proposal','hazard_links'),
                           ('design','design'),('code','implementation'),('procedure','test_source'),
                           ('finding','defect_links')]:
            if r[field] != 'Pending':
                links[kind,r[field]].append(r['id'])
        for swe in r['SWE_links'].split():
            links['SWE',swe].append(r['id'])
        links['test',key(r)].append(r['id'])
    data = io.StringIO()
    w = csv.writer(data,lineterminator='\n')
    w.writerow(['kind','item','behaviors','status'])
    for (kind,item), ids in sorted(links.items()):
        w.writerow([kind,item,' '.join(sorted(ids)),'linked' if ids else 'unmapped'])
    return data.getvalue()


if __name__ == '__main__':
    root = Path(__file__).resolve().parent

    def read(name):
        with (root/name).open(newline='') as f:
            return list(csv.DictReader(f))

    (root/'reverse.csv').write_text(reverse(read))
