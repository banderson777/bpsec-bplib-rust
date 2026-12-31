# SPDX-License-Identifier: Apache-2.0
"""Issue an unsigned per-build worksheet alongside the older 66-condition review."""
import csv
from pathlib import Path
import sys

from bounds import HERE,read,require


def issue(selection,level,path):
    """Keep mission fields blank and never replace a completed review."""
    require(level in ('A','B','C','D'),'provide project-assigned class A through D')
    scope,=[r for r in read(HERE/'build-scope.csv') if r['selection']==selection]
    register=read(HERE/'dispositions.csv')
    require({r['condition'] for r in register}==set(scope)-{'selection','configuration'}
            and len(register)==14,'disposition list')
    fields=['selection','configuration','project_class','applicability','condition','file','line',
            'expression_sha256','required_0','required_1','domain','determination','supplemental',
            'rationale','references','reopen','mission_baseline','image_sha256','requirements',
            'hazards','target_evidence','reviewer','independent_review','authority','date','decision']
    with path.open('x',encoding='utf8',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=fields,lineterminator='\n')
        writer.writeheader()
        for entry in register:
            row={k:v for k,v in entry.items() if k in fields}
            writer.writerow(dict(row,selection=selection,configuration=scope['configuration'],
                                 project_class=level,applicability=scope[entry['condition']]))


if __name__=='__main__':
    require(len(sys.argv)==4,'usage: worksheet.py SELECTION CLASS NEWFILE')
    issue(sys.argv[1],sys.argv[2],Path(sys.argv[3]))
