# SPDX-License-Identifier: Apache-2.0
"""Issue an unsigned, per-release review sheet without modifying the evidence."""
from pathlib import Path
import csv
import sys
from oracle import read, require

ROOT=Path(__file__).resolve().parent


def issue(selection,level,path):
    """Expand all 66 records, preserving the measured reference and missing approvals."""
    require(level in ('A','B'),'supply the project-assigned class A or B')
    config,=[b for b in read(ROOT/'by-build.csv') if b['selection']==selection]
    status={r['condition']:r['disposition'] for r in read(ROOT/'dispositions.csv')
            if r['selection']==selection}
    require(len(status)==66,'selection inventory')
    actions={r['code']:r for r in read(ROOT/'actions.csv')}
    template=[]
    for site in read(ROOT/'register.csv'):
        key=site['condition']
        code=status[key]
        r=dict(selection=selection,configuration=config['configuration'],requested_class=level,
               reference_module_sha256=config['linked_sha256'],condition=key,
               file=site['file'],line=site['line'],predicate_sha256=site['expression_sha256'],
               proposed_code=code,reason=actions[code]['basis'],action=actions[code]['required_evidence'],
               acceptance=site['acceptance'],supporting_build=site['supporting_build'],
               pair=site['supporting_pair'],status='pending')
        for field in ('mission_item release_id image_sha256 target toolchain requirement_id hazard_id '
                      'safety_critical tool_accreditation verification_record applicability rationale '
                      'residual_risk independent_reviewer independence_record review_date '
                      'technical_authority deviation_id approval_reference approval_date').split():
            r[field]=''
        template.append(r)
    with path.open('x',encoding='utf-8',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=template[0],lineterminator='\n')
        writer.writeheader()
        writer.writerows(template)


if __name__=='__main__':
    require(len(sys.argv)==4,'usage: review.py selection A|B new-file.csv')
    issue(sys.argv[1],sys.argv[2],Path(sys.argv[3]))
