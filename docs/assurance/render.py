# SPDX-License-Identifier: Apache-2.0
"""Publish project V&V views with explicit evidence gaps for each class."""
import csv
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parent
FROM=ROOT.parent/'npr7150'
URL='https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name='
# Proposed acceptance evidence. These activities are not credited as executed.
CHECKS={
'3.1':'Compare the signed project plan, supplier records and acceptance criteria with the approved baseline.',
'3.2':'Reconcile assumptions and sizing inputs to independent cost review and actuals.',
'3.3':'Obtain a dated baseline, dependencies, critical path and recorded schedule review.',
'3.4':'Confirm assigned personnel meet the training plan using individual records.',
'3.5':'Obtain a signed classification rationale for each software item, including reused items.',
'3.6':'Reconcile the assurance plan, independence determination and closed findings with the assurance authority.',
'3.7':'Trace applicable hazards to allocated controls, independent tests and disposition of every coverage gap.',
'3.8':'Regenerate the artifact using controlled inputs and compare output and tool approval records.',
'3.9':'Inspect engineering standards applicability and formally disposition deviations.',
'3.10':'Confirm licensing, maintenance responsibility and suitability in the intended environment.',
'3.11':'Trace controls to the approved threat assessment and independently review test results on the deployed configuration.',
'3.12':'Walk requirements through design, code, test, hazard and discrepancy records in both directions.',
'4.1':'Review allocation, rationale, measurable acceptance criteria and change history with the system owner.',
'4.2':'Validate operational interfaces and failure responses against the approved architecture.',
'4.3':'Reconcile interface definitions, state transitions and error handling with allocated requirements.',
'4.4':'Reproduce the controlled build and unit results. Review source, tool suitability and open defects independently.',
'4.5':'Replay applicable procedures on representative hardware and compare retained results to approved acceptance criteria.',
'4.6':'Witness installation, recovery, maintenance and archive restoration against the delivered version.',
'5.1':'Audit controlled artifacts, baselines, authorized changes and release records against the delivered product.',
'5.2':'Review risk owners, mitigations, residual risk and acceptance signatures.',
'5.3':'Inspect review criteria, attendance, findings and closure records for the required work products.',
'5.4':'Verify measurement definitions, sources, thresholds and evidence of management action.',
'5.5':'Follow anomalies from report through impact assessment, disposition, retest and closure.'}

def rows(name):
    """Load one verified CSV ledger from the sibling evidence directory."""
    with (FROM/(name+'.csv')).open() as f:
        return list(csv.DictReader(f))

def render():
    """Project every SWE row into each class without assigning approvals."""
    matrix=rows('matrix')
    records={r['key']:r for r in rows('records')}
    traces=rows('traces')
    if len({r['id'] for r in matrix})!=100 or len(matrix)!=100 or len(rows('roles'))!=30:
        raise ValueError("Appendix C inventory changed")
    # The joint C report is a regression record only. Never transfer Rust coverage to C.
    shared = 'https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/rvtm/'
    c_links = {'SWE-052': 'cases.csv', 'SWE-062': 'c.csv', 'SWE-066': 'matrix.csv', 'SWE-191': 'README.md'}
    roles = ['# Organizational responsibilities', '',
             'These actions in [Chapter 2]('+URL+'Chapter2) are separate from project class markings. '
             'Check the cited paragraph for the assigned action. Obtain the signed record from the coordinating organization and verify its applicability to this release. All 30 entries need review.', '',
             '| Requirement | Section | Coordination | Record status |', '|---|---|---|---|']
    for role in rows('roles'):
        roles.append(f"| [{role['id']}]({URL}Chapter2) | {role['section']} | {role['coordination']} | {role['status']} |")
    (ROOT/'organization.md').write_text('\n'.join(roles)+'\n')
    summary=[]
    for cls,count in zip('ABCD',[100,100,92,64]):
        active=[r for r in matrix if r[cls]=='X']
        if len(active)!=count:
            raise ValueError("Review class markings")
        support=sum(bool(r['records']) for r in active)
        summary.append(f'| [Class {cls}](class-{cls}.md) | {count} | {support} | {count-support} | {100-count} |')
        lines=[f'# Class {cls} verification and validation review','',
               f'Of 100 project rows in [Appendix C]({URL}AppendixC), {count} are marked for Class {cls}. '
               f'{support} have supporting records and {count-support} marked rows lack linked records. '
               'All applicability, tailoring and acceptance decisions remain pending. Unmarked rows are retained for comparison.','',
               'See the [review scope and procedure](README.md) and [30 organizational responsibilities](organization.md). '
               'The last column is proposed work. Test counts are proposed trace associations, including separately driven cases.','',
               '| Requirement | Mark | Objective | Rust verification records | C verification records | Validation or review still required |',
               '|---|---|---|---|---|---|']
        for r in matrix:
            group='.'.join(r['section'].split('.')[:2])
            refs=r['records'].split()
            if bool(refs)!=(r['evidence_state']=='Supporting'):
                raise ValueError(r)
            def link(key):
                """Resolve evidence in the package or its pinned source tree."""
                rec=records[key]
                path=rec['path']
                target=('../npr7150/'+path if not path.startswith('source/') else
                        'https://github.com/banderson777/bpsec-bplib-rust/blob/'+json.loads((FROM/'baseline.json').read_text())['rust_commit']+'/'+path[7:])
                return f'[{key}]({target})'
            evidence=' '.join(map(link,refs)) or 'Open'
            n=sum(r['id'] in t['SWE_links'].split() for t in traces)
            if n:
                evidence+=f' · [{n} traces](../npr7150/traces.csv)'
            if cls in 'AB' and r['id'] in {'SWE-219','SWE-070','SWE-136','SWE-189'}:
                # Later source assessment is supplementary. Retain the original baseline status.
                page = 'by-build.csv' if r['id']=='SWE-219' else 'README.md'
                evidence += f' · [8765181 review](flight-mcdc/{page})'
                if r['id'] in {'SWE-219','SWE-189'}:
                    evidence += ' · [Unique-cause evidence](unique-cause/README.md) · [47 priority conditions](priority-pairs/README.md) · [14 dispositions](flight-dispositions/README.md) · [Custody requalification](custody-expiry/README.md) · [66-condition assessment](primary-gaps/README.md)'
            todo=CHECKS[group] if r[cls]=='X' else 'Confirm classification and applicability with the project authority.'
            c_record = ('[Partial]('+shared+c_links[r['id']]+')' if r['id'] in c_links else 'Open')
            if r['id']=='SWE-219':
                todo='Obtain a safety allocation and review every unmapped condition, infeasible outcome and tool limitation. Measure the deployed C and Rust builds separately.'
            lines.append(f"| [{r['id']}]({URL}Chapter{group[0]}) §{r['section']} | {r[cls] or '—'} | {r['action']} | {evidence} | {c_record} | {todo} |")
        (ROOT/f'class-{cls}.md').write_text('\n'.join(lines)+'\n')
    (ROOT/'README.md').write_text("""# NPR 7150.2D verification and validation

Choose the assigned class to inspect the project requirements. Each view retains every row, including entries without an X in the selected class. An X is the marking from [NASA Appendix C]("""+URL+"""AppendixC). It does not record approval or completion.

| Class | Marked | Rust supporting evidence | Marked without Rust evidence | Unmarked |
|---|---:|---:|---:|---:|
"""+'\n'.join(summary)+"""

## Rust flight build review

[Primary gap assessment for 1637ce8](primary-gaps/README.md) records seven new primary effects and [59 remaining conditions](primary-gaps/dispositions.csv). The [per-selection register](primary-gaps/flight.csv) covers all 186 native cFE selections. The engineering dispositions leave target acceptance pending.

The [same-tick custody repair](custody-expiry/README.md) requalifies the affected Rust CPU decisions on source 1ba5ee5. Use the [crosswalk](custody-expiry/crosswalk.csv) when comparing decision numbers. The fixed executable has its own [gap list](custody-expiry/gaps.csv).

For Class A or B, use the [instrumentation assessment](flight-mcdc/README.md), [per-build gap counts](flight-mcdc/by-build.csv) and [66-condition register](flight-mcdc/register.csv) for source 8765181. Review the [initial complete-input witnesses](unique-cause/README.md) and the [47-condition follow-up](priority-pairs/README.md), including the reversed-window test. The [14-condition disposition review](flight-dispositions/README.md) records six unpaired priority conditions and the original same-tick expiry finding. See the [94 unpaired conditions](flight-dispositions/remaining.csv) across the full supplement. Issue a separate review sheet for each release. This later engineering evidence leaves the pinned matrix counts and project approval status unchanged.

## Reading the two evidence columns

The counts above refer to the measured Rust revision. The C column records partial engineering artifacts against SWE-052, SWE-062, SWE-066 and SWE-191. It has no separately evaluated C MC/DC, design approval or full lifecycle record. Open means this register lacks evidence for the implementation. Unmarked requirements still need an applicability review. Neither a linked record nor a passing procedure validates the operational mission.

The [numeric role tests](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/rvtm/README.md) postdate the measured Rust baseline. Keep their results separate when reviewing changes. See also the [source documentation audit](comments.md).

## How to assess a release

1. Record software classification, safety criticality and approval authority for each item. Check the [30 organizational responsibilities](organization.md) separately from the 100 project entries. [Matrix](../npr7150/matrix.csv) preserves the marking, tailoring and authority fields.
2. For verification, locate the required work product in the [record index](../npr7150/records.csv). Read its scope and limitations. When a procedure is linked, filter [traces](../npr7150/traces.csv) by the exact SWE ID. Match the package, target and test name to the [execution ledger](../npr7150/tests.csv) and check the [external drivers](../npr7150/missions.json) for ignored tests.
3. For validation, use representative hardware, real mission interfaces and approved operational scenarios. Record expected and observed behavior, authority, acceptance date, anomalies, retest and residual risk. The proposed review in each class table still requires project action.
4. For example, SWE-219 links to source condition evidence. Check the measured decisions, scope exclusions, residual gaps, tool qualification and safety allocation before claiming coverage. A host run cannot establish full flight MC/DC.
5. Use the [Rust evidence package](../npr7150/README.md) for its pinned revision only. Code added later needs a new baseline. The [joint standards RVTM](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/rvtm/README.md) contains implementation-specific C and Rust results. C requires its own classification, design, source, build and test records. No Rust result is credited to C.

All rows remain subject to independent review. No project approval, waiver or flight certification is asserted. Run `python3 docs/assurance/render.py` from the Rust repository to reproduce the four views after verifying the pinned evidence.
""")

if __name__=='__main__':
    render()
