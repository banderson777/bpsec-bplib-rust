# SPDX-License-Identifier: Apache-2.0
"""Measure unique-cause MC/DC at selected pure Rust decision interfaces."""
import csv
import io
import re
import sys
from pathlib import Path

from collect import check

# Explicit scope. An unlisted decision receives no coverage credit.
LTP = 'src/ltp.rs'
TCP = 'examples/support/transmission.rs'
SCOPE = {
    'sender_ready': (LTP, 'engine_set port_set addressed size_ok', {15}),
    'report_matches': (LTP, 'engine_ok session_ok checkpoint_ok fresh', {15}),
    'report_bounds': (LTP, 'numbered in_block ordered count_ok', {15}),
    'claim_fits': (LTP, 'ordered separated nonempty fits', {15}),
    'valid_extent': (LTP, 'start_in_block nonempty fits exact', {15}),
    'valid_checkpoint': (LTP, 'correct_service numbered final_red triggered', {12,13,14}),
    'batch_allowed': (TCP, 'relay rolling scheduled multiple', {3,4,5,6,7}),
    'retry_allowed': (TCP, 'budget transit claimed routed', {12}),
    'can_refill': (TCP, 'batchable custodial refused open', {13}),
    'can_start': (TCP, 'unchanged open routed permitted', {12,13,15}),
}


def witness(outcomes, bit):
    """Only the selected condition changes. Both outcomes must be observed."""
    for low in sorted(outcomes):
        high = low | bit
        if not low & bit and high in outcomes and outcomes[low] != outcomes[high]:
            return low, high
    return None


def read_log(text):
    check(text.count('test result: ok. 1 passed; 0 failed;') == 1 and
          text.count('test result: ok. 2 passed; 0 failed;') == 1, 'decision tests')
    for test in ('ltp::mcdc_receive_decisions','ltp::mcdc_sender_decisions','transmission::mcdc_contact_decisions'):
        check(text.count('test '+test+' ... ') == 1, test)
    return [dict(decision=name, inputs=bits, result=result)
            for name,bits,result in re.findall(r'\bMCDC (\w+) ([01]{4}) ([01])$',text,re.M)]


def evaluate(rows, source):
    table = {name:{} for name in SCOPE}
    for row in rows:
        name = row['decision']
        check(name in table and re.fullmatch('[01]{4}',row['inputs']) and
              row['result'] in ('0','1'), 'unexpected vector')
        mask = int(row['inputs'],2)
        check(mask not in table[name], 'duplicate vector')
        table[name][mask] = int(row['result'])
    for name, values in table.items():
        check(set(values)==set(range(16)), "incomplete execution "+name)
    pairs = []
    for name,(path,terms,expected) in SCOPE.items():
        # Restrict credit to read-once boolean expressions on these exact formals.
        code = source[path]
        matches = list(re.finditer(r'(?m)^fn '+name+r'\(([^()]*)\)\s*-> bool\s*\{([^{}]*)\}',code))
        check(len(matches)==1,name)
        match = matches[0]
        args = re.findall(r'(\w+):\s*bool\b',match[1])
        check(args==terms.split() and sorted(re.findall(r'\w+',match[2]))==sorted(args)
              and re.fullmatch(r'[\s\w()!&|]+',match[2]),'review changed predicate '+name)
        values = table[name]
        check({i for i,v in values.items() if v}==expected, 'unexpected result '+name)
        for i,condition in enumerate(args):
            pair = witness(values, 1 << (3-i))
            check(pair is not None, 'no independent effect '+name+' '+condition)
            a,b = pair
            pairs.append([path,code.count('\n',0,match.start())+1,name,condition,
                          f'{a:04b}',values[a],f'{b:04b}',values[b]])
    buf = io.StringIO()
    writer = csv.writer(buf,lineterminator='\n')
    writer.writerow('file line decision condition inputs_a outcome_a inputs_b outcome_b'.split())
    writer.writerows(pairs)
    return buf.getvalue()


if __name__ == '__main__':
    out = Path(sys.argv[1])
    rows = read_log((out/'mcdc.log').read_text())
    report = evaluate(rows, {f:Path(f).read_text() for f in (LTP,TCP)})
    with (out/'summary/mcdc_vectors.csv').open('x',newline='') as stream:
        writer = csv.DictWriter(stream,['decision','inputs','result'],lineterminator='\n')
        writer.writeheader()
        writer.writerows(sorted(rows,key=lambda r:(r['decision'],r['inputs'])))
    (out/'summary/mcdc.csv').write_text(report)
