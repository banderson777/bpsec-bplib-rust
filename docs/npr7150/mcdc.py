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
    'delete_unprocessed': ('src/bundle.rs', 'local known required', {5}),
    'ion_layout': ('src/bpsec.rs', 'mode_ok timed replicated unchecksummed secured custody', {62}),
    'ccs_run_count': ('src/custody.rs', 'nonempty odd fits legacy bounded', {28,29,31}),
    'compatible_envelope': ('src/custody.rs', 'source destination silent dated lifetime', {31}),
    'ion_relay_header': ('src/bib.rs', 'standard full sha512 previous', {15}),
    'can_split_handoff': ('src/host_custody.rs', 'multiple full invalid', {5,6,7}),
    'valid_offer_group': ('src/host_custody.rs', 'identified future bounded', {7}),
    'valid_limits': ('src/pause.rs', 'complete storage_ok ingress_ok', {7}),
    'segment_order': ('src/tcpcl.rs', 'data reserved_clear start_matches single complete', {28,29,31}),
    'relay_ingress': ('examples/cfs_bpnode_app.rs', 'relay endpoint_key tcpcl', {0,1,2,3,5}),
    'packet_listener': ('examples/cfs_bpnode_app.rs', 'peer epp engine listening', {0,1,2,3,5,6,7,9,11,13,15}),
    'valid_spp_mode': ('examples/cfs_bpnode_app.rs', 'spp compiled direct protected', {0,1,2,3,4,5,6,7,13}),
    'grouped_source': ('examples/support/secure_epp.rs', 'burst source retry_ok pipelined', {15}),
    'retry_relay': ('examples/support/secure_epp.rs', 'burst relay empty', {7}),
    'immediate_poll': ('examples/support/secure_epp.rs', 'automatic failed open', {5}),
    'usable_contact': ('examples/support/spp_contacts.rs', 'vacant distinct bound port specified', {31}),
    'route_candidate': ('examples/support/contact_graph.rs', 'nonempty current remote', {7}),
}
SOURCES = {path for path, _, _ in SCOPE.values()}


def witness(outcomes, bit):
    """Only the selected condition changes. Both outcomes must be observed."""
    for low in sorted(outcomes):
        high = low | bit
        if not low & bit and high in outcomes and outcomes[low] != outcomes[high]:
            return low, high
    return None


def read_log(text):
    counts = re.findall(r'^test result: ok\. (\d+) passed; 0 failed; 0 ignored;', text, re.M)
    check(counts == ['9', '5'], 'decision test totals')
    names = re.findall(r'^test (\S+) \.\.\. ', text, re.M)
    check(sorted(names) == sorted([
        'ltp::mcdc_receive_decisions',
        'ltp::mcdc_sender_decisions',
        'transmission::mcdc_contact_decisions',
        'bundle::mcdc_bundle_policy',
        'bpsec::mcdc_bpsec_policy',
        'custody::mcdc_custody_policy',
        'bib::mcdc_bib_policy',
        'host_custody::mcdc_host_custody_policy',
        'pause::mcdc_pause_policy',
        'tcpcl::mcdc_tcpcl_policy',
        'mcdc_cfs_bpnode_app_policy',
        'secure_epp::mcdc_secure_epp_policy',
        'spp_contacts::mcdc_spp_contacts_policy',
        'native_routes::contact_graph::mcdc_contact_graph_policy',
    ]), 'decision test inventory')
    return [dict(decision=name, inputs=bits, result=result)
            for name,bits,result in re.findall(r'\bMCDC (\w+) ([01]+) ([01])$',text,re.M)]


def evaluate(rows, source):
    table = {name:{} for name in SCOPE}
    for row in rows:
        name = row['decision']
        check(name in table and re.fullmatch('[01]+',row['inputs']) and
              row['result'] in ('0','1'), 'unexpected vector')
        width = len(SCOPE[name][1].split())
        check(len(row['inputs']) == width, 'wrong vector width '+name)
        mask = int(row['inputs'],2)
        check(mask not in table[name], 'duplicate vector')
        table[name][mask] = int(row['result'])
    for name, values in table.items():
        check(set(values)==set(range(1 << len(SCOPE[name][1].split()))), "incomplete execution "+name)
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
            pair = witness(values, 1 << (len(args)-1-i))
            check(pair is not None, 'no independent effect '+name+' '+condition)
            a,b = pair
            pairs.append([path,code.count('\n',0,match.start())+1,name,condition,
                          f'{a:0{len(args)}b}',values[a],f'{b:0{len(args)}b}',values[b]])
    buf = io.StringIO()
    writer = csv.writer(buf,lineterminator='\n')
    writer.writerow('file line decision condition inputs_a outcome_a inputs_b outcome_b'.split())
    writer.writerows(pairs)
    return buf.getvalue()


if __name__ == '__main__':
    out = Path(sys.argv[1])
    rows = read_log((out/'mcdc.log').read_text())
    report = evaluate(rows, {f:Path(f).read_text() for f in SOURCES})
    with (out/'summary/mcdc_vectors.csv').open('x',newline='') as stream:
        writer = csv.DictWriter(stream,['decision','inputs','result'],lineterminator='\n')
        writer.writeheader()
        writer.writerows(sorted(rows,key=lambda r:(r['decision'],r['inputs'])))
    (out/'summary/mcdc.csv').write_text(report)
