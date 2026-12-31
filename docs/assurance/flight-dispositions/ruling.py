# SPDX-License-Identifier: Apache-2.0
"""Engineering determinations for the fixed source and declared input domains.

The executable predicates below express reviewed implications in Boolean form.
They prove exclusion under those implications. Their source justifications and
mission applicability still need independent review.
"""
from collections import Counter
from itertools import product
from bounds import HERE,PRIOR,inventory,read,require,residual,write
from score import truth
from oracle import digest

# IDs refer to the pinned source. Each entry states the admissible domain,
# reason, source of the invariant and what would invalidate the finding.
RULES={
 '54.1':('ffi-contract','Conforming RustBpNode_AdmitWithIdentity callers',
    'A positive in-range length requires readable bytes. A null pointer cannot supply them.',
    'cfs_bpnode_app.rs 229-247','Reopen if the unsafe caller contract becomes a safe pointer validator.'),
 '304.1':('metadata-fault','Unmodified receipts from Store::accept',
    'The stored digest includes the identity. The test changes only the retained ID after release. No general impossibility claim about digest equality is made.',
    'full_endpoint.rs 62-84 and host_custody.rs 315-329,423-430','Review stale-index injection against the mission storage fault model.'),
 '373.1':('protocol-fault','One ordered publisher and no unsolicited link releases',
    'If the result send fails the publisher never receives that group and cannot release it. An early queued token breaks that ordering.',
    'full_endpoint.rs 496-499,518-528,940-970','Reopen for multiple publishers, buffering changes or release replay.'),
 '373.2':('protocol-fault','One ordered publisher and no unsolicited link releases',
    'The publisher propagates the staging error before linking and cannot release the failed group. A premature queued token supplies the fault case.',
    'full_endpoint.rs 496-499,518-528,940-970','Reopen if failure handling can acknowledge linking.'),
 '390.1':('file-state','Private single-writer package directory stable across both reads',
    'A false existence check leaves no readable bytes for an unequal comparison. A read error has no Boolean value.',
    'full_endpoint.rs 1312-1332','Reopen for concurrent writers or a different filesystem consistency model.'),
 '392.1':('protocol-fault','Ordered pipeline with accepted group and unchanged receipt state',
    'The pipeline admits before publishing. With the identical receipt a repeat accept cannot report a conflicting frame. The test directly supplies an inconsistent group.',
    'full_endpoint.rs 476-546,602-650,1349-1374','Reopen for any new publication caller, externally modified store or handoff format.'),
 '408.1':('integer-domain','x86_64 usize, checked or wrapping subtraction',
    'At zero the subtraction is undefined as a checked value. Wrapping on 64 bits gives usize::MAX above u32::MAX. Neither permits the required false comparison.',
    'full_endpoint.rs 1502-1512','Reopen for 32-bit builds, changed overflow policy or a new record limit.'),
 '838.2':('role-policy','Successful handoff_interval lookups with stable profile settings',
    'Non-relay mode returns a zero interval or an error. The required nonzero interval cannot accompany relay=false.',
    'secure_epp.rs 299-317,364-387','Reopen if non-relay handoff support or error handling changes.'),
 '846.1':('ffi-contract','Conforming RustBpNode_AdmitGroup callers in reliable mode',
    'An aligned, readable array of one or more descriptors cannot start at a null address.',
    'secure_epp.rs 447-488','Reopen if the caller contract allows absent arrays with positive counts.'),
 '849.1':('ffi-contract','Conforming borrowed SourceAdu payloads',
    'An in-range positive length requires a live readable payload. There is no legal null value at that length.',
    'secure_epp.rs 447-460,489-505','Reopen if a null descriptor gains a defined positive-length meaning.'),
 '865.1':('handoff','Clockless protected relay with a delayed earlier receipt',
    'A handoff can lower receipt time after the first age check. Equal clock readings alone do not imply equal age. The same-tick fixture reached the offer callback after expiry.',
    'secure_epp.rs 411-425,686-783 and host_custody.rs 2211-2225','Keep the expiry finding open pending integrated scheduling review and a corrective regression.'),
 '881.1':('transaction-twin','Fresh exclusive two-frame SQLite queue with available writer time',
    'Closed contact prevents all staging. A separate queue stages the same frame and image group. The open control must agree with its twin.',
    'secure_epp.rs 976-1003 and host_custody.rs 871-884,935-1022','Do not generalize to writer contention, I/O faults, prior offers or different storage policy.'),
 '1743.1':('state-fault','Receiver bitmap built only from accepted nonempty extents',
    'Scope is the declared size or buffered length. A final extent cannot truncate accepted bytes. Nothing sets a bit past that extent. The fault flips one allocated bit exactly at scope.',
    'ltp.rs 1470-1500,1518-1557,1743-1795','Reopen if sparse extent or report bounds change. Never probe outside allocated storage.'),
 '1826.1':('state-fault','An accepted nonempty segment immediately precedes the response',
    'After inserting nonempty data the block has a positive count. At size zero equality cannot hold. The fault resets the receiver slot before passing its prior receipt.',
    'ltp.rs 1649-1672,1774-1796,2098-2128','Reopen if empty segments, deferred responses or slot reuse become supported.'),
}

UNPAIRED={'54.1','390.1','408.1','838.2','846.1','849.1'}


def admitted(k,bits):
    """Return an over-approximation of the normal complete-input domain for the site."""
    b=[v=='1' for v in bits]
    if k in (54,846,849):
        return not (b[0] and b[1])
    if k==373:
        return b[2] or not (b[0] or b[1])
    if k==390:
        return b[0]  # absent means there is no complete comparison
    if k==392:
        return not b[0] or b[1]
    if k==408:
        return not b[0] or b[1]
    if k==838:
        return b[1] or b[2]
    if k in (1743,1826):
        return b[0] or not b[1]
    require(k in (304,865,881),'unknown invariant')
    return True  # unconstrained is conservative, not a proof of physical reachability


def obligations(key,site):
    """Exhaust the original truth table, then apply the reviewed domain restriction."""
    k,i=map(int,key.split('.'))
    width=int(site['conditions'])
    table=truth(site['shape'])
    pairs=[]
    allowed=[]
    for bits in product('01',repeat=width):
        x=''.join(bits)
        if x[i-1]!='0':
            continue
        y=x[:i-1]+'1'+x[i:]
        p,u=table[int(x,2)]
        q,v=table[int(y,2)]
        if u==v:
            continue
        require((p[i-1],q[i-1])==('0','1'),key)
        pairs.append((x,y))
        if admitted(k,x) and admitted(k,y):
            allowed.append((x,y))
    require(len(pairs)==1 and bool(allowed)==(k in (304,865,881)),('proof changed',key))
    return pairs[0],bool(allowed)


def domain_table(dest,sites):
    """Retain the full finite search space, including excluded and masked states."""
    rows=[]
    for k in sorted({int(key.split('.')[0]) for key in RULES}):
        site=sites[k]
        n=int(site['conditions'])
        for v,(path,result) in sorted(truth(site['shape']).items()):
            bits=format(v,'0'+str(n)+'b')
            rows.append((k,bits,path,result,int(admitted(k,bits))))
    write(dest/'domain.csv','site vector short_circuit_path result survives_filter',rows)


def applicability(key,row):
    """Screen compile switches conservatively, without claiming object-code exclusion."""
    k=int(key.split('.')[0])
    features=set(row['features'].split())
    if k in (304,373,390,392,408):
        return 'endpoint-only'
    if k==54:
        return 'native-review'
    if 'ltp' in features:
        return 'ltp-review'
    if k in (838,1743,1826) or 'epp' not in features:
        return 'feature-off'
    return 'check-ltp-role'


def per_build(dest):
    """Reconcile all 14 identifiers for every previous native cFE build selection."""
    path=HERE.parent/'flight-mcdc/builds.csv'
    require(digest(path)=='785b376791a8bbe8758320412f7d1bbae8ad5d3135019638d3862ac959b7e62c','build list')
    builds=read(path)
    require(len({r['selection'] for r in builds})==len(builds)==186,'build scope')
    keys=list(RULES)
    rows=[]
    for row in builds:
        require(row['status']=='checked','unchecked selection')
        rows.append((row['selection'],row['configuration'],*[applicability(k,row) for k in keys]))
    write(dest/'build-scope.csv','selection configuration '+' '.join(keys),rows)
    summary=Counter(x for row in rows for x in row[2:])
    require(sum(summary.values())==2604,'incomplete build register')
    return summary
