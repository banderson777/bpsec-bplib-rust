# SPDX-License-Identifier: Apache-2.0
"""Record why each retained short-circuit dependency needs additional review."""
from collections import Counter
from prepare import inventory, read, require, write

# Proposed engineering actions. No row constitutes a waiver or infeasibility approval.
GROUPS=[
    ('different-binaries','331 1441 1445 1902 1908',
     'A complete pair exists only across executables. Drive both inputs through one linked program.'),
    ('provider','1 4 7 9 11 17 304 675',
     'Do not invoke a skipped provider or validation operation. Use controlled provider outcomes and check actual calls separately.'),
    ('ffi-contract','54 846 849',
     'A null buffer or descriptor must not be paired with an asserted readable positive extent. Review the FFI contract and safe caller boundary.'),
    ('expiry','74 865 878 884',
     'A later lifetime, pending or discard check observes durable state. Freeze the transaction and time in a controlled fixture and verify exactly-once retirement.'),
    ('window','89',
     'Holding end at zero while changing start from zero leaves the unrestricted sentinel. Review the valid half-open interval invariant.'),
    ('contact','161 205 627 755 778 945 947 950 989 991 992 997 1002 1019 1042 1080',
     'Readiness, stop, clock or contact state may change or block. Supply synchronized events and retain scheduling evidence.'),
    ('packet','203 211 216 802 1012 1016 1017 1020 1030 1220 1232 1882 1899',
     'A later operand parses or classifies a wire image. Establish its independent result on an immutable validated copy before attribution.'),
    ('route','212 223 582',
     'Identity or next-hop predicates varied together or the route was dynamic. Pin the table generation and isolate the peer and destination inputs.'),
    ('coupled','290 711 796 1003 1143',
     'Other decoded or correlated fields changed as well. Supply an independent valid field control or prove coupling from the protocol.'),
    ('clock','297 553 668 704 707 729 791 1196 1771',
     'An elapsed-time check cannot be replayed at a later instant. Capture a controlled monotonic clock and the original decision.'),
    ('read','14 299 327 332 390 401 608 1067 1873 1925 1930',
     'A read, file identity or availability check depends on the external resource. Use a frozen fixture and distinguish absence, error and success.'),
    ('dispatch','371 373 392',
     'Hold the outstanding count and feedback fixed across both paths. Do not duplicate sends, waits or admission to obtain the skipped value.'),
    ('underflow','408 1869',
     'The prior guard protects subtraction. Do not evaluate it on an invalid input. Review the arithmetic precondition and boundary requirement.'),
    ('handoff','838',
     'The handoff interval depends on the same relay role. Prove the configuration invariant before proposing any deactivation.'),
    ('transaction','881 998 1504 1535 1554 1564',
     'Staging, releases, transaction state or iterator progress must not be repeated. Use a controlled pre-state with commit and rollback oracles.'),
    ('consuming','698 1134 1332 1349 1945',
     'A skipped read consumes parser, set or one-shot state. Supply a non-mutating pre-state model and check it on executed paths.'),
    ('fragment','1071',
     'With zero parts an unsigned part index cannot be below the count. Review the count and part constraints together.'),
    ('header','1455',
     'A one-byte EPP header forces total length one. Confirm the coupled header and length requirement.'),
    ('scope','1743',
     'At the scope boundary the next bitmap entry may be outside the block. Prove the extent invariant or construct a legal in-range boundary case.'),
    ('insert','1785',
     'The skipped insert changes the block. Compare a controlled pre-state with actual acceptance and verify no write after refusal.'),
    ('report','1814',
     'The report timeout may send a packet or change retry state. Use a virtual clock and an observed outduct with a bound response.'),
    ('block','1826',
     'A zero block size with equal count implies zero bytes. Establish reachability at receipt processing before claiming infeasibility.'),
    ('length','1868',
     'A changed length can remove indexed fields or alter the key suffix. Use valid extents and review the fixed-format constraint.'),
    ('queue','2007',
     'Drive a full eight-entry inbox with both delivery policies on the same executable. Check backpressure and queue ownership.'),
    ('declared','2028',
     'Exceeding the declared length also implies unequal length. Isolate final-segment flags and cumulative length.'),
]


def disposition(dest):
    """Require one proposed action for each uncredited operand and publish witness attribution."""
    sites=inventory()
    rows=read(dest/'pairs.csv')
    records={r['id']:r for r in read(dest/'observations.csv')}
    reasons={}
    for code,indices,note in GROUPS:
        for k in map(int,indices.split()):
            require(k not in reasons,k)
            reasons[k]=(code,note)
    gaps=[]
    refs=set()
    counts=Counter()
    for r in rows:
        k,i=map(int,r['condition'].split('.'))
        if r['status']=='unique-cause':
            a,b=records[r['record_a']],records[r['record_b']]
            left,right=a['inputs'],b['inputs']
            require(a['binary']==b['binary'] and a['id'].split('-')[0]==b['id'].split('-')[0]
                    and a['site']==b['site']==str(k) and a['result']!=b['result']
                    and '-' not in left+right and len(left)==len(right)
                    and [j for j,x in enumerate(left,1) if x!=right[j-1]]==[i]
                    and a['actual'][i-1]=='0' and b['actual'][i-1]=='1',r)
            refs.update([a['id'],b['id']])
            counts[a['id'].split('-')[0]]+=1
        else:
            reason,note=reasons[k]
            require((reason=='different-binaries')==(r['status']==reason),r)
            gaps.append([r['condition'],r['file'],r['line'],r['scope'],sites[k]['expression_sha256'],
                         reason,note])
    require(set(reasons)=={int(g[0].split('.')[0]) for g in gaps},'unmatched review entries')
    require(counts==Counter(survey=430,focus=68,controls=17,settings=11) and len(gaps)==135,
            'measurement drift')
    write(dest/'review.csv','condition file line scope expression_sha256 reason proposed_action',gaps)
    write(dest/'witnesses.csv','id site inputs result actual snapshot binary thread',
          [r.values() for ref,r in records.items() if ref in refs])
