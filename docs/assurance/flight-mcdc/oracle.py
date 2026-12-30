# SPDX-License-Identifier: Apache-2.0
"""Independent truth-table oracle. No imports from the measurement toolchain."""
import csv
import gzip
import hashlib
from collections import defaultdict
from functools import lru_cache


def require(value, what):
    """Fail closed even under python -O."""
    if not value:
        raise ValueError(str(what))


def read(path):
    """Return the rows of a UTF-8 measurement table."""
    with path.open(encoding='utf-8',newline='') as f:
        return list(csv.DictReader(f))


def save(path, header, rows):
    """Write a stable CSV for byte-for-byte reassessment."""
    with path.open('w',encoding='utf-8',newline='') as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(header.split())
        w.writerows(rows)


def digest(path):
    """Hash exactly the bytes stored in the evidence package."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fold(shape, values, negate, combine):
    """Reduce a prefix expression from right to left using a value stack."""
    stack=[]
    operands=list(values)
    for op in reversed(shape):
        if op=='x':
            require(operands,shape)
            stack.append(operands.pop())
        elif op=='!':
            require(stack,shape)
            stack.append(negate(stack.pop()))
        else:
            require(op in '&|' and len(stack)>=2,shape)
            stack.append(combine(op,stack.pop(),stack.pop()))
    require(not operands and len(stack)==1,shape)
    return stack[0]


@lru_cache(maxsize=None)
def truth(shape):
    """Enumerate total assignments first. Project each onto its evaluated leaves."""
    n=shape.count('x')
    require(1<=n<=12,shape)
    def binary(op,a,b):
        # Include an entire right-hand trace exactly when the left allows it.
        use_right = a[0] if op=='&' else not a[0]
        answer = a[0] & b[0] if op=='&' else a[0] | b[0]
        return answer,a[1]+(b[1] if use_right else '-'*len(b[1]))
    table={}
    for num in range(1<<n):
        bits=format(num,f'0{n}b')
        answer,visible=fold(shape,[(bit=='1',bit) for bit in bits],
                            lambda a:(not a[0],a[1]),binary)
        table[num]=visible,int(answer)
    return table


def observed_pairs(shape, observations):
    """Toggle one bit of each full assignment and compare the projected traces."""
    full=truth(shape)
    require(observations<=set(full.values()),('invalid execution',shape,observations-set(full.values())))
    candidates=defaultdict(set)
    direct=set()
    n=shape.count('x')
    for a,(left,result) in full.items():
        if (left,result) not in observations:
            continue
        for i in range(n):
            right,other=full[a^(1<<(n-i-1))]
            if result!=other and (right,other) in observations:
                require(left[i]!='-' and right[i]!='-',shape)
                candidates[i+1].add(tuple(sorted([left,right])))
                if '-' not in left+right:
                    direct.add(i+1)
    return candidates,direct


# Exact lab-only executable list for revision 8765181. Unknown files stay in scope.
LAB_FILES = {'examples/'+stem+'.rs' for stem in (
    'batch_x25 gcm_cost lab_bpsec legacy_sink_bundle lunar_ltp_peer mixed_cla_peer '
    'native_expiration_report report_collector spp_peer stcp_chain tcpcl_legacy_source '
    'tcpcl_probe tcpcl_relay verify_archived_report verify_package x25_node').split()}


def audit(sites, events, report, sources, label, inventory=None):
    """Validate every raw event, source slice, condition count and claimed pair."""
    seen=defaultdict(set)
    count=0
    for event in events:
        require(len(event)==3,event)
        site,packed,outcome=map(int,event)
        require(0<=site<len(sites) and packed>=0 and outcome in (0,1),event)
        shape=sites[site]['shape']
        n=shape.count('x')
        require(n and packed<4**n,event)
        vector=''
        for _ in range(n):
            packed,code=divmod(packed,4)
            require(code!=3,event)
            vector+='-01'[code]
        seen[site].add((vector,outcome))
        count+=1
    for j,paths in seen.items():
        require(paths<=set(truth(sites[j]['shape']).values()),('invalid raw paths',label,j))
    covered=direct=total=0
    ids=set()
    for row in report:
        j=int(row['id'])
        require(0<=j<len(sites) and j not in ids,(label,j))
        ids.add(j)
        site=sites[j]
        require(all(row[k]==v for k,v in site.items()),('site map',j))
        expected_scope='lab' if site['file'] in LAB_FILES else 'candidate'
        require(row['scope']==expected_scope,('changed measurement boundary',j))
        require((site['kind']=='pattern')==(site['shape']=='-'),('pattern scope',j))
        raw=sources[site['file']]
        start,end=int(site['start']),int(site['end'])
        require(0<=start<end<=len(raw) and
                hashlib.sha256(raw[start:end]).hexdigest()==row['expression_sha256'],('expression',j))
        require(int(site['line'])==raw.count(b'\n',0,start)+1,('line',j))
        n=site['shape'].count('x')
        require(int(row['conditions'])==n,('conditions',j))
        listed={tuple(x.split('=')) for x in row['paths'].split()}
        require(listed=={(v,str(r)) for v,r in seen[j]},('path mismatch',j))
        pairs,exact=observed_pairs(site['shape'],seen[j]) if n else ({},set())
        claims={}
        for item in row['witnesses'].split():
            k,pair=item.split(':')
            k=int(k)
            require(k not in claims and tuple(sorted(pair.split('/'))) in pairs.get(k,set()),
                    ('invalid pair',j,item))
            claims[k]=pair
        require(set(claims)==set(pairs) and len(claims)==int(row['demonstrated']),('missing effect',j))
        if row['scope']=='candidate':
            if inventory is not None:
                for k in range(1,n+1):
                    state='fully-observed' if k in exact else 'short-circuit' if k in pairs else 'open'
                    witnesses=sorted(pairs.get(k,()),key=lambda ab:('-' in ''.join(ab),ab))
                    inventory.append([j,k,site['file'],site['line'],state,
                                      '/'.join(witnesses[0]) if witnesses else ''])
            covered+=len(pairs)
            direct+=len(exact)
            total+=n
    if label=='primary':
        require(len(ids)==len(sites),'incomplete inventory')
    return [label,count,len(ids),total,covered,direct,covered-direct]


def events(path):
    """Read decimal triples without interpreting the production probe code."""
    with gzip.open(path,'rt',encoding='ascii') as f:
        yield from csv.reader(f)


def unique_cause(vectors, claims):
    """Cross-check scoped decisions using only complete inputs and paired outcomes."""
    tables=defaultdict(dict)
    for r in vectors:
        name,bits,y=r['decision'],r['inputs'],r['result']
        require(y in ('0','1') and set(bits)<={'0','1'} and bits not in tables[name],name)
        tables[name][bits]=y
    for name,table in tables.items():
        lengths={len(bits) for bits in table}
        require(len(lengths)==1 and 1<=min(lengths)<=12 and
                len(table)==1<<min(lengths),('incomplete truth table',name))
    used=defaultdict(set)
    for row in claims:
        name=row['decision']
        a,b=row['inputs_a'],row['inputs_b']
        ta=tables[name]
        require(a in ta and b in ta and ta[a]!=ta[b] and
                (ta[a],ta[b])==(row['outcome_a'],row['outcome_b']),name)
        flips=[i for i in range(len(a)) if a[i]!=b[i]]
        require(len(flips)==1 and flips[0] not in used[name],name)
        used[name].add(flips[0])
    require(set(tables)==set(used) and all(len(used[n])==len(next(iter(t))) for n,t in tables.items()),
            'unpaired input')
    return len(tables),len(claims),len(vectors)
