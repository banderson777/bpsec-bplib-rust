# SPDX-License-Identifier: Apache-2.0
"""Check a fresh decision outcome and find only observed, complete unique-cause pairs."""
import csv
import gzip
import sys
from collections import Counter, defaultdict
from pathlib import Path

from policy import guard
from prepare import BASE, HERE, inventory, read, require, write
sys.path.insert(0,str(BASE))
from oracle import truth

PRIORITY={'examples/cfs_bpnode_app.rs','examples/support/secure_epp.rs',
          'src/ltp.rs','examples/full_endpoint.rs'}


def decode(bits,n):
    """Unpack an input trace without converting missing values to false."""
    require(0<=bits<4**n,'invalid width')
    values=''
    for _ in range(n):
        bits,value=divmod(bits,4)
        require(value!=3,'reserved encoding')
        values+='-01'[value]
    return values


def check_event(row,sites,focus=False):
    """Reject illegal execution paths, unauthorized samples and input disagreements."""
    k,actual,sampled,result=map(int,row[:4])
    require(k in sites and result in (0,1) and len(row)==6,'unknown event')
    from focus import SITES, focused_guard
    if focus=='controls':
        from controls import SITES, control_guard as focused_guard
    if focus=='settings':
        from settings import SITES, setting_guard as focused_guard
    require(not focus or k in SITES,'out of campaign')
    site=sites[k]
    n=int(site['conditions'])
    path=decode(actual,n)
    frozen=decode(sampled,n)
    if k==1682 and frozen[1]!='-':
        require(row[5]=='ltp::uc74_cancel_liveness','unbound liveness input')
    inputs=''
    for i,(x,y) in enumerate(zip(path,frozen),1):
        policy=guard(k,i)
        if focus:
            policy=focused_guard(k,i,policy)
        require(y=='-' or policy is not None,(k,'unauthorized',i))
        require(y!='-' or policy!='true',(k,'missing mandatory snapshot',i))
        require(x=='-' or y=='-' or x==y,(k,'different values',i))
        inputs+=y if x=='-' else x
    table=truth(site['shape'])
    require((path,result) in table.values(),(k,'impossible path',path,result))
    if '-' not in inputs:
        require(table[int(inputs,2)]==(path,result),(k,'inconsistent input',inputs))
    return k,inputs,str(result),path,frozen


def find_pair(vectors,i):
    """Only accept two real observations of complete vectors differing at bit i."""
    pairs=[]
    for a in sorted(vectors):
        if '-' in a or a[i]!='0':
            continue
        b=a[:i]+'1'+a[i+1:]
        if b not in vectors:
            continue
        va,vb=vectors[a],vectors[b]
        if va[0]==vb[0]:
            continue
        require(va[1][i]=='0' and vb[1][i]=='1','distinguished condition was skipped')
        pairs.append((a,b))
    return pairs[0] if pairs else None


def analyze(groups,dest):
    """Identify complete pairs within individual runs without merging configurations."""
    sites=inventory()
    ledger=[r for r in read(BASE/'independence.csv') if r['observation']=='short-circuit']
    seen=defaultdict(lambda:defaultdict(lambda:defaultdict(dict)))
    records=[]
    ranks={}
    for name,path in groups:
        with gzip.open(path,'rt',encoding='utf8') as f:
            for line,row in enumerate(csv.reader(f),1):
                k,inputs,y,actual,sampled=check_event(row,sites,name if name in ('focus','controls','settings') else False)
                ref=f'{name}-{line}'
                records.append((ref,k,inputs,y,actual,sampled,*row[4:]))
                current=seen[name][k][row[4]].setdefault(inputs,(y,actual,ref))
                require(current[:2]==(y,actual),'conflicting observation')
                rank=2 if 'uc74_' in row[5] else int(row[5] not in ('-','main'))
                ranks[ref]=rank
                if rank>ranks[current[2]]:
                    seen[name][k][row[4]][inputs]=(y,actual,ref)
    outcomes=[]
    counts=Counter()
    for r in ledger:
        k,i=int(r['site']),int(r['condition'])-1
        fields=['']*8
        priority='priority' if r['file'] in PRIORITY else 'other'
        status='open'
        for name,_ in groups:
            linked=seen[name][k]
            for binary,data in sorted(linked.items()):
                found=find_pair(data,i)
                if found:
                    a,b=found
                    va,vb=data[a],data[b]
                    status='unique-cause'
                    fields=[a,va[0],va[1],va[2],b,vb[0],vb[1],vb[2]]
                    break
            if status=='unique-cause':
                break
            pooled={v:entry for d in linked.values() for v,entry in d.items()}
            if find_pair(pooled,i):
                status='different-binaries'
        counts[priority,status]+=1
        outcomes.append([f'{k}.{i+1}',r['file'],r['line'],priority,r['witness'],status,*fields])
    print(len(records),'events',counts)
    write(dest/'pairs.csv','condition file line scope original_pair status inputs_a result_a path_a record_a inputs_b result_b path_b record_b',outcomes)
    write(dest/'observations.csv','id site inputs result actual snapshot binary thread',records)
    return outcomes


if __name__=='__main__':
    dest=Path(sys.argv[1])
    analyze([(p.parent.name, p) for p in map(Path,sys.argv[2:])],dest)
