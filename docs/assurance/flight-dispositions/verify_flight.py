# SPDX-License-Identifier: Apache-2.0
"""Reconstruct the 14-condition supplement without altering either earlier assessment."""
import csv
from collections import Counter
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile

from bounds import HERE,PRIOR,READS,residual,build_tree,inventory,read,require,write
from directed import cases
from ruling import RULES,UNPAIRED,obligations,per_build,domain_table
from check_qualification import qualification
from score import decode,truth
from oracle import digest

EVIDENCE=HERE/'evidence'
OWNERS={304:'restart',373:'stager',392:'publication',408:'count',838:'role',
        865:'expiry',881:'staging',1743:'claim',1826:'reset_slot'}
CONTROLS={'373.1':{'queued','gone'},'373.2':{'queued','error'},'865.1':{'same','later'}}
LABELS={'304.1':'receipt fault','373.1':'early token','373.2':'early token',
        '392.1':'conflicting handoff','865.1':'age change','881.1':'staging twin',
        '1743.1':'stale bit','1826.1':'reset slot'}


def event(row,sites):
    """Independently reconstruct the path from complete inputs, never impute missing bits."""
    require(len(row)==6,'field count')
    k,a,s,y=map(int,row[:4])
    require(k in READS and y in (0,1),'unregistered decision')
    site=sites[k]
    n=int(site['conditions'])
    path=decode(a,n)
    sample=decode(s,n)
    bits=''
    if k==408 and path[0]=='1':
        require(sample[1]=='-','no substitute value for zero-count subtraction')
    for i,(x,v) in enumerate(zip(path,sample),1):
        require(v=='-' or i in READS[k],(k,'unauthorized read',i))
        if k in (304,373,392,838,865,881,1743,1826) and i in READS[k]:
            require(v!='-',(k,'fixture lacks controlled sample',i))
        require(x=='-' or v=='-' or v==x,(k,'inconsistent read',i))
        bits+=v if x=='-' else x
    table=truth(site['shape'])
    require((path,y) in table.values(),(k,'impossible path or result'))
    if '-' not in bits:
        require(table[int(bits,2)]==(path,y),(k,'oracle disagreement'))
    return k,bits,path,sample,y


def observations(dest,mode,evidence):
    """Regenerate the fixture tree, authenticate ranges, log outcomes and repeat traces."""
    root=evidence/mode
    probe=mode=='probe'
    build_tree(dest/mode/'rust',probe)
    require(digest(dest/mode/'sources.csv')==digest(root/'sources.csv'),'source mismatch')
    schedule=list(cases())
    cases_run=read(root/'cases.csv')
    logs=json.loads((root/'logs.json').read_text())
    raw=(root/'inputs.csv').read_bytes().splitlines(keepends=True)
    require(len(raw)==(25 if probe else 0),'raw observation count')
    sites=inventory()
    programs={}
    seen=[]
    pos=0
    repeats=read(evidence/'repeat.csv')
    require(len(repeats)==4*len(schedule),'unexpected repeats')
    repeats=[r for r in repeats if r['mode']==mode]
    require(len(repeats)==2*len(schedule),'repeat count')
    for index,(r,(test,label,_,ids),log) in enumerate(zip(cases_run,schedule,logs,strict=True)):
        program,sha=r['executable'],r['sha256']
        name=r['test']
        prefix=''
        target='full_endpoint'
        if test in ('claim','reset_slot'):
            prefix='ltp::'
            target='bpsec_bplib_rust'
        if test in ('single_guard','array_guards','expiry','staging','role'):
            target='cfs_bpnode_app'
            if test!='single_guard':
                prefix='secure_epp::'
        if test=='expiry':
            detail={'stable':'false offered=true','same':'true offered=true','later':'true offered=false'}
            require(f'age_case={label} expired={detail[label]}' in log,'age finding changed')
        require(name==prefix+'uc76_'+test and r['case']==label,'wrong procedure')
        require(program.startswith(target+'-') and len(bytes.fromhex(sha))==32 and
                programs.setdefault(target,(program,sha))==(program,sha),'program identity')
        require(hashlib.sha256(log.encode()).hexdigest()==r['log_sha256'] and
                f'test {name} ... ok' in log and '1 passed; 0 failed' in log,'test status')
        start,end=int(r['first']),int(r['last'])
        require((start==pos+1 and pos<end<=len(raw)) if probe and ids else start==end==0,'event range')
        trace=raw[pos:end] if end else []
        for trial in (2,3):
            rep=repeats[(trial-2)*len(schedule)+index]
            require((rep['test'],rep['case'],rep['trial'],rep['sha256'])==
                    (name,label,str(trial),sha) and len(bytes.fromhex(rep['log_sha256']))==32 and
                    rep['trace_sha256']==hashlib.sha256(b''.join(trace)).hexdigest(),'repeat')
        reached=set()
        for number,line in enumerate(trace,start):
            row=next(csv.reader([line.decode()]))
            k,inputs,path,samples,y=event(row,sites)
            thread='sink-stage' if test=='stager' else name
            require(row[4:]==[program,thread] and k in ids,'wrong executable, thread or site')
            reached.add(k)
            seen.append((number,k,inputs,path,samples,y,test,label,program,sha))
        require(sorted(reached)==(ids if probe else []),'site reach')
        pos=end or pos
    require(pos==len(raw) and len(programs)==3 and len(schedule)==24,'incomplete run')
    return programs,seen


def choose(rows,condition):
    """Select observed twins with only the distinguished operand and decision changed."""
    site,i=map(int,condition.split('.'))
    candidates=[r for r in rows if r[1]==site and r[6]==OWNERS[site] and '-' not in r[2]]
    for a in candidates:
        for b in candidates:
            if a[8:]!=b[8:] or a[5]==b[5] or (a[3][i-1],b[3][i-1])!=('0','1'):
                continue
            if condition in CONTROLS and {a[7],b[7]}!=CONTROLS[condition]:
                continue
            if [j for j,(x,y) in enumerate(zip(a[2],b[2]),1) if x!=y]==[i]:
                return a,b
    return None


def review(dest,rows):
    """Reconcile the predecessor set, finite obligations and classified runtime observations."""
    for file,pin in [('pairs.csv','03576676a9f53e814b3e377920cf42bf1fcec1b6d9d36059a409cf986f1deaac'),
                     ('remaining.csv','365a0d246da1bf560cabf7c476d0f5bc559c16706568e9433cb5524483889b76'),
                     ('campaign.py','550d8d8f299f8e1d812d41988913448b11dab6569649f0aea1730e30b6a6f9bb'),
                     ('recorder.rs','524a0f8ffa9302c67c68b081f9cfa5a58e3b4745a534fe421774c54d5e86e291')]:
        require(digest(PRIOR/file)==pin,file)
    sites=inventory()
    require(OWNERS.keys()==READS.keys() and set(RULES)=={r['condition'] for r in residual()},
            'condition and test bindings')
    require(set(LABELS)==set(RULES)-UNPAIRED,'witness categories')
    domain_table(dest,sites)
    decisions=[]
    witnesses=[]
    for r in residual():
        key=r['condition']
        k=int(key.split('.')[0])
        site=sites[k]
        (x,y),possible=obligations(key,site)
        pair=choose(rows,key) if k in READS else None
        require(bool(pair)==(key in LABELS),('evidence change',key))
        if pair:
            a,b=pair
            require((a[2],b[2])==(x,y),'distinct vectors')
            witnesses.append((key,LABELS[key],a[0],a[2],a[3],a[5],b[0],b[2],b[3],b[5],
                              a[6],a[7],b[7],a[8],a[9]))
        category,domain,basis,refs,reopen=RULES[key]
        status='infeasible-in-domain' if not possible else (
            'nominal-unresolved' if k==304 else 'interleaving-finding' if k==865 else 'controlled-twin')
        decisions.append((key,r['file'],r['line'],r['expression_sha256'],site['shape'],x,y,
                          category,domain,status,LABELS.get(key,'unpaired'),basis,refs,
                          reopen,'pending independent review','none'))
    write(dest/'dispositions.csv','condition file line expression_sha256 shape required_0 required_1 '
          'category domain determination supplemental rationale references reopen review waiver',decisions)
    write(dest/'witnesses.csv','condition class event_a inputs_a path_a outcome_a event_b inputs_b '
          'path_b outcome_b test case_a case_b binary sha256',witnesses)
    remaining=[r for r in read(PRIOR/'remaining.csv') if r['condition'] not in LABELS]
    require(Counter(r['scope'] for r in remaining)=={'priority':6,'other':88},'residual scope')
    for r in remaining:
        if r['scope']=='priority':
            key=r['condition']
            require(key in UNPAIRED,key)
            r['proposed_action']=RULES[key][4]
    write(dest/'remaining.csv',' '.join(remaining[0]),[list(r.values()) for r in remaining])
    print('Build screening',dict(per_build(dest)))


def supplemental(dest,evidence):
    """Evaluate an exported control and probe together, including repeated observation digests."""
    plain,_=observations(dest,'plain',evidence)
    probe,rows=observations(dest,'probe',evidence)
    require(all(plain[t][1]!=probe[t][1] for t in plain),'fixture and probe must differ')
    write(dest/'observations.csv','event site inputs path samples result test case binary sha256',rows)
    review(dest,rows)


def main(update=False):
    """Verify derived artifact bytes and all checked-in evidence, excluding narrative and caches."""
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)
        qualification(dest)
        supplemental(dest,EVIDENCE)
        for file in dest.glob('*.csv'):
            if update:
                shutil.copyfile(file,HERE/file.name)
            require(digest(file)==digest(HERE/file.name),file.name)
    files=sorted(p for p in HERE.rglob('*') if p.is_file() and '__pycache__' not in p.parts
                 and p.name not in ('SHA256SUMS','README.md'))
    manifest=''.join(f'{digest(p)}  {p.relative_to(HERE).as_posix()}\n' for p in files)
    path=HERE/'SHA256SUMS'
    if update:
        path.write_text(manifest)
    require(path.read_text()==manifest,'package identity')


if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--replay':
        target=Path(sys.argv[3])
        target.mkdir()
        supplemental(target,Path(sys.argv[2]))
    else:
        require(sys.argv[1:] in ([],['--write']),'usage: verify_flight.py [--write | --replay INPUT OUTPUT]')
        main(bool(sys.argv[1:]))
    print('Verified 14 determinations, 8 supplemental pairs and 6 unpaired. No waivers.')
