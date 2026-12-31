# SPDX-License-Identifier: Apache-2.0
"""Reconstruct the 47-condition supplement without altering either earlier assessment."""
import csv
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile

from campaign import HERE,PRIOR,READS,backlog,build_tree,inventory,read,require,write
from cases import cases
from check_run import qualification
from score import decode,truth
from oracle import digest

EVIDENCE=HERE/'evidence'
# A fresh script process owns each input. Match workers to their parent fixture.
OWNERS={**{k:'clock' for k in (74,216)},89:'window',161:'contacts',203:'tcpcl',205:'tcpcl',
        211:'custody',212:'custody',223:'custody',327:'records',331:'records',332:'package',
        371:'sync_group',401:'records',838:'handoff',865:'refresh',878:'burst',881:'burst',
        884:'burst',945:'induct',947:'induct',950:'induct',
        **{k:'ltp_recovery' for k in (1743,1771,1785,1814,1826)}}
# Prefer deliberate controls over incidental evaluations of the same decision.
CONTROLS={'945.1':{'paced1','source1'},'947.1':{'plain0','closed0'},
          '950.1':{'plain1','relay1'},'950.2':{'source1','relay1'},
          '884.1':{'before','due'},'884.2':{'before','closed'},'884.3':{'before','retired'},
          '211.1':{'off','transit'},'212.1':{'transit','self'},'212.2':{'transit','loop'},
          '878.1':{'before','admin'},'878.2':{'before','source'}}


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
    for i,(x,v) in enumerate(zip(path,sample),1):
        require(v=='-' or i in READS[k],(k,'unauthorized read',i))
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
    require(len(raw)==(108 if probe else 0),'raw observation count')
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
        target={'ltp_recovery':'bpsec_bplib_rust','records':'full_endpoint',
                'package':'full_endpoint','sync_group':'full_endpoint'}.get(test,'cfs_bpnode_app')
        prefix={'ltp_recovery':'ltp::'}.get(test,'secure_epp::' if test in
                  ('handoff','burst','refresh','induct') else '')
        require(name==prefix+'uc75_'+test and r['case']==label,'wrong procedure')
        require(program.startswith(target+'-') and len(bytes.fromhex(sha))==32 and
                programs.setdefault(target,(program,sha))==(program,sha),'program identity')
        require(hashlib.sha256(log.encode()).hexdigest()==r['log_sha256'] and
                f'test {name} ... ok' in log and '1 passed; 0 failed' in log,'test status')
        start,end=int(r['first']),int(r['last'])
        require((start==pos+1 and pos<end<=len(raw)) if probe else start==end==0,'event range')
        trace=raw[pos:end]
        for trial in (2,3):
            rep=repeats[(trial-2)*len(schedule)+index]
            require((rep['test'],rep['case'],rep['trial'],rep['sha256'])==
                    (name,label,str(trial),sha) and len(bytes.fromhex(rep['log_sha256']))==32 and
                    rep['trace_sha256']==hashlib.sha256(b''.join(trace)).hexdigest(),'repeat')
        reached=set()
        for number,line in enumerate(trace,start):
            row=next(csv.reader([line.decode()]))
            k,inputs,path,samples,y=event(row,sites)
            thread=name
            if test=='tcpcl':
                thread='-'
            if test=='induct':
                thread='bpnode-packet-in' if label in ('source1','paced1') else 'bpnode-signal'
            require(row[4:]==[program,thread] and k in ids,'wrong executable, thread or site')
            reached.add(k)
            seen.append((number,k,inputs,path,samples,y,test,label,program,sha))
        require(sorted(reached)==(ids if probe else []),'site reach')
        pos=end
    require(pos==len(raw) and len(programs)==3 and len(schedule)==34,'incomplete run')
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
    """Resolve only the predecessor's open priority rows and retain each residual reason."""
    from priority_review import OPEN,NOTES
    sites=inventory()
    require(OWNERS.keys()==READS.keys(),'unbound probe')
    result=[]
    closed=set()
    for r in backlog():
        key=r['condition']
        k,n=map(int,key.split('.'))
        s=sites[k]
        require(r['file']==s['file'] and r['line']==s['line'] and 1<=n<=int(s['conditions']),key)
        pair=choose(rows,key) if k in READS else None
        require(bool(pair)==(key not in OPEN),('unexpected evidence change',key))
        if pair:
            closed.add(key)
            a,b=pair
            data=(a[0],a[2],a[3],a[5],b[0],b[2],b[3],b[5],a[6],a[7],b[7],a[9])
            label='robustness' if key=='89.1' else 'supplemental'
            reason=NOTES[k]
        else:
            data=('',)*12
            label='open'
            reason=OPEN[key]
        result.append((key,r['file'],r['line'],s['expression_sha256'],r['original_pair'],label,
                       *data,reason))
    require(len(closed)==33 and len(OPEN)==14,'priority balance')
    write(dest/'pairs.csv','condition file line expression_sha256 original_pair status '
          'event_a inputs_a path_a y_a event_b inputs_b path_b y_b test case_a case_b sha256 basis',result)
    previous=read(PRIOR/'pairs.csv')
    require(len(previous)==len({r['condition'] for r in previous})==661 and
            sum(r['status']=='unique-cause' for r in previous)==526,'prior count')
    remaining=[r for r in read(PRIOR/'review.csv') if r['condition'] not in closed]
    require(Counter(r['scope'] for r in remaining)=={'priority':14,'other':88},'residual scope')
    require({r['condition'] for r in remaining}==
            {r['condition'] for r in previous if r['status']!='unique-cause'}-closed,'residual identities')
    for r in remaining:
        if r['scope']=='priority':
            r['proposed_action']=OPEN[r['condition']]
    write(dest/'remaining.csv',' '.join(remaining[0]),[list(r.values()) for r in remaining])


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
        require(sys.argv[1:] in ([],['--write']),'usage: verify_pairs.py [--write | --replay INPUT OUTPUT]')
        main(bool(sys.argv[1:]))
    print('Verified 47 priority conditions. 32 supplemental, 1 reversed-window pair, 14 open.')
