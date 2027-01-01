# SPDX-License-Identifier: Apache-2.0
"""Reconcile independent supervisor output, the ELF manifest and the delay controls."""
from collections import Counter
import hashlib
from pathlib import Path
import re
import statistics
import sys

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'flight-57'))
import native_assessment as native
from native_assessment import CORE, check, hashed, save, unpack

NAMES=('dev-epp-ltp-software-tcpcl','compact-epp-ltp-pause-software-spp-stcp')
READY='RUST_BPNODE: command pipe ready'
EXIT='Application RUST_BPNODE called CFE_ES_ExitApp'
OPERATIONAL='entering OPERATIONAL state'
LOAD='Loading file: /cf/rust_bpnode_app.so, APP: RUST_BPNODE'


def overlap(a,b):
    """Measure actual simultaneous time, excluding build and fixture setup."""
    return max(0,min(a['end_ns'],b['end_ns'])-max(a['start_ns'],b['start_ns']))


def observation(row,status):
    """OPERATIONAL alone never establishes an application outcome."""
    log=row['log']
    check(row['end_ns']>row['start_ns']>0 and row['alive'] and hashed(row['startup'])
          and row['published_sha256']==hashlib.sha256(log.encode('latin1')).hexdigest(),
          'process or log identity')
    counts=(log.count(READY),log.count(EXIT))
    check(row['outcome']==status and counts=={
        'ready':(1,0),'refused':(0,1),'inconclusive':(0,0)}[status],
        'application decision')
    check(log.count(OPERATIONAL)==log.count(LOAD)==1 and 'database is locked' not in log
          and not any(x in log for x in ['undefined symbol:', 'Could not load file:']),
          'core state')
    elapsed=(row['end_ns']-row['start_ns'])//1000
    check(0<row['core_us']<=min(12_000_000,elapsed),'core deadline')
    if status=='inconclusive':
        check(row['decision_us'] is None and elapsed>=12_000_000 and
              row.get('error')=='missing or conflicting application decision', 'timeout control')
    else:
        check(0<row['decision_us']<=min(12_000_000,elapsed) and 'error' not in row,
              'application deadline')
    return int('Startup Sync failed' in log)


def matrix(rows, images, dest):
    """Require one original process per expected wrapper case and count concurrent intervals."""
    expected={(name,role,key):entry for name,image in images.items()
              for role in ('default','delivery') for key,entry in image[role]['boots'].items()}
    check(len(expected)==len(rows)==996,'startup inventory')
    lanes={}
    output=[]
    for row in rows:
        key=row['configuration'],row['role'],row['case']
        book=expected.pop(key,None)
        check(book is not None and all(book[k]==row[k] for k in ('startup','boot','inbox','inputs'))
              and all(s in row['log'] for s in book['trace']), 'startup join')
        status='ready' if any(READY in s for s in book['trace']) else 'refused'
        warnings=observation(row,status)
        n=row['batch']
        check(n in (1,2,3,4) and lanes.setdefault(key[0],n)==n,'batch identity')
        simultaneous=sum(overlap(row,r) for r in rows if r['batch']!=n)//1000
        output.append([n,*key,status,row['decision_us'],row['core_us'],warnings,simultaneous])
    check(not expected and Counter(o[4] for o in output)=={'ready':588,'refused':408},'startup results')
    for n in range(1,5):
        batch=[r for r in rows if r['batch']==n]
        check(batch and all(a['end_ns']<=b['start_ns'] for a,b in zip(batch,batch[1:])),
              'per-batch order')
        check(any(o[0]==n and o[-1]>0 for o in output),'missing concurrency')
    for i in (1,2):
        check(max(r['end_ns'] for r in rows if r['batch']==i) <
              min(r['start_ns'] for r in rows if r['batch'] in (3,4)),'wave order')
    check(not any(row[7] for row in output),'startup sync warning')
    save(dest/'concurrent.csv','batch configuration wrapper case decision decision_us core_us sync_warning overlap_us',output)
    print('Overlapping cFE observations',sum(row[-1]>0 for row in output),'of',len(rows))
    return output


def syncs(row):
    """Count completed real syncs, allowing only one final unfinished call on timeout."""
    lines=[s for s in row['syscalls'].splitlines() if 'fsync(' in s or 'fdatasync(' in s]
    complete=[s for s in lines if ' = 0 ' in s]
    check(lines[:len(complete)]==complete and
          all(('(DELAYED)' in s)==bool(row['delay_ms']) for s in complete),'sync outcomes')
    check(all(re.search(r'fsync\(\d+<STAGE(?:/rust-bpnode\.db(?:-journal|-wal)?)?>\)',s)
              for s in complete), 'database identity')
    for line in complete:
        match=re.search(r'<(\d+\.\d+)>$',line)
        check(match and float(match[1])*1000>=row['delay_ms']-1,'injected duration')
    if row['outcome']=='inconclusive':
        check(len(lines)-len(complete)<=1 and len(complete)<30 and
              len(complete)>=20 and 'rust-bpnode.db-wal' in lines[-1],'stalled WAL')
    else:
        check(len(lines)==len(complete)==(30 if row['build']=='before' else 10),'sync count')
    return len(complete)


def pairs(records, current, prior, dest):
    """Validate all 16 simultaneous pairs against their actual default ELF hashes."""
    expected=[(b,i,d,n) for d,k in [(0,5),(40,2),(450,1)] for i in range(1,k+1)
              for b in (['before','after'] if i%2 else ['after','before']) for n in NAMES]
    check([(r['build'],r['trial'],r['delay_ms'],r['configuration']) for r in records]==expected,
          'paired inventory')
    check(all(overlap(a,b)>0 for a,b in zip(records[::2],records[1::2])),'pair overlap')
    rows=[]
    for key,r in zip(expected,records,strict=True):
        b,i,d,name=key
        source=prior if b=='before' else current
        check(r['core']==CORE and r['module']==source[name]['default']['sha256'],'module identity')
        outcome='inconclusive' if (b,d)==('before',450) else 'ready'
        warnings=observation(r,outcome)
        check(warnings==int(d==450 or (b,d)==('before',40)),'pair sync warning')
        rows.append([*key,outcome,syncs(r),r['decision_us'],r['core_us'],warnings])
    save(dest/'delay-trials.csv','build trial delay_ms configuration result completed_syncs decision_us core_us sync_warning',rows)
    return rows


def summarize(dest,observed,delayed):
    """Report min, arithmetic mean and max over recorded decisions only."""
    summary=[]

    def record(group,build,delay,samples):
        """Keep missing decisions in the attempt count and out of the latency statistics."""
        values=[v for v in samples if v is not None]
        stats=[min(values),round(statistics.mean(values),2),max(values)] if values else ['','','']
        summary.append([group,build,delay,len(samples),len(values),*stats])

    for status in ['ready','refused','all']:
        record(status,'after','',[r[5] for r in observed if status in ('all',r[4])])
    for delay in [0,40,450]:
        for build in ['before','after']:
            record('traced',build,delay,[r[6] for r in delayed if (r[0],r[2])==(build,delay)])
    save(dest/'startup-times.csv','series build delay_ms trials decisions min_us mean_us max_us',summary)


def targeted(records,images,dest):
    """Recheck both wrappers and require real overlap on every synchronized pair."""
    expected={(i,n,role,key) for n in NAMES for role in ('default','delivery')
              for key in images[n][role]['boots'] for i in range(1,11)}
    pairs={}
    for row in records:
        key=(row['trial'],row['configuration'],row['role'],row['case'])
        i,n,role,case=key
        check(key in expected,'paired case identity')
        expected.remove(key)
        check(row['module']==images[n][role]['sha256'],'paired module')
        result=native.check_case(case,row,role,set(n.split('-')[1:]))
        check(all(line in row['log'] for line in row['trace']) and
              not observation(row,result),'paired startup')
        pairs.setdefault((i,role,case),{})[n]=row
    check(not expected and len(pairs)==80,'paired inventory')
    ledger=[]
    for key,group in sorted(pairs.items()):
        a,b=(group[n] for n in NAMES)
        us=overlap(a,b)//1000
        check(us>0,'non-overlapping pair')
        ledger.append([*key,a['outcome'],b['outcome'],a['decision_us'],b['decision_us'],us])
    save(dest/'paired.csv','trial wrapper case dev compact dev_us compact_us overlap_us',ledger)


def verify(folder,dest):
    """Score the untraced startup matrix and the separately instrumented controls."""
    images=unpack(folder/'images.json.gz')
    before=unpack(folder.parent/'tcpcl-retry/images.json.gz')
    observed=matrix(unpack(folder/'journals.json.gz'),images,dest)
    delayed=pairs(unpack(folder/'pairs.json.gz'),images,before,dest)
    targeted(unpack(folder/'reproductions.json.gz'),images,dest)
    summarize(dest,observed,delayed)
