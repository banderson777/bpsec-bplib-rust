# SPDX-License-Identifier: Apache-2.0
"""Require actual durable application decisions and independently timed cFE lifecycle evidence."""
import re
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'concurrent-startup'))
from assess_starts import (CORE, EXIT, LOAD, NAMES, OPERATIONAL, READY, check,
                           hashed, matrix, observation, overlap, save, summarize, targeted, unpack)


def syncs(row):
    """Verify all ten calls, including the journal, directory, WAL and database barriers."""
    lines=[s for s in row['syscalls'].splitlines() if 'fsync(' in s or 'fdatasync(' in s]
    expected=['-journal',None,'-journal','','-wal',None,'-wal','-wal','-wal','']
    check(len(lines)==10,'sync inventory')
    for s,suffix in zip(lines,expected,strict=True):
        database='STAGE'+('/rust-bpnode.db'+suffix if suffix is not None else '')
        check(re.search(r'fsync\(\d+<'+re.escape(database)+r'>\)\s+= 0 ',s) and
              ('(DELAYED)' in s)==bool(row['delay_ms']),'sync outcomes')
        match=re.search(r'<(\d+\.\d+)>$',s)
        check(match and float(match[1])*1000>=row['delay_ms']-1,'injected duration')
    check(row['decision_us']>=row['delay_ms']*10000,'premature readiness')
    return len(lines)


def pairs(records,current,prior,dest):
    """Match 24 simultaneous controls to their exact reference and revised module hashes."""
    expected=[(b,i,d,n) for d,k in [(0,5),(40,2),(450,5)] for i in range(1,k+1)
              for b in (['before','after'] if i%2 else ['after','before']) for n in NAMES]
    check([(r['build'],r['trial'],r['delay_ms'],r['configuration']) for r in records]==expected,
          'paired inventory')
    check(all(overlap(a,b)>0 for a,b in zip(records[::2],records[1::2])),'pair overlap')
    rows=[]
    for key,r in zip(expected,records,strict=True):
        b,i,d,name=key
        source=prior if b=='before' else current
        check(r['core']==CORE and r['module']==source[name]['default']['sha256'],'module identity')
        observation(r,'ready')
        warning_count=r['log'].count('Startup Sync failed')
        check(warning_count==(2 if b=='before' and d==450 else 0),'pair sync warning')
        check(r['eras']==[[1,1]],'durable first era')
        if b=='after' and d==450:
            check(r['core_us']<1_000_000<r['decision_us'] and
                  r['log'].index(OPERATIONAL)<r['log'].index(READY),'control responsiveness')
        rows.append([*key,'ready',syncs(r),r['decision_us'],r['core_us'],warning_count])
    save(dest/'delay-trials.csv','build trial delay_ms configuration result completed_syncs decision_us core_us warnings',rows)
    return rows


def faults(records,images,dest):
    """Require a refused counter commit, intact WAL databases and two successive restarts."""
    output=[]
    for (name,step),r in zip([(n,i) for n in NAMES for i in range(3)],records,strict=True):
        check((name,step)==(r['configuration'],r['step']) and r['core']==CORE and
              r['module']==images[name]['default']['sha256'],'fault identity')
        status='ready' if step else 'refused'
        check(not observation(r,status),'fault warning')
        check(r['journal']=='wal' and r['integrity']==[['ok']] and
              r['reopened']==r.get('eras',[])==([[1,step]] if step else []),'counter recovery')
        calls=[s for s in r['syscalls'].splitlines() if 'fsync(' in s]
        check(calls and sum('INJECTED' in s for s in calls)==int(not step),'injection')
        if not step:
            check('rust-bpnode.db-wal>) = -1 EIO' in calls[7] and
                  all(' = 0 ' in s for s in calls[:7]) and
                  'Rust BPNode startup counter: disk I/O error' in r['log'],'commit fault')
        else:
            check(all(' = 0 ' in s for s in calls),'restart syncs')
        output.append([name,step,status,r['journal'],'ok',step or '',r['decision_us']])
    save(dest/'restarts.csv','configuration step result journal integrity reopened_era decision_us',output)


def durable(r):
    """Reject any early ready with a missing, reused or uncommitted era."""
    if r['outcome']=='ready':
        check(r['eras']==[[1,1]],'durable first era')
    else:
        check('eras' not in r and not r['boot'],'unexpected counter')


def verify(folder,dest):
    """Verify the untraced matrix separately from targeted stress and traced controls."""
    images=unpack(folder/'images.json.gz')
    before=unpack(folder.parent/'concurrent-startup/images.json.gz')
    rows=unpack(folder/'journals.json.gz')
    for row in rows:
        durable(row)
        check(hashed(row['console_sha256']) and row['log'].endswith('\n'+row['worker_log'])
              and READY not in row['worker_log'] and OPERATIONAL not in row['worker_log']
              and row['worker_log'].count('BPNode bound ingress')==
              int(row['case'] in ('stcp','tcpcl') and row['outcome']=='ready'),'stream provenance')
    observed=matrix(rows,images,dest)
    delayed=pairs(unpack(folder/'pairs.json.gz'),images,before,dest)
    additional=unpack(folder/'reproductions.json.gz')
    for r in additional:
        durable(r)
    targeted(additional,images,dest)
    faults(unpack(folder/'faults.json.gz'),images,dest)
    summarize(dest,observed,delayed)
