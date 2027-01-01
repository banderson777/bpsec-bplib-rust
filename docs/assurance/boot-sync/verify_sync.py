# SPDX-License-Identifier: Apache-2.0
"""Rebuild this campaign's tables using the existing qualification checks and new ABI checks."""
import hashlib
from pathlib import Path
import re
import shutil
import sys
import tempfile
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
PRIOR=HERE.parent/'concurrent-startup'
sys.path.insert(0,str(PRIOR))
import verify_concurrent as baseline
import check_boot
import assess_sync
import elf_sync
from native_assessment import check, hashed, save, unpack

REV='d92a1d2c1dd8ff11158a19dec96c900b05ca4a97'
SHA='95947d37b90cf77cea71d58e11b356cf348491367e74d0e0e2627d61e94a9ad4'


def sources():
    """Check the measured revision from Git or an exact offline git archive."""
    with patch.multiple(baseline,HERE=HERE,REV=REV,SHA=SHA):
        return baseline.sources()


def scope(src,dest):
    """Bind every reused archive to its intact dependency closure and the measured predecessor."""
    old=baseline.sources()
    changed='examples/cfs_bpnode_app.c'
    check(set(src)==set(old) and {p for p in old if old[p]!=src[p]}=={changed},'change scope')
    reference=unpack(PRIOR/'images.json.gz')
    rows=[]
    for n,obj in unpack(HERE/'images.json.gz').items():
        prev=reference[n]
        check(all(obj[k]==prev[k] for k in ('sha256','deps','sources','flags_sha256',
              'core_sha256','script_sha256','command')) and changed not in obj['sources']
              and all(k in src and src[k]==old[k] for k in obj['sources']),('archive',n))
        for role in baseline.native.ROLES:
            check(obj[role]['sha256']!=prev[role]['sha256'],('unchanged module',n,role))
    host=src['src/host_custody.rs']
    check(all(needle in host for needle in [b'enable_wal(&db, WRITE_TIMEOUT)?;',
          b'db.pragma_update(None, "synchronous", "FULL")?;',b'tx.commit()?;\n        Ok(era)',
          b'const WRITE_TIMEOUT: Duration = Duration::from_secs(10);']),'durability')
    for p in ['src/host_custody.rs','src/tcpcl.rs','src/tcpcl_tls.rs','src/bpsec.rs',
              'src/connection.rs','examples/cfs_bpnode_app.rs','examples/Makefile.cfs','Cargo.lock']:
        rows.append([p,len(src[p]),hashlib.sha256(src[p]).hexdigest()])
    save(dest/'unchanged.csv','path bytes sha256',rows)


def gates(code,dest):
    """Match the compiler report to every production line and the exercised exit vectors."""
    first=code.index('/* The main task owns')
    main=code.index('/** Subscribe to BPNode',first)
    begin=code.index('    /* All tables and subscriptions',main)
    stop=code.index('    OS_time_t initialized;',begin)
    parts={'worker':code[first:main], 'gate':code[begin:stop]}
    output=[]
    for role in ('default','delivery'):
        folder=HERE/'host'/role
        enabled=role=='delivery'
        actual=[list(map(int,line.split())) for line in (folder/'vectors.txt').read_text().splitlines()]
        expected=[[i,int(i not in (1,2,3)),int(i!=0),2 if i in (5,7) else int(i!=0),
                   int(enabled and i not in (0,1)),int(i==0)] for i in range(9) if enabled or i!=3]
        check(actual==expected,('worker cases',role))
        for name,section in parts.items():
            data=(folder/(name+'.inc.gcov')).read_text()
            lines={int(idx):text for idx,text in re.findall(r'^\s*[^:\n]+:\s*(\d+):(.*)$',data,re.M)
                   if int(idx)}
            check(lines==dict(enumerate(section.splitlines(),1)),('gcov source',role,name))
            counts=[(int(a),int(b)) for a,b in re.findall(r'condition outcomes covered (\d+)/(\d+)',data)]
            total=20 if name=='gate' else (4 if enabled else 2)
            check(sum(b for a,b in counts)==total and all(a==b for a,b in counts)
                  and '#####' not in data,('condition evidence',role,name))
            output.append([role,name,len(actual),len(counts),sum(a for a,b in counts),total])
    save(dest/'control.csv','wrapper section scenarios decisions measured_outcomes outcomes',output)


def coverage_delta(src,dest):
    """Report changes to mapped lines separately from condition effects."""
    def missed(path):
        """Expand the compiler's missed-line intervals by translation unit."""
        results={}
        for row in baseline.read(path):
            missing=set()
            for part in row['missed_lines'].split():
                limits=part.split('-')
                missing.update(range(int(limits[0]),int(limits[-1])+1))
            results[row['file']]=missing
        return results

    before,after=[missed(p/'run/coverage.csv') for p in (PRIOR,HERE)]
    check(before.keys()==after.keys(),'line coverage inventory')
    output=[]
    for name in sorted(before):
        for line in sorted(before[name]^after[name]):
            output.append([name,line,'missed' if line in after[name] else 'hit',
                           src[name].decode().splitlines()[line-1].strip()])
    save(dest/'line-changes.csv','file line current source',output)


def coverage_scope(dest):
    """Account for each missing effect against the tested identity, without pooling profiles."""
    read=baseline.read
    reference={r['condition']:r for r in read(baseline.BASE/'dispositions.csv')}
    primary,repeat=[baseline.native.gaps(read(HERE/k/'decisions.csv')) for k in ('run','repeat')]
    check(primary.keys()==repeat.keys(),'effect inventory')
    counts={}
    output=[]
    for key,row in primary.items():
        previous=reference[key]
        check(all(previous[k]==row[k]==repeat[key][k] for k in ('expression_sha256','file','shape')),
              ('changed predicate',key))
        build=previous['alternate_build']
        counts[build]=counts.get(build,0)+1
        output.append([key,row['file'],row['line'],row['expression_sha256'],previous['status'],
                       build,previous['alternate_pair'],previous['approval']])
    check(counts==dict(accelerator=31,cuda=8,windows=4,plain=10,reduced=2,
                       **{'mode-stcp':1,'mode-tcpcl':1}),'feature totals')
    save(dest/'remaining.csv',
         'condition file line expression_sha256 primary_disposition alternate_build historical_pair approval',
         output)


def deadline_diagnostics(dest):
    """Validate every original T462 trial, including both late admissions rejected by the gate."""
    probe=baseline.sync_trials
    records=unpack(HERE/'diagnostics/first-sync.json.gz')
    binary,={r['binary_sha256'] for r in baseline.read(HERE/'timing.csv')}
    failures=[]
    output=[]
    for r,case in zip(records,probe.plan(),strict=True):
        build,delay,attempt=case
        check((r['build'],r['delay'],r['attempt'])==case and
              r['binary']==(probe.BEFORE if build=='before' else binary),'T462 identity')
        data=probe.measure(r)
        trace=r['trace'].splitlines()
        connect=next(i for i,line in enumerate(trace) if 'connect(' in line and 'AF_INET' in line)
        call=next(s for s in trace[connect:] if 'fsync(' in s)
        elapsed=re.search(r'<(\d+\.\d+)>$',call)
        check(elapsed and ('DELAYED' in call)==bool(delay),'first post-retry sync')
        sync_us=round(float(elapsed[1])*1_000_000)
        if build=='after' and (data[-1]=='ACK')!=(delay<750):
            failures.append(case)
            check(data[7]>750000 and sync_us+data[4]>750000,'late admission timing')
        if delay==0:
            check(data[-1]=='ACK','ordinary TCPCL')
        output.append([*case,sync_us,data[4],data[7],data[-1],probe.digest(r['trace'].encode()),
                       probe.digest(r['log'].encode())])
    check(failures==[('after',685,8),('after',685,9)],'initial TCPCL gate failures')
    save(dest/'initial-tcpcl.csv',
         'build delay_ms attempt first_sync_us retry_to_sync_us admission_us outcome trace_sha256 log_sha256',
         output)


def diagnostics():
    """Preserve preliminary data separately, including the original interleaved address."""
    folder=HERE/'diagnostics'
    summaries=(folder/'diagnostic.sha256').read_text().splitlines()
    check(len(summaries)==3 and all(hashed(x.split()[0]) for x in summaries),'collector inputs')
    check('...\nrunning 1 test\nok\nValueError: examples/cfs_bpnode_app.rs' in
          (folder/'split.txt').read_text(),'collector rejection')
    pre=unpack(folder/'preflight.json.gz')
    check(len(pre)==2 and all(not assess_sync.observation(r,'ready') for r in pre),'preflight')
    rows=unpack(folder/'combined.json.gz')
    images=unpack(folder/'combined-images.json.gz')
    with tempfile.TemporaryDirectory() as tmp:
        assess_sync.matrix(rows,images,Path(tmp))
    for row in rows:
        assess_sync.durable(row)
    current=unpack(HERE/'images.json.gz')
    check(all(images[k][role]['sha256']==item[role]['sha256'] for k,item in current.items()
              for role in baseline.native.ROLES),'full rerun images')
    baseline.challenge(unpack(folder/'first-ltp.json.gz'),
                       images[baseline.native.ANOMALY]['delivery']['sha256'],50,False,0)
    bad=[]
    for n,item in images.items():
        for role in baseline.native.ROLES:
            try:
                elf_sync.check_image(n,role,item[role])
            except ValueError as error:
                bad.append((n,role,str(error)))
    check(bad==[('dev-epp-pause-software-spp-stcp','delivery',
                "('listener or store', 'delivery', 'stcp')")],'combined diagnostic')
    entry,=[r for r in rows if r['configuration']==bad[0][0] and r['case']=='stcp']
    check(re.search(r'BPNode bound ingress 127\.1980-.*entering APPS_INIT state\n'
          r'1980-.*entering OPERATIONAL state\n0\.0\.1:34881\n',entry['log']),'address split')


def verify(write=False):
    """Apply unchanged Rust checks and enforce separate call graphs for host and worker."""
    src=sources()
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)
        scope(src,dest)
        gates(src['examples/cfs_bpnode_app.c'].decode(),dest)
        diagnostics()
        deadline_diagnostics(dest)
        coverage_scope(dest)
        coverage_delta(src,dest)
        with patch.multiple(baseline,HERE=HERE,assess_starts=assess_sync), \
             patch.object(check_boot,'check_image',elf_sync.check_image), \
             patch.object(baseline.native,'check_image',elf_sync.check_image):
            baseline.boots(src,dest)
            baseline.recheck(src,dest)
        for file in dest.iterdir():
            target=HERE/file.name
            if write:
                shutil.copyfile(file,target)
            check(target.read_bytes()==file.read_bytes(),file.name)
    files=sorted(p for p in HERE.rglob('*') if p.is_file() and '__pycache__' not in p.parts
                 and p.name not in ('source.tar','SHA256SUMS'))
    manifest=''.join(f'{baseline.workspace.digest(p)}  {p.relative_to(HERE)}\n' for p in files)
    if write:
        (HERE/'SHA256SUMS').write_text(manifest)
    check((HERE/'SHA256SUMS').read_text()==manifest,'manifest')


if __name__=='__main__':
    verify(sys.argv[1:]==['--write'])
