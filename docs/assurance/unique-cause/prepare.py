# SPDX-License-Identifier: Apache-2.0
"""Instrument an isolated copy of the exact measured source for complete Boolean inputs."""
import csv
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tarfile

HERE=Path(__file__).resolve().parent
BASE=HERE.parent/'flight-mcdc'
REV='876518109e1515336c3ec5d93aba02ac60739667'
PIN='266d91db8c978fc8f6953ba1113141b13f6a7a8578ebe7f9e705c5ca877ae011'


def require(ok,msg):
    """Keep evidence gates enabled under optimized Python."""
    if not ok:
        raise ValueError(str(msg))


def read(p):
    """Read a UTF-8 evidence table."""
    with p.open(encoding='utf8',newline='') as f:
        return list(csv.DictReader(f))


def write(p,header,rows):
    """Write deterministic, LF-terminated records."""
    with p.open('w',encoding='utf8',newline='') as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(header.split())
        w.writerows(rows)


def raw_sources():
    """Verify the Git archive before reading any bytes or writing a disposable tree."""
    path=HERE.parents[1]/'qualification-3/source.tar'
    raw=path.read_bytes() if path.exists() else subprocess.check_output(
        ['git','-C',str(HERE.parents[2]),'archive','--format=tar',REV])
    require(hashlib.sha256(raw).hexdigest()==PIN,'pinned archive')
    with tarfile.open(fileobj=io.BytesIO(raw)) as t:
        return {m.name:t.extractfile(m).read() for m in t if m.isfile() and
                m.name.split('/')[0] in {'Cargo.toml','Cargo.lock','src','examples','tests',
                                          'crypto','bpsec-kem','cuda-gcm'}}


def inventory():
    """Preserve the previous denominator, including every operand of interest."""
    selected=[r for r in read(BASE/'independence.csv') if r['observation']=='short-circuit']
    ids={int(r['site']) for r in selected}
    sites={int(r['id']):r for r in read(BASE/'run/decisions.csv') if int(r['id']) in ids}
    require(len(selected)==661 and len(sites)==411,'changed short-circuit scope')
    return sites

def coordinates(raw,sites):
    """Use only reviewed leaf positions within the precise source predicate digest."""
    from policy import STABLE, PARTIAL, GUARDS
    path=HERE/'spans.csv'
    require(hashlib.sha256(path.read_bytes()).hexdigest()==
            '794ccf7a1ad00dc8470275956a1ea797000abafe23ec2e48cce599d0267a48c8','leaf inventory')
    parts={k:[] for k in sites}
    for r in read(path):
        k,n,a,b=map(int,r.values())
        require(n==len(parts[k])+1 and a<b,(k,n))
        parts[k].append((a,b))
    for k,r in sites.items():
        a,b=int(r['start']),int(r['end'])
        require(hashlib.sha256(raw[r['file']][a:b]).hexdigest()==r['expression_sha256'],k)
        require(len(parts[k])==int(r['conditions'])<=12,k)
        for left,right in parts[k]:
            require(a<=left<right<=b,k)
            a=right
    require((STABLE|set(PARTIAL))<=sites.keys(),'unknown site')
    for k,n in list(GUARDS)+[(k,n) for k,ns in PARTIAL.items() for n in ns]:
        require(1<n<=len(parts[k]) and k not in STABLE,(k,n))
    return parts


def rewrite(data,group,parts,focus=False):
    """Preserve Rust control flow and recursively instrument decisions inside closures."""
    from policy import guard
    from focus import OPTION,focused_guard
    if focus=='controls':
        from controls import READS as OPTION, control_guard as focused_guard
    if focus=='settings':
        from settings import READS as OPTION, setting_guard as focused_guard
    ranges={k:(int(r['start']),int(r['end'])) for k,r in group.items()}
    used=set()

    def region(start,end,parent=None):
        """Rewrite the outermost subexpressions of one byte range, exactly once."""
        buf=[]
        for (a,b),k in sorted((t,k) for k,t in ranges.items() if k!=parent):
            if start<=a<b<=end:
                buf.extend([data[start:a],decision(k,a,b)])
                start=b
        return b''.join(buf+[data[start:end]])

    def decision(k,a,b):
        """Sample approved pure inputs first, then observe the real short-circuit path."""
        require(k not in used,k)
        used.add(k)
        body=[b'{ let mut __seen = 0u32;']
        snapshots=[]
        for i,(left,right) in enumerate(parts[k]):
            check=guard(k,i+1)
            if focus:
                check=focused_guard(k,i+1,check)
            if check=='on success':
                val=OPTION[k,i+1]
                snapshots.append(f'if let Some(v) = {val} {{ __unique_cause::tap(v, &mut __sampled, {i}); }} '.encode())
            elif check:
                raw=data[left:right]
                if k==121:
                    raw=raw.replace(b'identities.is_some_and',b'identities.clone().is_some_and')
                require(b'?' not in raw and b'&mut ' not in raw and b'.insert(' not in raw,k)
                # Non-Copy Option inputs are read by reference in the snapshot only.
                if (k,i+1) in {(547,2),(647,2),(906,2)}:
                    raw=raw.replace(b'.is_some_and(',b'.as_ref().is_some_and(')
                snapshots.append(b'if '+check.encode()+b' { __unique_cause::tap(('+raw+
                                 f'), &mut __sampled, {i}); }} '.encode())
        body.append(b'let mut __sampled = 0u32; ' if snapshots else b'let __sampled = 0u32; ')
        if focus and snapshots:
            body.append(b'__unique_cause::sampling(true); ')
        body.extend(snapshots)
        if focus and snapshots:
            body.append(b'__unique_cause::sampling(false); ')
        body.append(b'let __outcome: bool = ')
        for i,(left,right) in enumerate(parts[k]):
            body.extend([data[a:left],b'__unique_cause::tap((',region(left,right,k),
                         f'), &mut __seen, {i})'.encode()])
            a=right
        body.extend([data[a:b],f'; __unique_cause::save({k}, __seen, __sampled, __outcome); __outcome }}'.encode()])
        return b''.join(body)

    out=region(0,len(data))
    require(used==group.keys(),('missed a decision',group.keys()-used))
    recorder=(HERE/'recorder.rs').read_bytes()
    if focus:
        recorder=recorder.replace(b'    /// Retain',b'''    thread_local! {
        static SAMPLING: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }
    /// Exclude nested helper calls introduced by the read-only sampler.
    pub fn sampling(begin: bool) {
        SAMPLING.with(|n| n.set(if begin { n.get() + 1 } else { n.get() - 1 }));
    }

    /// Retain''').replace(b'        if !SEEN',b'        if SAMPLING.with(|n| n.get() != 0) { return; }\n        if !SEEN')
    return out+b'\n'+recorder


def prepare(out,focus=False):
    """Construct a new disposable test tree and retain the source identities."""
    raw=raw_sources()
    sites=inventory()
    parts=coordinates(raw,sites)
    out.mkdir()
    from focus import SITES
    tests={'src/ltp.rs':'ltp.rs','src/memory.rs':'memory.rs',
           'examples/support/secure_epp.rs':'epp.rs'}
    if focus=='controls':
        from controls import SITES, APPEND as tests
    if focus=='settings':
        from settings import SITES, APPEND as tests
    hashes=[]
    for file,data in sorted(raw.items()):
        path=out/file
        path.parent.mkdir(parents=True,exist_ok=True)
        group={k:r for k,r in sites.items() if r['file']==file and (not focus or k in SITES)}
        if group:
            data=rewrite(data,group,parts,focus)
            if focus and file in tests:
                data+=b'\n'+(HERE/tests[file]).read_bytes()
            hashes.append((file,hashlib.sha256(data).hexdigest()))
        path.write_bytes(data)
    write(out/'sources.csv','file sha256',hashes)


if __name__=='__main__':
    require(sys.argv[2:] in ([],['--focus'],['--controls'],['--settings']),'unknown campaign')
    prepare(Path(sys.argv[1]),sys.argv[2][2:] if len(sys.argv)==3 else False)
