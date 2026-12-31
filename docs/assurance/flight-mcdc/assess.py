#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare the independent oracle with the measured paths and published evidence."""
from collections import defaultdict
from pathlib import Path
import gzip
import hashlib
import io
import shutil
import subprocess
import sys
import tarfile
import tempfile
import challenge
import register
from oracle import audit, digest, events, observed_pairs, read, require, save, truth, unique_cause
from profiles import BUILDS, CASES

HERE=Path(__file__).resolve().parent
BASE=HERE.parents[1]/'qualification-3'
RUN=HERE/'run'
REV='876518109e1515336c3ec5d93aba02ac60739667'
PIN='266d91db8c978fc8f6953ba1113141b13f6a7a8578ebe7f9e705c5ca877ae011'


def inputs():
    """Require the exact qualified tree and the same instrument in the reporting checkout."""
    tar=BASE/'source.tar'
    raw=tar.read_bytes() if tar.exists() else subprocess.check_output(
        ['git','-C',str(HERE.parents[2]),'archive','--format=tar',REV])
    require(hashlib.sha256(raw).hexdigest()==PIN,'source revision')
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        sources={m.name:archive.extractfile(m).read() for m in archive if m.isfile()
                 and (m.name.endswith('.rs') or m.name.startswith('docs/npr7150/') or
                      m.name in ['Cargo.toml','Cargo.lock','examples/Makefile.cfs'])}
    for path in ('complexity/src/main.rs','complexity/src/decisions.rs','complexity/src/runtime.in',
                 'complexity/Cargo.lock','decisions.py','probe.sh','mcdc.py'):
        # Compare the two superseded tools against their exact frozen versions.
        location = BASE.parent/'npr7150'
        frozen = path in ('probe.sh', 'complexity/src/runtime.in')
        tool = location/'historical'/(path+'.txt') if frozen else location/path
        require(tool.read_bytes()==sources['docs/npr7150/'+path],path)
    return raw,sources


def check_profiles():
    """Require both feature choices, legal event packing and each distinct refusal case."""
    lines=(HERE/'profile-runs.txt').read_text().splitlines()
    expected={f'{k} {c} 0' for k in BUILDS for c in CASES}
    statuses=[line for line in lines if not line.startswith('completed ')]
    completions=[line.split() for line in lines if line.startswith('completed ')]
    require(len(statuses)==len(expected) and set(statuses)==expected,'profile status')
    require(len(completions)==len(BUILDS) and {r[1] for r in completions}==set(BUILDS)
            and all(len(r)==3 and len(bytes.fromhex(r[2]))==32 for r in completions),
            'profile executable identities')
    seen=defaultdict(list)
    for r in read(HERE/'profile-events.csv'):
        seen[r['selection'],r['case']].append(tuple(int(r[v]) for v in ('site','packed','outcome')))
    require(set(seen)=={('dev-'+k,c) for k in BUILDS for c in CASES},'profile inventory')
    for k in BUILDS:
        stcp,tcpcl=k[0]=='1',k[1]=='1'
        for c in CASES:
            checks=[]
            if not tcpcl:
                checks.append((238,2,1) if c=='tls' else (238,1,0))
            else:
                # TCPCL ingress_limits reads the default session count and timeout
                # before the later shared options check. Require this exact refusal.
                checks.append({'count':(239,9,1),'timeout':(239,9,1),'tls':(239,2,1)}
                              .get(c,(239,21,0)))
            if c!='tls' and (not tcpcl or c not in ('count','timeout')):
                checks.append({'count':(240,2,1),'timeout':(240,37,1)}.get(c,(240,85,0)))
            if c in ('base','limits','identity'):
                compiled=tcpcl if c=='identity' else stcp
                checks.append((243,2,0) if compiled else (243,1,1))
            require([t for t in seen['dev-'+k,c] if t[0] in (238,239,240,243)]==checks,(k,c))
    print('Profile checks',len(seen))


def baseline_replay(raw,tmp):
    """Separately run the repository verifier against the fresh CPU run in a private copy."""
    sys.path.insert(0,str(BASE))
    import check
    tmp.mkdir()
    for src in (BASE,RUN):
        for f in src.iterdir():
            if f.is_file() and f.name!='source.tar':
                shutil.copyfile(f,tmp/f.name)
    (tmp/'source.tar').write_bytes(raw)
    check.ROOT=tmp
    check.main(write=True)
    for name in ['tests.csv','sites.csv','clippy.csv','complexity.csv','endpoint.csv',
                 'mcdc.csv','mcdc_vectors.csv','capabilities.csv','supplemental.csv']:
        require((tmp/name).read_bytes()==(BASE/name).read_bytes(),'retest discrepancy '+name)


def independent(src,dest):
    """Reconstruct the complete primary result before invoking the production comparator."""
    require(digest(RUN/'sites.csv')=='f9a20db4193cf8c5291057781f06af580a2b8e61dffc7a51e7c2769608c74241',
            'pinned site inventory changed')
    sites=read(RUN/'sites.csv')
    primary=read(RUN/'decisions.csv')
    inventory=[]
    results=[audit(sites,events(RUN/'observations.gz'),primary,src,'primary',inventory)]
    save(dest/'independence.csv','site condition file line observation witness',inventory)
    require(results[0][3:]==[2324,2258,1597,661],'independent counts')
    pairs={(r['id'],str(n)) for r in primary if r['scope']=='candidate'
           for n in range(1,int(r['conditions'])+1)}
    paired={(r['id'],w.split(':')[0]) for r in primary if r['scope']=='candidate'
            for w in r['witnesses'].split()}
    gaps=read(BASE/'supplemental.csv')
    require(pairs-paired=={(r['site'],r['operand']) for r in gaps} and len(paired)==2258,
            'unexpected gap set')
    for build in ('windows','cuda','accelerator','reduced','plain','mode-stcp','mode-tcpcl','injected'):
        folder=BASE if build in ('windows','cuda','accelerator') else RUN
        stream=events(folder/(('boundary' if build=='injected' else build)+'.gz'))
        paths=defaultdict(set)
        for entry in stream:
            j,p,y=map(int,entry[-3:])
            require(0<=j<len(sites) and p>=0 and y in (0,1),'bad recording')
            shape=sites[j]['shape']
            v=''
            for _ in range(shape.count('x')):
                p,b=divmod(p,4)
                require(b!=3,'invalid operand')
                v+='-01'[b]
            require(p==0 and (v,y) in set(truth(shape).values()),('bad trace',j))
            paths[str(j)].add((v,y))
        for gap in [r for r in gaps if r['build']==build]:
            j=gap['site']
            effects,_=observed_pairs(sites[int(j)]['shape'],paths[j])
            require(tuple(sorted(gap['pair'].split('/'))) in effects.get(int(gap['operand']),set()),
                    ('unsupported alternate pair',j))
    scope=unique_cause(read(RUN/'mcdc_vectors.csv'),read(RUN/'mcdc.csv'))
    require(scope==(27,106,480),'unique cause inventory')
    bench=challenge.verify(sites,HERE/'crosscheck')
    require(bench==(107,84,1826,491),'synthetic inventory')
    folder=HERE/'crosscheck'
    exact={name:sha for sha,name in (line.split('  ') for line in (folder/'exact.sha256').read_text().splitlines())}
    binaries=[line.split('  ')[0] for line in (HERE/'probes.sha256').read_text().splitlines()]
    require([exact['primary'],exact['challenge']]==binaries and
            exact['sites.csv']==digest(folder/'fixture-sites.csv'),'probe identity')
    for key,path in [('examples/fixture.rs','rewritten.gz'),('events','fixture-events.gz'),('output','original.gz')]:
        require(exact[key]==hashlib.sha256(gzip.decompress((folder/path).read_bytes())).hexdigest(),key)
    print('Independent audit',results,'complete-input subset',scope,'challenge',bench)
    save(dest/'audit.csv','label events sites candidate_conditions paired fully_observed needs_skipped_values',results)


def main(write=False):
    """Regenerate derived artifacts away from source and check their exact bytes."""
    raw,sources=inputs()
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)
        independent(sources,dest)
        check_profiles()
        register.generate(BASE,HERE,dest)
        baseline_replay(raw,dest/'replay')
        for p in dest.glob('*.csv'):
            if write:
                shutil.copyfile(p,HERE/p.name)
            require(digest(p)==digest(HERE/p.name),p.name)
    files=sorted(p for p in HERE.rglob('*') if p.is_file()
                 and '__pycache__' not in p.parts and p.name not in ('SHA256SUMS','README.md'))
    listing=''.join(f'{digest(p)}  {p.relative_to(HERE).as_posix()}\n' for p in files)
    if write:
        (HERE/'SHA256SUMS').write_text(listing)
    require(listing==(HERE/'SHA256SUMS').read_text(),'evidence identity')


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--write']),'usage: assess.py [--write]')
    main(bool(sys.argv[1:]))
