# SPDX-License-Identifier: Apache-2.0
"""Reconstruct evidence from a full Git clone or the exported archive."""
import csv
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
from collections import Counter

from prepare import BASE, HERE, inventory, prepare, read, require, write
from score import analyze
from settings_run import cases
import assess
from oracle import digest

RUN=HERE/'run'
CAMPAIGNS=('survey','focus','controls','settings')


def hashes(path):
    """Read a sha256sum manifest, rejecting duplicated names."""
    entries=[s.split('  ') for s in path.read_text().splitlines()]
    require(len({p for _,p in entries})==len(entries),path)
    return {p:h for h,p in entries}


def missed(row):
    """Expand LLVM ranges without dropping a singleton or either endpoint."""
    result=set()
    for item in row['missed_lines'].split():
        values=item.split('-')
        result.update(range(int(values[0]),int(values[-1])+1))
    return result


def qualification(dest):
    """Check the new run against the pinned measurements and replay the actual raw events."""
    _,sources=assess.inputs()
    old=assess.RUN
    try:
        assess.RUN=RUN
        assess.independent(sources,dest)
    finally:
        assess.RUN=old
    sys.path.insert(0,str(assess.BASE))
    import check
    for table in ('tests','sites','decisions','clippy','complexity','endpoint','mcdc',
                  'mcdc_vectors','capabilities','dependencies'):
        require(digest(RUN/(table+'.csv'))==digest(old/(table+'.csv')),table)
    summaries=read(RUN/'runs.csv')
    require([(r['passed_events'],r['ignored_events']) for r in summaries]==
            [('647','5'),('647','5'),('3','0'),('44','0')],'ordinary and minimal runs')
    check.mission_drivers.validate(json.loads((RUN/'missions.json').read_bytes()))
    require(len(hashes(RUN/'cli-repeats.sha256'))==10,'CLI repetitions')
    faults=read(RUN/'faults.csv')
    require(len(faults)==3 and all(list(r.values())[2:]==['1']*7 for r in faults),'faults')
    sites=read(RUN/'sites.csv')
    hashed=hashes(RUN/'decision.sha256')
    require(digest(RUN/'sites.csv')==hashed['sites.csv'] and
            hashlib.sha256(gzip.decompress((RUN/'observations.gz').read_bytes())).hexdigest()
            ==hashed['observations.log'],'site and raw identities')
    before={r['file']:r for r in read(old/'coverage.csv')}
    after={r['file']:r for r in read(RUN/'coverage.csv')}
    require(before.keys()==after.keys(),'changed LLVM scope')
    for f,r in after.items():
        expected={693,700} if f=='examples/support/egress.rs' else set()
        require(missed(r)==missed(before[f])-expected and r['lines']==before[f]['lines'] and
                int(r['covered'])==int(before[f]['covered'])+len(expected),('line change',f))
    require([sum(int(r[c]) for r in after.values()) for c in ('covered','lines')]==
            [16556,18597],'current line totals')
    original=check.ROOT
    try:
        check.ROOT=RUN
        require(check.decisions.render(sites,check.events('observations.gz'),sources)==
                (RUN/'decisions.csv').read_text(),'primary replay')
        traces=read(assess.BASE/'traces.csv')
        require(len(read(RUN/'isolated.csv'))==253 and
                check.replay.summarize(read(RUN/'decisions.csv'),traces,check.events('isolated.gz'))
                ==(RUN/'isolated.csv').read_text(),'isolated replays')
        require(check.injection.ledger(sites,check.events('boundary.gz'),sources)==
                (RUN/'boundary.csv').read_text(),'boundary trials')
    finally:
        check.ROOT=original


def evidence(dest):
    """Rebuild every instrumented source, bind inputs to programs and check the directed runs."""
    images=read(HERE/'images.csv')
    names={(r['campaign'],r['binary']):r['sha256'] for r in images}
    require(len(names)==len(images) and all(len(bytes.fromhex(h))==32 for h in names.values()),
            'ambiguous program identities')
    observed=set()
    for name in CAMPAIGNS:
        folder=HERE/name
        prepare(dest/name,False if name=='survey' else name)
        require(digest(dest/name/'sources.csv')==digest(folder/'rust/sources.csv'),name)
        manifest=hashes(folder/'witness.sha256')
        data=gzip.decompress((folder/'inputs.gz').read_bytes())
        require(hashlib.sha256(data).hexdigest()==manifest['inputs.csv'] and
                digest(folder/'rust/sources.csv')==manifest['rust/sources.csv'],'raw evidence '+name)
        if name in ('survey','focus'):
            require(digest(folder/'endpoint.csv')==manifest['endpoint.csv']==digest(RUN/'endpoint.csv'),
                    'endpoint comparison')
        rows=list(csv.reader(data.decode().splitlines()))
        observed.update((name,r[4]) for r in rows)
        if name=='settings':
            require(digest(folder/'directed.csv')==manifest['directed.csv'],'settings digest')
            last=0
            for info,(case,label,_) in zip(read(folder/'directed.csv'),cases(),strict=True):
                lo,hi=int(info['first']),int(info['last'])
                require(info['test'].split('uc74_')[-1]==case and info['case']==label and
                        info['sha256']==names[name,info['executable']] and last+1==lo<=hi and
                        all(v[4:]==[info['executable'],info['test']] for v in rows[lo-1:hi]),
                        ('fixture trace',case,label))
                if case=='ingress_policy':
                    require([r[0] for r in rows[lo-1:hi]]==
                            (['239'] if label=='timeout' else ['239','240']),'ingress order')
                last=hi
            require(last==len(rows),'unassigned fixture event')
    require(observed==set(names),'binary inventory')


def build(dest):
    """Regenerate all witness pairs and per-site dispositions in an empty temporary directory."""
    qualification(dest)
    evidence(dest)
    pairs=analyze([(c,HERE/c/'inputs.gz') for c in CAMPAIGNS],dest)
    require(len({r[0] for r in pairs})==len(pairs)==661,'denominator')
    from review_cases import disposition
    disposition(dest)
    (dest/'observations.csv').unlink()


def main(update=False):
    """Verify derived artifact bytes and all checked-in evidence, excluding narrative and caches."""
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)
        build(dest)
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
    require(sys.argv[1:] in ([],['--write']),'usage: verify.py [--write]')
    main(bool(sys.argv[1:]))
