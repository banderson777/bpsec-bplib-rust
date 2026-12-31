# SPDX-License-Identifier: Apache-2.0
"""Replay this AlmaLinux qualification using the flight assessment and independent oracle."""
import gzip
import hashlib
import json
import sys
from bounds import HERE,read,require
from score import BASE  # Loads the pinned oracle search path.
import assess
from oracle import digest

RUN=HERE/'run'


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
    tools=(RUN/'toolchain.txt').read_text()
    require('AlmaLinux release 10.3' in tools and '\nEnforcing\n1\n' in tools,'environment')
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
    attempts=read(RUN/'llvm-attempts.csv')
    require([(r['status'],r['result']) for r in attempts]==
            [('excluded','T603 AddrInUse'),('accepted','all passed')],'LLVM attempts')
    require(read(RUN/'instrumentation.csv')[0]['sha256']==attempts[1]['sha256'] and
            attempts[0]['sha256']!=attempts[1]['sha256'],'LLVM log attribution')
    probes=read(RUN/'probe-attempts.csv')
    require([(r['status'],r['result']) for r in probes]==
            [('excluded','interleaved output'),('accepted','accepted by collector')],'decision attempts')
    require(probes[1]['sha256']==hashed['probe.log'] and
            probes[1]['events_sha256']==hashed['observations.log'] and
            probes[0]['events_sha256']!=probes[1]['events_sha256'],'probe log attribution')
    before={r['file']:r for r in read(old/'coverage.csv')}
    after={r['file']:r for r in read(RUN/'coverage.csv')}
    require(before.keys()==after.keys(),'changed LLVM scope')
    for f,r in after.items():
        gain={'examples/support/egress.rs':{693,700},'src/ltp.rs':{202}}.get(f,set())
        loss={3231} if f=='examples/cfs_bpnode_app.rs' else set()
        require(missed(r)==(missed(before[f])-gain)|loss and r['lines']==before[f]['lines'] and
                int(r['covered'])==int(before[f]['covered'])+len(gain)-len(loss),('line change',f))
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
