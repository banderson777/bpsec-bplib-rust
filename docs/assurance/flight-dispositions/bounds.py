# SPDX-License-Identifier: Apache-2.0
"""Bounded observations in disposable copies of the pinned Rust tree."""
import hashlib
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
PRIOR=HERE.parent/'priority-pairs'
sys.path.insert(0,str(PRIOR))
from campaign import FILES,insert_once
from prepare import coordinates,inventory,raw_sources,read,require,write

# Destructive alternatives run only on independent fixture stores. At 373 the
# one-slot token is enqueued successfully before the worker receives its only item.
READS={
    304:{2:'Some(digest != bpsec_crypto::sha256(&frame))'},
    373:{2:'Some(failed)',3:'UC_QUEUED.load(std::sync::atomic::Ordering::Acquire).then_some(false)'},
    392:{2:'uc_conflict(self,&frame)'},
    408:{2:'count.checked_sub(1).map(|v|v>u32::MAX as usize)'},
    838:{3:'handoff_interval(relay).ok().map(|i|i.is_zero())',
         4:'native_packet::ltp_options().ok().map(|o|o.one_way_ms!=0)'},
    865:{2:'uc_expiry(store,&frame,current)'},
    881:{2:'uc_stage(&group,&peer,armed,due,budget.checked_sub(start.elapsed()))'},
    1743:{2:'self.have.get(i).copied()'},
    1826:{2:'Some(block.count==block.size)'},
}
# These predicates are reproduced as safe expression tests only. There is no
# recorder at a copied predicate and these checks can never earn an original pair.
COPIES={54:'UC_SINGLE',846:'UC_GROUP',849:'UC_ADU',390:'UC_FILE'}


def residual():
    """Bind the selection to the exact predecessor ledger."""
    rows=[r for r in read(PRIOR/'pairs.csv') if r['status']=='open']
    require(len(rows)==len({r['condition'] for r in rows})==14,'predecessor scope')
    require({int(r['condition'].split('.')[0]) for r in rows}==set(READS)|set(COPIES),'site list')
    return rows


def observe(data,k,r,parts):
    """Keep Rust short circuiting. Sample the stage twin after the time-bounded decision."""
    a,b=int(r['start']),int(r['end'])
    expr=data[a:b]
    for i,(left,right) in reversed(list(enumerate(parts))):
        leaf=b'__uc75::tap(('+data[left:right]+f'),&mut uc_actual,{i})'.encode()
        expr=expr[:left-a]+leaf+expr[right-a:]
    reads=''.join(f'if let Some(v)={code} {{__uc75::tap(v,&mut uc_extra,{i-1});}}'
                  for i,code in READS[k].items())
    prefix='{let mut uc_actual=0u32;let mut uc_extra=0u32;'
    before,after=('' ,reads) if k==881 else (reads,'')
    suffix=f';{after}__uc75::save({k},uc_actual,uc_extra,answer);answer}}'
    return data[:a]+(prefix+before+'let answer:bool=').encode()+expr+suffix.encode()+data[b:]


def build_tree(root,probe):
    """Apply only the listed source seams in test copies and hash every compiled input."""
    raw=raw_sources()
    sites=inventory()
    spans=coordinates(raw,sites)
    for row in residual():
        r=sites[int(row['condition'].split('.')[0])]
        require(all(r[c]==row[c] for c in ('file','line','expression_sha256')),'stale site')
    for file,fixture in FILES.items():
        data=raw[file]
        extra=(HERE/(fixture+'.rs')).read_bytes()
        for k,label in COPIES.items():
            r=sites[k]
            if r['file']==file:
                require(extra.count(label.encode())==1,label)
                extra=extra.replace(label.encode(),data[int(r['start']):int(r['end'])])
        if probe:
            limit=len(data)
            for k in sorted((k for k in READS if sites[k]['file']==file),
                            key=lambda k:int(sites[k]['start']),reverse=True):
                r=sites[k]
                require(int(r['end'])<=limit,'overlapping sites')
                data=observe(data,k,r,spans[k])
                limit=int(r['start'])
            data+=b'\n'+(PRIOR/'recorder.rs').read_bytes()
        if fixture=='native':
            data=insert_once(data,b'fn dtn_now_ms() -> Option<u64> {',
                b'\nlet t=UC_NOW.load(Ordering::Acquire); if t!=0 {return Some(t);}\n')
        if fixture=='packet':
            data=insert_once(data,b'let image = prepare_image()?;',
                b'\n    if UC_HANDOFF.load(Ordering::Acquire) { uc_delayed_handoff(store,&frame); }\n')
            data=insert_once(data,b'let due = armed.saturating_add(self.retry);',
                b'\n    if UC_CLOSE.load(Ordering::Acquire) { OPEN_CONTACTS.store(0,Ordering::Release); }\n')
        if fixture=='endpoint':
            data=insert_once(data,b'let args: Vec<_> = std::env::args().collect();',
                b'\n    let args=if let Ok(v)=std::env::var("UC_COUNT"){vec![args[0].clone(),"sink".into(),"127.0.0.1:0".into(),v]}else{args};\n')
        raw[file]=data+b'\n'+extra
    manifest=[]
    for file,data in sorted(raw.items()):
        path=root/file
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data)
        manifest.append((file,hashlib.sha256(data).hexdigest()))
    write(root.parent/'sources.csv','file sha256',manifest)
