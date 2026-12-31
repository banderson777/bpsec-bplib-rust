# SPDX-License-Identifier: Apache-2.0
"""Generate fixture-only and observation builds from the same reviewed source."""
import hashlib
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
PRIOR=HERE.parent/'unique-cause'
sys.path.insert(0,str(PRIOR))
from prepare import inventory, coordinates, raw_sources, read, write, require

# Only explicit, reviewable observations may fill a short-circuit hole. Indices
# are one-based in the original decision, before any surrounding negation.
READS={
    74:{2:'Some(plan.lookup(bundle.destination.0, now).is_none())',
        3:'lifetime(store,&frame,&bundle,now).ok().map(|v|matches!(v,Lifetime::Current))'},
    89:{2:'Some(self.end==0)',3:'Some(now.is_some_and(|t|self.start<=t && t<self.end))'},
    161:{2:'Some(slot.ready.load(Ordering::Acquire))',3:'Some(contact_open(bit))'},
    203:{2:'Some(Bundle::decode_legacy_admin(wire).is_ok_and(|b| b.payload.starts_with(&[0x82,13])))'},
    205:{2:'Some(stopping())'},
    211:{2:'Some(bpsec_bplib_rust::bpsec::custody_transfer(wire).is_ok_and(|v|v.is_some()))'},
    212:{2:'Some(upstream.0==destination)',3:'Some(duplex)',
         4:'return_route(upstream.0,expected_peer).ok()'},
    216:{2:'bpsec_bplib_rust::bpsec::bundle_age_ms(wire).ok().map(|v|v.is_none())'},
    223:{4:'Some(expected_peer != format!("ipn:{}.0",transfer.admin.0))',
         5:'Some(transit_duplex_ccs())',6:'return_route(transfer.admin.0,expected_peer).ok()'},
    327:{2:'Some(i+1==count)',3:'Path::new(&format!("input/{:08}.adu",i+1)).try_exists().ok()'},
    331:{2:'Some(data.get(4..20)!=Some(&session[..]))'},
    332:{2:'Path::new("pq.package").try_exists().ok()'},
    371:{2:'Some(submitted>=8)'},
    401:{2:'receipt.get(4..20).zip(data.get(4..20)).map(|(a,b)|a!=b)',
         3:'receipt.get(40..).and_then(|b|fs::read(format!("output/ground-{j:06}.ts")).ok().map(|d|d!=b))'},
    838:{3:'handoff_interval(relay).ok().map(|i|i.is_zero())',
         4:'native_packet::ltp_options().ok().map(|o|o.one_way_ms!=0)'},
    865:{2:'transit_metadata(&frame[16..]).ok().and_then(|b|lifetime(store,&frame,&b,current).ok()).and_then(|v|matches!(v,Lifetime::Current).then_some(false))'},
    881:{},  # No speculative writes. A skipped transaction has unknown outcome.
    878:{2:'Some(self.plan.check(&b).is_err())',
         3:'lifetime(self.store,frame,&b,now).ok().map(|v|matches!(v,Lifetime::Current))'},
    884:{2:'Some(contact_open(PRIMARY_CONTACT))',
         3:'self.store.staged_ltp_pending(frame,&peer,wire,due).ok()',
         # discard_expired returns immediately, without retiring anything, for Current.
         4:'transit_metadata(&frame[16..]).ok().and_then(|b|lifetime(self.store,frame,&b,at).ok()).and_then(|v|matches!(v,Lifetime::Current).then_some(false))'},
    945:{2:'Some(ready())'},
    947:{2:'Some(contact_open(PRIMARY_CONTACT))'},
    950:{2:'Some(p.role==Role::Relay)',3:'Some(contact_open(2))'},
    1743:{2:'self.have.get(i).copied()'},
    1826:{2:'Some(block.count==block.size)'},
    1771:{2:'Some(r.sent.elapsed()<timeout)'},
    # Execute append on a distinct empty block only, never replay on the DUT.
    1785:{2:'if self.have.is_empty() && self.bytes.is_empty() && self.count==0 && d.extent.start==0 && d.bytes.len()<=MAX_BLOCK {Some(Block::new(self.source,self.session).insert(0,d.bytes))} else {None}'},
    1814:{2:'Some(b.touched.elapsed()>=ttl)',3:'b.reply.is_none().then_some(false)'},
}
FILES={'examples/cfs_bpnode_app.rs':'native','examples/support/secure_epp.rs':'packet',
       'src/ltp.rs':'recovery','examples/full_endpoint.rs':'endpoint'}


def backlog():
    """Select every open priority condition from the predecessor, including deferrals."""
    rows=[r for r in read(PRIOR/'pairs.csv') if r['scope']=='priority' and r['status']!='unique-cause']
    require(len({r['condition'] for r in rows})==len(rows)==47,'priority baseline')
    return rows


def instrument(data,k,r,spans):
    """Wrap the original operands without rearranging their order or evaluating skipped code."""
    a,b=int(r['start']),int(r['end'])
    expr=data[a:b]
    for n,(i,j) in reversed(list(enumerate(spans))):
        expr=expr[:i-a]+b'__uc75::tap(('+data[i:j]+f'),&mut uc_actual,{n})'.encode()+expr[j-a:]
    checks=''.join(f'if let Some(v)={code} {{__uc75::tap(v,&mut uc_extra,{i-1});}}'
                   for i,code in READS[k].items())
    prefix='{let mut uc_actual=0u32;let mut uc_extra=0u32;'+checks+'let answer:bool='
    capture=f'__uc75::save({k},uc_actual,uc_extra,answer);'
    if k==89:
        capture='if std::env::var("UC_CASE").as_deref()==Ok("window"){'+capture+'}'
    suffix=';'+capture+'answer}'
    return data[:a]+prefix.encode()+expr+suffix.encode()+data[b:]


def insert_once(data,at,after):
    """Bind each test seam to a single exact source location."""
    require(data.count(at)==1,at)
    return data.replace(at,at+after)


def build_tree(root,probe):
    """Generate independent disposable trees. Never change the working Rust sources."""
    raw=raw_sources()
    sites=inventory()
    parts=coordinates(raw,sites)
    require(READS.keys()<={int(r['condition'].split('.')[0]) for r in backlog()},'scope')
    manifest=[]
    for file,fixture in FILES.items():
        data=raw[file]
        if probe:
            limit=len(data)
            for k in sorted((k for k in READS if sites[k]['file']==file),
                            key=lambda k:int(sites[k]['start']),reverse=True):
                r=sites[k]
                require(int(r['end'])<=limit,'overlapping expressions')
                data=instrument(data,k,r,parts[k])
                limit=int(r['start'])
            data+=b'\n'+(HERE/'recorder.rs').read_bytes()
        if fixture=='native':
            data=insert_once(data,b'fn dtn_now_ms() -> Option<u64> {',
                             b'\nlet value=UC_TIME.load(Ordering::Acquire); if value!=0 {if UC_STEP.swap(false,Ordering::AcqRel){UC_TIME.store(value+1,Ordering::Release);}return Some(value);}\n')
        if fixture=='packet':
            data=insert_once(data,b'let mut failed = false;\n        loop {\n            // Respect both deadlines when the inducts share one owner. Bound',
                             b'\n            if UC_TURNS.fetch_add(1,Ordering::SeqCst)>=1 {break;}')
        raw[file]=data+b'\n'+(HERE/(fixture+'.rs')).read_bytes()
    for file,data in sorted(raw.items()):
        path=root/file
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data)
        manifest.append((file,hashlib.sha256(data).hexdigest()))
    write(root.parent/'sources.csv','file sha256',manifest)
