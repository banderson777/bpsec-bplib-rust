"""Verify all delivered bytes and final SQLite retention; align station ingress with scheduled contacts."""
import bisect,csv,hashlib,json,shutil,sqlite3,sys
from collections import Counter
from pathlib import Path

def table(path,rows):
    with path.open('w',newline='') as f:
        w=csv.DictWriter(f,rows[0].keys());w.writeheader();w.writerows(rows)

def verify(root,total,out):
    received=total//4
    r=json.loads((root/'result.json').read_text())
    assert len(r['nodes'])==20 and len(r['deliveries'])==total==r['bundles'] and r['outstanding']==0
    manifest={(x['source'],x['seq']):x for x in r['deliveries']}
    assert len(manifest)==total
    ends=[]
    for i in range(4):
        src=10+i; files=root/f'MOC{i+1}'/'received'
        assert {p.name for p in files.iterdir()}=={f'{src}-{k}.bin' for k in range(received)}
        for k in range(received):
            blob=(files/f'{src}-{k}.bin').read_bytes()
            block=bytes((src+k+j)%256 for j in range(16,272))
            expected=src.to_bytes(8,'big')+k.to_bytes(8,'big')+(block*32)[:8176]
            item=manifest[src,k]
            assert blob==expected and item['dest']==src+40 and hashlib.sha256(blob).hexdigest()==item['sha256']
        ends.append(max(manifest[src,k]['seconds_since_start'] for k in range(received)))
    inventories=[];nodes=[]
    runout=out/root.name;runout.mkdir(parents=True,exist_ok=True)
    for n in r['nodes']:
        assert n['rejected']==0
        node=n['node']; path=root/node
        nodes.append(dict(run=root.name,**n))
        for dbfile in ('rust-bpnode-in.db','rust-bpnode.db'):
            with sqlite3.connect(f'file:{path/dbfile}?mode=ro',uri=True) as db:
                row=db.execute('SELECT count(frame),(SELECT count(*) FROM custody_retry),(SELECT count(*) FROM report_handoff),(SELECT count(*) FROM custody_offer_peers) FROM records').fetchone()
            assert row==(0,0,0,0),(node,dbfile,row)
            inventories.append(dict(run=root.name,node=node,db=dbfile,frames=row[0],retries=row[1],handoffs=row[2],offers=row[3]))
        shutil.copyfile(path/'transfers.csv',runout/(node+'-transfers.csv'))
    for file in ('result.json','samples.csv','phase.json'):
        shutil.copyfile(root/file,runout/file)
    links=[l for l in (root/'Wallops/routes').read_text().splitlines() if l.startswith('link ')]
    (runout/'contacts.txt').write_text('\n'.join(links)+'\n')
    origin=min(int(l.split()[3]) for l in links)
    def samples(node,col):
        with (root/node/'transfers.csv').open() as f:
            return [(int(x['dtn_ms']),int(x[col])) for x in csv.DictReader(f) if int(x[col])]
    passes=[];lanes=[]
    for i,(lunar,station,src,dst) in enumerate([('Lunar-EQ-0','Wallops',30,41),('Lunar-EQ-120','Australia',31,42),('Lunar-EQ-240','Japan',30,43),('LUN4','Alaska',23,40)]):
        # These upstream senders each feed just this mission's relay queue.
        ingress=samples(lunar,'out_count'); down=samples(station,'in_count')
        windows=[tuple(map(int,l.split()[3:5])) for l in links if l.split()[1:3]==[str(src),str(dst)]]
        starts=[a for a,b in windows]; cnt=Counter()
        for t,n in down:
            k=bisect.bisect_right(starts,t)-1
            assert k>=0 and t-windows[k][1]<1800,(station,t)
            cnt[k]+=n
        assert sum(cnt.values())==received and sum(n for t,n in ingress)==received
        for k in range(max(cnt)+1):
            a,b=windows[k]
            passes.append(dict(run=root.name,station=station,pass_number=k+1,start_plan_s=(a-origin)/1000,end_plan_s=(b-origin)/1000,count=cnt[k]))
        last=ingress[-1][0]
        lanes.append(dict(run=root.name,moc=i+1,station=station,last_upstream_tx_plan_s=(last-origin)/1000,last_station_rx_plan_s=(down[-1][0]-origin)/1000,awaiting_station_when_upstream_finished=received-sum(n for t,n in down if t<=last),finish_pass=max(cnt)+1,moc_last_delivery_batch_s=ends[i]))
    names={n['node']:n for n in nodes}
    summary=dict(run=root.name,bundles=total,per_moc=received,drain_s=r['elapsed_s'],bundles_per_s=round(total/r['elapsed_s'],2),last_moc=ends.index(max(ends))+1,**{f'moc{i+1}_s':v for i,v in enumerate(ends)},leo0_peak=names['LEO-0']['queue_peak'],wallops_peak=names['Wallops']['queue_peak'],wallops_pass=lanes[0]['finish_pass'],after_last_delivery_s=round(r['elapsed_s']-max(ends),3),outstanding=0,rejected=0)
    return summary,nodes,inventories,passes,lanes
if __name__=='__main__':
    scratch,out=map(Path,sys.argv[1:3]);out.mkdir(parents=True,exist_ok=True)
    tables=[[] for _ in range(5)]
    for arg in sys.argv[3:]:
        label,total=arg.split(':')
        result=verify(scratch/label,int(total),out)
        tables[0].append(result[0])
        for target,rows in zip(tables[1:],result[1:]):target.extend(rows)
        print(result[0])
    for name,rows in zip(('runs','nodes','custody','passes','lanes'),tables):table(out/(name+'.csv'),rows)
