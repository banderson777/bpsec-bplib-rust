"""Verify 20-node runs and compare the Wallops first-to-last pass and TCPCL measurements."""
import csv,json,sys,statistics
from pathlib import Path
from collections import Counter
from verify import verify,table

def read_rows(path):
    with path.open() as f:
        return list(csv.DictReader(f))

def compare(scratch,out,order):
    out.mkdir(parents=True,exist_ok=True)
    summary=[];passes=[];lanes=[];nodes=[];inventories=[];sessions=[]
    for name in order:
        root=scratch/name
        limit=1 if name.startswith('one') else 4
        manifest=json.loads((root/'result.json').read_text())
        assert manifest['session_bundles']==limit
        row,ns,inv,ps,ls=verify(root,1024,out)
        nodes.extend(ns);inventories.extend(inv);lanes.extend(ls)
        windows=[p for p in ps if p['station']=='Wallops']
        # The receive counters can be sampled just after close. Match by widely spaced contact starts.
        origin=json.loads((root/'phase.json').read_text())['plan_dtn_ms']
        lunar=read_rows(root/'Lunar-EQ-0/transfers.csv')
        before=0
        for p in windows:
            start=origin+round(p['start_plan_s']*1000)
            arrivals=sum(int(q['out_count']) for q in lunar if int(q['dtn_ms'])<=start)
            p['at_relay_estimate']=max(0,arrivals-before)
            before+=p['count']
        assert before==256
        passes.extend(windows)
        # Negotiation traces identify the sender process. LEO-0 serves both Wallops and Japan.
        for n in ns:
            role=n['node']
            c=Counter()
            with (root/role/'host.log').open() as f:
                for line in f:
                    parts=line.split()
                    if len(parts)==4 and parts[0]=='TCPCL_TIME' and parts[1] in ('egress_ack','egress_negotiate'):
                        c[parts[1],parts[2]]+=1
            neg=c['egress_negotiate','ok'];acks=c['egress_ack','ok']
            sessions.append(dict(run=name,node=role,limit=limit,negotiations_ok=neg,acks_ok=acks,acked_per_negotiation=round(acks/neg,3) if neg else None))
            if role=='LEO-0':
                row['leo0_negotiations']=neg
                row['leo0_acked_transfers']=acks
        row.update(limit=limit,wallops_per_pass=256/len(windows),wallops_last_delivery_s=ls[0]['moc_last_delivery_batch_s'])
        summary.append(row)
    for key,data in [('runs',summary),('wallops-passes',passes),('nodes',nodes),('lanes',lanes),('custody',inventories),('sessions',sessions)]:
        table(out/(key+'.csv'),data)
    for n in (1,4):
        subset=[r for r in summary if r['limit']==n]
        if not subset:continue
        print(n,[(r['run'],r['drain_s'],r['wallops_pass'],r['last_moc'],r['wallops_last_delivery_s'],r['leo0_negotiations']) for r in subset])
        print('medians',{k:round(statistics.median(r[k] for r in subset),3) for k in ('drain_s','wallops_pass','wallops_per_pass','wallops_last_delivery_s','leo0_peak','leo0_negotiations')})
    # Compare the same numbered passes within each pair when both start with a substantial backlog.
    by={(p['run'],p['pass_number']):p for p in passes}
    paired=[]
    for (name,k),a in by.items():
        if not name.startswith('one'):continue
        b=by.get(('four'+name[3:],k))
        if b and min(a['at_relay_estimate'],b['at_relay_estimate'])>=32:
            paired.append(dict(pair=name[3:],pass_number=k,one=a['count'],four=b['count'],one_backlog=a['at_relay_estimate'],four_backlog=b['at_relay_estimate']))
    if paired:
        table(out/'matched-backlogged-passes.csv',paired)
        print('matched opportunities',len(paired),'means',[round(statistics.mean(x[s] for x in paired),3) for s in ('one','four')])
if __name__=='__main__':
    compare(Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3:])
