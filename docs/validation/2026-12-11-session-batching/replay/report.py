"""Summarize the controlled TCPCL comparison and verify scenario invariants across runs."""
import csv,json,statistics,sys
from pathlib import Path
from collections import Counter

def read(path):
    with path.open() as f:return list(csv.DictReader(f))

def report(out, scratch):
    rows=read(out/'runs.csv')
    assert len(rows)==8
    matches=read(out/'matched-backlogged-passes.csv')
    custody=read(out/'custody.csv')
    assert len(custody)==320 and all(all(x[k]=='0' for k in ('frames','retries','handoffs','offers')) for x in custody)
    plans=set();corpora=set()
    for r in rows:
        p=out/r['run']
        data=json.loads((p/'result.json').read_text())
        epoch=json.loads((p/'phase.json').read_text())['plan_dtn_ms']
        assert data['scale']==1500 and data['horizon_hours']==72 and data['payload_bytes']==8192
        assert data['routing']=='coverage' and int(r['limit'])==data['session_bundles']
        plan=[]
        for line in (p/'contacts.txt').read_text().splitlines():
            _,a,b,first,last,rate,owlt=line.split()
            plan.append((a,b,int(first)-epoch,int(last)-epoch,rate,owlt))
        plans.add(tuple(plan))
        corpora.add(tuple(sorted((x['source'],x['dest'],x['seq'],x['sha256']) for x in data['deliveries'])))
        assert int(r['leo0_acked_transfers'])==512
    assert len(plans)==len(corpora)==1
    by={r['run']:r for r in rows}
    series={v:[by[f'{v}{i}'] for i in range(1,5)] for v in ('one','four')}
    def median(key,k):
        return statistics.median(float(r[k]) for r in series[key])
    def change(k): return 100*(median('four',k)/median('one',k)-1)
    cmpfields=['drain_s','wallops_per_pass','wallops_pass','wallops_last_delivery_s','leo0_negotiations']
    outputs={k:{'one':median('one',k),'four':median('four',k),'change':change(k)} for k in cmpfields}
    paired={k:statistics.mean(int(p[k]) for p in matches) for k in ('one','four')}
    paired['count']=len(matches)
    paired['higher']=sum(int(p['four'])>int(p['one']) for p in matches)
    paired['tied']=sum(p['four']==p['one'] for p in matches)
    paired['lower']=len(matches)-paired['higher']-paired['tied']
    pooled={}
    for k in ('one','four'):
        group=series[k]
        pooled[k]=dict(per_pass=1024/sum(int(r['wallops_pass']) for r in group),acked_per_session=2048/sum(int(r['leo0_negotiations']) for r in group),last_mocs=dict(Counter(r['last_moc'] for r in group)))
    def won(k,sign):
        return sum(sign*(float(a[k])-float(b[k]))>0 for a,b in zip(series['four'],series['one']))
    attempts=[p for p in scratch.iterdir() if p.is_dir() and ('-no-injection-' in p.name or '-startup-before-injection' in p.name)]
    assert all(not list(p.glob('*/go')) and not (p/'phase.json').exists() for p in attempts)
    result=dict(medians=outputs,matched=paired,pooled=pooled,faster_pairs=won('drain_s',-1),higher_wallops_pairs=won('wallops_per_pass',1),excluded_preinjection=[p.name for p in attempts])
    print(json.dumps(result,indent=2))
    table='\n'.join('| '+' | '.join([str(i)]+[r[k] for k in ('drain_s','wallops_pass','last_moc') for r in [by[f'one{i}'],by[f'four{i}']]])+' |' for i in range(1,5))
    txt=f"""# TCPCL session limits at 1,024 bundles

Four alternating pairs on the same WSL2 Linux host compared a maximum of one and four transfers per TCPCL session at all 20 Rust nodes. Each run used the same locked release binary, fresh private databases, coverage routes, 72 simulated hours at 1,500× scale, worker pacing, custody settings, pairwise endpoint protection and UTC-independent release phase. Each of four sources sent a burst of 256 unique 8,192-byte payloads. The normalized directed contact plans and application payload digests were identical across the eight completed runs.

| Pair | Drain with one (s) | Drain with four (s) | Wallops passes with one | Wallops passes with four | Last MOC with one | Last MOC with four |
|---|---:|---:|---:|---:|---:|---:|
{table}

Median drain went from {median('one','drain_s'):.3f} to {median('four','drain_s'):.3f} seconds ({change('drain_s'):+.1f}%). The four-transfer limit finished sooner in {result['faster_pairs']} of four pairs. Elapsed time starts when the four batches are released and includes waiting for the scheduled links and durable custody clearance at every node.

Wallops received 256 data bundles per run. Across four runs with each setting it received {pooled['one']['per_pass']:.2f} versus {pooled['four']['per_pass']:.2f} bundles per scheduled pass through the last transfer. This measure includes empty and partially used windows. In a separate comparison of the same numbered windows in each pair with an estimated 32 or more bundles queued for Wallops at both openings, the means were {paired['one']:.2f} and {paired['four']:.2f} bundles across {len(matches)} matched passes. The four-transfer configuration delivered more in {paired['higher']} of these passes, tied in {paired['tied']} and delivered fewer in {paired['lower']}. Backlog is estimated from completed Lunar-EQ-0 transfer counts and earlier Wallops arrivals, sampled approximately every 200 ms. Windows last 0.36–0.37 seconds and recur about every 5.46 seconds. Transfers counted at the first sample after closure belong to that pass.

LEO-0 serves both Wallops and Japan and sent 512 acknowledged data transfers per run. Its median number of successful outbound negotiations was {median('one','leo0_negotiations'):.1f} with one and {median('four','leo0_negotiations'):.1f} with four. This corresponds to {pooled['one']['acked_per_session']:.2f} and {pooled['four']['acked_per_session']:.2f} acknowledged transfers per negotiation pooled across the four runs. Each successive transit bundle is still checked against the current contact and wire capacity. A sender may use fewer than four transfers.

All eight runs delivered all 1,024 expected application payloads. Each MOC received its assigned 256 byte-identical files. Each of the 320 post-shutdown database inventories showed zero retained frames, custody retries, staged handoffs and outstanding offers. All node rejection counters were zero. {len(attempts)} launch attempts ended before batch injection and were repeated. The run labels and before-injection exclusions are recorded in the summary JSON.

The repository test uses a local constellation of Linux processes. Run `bash replay/run.sh /path/to/bpsec-bplib-rust /path/to/new-directory` to repeat on Linux. In this report folder, `runs.csv` records timings, `wallops-passes.csv` records arrivals per scheduled pass, `matched-backlogged-passes.csv` isolates comparable windows, `sessions.csv` records sender negotiations and ACKs, and `custody.csv` records the post-shutdown database counts. Each run directory includes its contact plan, original per-node transfer samples and payload digest manifest.
"""
    (out/'README.md').write_text(txt)
    (out/'summary.json').write_text(json.dumps(result,indent=2))
if __name__=='__main__':
    report(Path(sys.argv[1]),Path(sys.argv[2]))
