# SPDX-License-Identifier: Apache-2.0
"""GPU-enabled host qualification. Never merge events from different builds."""
import csv
import gzip
import io
import re
import subprocess
import sys
from pathlib import Path
import decisions
import endpoint
from collect import check

MODES = {
    'software': ('serial', {}),
    'single': ('serial', dict(CUDA_GCM='1')),
    'batch': ('pipeline', dict(CUDA_GCM='1', GCM_BATCH='1', GCM_BATCH_SIZE='8')),
    'split': ('pipeline', dict(CUDA_GCM='1', GCM_BATCH='1', GCM_STREAMS='2',
                               SEGMENT_BYTES='1048576', GCM_BATCH_SIZE='8')),
    'retry': ('ack-reset', dict(CUDA_GCM='1', GCM_BATCH='1', GCM_STREAMS='2')),
}


def counters(text):
    """Recompute per-mode counts from the captured counter lines."""
    output = io.StringIO()
    writer = csv.writer(output, lineterminator='\n')
    writer.writerow('mode records bytes_each receipts eof tx_targets rx_targets tx_launches rx_launches tx_splits rx_splits replay'.split())
    blocks = text.split('MODE ')
    check(not blocks[0] and len(blocks) == len(MODES)+1, 'GPU case inventory')
    for block, (name, (_, settings)) in zip(blocks[1:], MODES.items(), strict=True):
        lines = block.splitlines()
        size = int(settings.get('SEGMENT_BYTES', '4096'))
        check(lines[0] == name and lines[-1] == f'OK 18 {size} 18 1', 'GPU receipts')
        metrics = {}
        replay = 0
        for line in lines[1:-1]:
            if line == 'CUDA_GCM replay=0':
                replay += 1
                continue
            m = re.fullmatch(r'CUDA_(GCM|LAUNCHES|SPLITS) (tx|rx)=([0-9]+)', line)
            check(m is not None and (m[1],m[2]) not in metrics, 'unexpected CUDA counter')
            metrics[(m[1],m[2])] = int(m[3])
        expected = [] if name == 'software' else ['GCM','LAUNCHES']
        if 'GCM_STREAMS' in settings:
            expected.append('SPLITS')
        check(set(metrics) == {(k,d) for k in expected for d in ('tx','rx')}, 'missing CUDA counter')
        check(replay == int(name == 'retry'), 'wrong replay count')
        for d in ('tx','rx'):
            if expected:
                check(metrics['GCM',d] >= 38 and metrics['LAUNCHES',d] > 0,'device work missing')
            if name == 'split':
                check(metrics['SPLITS',d] > 0, 'no split on ' + d)
        writer.writerow([name,18,size,18,1,*[metrics.get((k,d),0)
                         for k in ('GCM','LAUNCHES','SPLITS') for d in ('tx','rx')],replay])
    return output.getvalue()


def ledger(sites,events,src):
    table = decisions.render(sites,events,src)
    result = io.StringIO()
    rows = csv.DictReader(io.StringIO(table))
    writer = csv.DictWriter(result,fieldnames=rows.fieldnames,lineterminator='\n')
    writer.writeheader()
    for row in rows:
        if row['file'] == 'examples/full_endpoint.rs':
            writer.writerow(row)
    return result.getvalue()


def run(out):
    exe = out/'target/release/examples/full_endpoint'
    lines = []
    for name in MODES:
        proc = subprocess.run([sys.executable,__file__,name,exe],capture_output=True,
                              text=True,timeout=120)
        (out/(name+'.log')).write_text(proc.stderr+proc.stdout)
        check(proc.returncode==0, 'check private log for '+name)
        lines.append('MODE '+name)
        lines.extend(line for line in proc.stderr.splitlines()
                     if line.startswith(('CUDA_GCM ', 'CUDA_LAUNCHES ', 'CUDA_SPLITS ')))
        lines.append(proc.stdout.strip())
    text = '\n'.join(lines)+'\n'
    (out/'cuda.txt').write_text(text)
    (out/'cuda.csv').write_text(counters(text))
    with (out/'sites.csv').open() as f:
        sites=list(csv.DictReader(f))
    src={r['file'] for r in sites}
    data = (out/'events').read_bytes()
    result=ledger(sites,csv.reader(io.StringIO(data.decode('ascii'))),
                  {p:Path(p).read_bytes() for p in src})
    (out/'cuda_decisions.csv').write_text(result)
    (out/'cuda.gz').write_bytes(gzip.compress(data,mtime=0))


if __name__ == '__main__':
    if len(sys.argv)==2:
        run(Path(sys.argv[1]).resolve())
    else:
        mode, settings = MODES[sys.argv[1]]
        result = endpoint.exercise(Path(sys.argv[2]).resolve(),mode,
                                   {'BPNODE_'+k:v for k,v in settings.items()})
        check(result[-1]=='ok','incomplete transfer')
        print('OK',result[1],result[2],result[4],result[5])
