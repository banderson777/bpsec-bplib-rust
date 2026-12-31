# SPDX-License-Identifier: Apache-2.0
"""Exercise simulated boundary failures on a disposable, already probed tree."""
import csv
import gzip
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'npr7150'))
from collect import check
from decisions import render

ROOT = Path(__file__).resolve().parents[1]/"npr7150"
CASES = {'pending_recheck': (76,), 'startup_rollback': (247, 248)}


def insert(text, anchor, hook):
    """Refuse ambiguous anchors when patching a disposable probe."""
    check(text.count(anchor) == 1, 'review injection point '+anchor)
    return text.replace(anchor, hook+'\n'+anchor)


def inject(text):
    """Install controlled listener and worker failures only in the temporary tree."""
    # The newer primary tests have their own test-only socket wrapper. Install
    # the independent adapter directly on the real listener in this private copy.
    if 'let listener = primary_checks::Listener(listener);' in text:
        gate = '''    #[cfg(all(
        test,
        feature = "ltp",
        feature = "epp",
        feature = "tcpcl",
        feature = "stcp",
        feature = "spp"
    ))]
'''
        for value in ('primary_checks::Listener(listener)', 'listener.0'):
            hook = gate + f'    let listener = {value};\n'
            check(text.count(hook) == 1, 'review test-only listener adapter')
            text = text.replace(hook, '')
        # This copy runs only the independent boundary cases. Remove the
        # unused primary test wrapper as well, without suppressing lint checks.
        start = '    /// Keep the actual bound socket'
        end = '    /// Refuse the second ingress worker'
        check(text.count(start) == text.count(end) == 1, 'test adapter extent')
        i, j = text.index(start), text.index(end)
        check(0 < i < j and 'pub(super) struct Listener' in text[i:j]
              and '__decision_log' not in text[i:j], 'test adapter contains a decision')
        text = text[:i] + text[j:]
    # Leave all instrumented decisions intact. Inject only at the boundaries.
    text = insert(text, '                if let Some(_claim) = DispatchClaim::take(&frame) {',
                  '                boundary::between_read_and_claim(&frame);')
    text = insert(text, '    if ({let mut __bits247=',
                  '    let listener = boundary::Listener(listener);')
    text = insert(text, '    let listener = std::sync::Arc::new(listener);',
                  '    let listener = listener.0;')
    text = insert(text, '        let (stop, receiver) = mpsc::channel();\n        let handle = thread::Builder::new()',
                  '''        if name == "bpnode-ingress-1" && boundary::take(boundary::Event::SecondWorker) {
            assert_eq!(self.threads.len(), 1);
            return Err(std::io::ErrorKind::WouldBlock.into());
        }''')
    return text+'\n'+(ROOT/'boundary.rs').read_text()


def ledger(sites, entries, sources):
    """Require both outcomes at each assigned site within its own scenario."""
    groups = {case:[] for case in CASES}
    for key, *event in entries:
        groups[key].append(event)
    output = io.StringIO()
    writer = csv.writer(output, lineterminator='\n')
    writer.writerow(['procedure','site','file','line','paths','witnesses'])
    for name, indexes in CASES.items():
        rows = list(csv.DictReader(io.StringIO(render(sites, groups[name], sources))))
        for index in indexes:
            r = rows[index]
            check(r['file']=='examples/cfs_bpnode_app.rs' and r['shape']=='x' and
                  r['witnesses']=='1:0/1', 'missing boundary outcome')
            writer.writerow([name,index,r['file'],r['line'],r['paths'],r['witnesses']])
    return output.getvalue()


def run(out):
    """Build and run each simulated rollback and expiry case independently."""
    work = out/'boundary'
    work.mkdir()
    probe = work/'probe'
    shutil.copytree(out/'probe',probe,ignore=shutil.ignore_patterns('target','*.db*','*.log'))
    path = probe/'examples/cfs_bpnode_app.rs'
    path.write_text(inject(path.read_text()))
    raw = work/'events'
    env = {k:v for k,v in os.environ.items() if not k.startswith(('RUST_BPNODE_','BPNODE_'))}
    env.update(DECISION_FILE=str(raw), CARGO_TARGET_DIR=str(work/'target'), CARGO_BUILD_JOBS='2',
               RUSTFLAGS='-A unused-parens', RUST_BPNODE_INGRESS_WORKERS='2')
    raw.touch(exist_ok=False)
    output = io.StringIO()
    writer = csv.writer(output, lineterminator='\n')
    with raw.open() as stream:
        for name in CASES:
            cmd = ['cargo','test','--offline','--locked','--features','epp,ltp,spp,pq',
                   '--example','cfs_bpnode_app','--','--exact','boundary::'+name]
            result = subprocess.run(cmd,cwd=probe,env=env,timeout=240,check=True,
                                    stdout=subprocess.PIPE,text=True)
            print(result.stdout,flush=True)
            check('1 passed; 0 failed' in result.stdout,name)
            for event in csv.reader(stream):
                writer.writerow([name,*event])
    with (out/'summary/decisions.csv').open() as f:
        sites=list(csv.DictReader(f))
    sources={r['file']:(out/'rust'/r['file']).read_bytes() for r in sites}
    table=ledger(sites,csv.reader(io.StringIO(output.getvalue())),sources)
    (work/'boundary.gz').write_bytes(gzip.compress(output.getvalue().encode('ascii'),mtime=0))
    (work/'boundary.csv').write_text(table)


if __name__=='__main__':
    run(Path(sys.argv[1]).resolve())
