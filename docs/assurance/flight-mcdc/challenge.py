# SPDX-License-Identifier: Apache-2.0
"""Challenge the actual Rust rewriter and recorder on all observed syntactic forms."""
import csv
import gzip
import os
import shutil
import subprocess
import sys
from pathlib import Path
from oracle import digest, fold, read, require, save, truth

HEADER = """// SPDX-License-Identifier: Apache-2.0
// Record actual evaluation order. Each operand returns one independent input bit.
fn take(mask: usize, i: usize, order: &mut Vec<usize>) -> bool {
    order.push(i);
    matches!(mask & (1 << i), 1..)
}
"""


def fixture(sites):
    """Build representative Rust decisions, including side effects and exclusions."""
    forms=sorted({(r['kind'],r['shape']) for r in sites if r['shape']!='-'})
    lines=[HEADER]
    calls=[]
    for j,(kind,shape) in enumerate(forms):
        n=shape.count('x')
        expr=fold(shape,[f'take(mask,{i},&mut order)' for i in range(n)],
                  lambda a:f'!({a})',lambda op,a,b:f'({a} {op*2} {b})')
        body={'if':f'let answer = if {expr} {{true}} else {{false}};',
              'guard':f'let answer = match () {{ () if {expr} => true, _ => false }};',
              'while':f'let mut answer = false; while {expr} {{answer = true; break;}}',
              'logic':f'let answer = {expr};',
              'comparison':f'let answer = ({expr} as u8) == 1;'}[kind]
        lines.append(f'fn form{j}(mask:usize) {{let mut order=Vec::new(); {body} '
                     f'println!("{j},{{}},{{}},{{:?}}",mask,answer as u8,order);}}')
        calls.append(f'for mask in 0..{1<<n} {{ form{j}(mask); }}')
    lines.extend(['fn main(){'+'\n'.join(calls)+'}',
                  'const fn constant(a:bool) -> bool { if a { true } else { false } }',
                  'fn binding(a: Option<bool>){ if let Some(_v) = a {} }',
                  'fn opaque(a:bool,b:bool){if matches!(a,true if b && a) {} }',
                  '#[cfg(test)] fn test_code(a:bool){if a {} }'])
    return forms,'\n'.join(lines)+'\n'


def expected(forms):
    """Derive the expected returned value, ordered callbacks and distinct event triples."""
    outputs=[]
    observed=set()
    for j,(_,shape) in enumerate(forms):
        n=shape.count('x')
        for mask in range(1<<n):
            index=int(format(mask,f'0{n}b')[::-1],2)
            path,answer=truth(shape)[index]
            order=[i for i,bit in enumerate(path) if bit!='-']
            outputs.append(f'{j},{mask},{answer},{order}\n')
            packed=sum('-01'.index(bit)*4**i for i,bit in enumerate(path))
            observed.add((j,packed,answer))
    return ''.join(outputs).encode(),observed


def verify(sites,out):
    """Reject any dropped, extra or changed event and any observable behavior change."""
    forms,source=fixture(sites)
    program=out/'fixture.rs'
    require(program.read_text()==source,'fixture source')
    inventory=read(out/'fixture-sites.csv')
    require([(r['kind'],r['shape']) for r in inventory]==forms+[('pattern','-'),('if','x')],
            'shape or exclusion mismatch')
    require([int(r['id']) for r in inventory]==list(range(len(forms)+2)),'fixture identities')
    result,events=expected(forms)
    for name in ('original','probed'):
        data=gzip.decompress((out/(name+'.gz')).read_bytes())
        require(data==result,name+' result or order mismatch')
    with gzip.open(out/'fixture-events.gz','rt') as f:
        measured=[tuple(map(int,row)) for row in csv.reader(f)]
    require(len(measured)==len(events) and set(measured)==events,'event mismatch')
    return len(forms),len(set(s for _,s in forms)),len(result.splitlines()),len(events)


def run(src,out):
    """Run the unchanged scanner in a fresh disposable directory on AlmaLinux."""
    out.mkdir()
    (out/'examples').mkdir()
    (out/'.probe-copy').touch()
    sites=read(src/'sites.csv')
    _,source=fixture(sites)
    (out/'fixture.rs').write_text(source)
    shutil.copy(out/'fixture.rs',out/'examples/fixture.rs')
    event_path=out/'fixture-events'
    env=dict(os.environ,DECISION_FILE=str(event_path),CARGO_NET_OFFLINE='true',
             CARGO_TARGET_DIR=str(out/'target'),CARGO_BUILD_JOBS='1')
    tool=src/'rust/docs/npr7150/complexity/Cargo.toml'
    base=['--offline','--locked','--manifest-path',str(tool)]
    with (out/'tool-tests.txt').open('wb') as log:
        subprocess.run(['cargo','test',*base],env=env,cwd=out,stdout=log,check=True)
    with (out/'fixture-sites.csv').open('wb') as f:
        subprocess.run(['cargo','run',*base,'--','--probe','examples/fixture.rs'],
                       cwd=out,env=env,stdout=f,check=True)
    for name,path in [('original','fixture.rs'),('probed','examples/fixture.rs')]:
        subprocess.run(['rustc','--edition=2021','-Awarnings',path,'-o',name],cwd=out,env=env,check=True)
        data=subprocess.check_output([out/name],cwd=out,env=env,timeout=45)
        (out/(name+'.gz')).write_bytes(gzip.compress(data,mtime=0))
    (out/'fixture-events.gz').write_bytes(gzip.compress(event_path.read_bytes(),mtime=0))
    print(verify(sites,out),flush=True)


if __name__=='__main__':
    run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
