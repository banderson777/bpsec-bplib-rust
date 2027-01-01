# SPDX-License-Identifier: Apache-2.0
"""Build instrumented copies with each exact native feature selection on the build host."""
from pathlib import Path
import csv
import hashlib
import re
import sys

PIN='1a806dbad2d743b7d8a244200b241cbebada86f816367c21732945fa181e6c9b'


def annotate(work):
    """Place one retained data marker at each observation site before conditional compilation."""
    assert (work/'probe/.probe-copy').is_file()
    inventory=work/'sites.csv'
    if hashlib.sha256(inventory.read_bytes()).hexdigest()!=PIN:
        raise ValueError('unexpected discovery map')
    sites=list(csv.DictReader(inventory.open()))
    seen=set()
    for path in sorted({s['file'] for s in sites}):
        file=work/'probe'/path

        def mark(match):
            """Use plain static data. No extra branch or execution event is introduced."""
            number=int(match[1])
            if number in seen or sites[number]['file']!=path:
                raise ValueError((number,path))
            seen.add(number)
            marker=f'DTN_EFFECT_{number:04d}_END'
            return '{#[used] static WITNESS:[u8;'+str(len(marker))+']=*b"'+marker+'";'+match[0]+'}'

        code=re.sub(r'crate::__decision_log::save\((\d+),__bits\d+,__result\d+\)',mark,file.read_text())
        file.write_text(code)
    expected={int(s['id']) for s in sites if 'x' in s['shape']}
    if seen!=expected:
        raise ValueError(('marker inventory',len(seen),len(expected),sorted(seen^expected)[:12]))


def run(src,work,lanes):
    """Use the qualified build recipe, changing only the probe lint allowance."""
    import os
    annotate(work)
    recipe=(src/'docs/assurance/flight-57/compile.py').read_text()
    anchor='    for name, item in jobs:'
    if recipe.count(anchor)!=1:
        raise ValueError('unexpected recipe')
    recipe=recipe.replace(anchor,"    env['RUSTFLAGS']='-A unused-parens'\n"+anchor)
    namespace={'__name__':'instrumented_compiler'}
    exec(compile(recipe,'compile.py','exec'),namespace)
    os.chdir(work/'probe')
    namespace['run'](work/'modules',lanes)


if __name__=='__main__':
    run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve(),int(sys.argv[3]))
