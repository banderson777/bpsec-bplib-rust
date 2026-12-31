# SPDX-License-Identifier: Apache-2.0
"""Check fresh native boot outcomes without requiring historical failures to repeat."""
from pathlib import Path
import sys
from native_assessment import ANOMALY, ROLES, check, check_case, check_image, configs, unpack


def inspect(out):
    """Keep failures from initial boots and retries visible even when other boots pass."""
    modules=unpack(out/'images.json.gz')
    check(set(modules)==set(configs()),'configuration set')
    errors=[]
    total=0
    for name,image in modules.items():
        for role in ROLES:
            try:
                cases=check_image(name,role,image[role])
                total+=len(cases)
                check('unexpected-exit' not in cases.values(), 'application exited')
            except ValueError as exc:
                errors.append((name,role,str(exc)))
    repeats=unpack(out/'retry.json.gz')
    check(repeats['module']==modules[ANOMALY]['delivery']['sha256'],'repeat identity')
    check([b['attempt'] for b in repeats['attempts']]==list(range(1,51)), 'repeat inventory')
    for row in repeats['attempts']:
        try:
            check(check_case('ltp',row,'delivery',{'ltp'})=='ready','repeat failure')
        except ValueError as exc:
            errors.append((ANOMALY,row['attempt'],str(exc)))
    for error in errors:
        print(error)
    check(total==996 and not errors,'unresolved boot results')
    print(total,'initial boots and 50 additional LTP boots verified')


if __name__=='__main__':
    inspect(Path(sys.argv[1]))
