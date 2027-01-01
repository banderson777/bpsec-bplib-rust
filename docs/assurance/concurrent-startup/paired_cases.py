# SPDX-License-Identifier: Apache-2.0
"""Exercise every case of the two interrupted configurations with simultaneous launches."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import threading
from unittest.mock import patch

from delay_pairs import NAMES
from observe_boot import boot, observe
from publish_native import publish


def run(core, folder, dest):
    """Record each application decision before the usual teardown, even on failure."""
    gate=threading.Barrier(2)
    current=threading.local()
    records=[]

    def synchronized(proc, stage):
        """Use the same 12 second observer from each process launch, without waiting here."""
        return observe(proc,stage,current.row)

    def task(idx, name):
        """Align case selection before staging each core. Keep peer ports held during execution."""
        work=folder/str(idx)
        for trial in range(1,11):
            for role in ('default','delivery'):
                module=work/(role+'.so')
                identity=boot.digest(module)
                for case,inputs in boot.cases(role,name.split('-')[1:]):
                    row=dict(configuration=name,role=role,module=identity,trial=trial,
                             case=case,inputs=inputs,outcome='inconclusive')
                    current.row=row
                    gate.wait(timeout=15)
                    try:
                        result=boot.launch(core,module,work,inputs)
                        row['trace']=result['trace']
                    except ValueError as exc:
                        row['error']=str(exc)
                    records.append(row)
            print(name,trial,flush=True)

    with patch.object(boot,'observe',synchronized), ThreadPoolExecutor(2) as pool:
        futures=[pool.submit(task,i,n) for i,n in enumerate(NAMES,2)]
        for future in futures:
            future.result()
    publish(records,dest)


if __name__=='__main__':
    run(*(Path(arg).resolve() for arg in sys.argv[1:]))
