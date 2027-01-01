# SPDX-License-Identifier: Apache-2.0
"""Exercise exported Rust operations on a fresh, private store outside cFE."""
import ctypes as c
import os
import sys
from pathlib import Path


class Usage(c.Structure):
    """Rust repr(C) storage housekeeping result."""
    _fields_=[('database',c.c_int64),('bundles',c.c_int64),('count',c.c_uint32)]


def test_module(module):
    """Check boundary behavior, command dispatch, durable admission and unavailable media."""
    library=c.CDLL(module,mode=os.RTLD_LAZY|os.RTLD_LOCAL)
    u32,u64=c.c_uint32,c.c_uint64

    def call(name,returns,*args):
        """Specify the exact ABI for every foreign call."""
        function=getattr(library,'RustBpNode_'+name)
        function.restype=returns
        function.argtypes=args
        return function

    def require(value):
        """Keep checks active even under optimized Python."""
        if not value:
            raise ValueError('unexpected native result')

    dispatch=call('Dispatch',c.c_bool,u32)
    for command in [0,1,2,3,4,5,6,255]:
        require(dispatch(command)==(command==2))
        call('ResetCounter',None,u32)(command)
    get=call('TcpclBundleLimit',u32)
    maximum=get()
    for limit,valid in [(0,False),(1,True),(maximum,True),(2**32-1,False)]:
        require(call('SetTcpclBundleLimit',c.c_bool,u32)(limit)==valid)
    require(get()==maximum)
    dest=call('ContactDestination',u64,u32,u32,u64)
    require(dest(0,0,43)==43 and dest(0,1,43)==0)
    usage=call('StorageUsage',Usage)
    era=call('AdvanceBootEra',u32)
    require(usage().count==0 and era()==1 and era()==2)
    admit=call('Admit',c.c_bool,c.c_char_p,c.c_size_t,u64,u64)
    data=b'x'*65537
    for length in [0,65537]:
        require(not admit(data,length,42,43))
    for lifetime in ['0','invalid']:
        os.environ['RUST_BPNODE_ADU_LIFETIME_MS']=lifetime
        require(not admit(data,32,42,43))
    del os.environ['RUST_BPNODE_ADU_LIFETIME_MS']
    require(admit(data,32,42,43))
    os.environ['RUST_BPNODE_ADU_LIFETIME_MS']='60000'
    require(admit(data,1,42,43))
    clean=call('CleanStorage',None)
    clean()
    require(usage().count==2 and era()==3)
    Path('rust-bpnode-in.db').mkdir(exist_ok=True)
    require(usage().database<0)
    clean()
    for direction in ('Ingress','Egress'):
        call('Stop'+direction,None)()


if __name__=='__main__':
    test_module(sys.argv[1])
