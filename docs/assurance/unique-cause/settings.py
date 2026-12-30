# SPDX-License-Identifier: Apache-2.0
"""Separate, single-test processes with fixture-owned configuration and state."""
from controls import READS as PREVIOUS
SITES={102,147,239,240,575,852,1380,1512,1856}
READS={(102,3):PREVIOUS[102,3],(147,2):'transfer.as_ref().map(|t| t.admin == local)',
       (1380,2):'Some(seen[slot])'}
APPEND={
    'examples/cfs_bpnode_app.rs':'config.rs',
    'examples/support/secure_epp.rs':'role.rs',
    'examples/support/egress.rs':'pacing.rs',
    'src/combined.rs':'extension.rs',
    'src/host_custody.rs':'writer.rs',
    'src/pause.rs':'pause.rs',
}


def setting_guard(k,n,normal):
    """Restrict the endpoint predicate to the read-only legacy default branch."""
    if (k,n) in READS:
        return 'on success'
    if k in (240,575) and n==4:
        return ('std::env::var_os("RUST_BPNODE_SOURCE_NODE").is_none() && '
                'std::env::var_os("RUST_BPNODE_DESTINATION_NODE").is_none()')
    if k in (240,575) and n>1:
        return 'true'
    return normal
