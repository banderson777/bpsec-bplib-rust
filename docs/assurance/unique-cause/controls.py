# SPDX-License-Identifier: Apache-2.0
"""Targeted controls for the last distinct assignment, state and format cases."""
SITES={102,142,212,223,696,1250,1282,1339,1380,1451,1610,1682,1842,1917,1986,1993}

# A successful lookup can be recorded only when the table is not active.
# Preserve missing inputs on invalid or incomplete configuration.
READS={
    (102,3):'if native_routes::active().is_none() { alternate_peer().ok().zip(tcpcl_identities().ok()).map(|(route,ids)| route.zip(ids).is_some_and(|(r,(_,peer))| r.destination==dest && r.eid!=peer)) } else { None }',
    (212,4):'if native_routes::active().is_none() { alternate_peer().ok().map(|r| r.is_some_and(|r| r.destination==upstream.0 && r.eid==expected_peer)) } else { None }',
    (223,6):'if native_routes::active().is_none() { alternate_peer().ok().map(|r| r.is_some_and(|r| r.destination==transfer.admin.0 && r.eid==expected_peer)) } else { None }',
    # Observe pre-state. Never insert twice or perform a skipped mutation.
    (696,2):'Some(!nodes.contains(&node))',
    (1250,2):'Some(age.is_some())',
    (1282,2):'Some(!numbers.contains(&number))',
    (1339,3):'Some(!numbers.contains(&number))',
    (1380,2):'Some(seen[slot])',
    # Only a directed fixture supplies the value of this FnOnce callback.
    (1682,2):'UC_LIVE.with(|state| state.get())',
}
APPEND={'src/ltp.rs':'cancel.rs','src/epp.rs':'packet.rs','src/relay_store.rs':'record.rs',
        'src/host_custody/delivery.rs':'delivery.rs','src/tcpcl.rs':'stream.rs',
        'src/memory.rs':'capacity.rs'}


def control_guard(k,n,normal):
    """Approve only stable inputs and the specific read-only translations above."""
    if (k,n) in READS:
        return 'on success'
    if (k,n) in {(142,2),(223,5)}:
        return 'true'
    return normal
