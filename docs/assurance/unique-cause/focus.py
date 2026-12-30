# SPDX-License-Identifier: Apache-2.0
"""Second pass for read-only accessors, fixed launch settings and directed controls."""

# Only these original sites are tapped. No crypto operation, queue or store
# mutation, partial parser, volatile input, clock or transport is replayed here.
SITES=set(map(int,"""
52 57 121 147 190 191 192 197 215 235 239 258 341 344 407
582 605 646 653 687 747 771 806 817 822 823 831 834 838 846
887 889 892 942 963 1596 1635 1654 1766 1779 1780 1828 1843 1845
""".split()))

# Bind these optional results only on success. Errors remain unknown.
OPTION={
    (147,2):'transfer.as_ref().map(|t| t.admin == local)',
    (197,2):'additional_ingress_peers().ok().map(|list| list.iter().any(|id| id == peer))',
    (215,2):'tcpcl_admin_eid(local_node).ok().map(|eid| bundle.destination.0 != eid.0)',
    (806,4):'address("RUST_BPNODE_PEER").ok().map(|addr| ip != *addr.ip())',
    (823,2):'legacy_ccs().ok().map(|v| v.is_some())',
    (823,3):'expiration_report_node().ok().map(|v| v.is_some())',
    (831,3):'custody_retry_ms().ok().map(|ms| ms < 1000)',
    (834,3):'custody_retry_ms().ok().map(|ms| ms < 1000)',
    (834,4):'native_packet::ltp_options().ok().map(|o| o.one_way_ms != 0)',
    (838,3):'handoff_interval(relay).ok().map(|t| t.is_zero())',
    (838,4):'native_packet::ltp_options().ok().map(|o| o.one_way_ms != 0)',
    (942,3):'handoff_interval(true).ok().map(|t| t.is_zero())',
}

# Use a borrowed equivalent for a consuming predicate. At 1779/1780
# Receipt::previous_part may subtract one only for a nonzero serial.
CONDITIONAL={
    (1779,2):'self.reply.as_ref().is_none_or(|x| x.serial != 0)',
    (1780,2):'r.serial != 0',
    (344,2):'records.iter().all(|(i, _)| *i != usize::MAX)',
    (341,3):'true',
}


def focused_guard(k,n,normal):
    """Specify the precondition for the second, separately scored campaign."""
    if n==1 or k not in SITES:
        return None
    if (k,n) in OPTION:
        return 'on success'
    return CONDITIONAL.get((k,n),normal or 'true')
