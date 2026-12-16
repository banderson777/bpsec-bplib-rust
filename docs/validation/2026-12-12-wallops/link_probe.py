"""Extend the disposable ACK timing build for the Wallops and Japan links."""
from pathlib import Path
import sys

path = Path(sys.argv[1]) / "examples/cfs_bpnode_app.rs"
code = path.read_text()


def replace(old, new):
    """Fail closed if the native sender no longer has the expected call site."""
    global code
    if code.count(old) != 1:
        raise ValueError(old)
    code = code.replace(old, new)


# Use the same wall-clock starts and monotonic durations as the wire probes.
# Zero-length data distinguishes local operations from payload observations.
marker = '/// Measure completed and failed TCPCL operations on a monotonic clock'
replace(marker, '''/// Measure only the two LEO-0 outbound directions in this test.
#[cfg(feature = "tcpcl")]
fn leo_span<T>(local: &str, peer: &str, phase: &str,
    operation: impl FnOnce() -> std::io::Result<T>) -> std::io::Result<T> {
    if local == "ipn:30.0" && matches!(peer, "ipn:41.0" | "ipn:43.0") {
        probe(phase, peer, &[], operation)
    } else {
        operation()
    }
}

/// Keep the production aggregate trace enabled inside the directed span.
#[cfg(feature = "tcpcl")]
fn leo_trace<T>(local: &str, peer: &str, phase: &str,
    operation: impl FnOnce() -> std::io::Result<T>) -> std::io::Result<T> {
    leo_span(local, peer, phase, || trace_tcpcl(phase, operation))
}

''' + marker)
# The rolling session waits during refill and again when draining.
# Instrument both waits, retaining the baseline's single wait.
wait = 'trace_tcpcl("egress_wait_ccs", ||'
if code.count(wait) != (2 if 'egress_window_full' in code else 1):
    raise ValueError("Unexpected custody wait paths")
code = code.replace(wait, 'leo_trace(local_node, expected_peer, "egress_wait_ccs", ||')
for name in ('arm', 'egress_negotiate'):
    replace(f'trace_tcpcl("{name}", ||', f'leo_trace(local_node, expected_peer, "{name}", ||')
replace('if apply_offer_signals(store, &mut outstanding.borrow_mut(), &signals)? {',
        'if leo_span(local_node, expected_peer, "ccs_apply", || apply_offer_signals(store, &mut outstanding.borrow_mut(), &signals))? {')
replace('apply_transit_ccs(store, incoming, local_admin, remote, dest, time)?;',
        'leo_span(local_node, expected_peer, "ccs_transit", || apply_transit_ccs(store, incoming, local_admin, remote, dest, time))?;')
path.write_text(code)
