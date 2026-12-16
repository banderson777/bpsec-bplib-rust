"""Insert identical timing probes in disposable host copies only."""
import sys
from pathlib import Path

path = Path(sys.argv[1]) / "examples/cfs_bpnode_app.rs"
source = path.read_text()


def replace(pattern, replacement):
    """Keep the experiment fail-closed if the native worker source changes."""
    global source
    assert source.count(pattern) == 1, pattern
    source = source.replace(pattern, replacement)


marker = "/// Measure completed and failed TCPCL operations on a monotonic clock"
replace(marker, '''/// Pair the exact transmitted wire with the peer commit on one host.
#[cfg(feature = "tcpcl")]
fn probe<T>(phase: &str, peer: &str, wire: &[u8], op: impl FnOnce()->std::io::Result<T>) -> std::io::Result<T> {
    use sha2::{Digest,Sha256};
    let digest = Sha256::digest(wire);
    let start=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_micros();
    let clock = Instant::now();
    let result = op();
    let us = clock.elapsed().as_micros();
    eprintln!("ACK_SPAN {} {} {:x} {} {} {} {}", phase, peer, digest, start, us, wire.len(), result.is_ok());
    result
}

''' + marker)
if 'trace_tcpcl("arm"' not in source:
    replace('let offer = CustodyOffer::arm(store, frame, bundle, transfer, now, expected_peer)?;',
            'let offer = trace_tcpcl("arm", || CustodyOffer::arm(store, frame, bundle, transfer, now, expected_peer))?;')
# Keep the sender intact. The baseline owns a socket and the rolling
# sender borrows a stream. Its local variable named probe shadows the module function.
start = '        trace_tcpcl("egress_ack", || {'
if source.count(start) != 1:
    raise ValueError("Expected exactly one outgoing data ACK span")
span = start + source.split(start)[1].split('        })?;', 1)[0] + '        })?;'
if span.count('duplex.send_with_commit(') != 1 or 'wire,' not in span:
    raise ValueError("Unexpected outgoing transfer")
replace(span, '        self::probe("ack", expected_peer, wire, || ' + span.strip()[:-2] + ')?;')
replace('            admit_tcpcl_wire(\n                store,', '            self::probe("commit", &peer.node_id, wire, || admit_tcpcl_wire(\n                store,')
replace('                &mut duplex_reply,\n            )\n        };', '                &mut duplex_reply,\n            ))\n        };')
path.write_text(source)
