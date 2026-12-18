"""Configure the one-byte disposable constellation fixture without an ADU prefix."""
from pathlib import Path
import sys


def replace(path, old, new):
    code = path.read_text()
    if code.count(old) != 1:
        raise ValueError(f"Unexpected fixture in {path}")
    path.write_text(code.replace(old, new))


root = Path(sys.argv[1])
app = root / "examples/cfs_bpnode_app.rs"
host = root / "examples/support/constellation_host.rs"
# Preserve real callback delivery of the complete application payload. Use
# the decoded BP primary block to identify it even when bytes repeat.
replace(app, "            publish(bundle.payload.as_ptr(), bundle.payload.len())",
        """            constellation_host::DELIVERY_ID.with(|id| id.set((bundle.source.0, bundle.sequence)));
            publish(bundle.payload.as_ptr(), bundle.payload.len())""")
replace(host, "/// Publish the delivered plaintext", """thread_local! {
    pub(super) static DELIVERY_ID: std::cell::Cell<(u64, u64)> =
        const { std::cell::Cell::new((0, 0)) };
}

/// Publish the delivered plaintext""")
replace(host, """    if bytes.len() < 16 {
        return -1;
    }
    let source = u64::from_be_bytes(bytes[..8].try_into().unwrap());
    let seq = u64::from_be_bytes(bytes[8..16].try_into().unwrap());""",
        """    let (source, seq) = DELIVERY_ID.with(|id| id.get());
    if bytes.len() != 1 || bytes[0] != (source + seq) as u8 {
        return -1;
    }""")
replace(host, """        let mut payload = node.to_be_bytes().to_vec();
        payload.extend(seq.to_be_bytes());
        payload.extend((16..bytes).map(|i| (node + seq + i as u64) as u8));""",
        """        assert_eq!(bytes, 1);
        let payload = [(node + seq) as u8];""")
