//! Load-time STCP smoke check for native Linux x86-64 cFE.

use bpsec_bplib_rust::{read_stcp_frame, write_stcp_frame};
use std::io::{self, Write};

/// Checks the Rust framing codec and reports the outcome to the cFE loader.
///
/// Native Linux x86-64 cFE passes its library ID as a single 32-bit integer
/// argument or an equivalent single-field C aggregate. The probe ignores it.
/// Zero indicates successful initialization.
#[no_mangle]
pub extern "C" fn RustStcp_LibInit(_library_id: u32) -> i32 {
    let result = std::panic::catch_unwind(check_framing);
    if matches!(result, Ok(Ok(()))) {
        0
    } else {
        -1
    }
}

/// Round-trips known STCP wire bytes and records successful execution.
fn check_framing() -> io::Result<()> {
    let mut frame = Vec::new();
    write_stcp_frame(&mut frame, b"BP", 2)?;
    if frame != b"\0\0\0\x02BP" || read_stcp_frame(&mut frame.as_slice(), 2)? != b"BP" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "STCP self-check failed",
        ));
    }
    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "RUST_STCP: cFE library entry point passed framing self-check"
    )?;
    stdout.flush()
}

#[test]
fn cfe_library_probe_reports_success() {
    assert_eq!(RustStcp_LibInit(0), 0);
}
