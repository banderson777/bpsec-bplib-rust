//! Rust work step called by the native cFE application shim.

use bpsec_bplib_rust::{read_stcp_frame, write_stcp_frame};

/// Validates an STCP frame round trip and returns zero on success.
/// Catches Rust panics before control returns to the cFE application task.
#[no_mangle]
pub extern "C" fn RustStcp_AppStep() -> i32 {
    let result = std::panic::catch_unwind(|| {
        let mut frame = Vec::new();
        write_stcp_frame(&mut frame, b"DTN", 3).is_ok()
            && frame == b"\0\0\0\x03DTN"
            && read_stcp_frame(&mut frame.as_slice(), 3).is_ok_and(|payload| payload == b"DTN")
    });
    if matches!(result, Ok(true)) {
        0
    } else {
        -1
    }
}
