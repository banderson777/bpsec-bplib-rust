//! Load-time STCP smoke check for native Linux x86-64 cFE.

#[cfg(not(test))]
use bpsec_bplib_rust::read_stcp_frame;
use bpsec_bplib_rust::write_stcp_frame;
#[cfg(test)]
use codec_fault::read_stcp_frame;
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
    #[cfg(test)]
    codec_fault::after_encode(&mut frame);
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

// [T366] Report successful framing through the cFE load entry point.
#[test]
fn cfe_library_probe_reports_success() {
    assert_eq!(RustStcp_LibInit(0), 0);
}

// Supplemental recovery qualification.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod recovery_checks {
    use super::*;
    // [T578] Return the loader failure code on a failed output device.
    #[test]
    fn loader_reports_output_failure() {
        if std::env::var_os("STCP_FULL_DEVICE").is_some() {
            use std::os::fd::{AsFd, AsRawFd};
            let saved = std::io::stdout().as_fd().try_clone_to_owned().unwrap();
            let full = std::fs::File::options()
                .write(true)
                .open("/dev/full")
                .unwrap();
            // SAFETY: Only this isolated child test uses stdout. Both files live until restoration.
            let replace = |fd| assert_eq!(unsafe { libc::dup2(fd, libc::STDOUT_FILENO) }, 1);
            replace(full.as_raw_fd());
            let rc = RustStcp_LibInit(0);
            replace(saved.as_raw_fd());
            assert_eq!(rc, -1);
            return;
        }
        assert_eq!(RustStcp_LibInit(0), 0);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("loader_reports_output_failure")
            .env("STCP_FULL_DEVICE", "1")
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }
}

#[cfg(test)]
mod codec_fault {
    use super::*;

    thread_local! {
        static ENCODE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static DECODE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Perturb the wire image only after the real encoder completed.
    pub(super) fn after_encode(frame: &mut [u8]) {
        if ENCODE.replace(false) {
            frame[4] ^= 1;
        }
    }

    /// Model incorrect decoder output for one valid self-test input.
    pub(super) fn read_stcp_frame(reader: &mut impl io::Read, limit: usize) -> io::Result<Vec<u8>> {
        let mut data = bpsec_bplib_rust::read_stcp_frame(reader, limit)?;
        if DECODE.replace(false) {
            data[0] ^= 1;
        }
        Ok(data)
    }

    /// [T633] A failed codec self-check must reject library initialization on either fault.
    #[test]
    fn reject_bad_codec_outputs() {
        ENCODE.set(true);
        assert_eq!(RustStcp_LibInit(0), -1);
        assert!(!ENCODE.get());
        DECODE.set(true);
        assert_eq!(RustStcp_LibInit(0), -1);
        assert!(!DECODE.get());
    }
}
