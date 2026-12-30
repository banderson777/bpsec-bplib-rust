//! Length-prefixed STCP wire framing.
use std::io::{self, IoSlice, Read, Write};

/// Reads a four-byte big-endian STCP length followed by an encoded bundle.
/// Rejects empty frames and lengths above the configured limit before allocating.
/// After an error the caller should discard the connection.
pub fn read_stcp_frame(reader: &mut impl Read, max_len: usize) -> io::Result<Vec<u8>> {
    let mut bundle = Vec::new();
    read_stcp_frame_into(reader, max_len, &mut bundle)?;
    Ok(bundle)
}

/// Read one ION STCP bundle, ignoring up to 32 consecutive zero-length
/// keepalives. Use a deadline-bound reader so probes cannot extend a contact.
pub fn read_ion_stcp_frame(reader: &mut impl Read, max_len: usize) -> io::Result<Vec<u8>> {
    for _ in 0..=32 {
        let mut prefix = [0; 4];
        reader.read_exact(&mut prefix)?;
        if prefix != [0; 4] {
            return read_stcp_frame(&mut prefix.as_slice().chain(reader), max_len);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "too many ION keepalives",
    ))
}

/// Reads a frame into reusable storage. Clears the buffer on error.
pub fn read_stcp_frame_into(
    reader: &mut impl Read,
    max_len: usize,
    bundle: &mut Vec<u8>,
) -> io::Result<()> {
    read_reserved(
        reader,
        max_len,
        bundle,
        &crate::memory::Budget::default(),
        std::time::Duration::ZERO,
    )
    .map(drop)
}

/// Read the prefix first, then secure shared workspace before growing storage.
/// The caller holds the permit through durable admission and acknowledgment.
pub(crate) fn read_reserved(
    reader: &mut impl Read,
    max_len: usize,
    bundle: &mut Vec<u8>,
    budget: &crate::memory::Budget,
    wait: std::time::Duration,
) -> io::Result<crate::memory::Lease> {
    bundle.clear();
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid STCP frame length",
        ));
    }
    let lease = budget.reserve_wait(length, wait)?;
    bundle.try_reserve_exact(length).map_err(io::Error::other)?;
    bundle.resize(length, 0);
    if let Err(error) = reader.read_exact(bundle) {
        bundle.clear();
        return Err(error);
    }
    Ok(lease)
}

/// Writes an encoded bundle with its four-byte big-endian STCP length.
/// Rejects invalid lengths before writing. Discard a connection after an I/O error.
pub fn write_stcp_frame(writer: &mut impl Write, bundle: &[u8], max_len: usize) -> io::Result<()> {
    let length = u32::try_from(bundle.len())
        .ok()
        .filter(|_| !bundle.is_empty() && bundle.len() <= max_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid STCP frame length"))?;
    let header = length.to_be_bytes();
    let mut buffers = [IoSlice::new(&header), IoSlice::new(bundle)];
    let mut remaining = &mut buffers[..];
    while !remaining.is_empty() {
        match writer.write_vectored(remaining) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => IoSlice::advance_slices(&mut remaining, written),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compare the serialized length prefix and payload with a known frame before decoding.
    #[test]
    fn matches_wire_format_and_round_trips() {
        let mut wire = Vec::new();
        write_stcp_frame(&mut wire, b"BP", 2).unwrap();
        assert_eq!(wire, b"\0\0\0\x02BP");
        assert_eq!(read_stcp_frame(&mut wire.as_slice(), 2).unwrap(), b"BP");
    }

    /// Exercise progress across header and payload boundaries when the writer accepts short slices.
    #[test]
    fn handles_short_writes_across_frame_boundaries() {
        // Simulate partial writes to test stream framing.
        struct ShortWriter(Vec<u8>);

        impl Write for ShortWriter {
            /// Capture just a prefix on each write so the encoder must resume correctly.
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                let written = bytes.len().min(3);
                self.0.extend_from_slice(&bytes[..written]);
                Ok(written)
            }

            /// The in-memory fixture has no buffered output to flush.
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut writer = ShortWriter(Vec::new());
        write_stcp_frame(&mut writer, b"BPv7", 4).unwrap();
        assert_eq!(writer.0, b"\0\0\0\x04BPv7");
    }

    /// Ensure a failed read cannot expose stale partial data in a reused buffer.
    #[test]
    fn reuses_receive_capacity_and_clears_partial_frames() {
        let mut bundle = Vec::with_capacity(32);
        let capacity = bundle.capacity();
        let mut wire = &b"\0\0\0\x04BPv7\0\0\0\x02BP\0\0\0\x02B"[..];

        read_stcp_frame_into(&mut wire, 32, &mut bundle).unwrap();
        assert_eq!(bundle, b"BPv7");
        read_stcp_frame_into(&mut wire, 32, &mut bundle).unwrap();
        assert_eq!(bundle, b"BP");
        assert!(read_stcp_frame_into(&mut wire, 32, &mut bundle).is_err());
        assert!(bundle.is_empty());
        assert_eq!(bundle.capacity(), capacity);
    }

    /// Require errors for invalid declared lengths and premature end of stream.
    #[test]
    fn rejects_oversize_empty_and_truncated_frames() {
        for wire in [b"\0\0\0\x03".as_slice(), b"\0\0\0\0".as_slice()] {
            assert_eq!(
                read_stcp_frame(&mut &wire[..], 2).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert_eq!(
            read_stcp_frame(&mut &b"\0\0\0\x02B"[..], 2)
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        let mut wire = Vec::new();
        assert!(write_stcp_frame(&mut wire, b"BP", 1).is_err());
        assert!(wire.is_empty());
    }
}

/// Verify ION probe handling without changing the default frame contract.
#[test]
fn ion_stcp_keepalives_are_bounded_and_opt_in() {
    let mut data = vec![0; 8];
    write_stcp_frame(&mut data, b"abc", 3).unwrap();
    assert!(read_stcp_frame(&mut data.as_slice(), 3).is_err());
    assert_eq!(
        read_ion_stcp_frame(&mut data.as_slice(), 3).unwrap(),
        b"abc"
    );
    assert!(read_ion_stcp_frame(&mut data.as_slice(), 2).is_err());
    assert!(read_ion_stcp_frame(&mut &data[..13], 3).is_err());
    let err = read_ion_stcp_frame(&mut &[0u8; 132][..], 3).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[cfg(all(
    test,
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod flight_checks {
    use super::*;
    // [T498] Retry interrupted STCP framing and reject empty writes.
    #[test]
    fn reject_empty_and_resume_interrupted_header() {
        // Receive framed data from the test stream.
        #[derive(Default)]
        struct Sink {
            interrupt: bool,
            bytes: Vec<u8>,
        }
        impl Write for Sink {
            // Write the supplied bytes to the active stream and report the number consumed.
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if std::mem::take(&mut self.interrupt) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.bytes.write(buf)
            }
            // Flush pending output and propagate the underlying I/O result.
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut sink = Sink {
            interrupt: true,
            ..Default::default()
        };
        assert!(write_stcp_frame(&mut sink, &[], 1).is_err());
        assert!(sink.bytes.is_empty());
        write_stcp_frame(&mut sink, &[9], 1).unwrap();
        assert_eq!(sink.bytes, [0, 0, 0, 1, 9]);
    }
}
