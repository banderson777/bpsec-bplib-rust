//! Transport primitives for the Rust DTN integration.

pub mod bib;
pub mod bpsec;
pub mod bundle;
pub mod combined;
pub mod connection;
pub mod custody;
pub mod relay_store;
pub mod status;
pub mod tcpcl;

use std::io::{self, Read, Write};

/// Reads a four-byte big-endian STCP length followed by an encoded bundle.
/// Rejects empty frames and lengths above the configured limit before allocating.
/// After an error the caller should discard the connection.
pub fn read_stcp_frame(reader: &mut impl Read, max_len: usize) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid STCP frame length",
        ));
    }
    let mut bundle = Vec::new();
    bundle.try_reserve_exact(length).map_err(io::Error::other)?;
    bundle.resize(length, 0);
    reader.read_exact(&mut bundle)?;
    Ok(bundle)
}

/// Writes an encoded bundle with its four-byte big-endian STCP length.
/// Rejects invalid lengths before writing. Discard a connection after an I/O error.
pub fn write_stcp_frame(writer: &mut impl Write, bundle: &[u8], max_len: usize) -> io::Result<()> {
    let length = u32::try_from(bundle.len())
        .ok()
        .filter(|_| !bundle.is_empty() && bundle.len() <= max_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid STCP frame length"))?;
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_wire_format_and_round_trips() {
        let mut wire = Vec::new();
        write_stcp_frame(&mut wire, b"BP", 2).unwrap();
        assert_eq!(wire, b"\0\0\0\x02BP");
        assert_eq!(read_stcp_frame(&mut wire.as_slice(), 2).unwrap(), b"BP");
    }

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
