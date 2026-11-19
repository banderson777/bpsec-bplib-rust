//! TCPCLv4 startup for the legacy BPNode lab's loopback profile.

use std::io::{self, Read, Write};

const CONTACT: [u8; 6] = *b"dtn!\x04\0";

/// Limits and identity advertised during session initialization.
#[derive(Debug, Eq, PartialEq)]
pub struct SessionInit {
    pub keepalive_seconds: u16,
    pub segment_mru: u64,
    pub transfer_mru: u64,
    pub node_id: String,
}

/// Exchanges contact headers and session parameters and returns the peer's
/// advertisement. The caller supplies a bounded stream and discards it on error.
/// This lab profile uses plain TCP and empty session extension lists.
pub fn handshake(
    stream: &mut (impl Read + Write),
    active: bool,
    local: &SessionInit,
) -> io::Result<SessionInit> {
    let id = local.node_id.as_bytes();
    let length = u16::try_from(id.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    if local.segment_mru == 0 || local.transfer_mru == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut init = [0; 21];
    init[0] = 7;
    init[1..3].copy_from_slice(&local.keepalive_seconds.to_be_bytes());
    init[3..11].copy_from_slice(&local.segment_mru.to_be_bytes());
    init[11..19].copy_from_slice(&local.transfer_mru.to_be_bytes());
    init[19..].copy_from_slice(&length.to_be_bytes());
    let send_init = |stream: &mut dyn Write| -> io::Result<()> {
        stream.write_all(&init)?;
        stream.write_all(id)?;
        stream.write_all(&[0; 4])?;
        stream.flush()
    };
    if active {
        stream.write_all(&CONTACT)?;
        stream.flush()?;
    }
    let mut header = [0; 6];
    stream.read_exact(&mut header)?;
    if header != CONTACT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported TCPCLv4 contact header",
        ));
    }
    if active {
        send_init(stream)?;
    } else {
        stream.write_all(&CONTACT)?;
        stream.flush()?;
    }
    let peer = read_init(stream)?;
    if !active {
        send_init(stream)?;
    }
    Ok(peer)
}

/// Reads one session advertisement, rejecting unsupported extensions.
fn read_init(stream: &mut impl Read) -> io::Result<SessionInit> {
    let mut fixed = [0; 21];
    stream.read_exact(&mut fixed)?;
    let segment_mru = u64::from_be_bytes(fixed[3..11].try_into().unwrap());
    let transfer_mru = u64::from_be_bytes(fixed[11..19].try_into().unwrap());
    if fixed[0] != 7 || segment_mru == 0 || transfer_mru == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid session init",
        ));
    }
    let mut node = vec![0; usize::from(u16::from_be_bytes([fixed[19], fixed[20]]))];
    stream.read_exact(&mut node)?;
    let mut extensions = [0; 4];
    stream.read_exact(&mut extensions)?;
    if extensions != [0; 4] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported session extensions",
        ));
    }
    let node_id = String::from_utf8(node)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok(SessionInit {
        keepalive_seconds: u16::from_be_bytes([fixed[1], fixed[2]]),
        segment_mru,
        transfer_mru,
        node_id,
    })
}

/// Sends one nonempty bundle in a complete segment and verifies its cumulative ACK.
///
/// This lab operation assumes the peer sends the transfer ACK as its next message.
/// The caller assigns an unused transfer ID, configures socket timeouts, and
/// discards the session after any framing or I/O error.
pub fn send_single_segment(
    stream: &mut (impl Read + Write),
    peer: &SessionInit,
    transfer_id: u64,
    bundle: &[u8],
) -> io::Result<()> {
    let length = u64::try_from(bundle.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    if length == 0 || length > peer.segment_mru.min(peer.transfer_mru) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bundle exceeds single-segment limits",
        ));
    }

    send_segments(stream, transfer_id, bundle, bundle.len())
}

/// Sends a bundle in ordered segments, validating each cumulative ACK.
/// The caller selects a nonzero segment cap at or below its desired local limit.
/// This operation expects only ACK messages until the transfer completes.
pub fn send_bundle(
    stream: &mut (impl Read + Write),
    peer: &SessionInit,
    transfer_id: u64,
    segment_cap: usize,
    bundle: &[u8],
) -> io::Result<()> {
    let length = u64::try_from(bundle.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let peer_cap = usize::try_from(peer.segment_mru).unwrap_or(usize::MAX);
    let cap = segment_cap.min(peer_cap);
    if cap == 0 || length == 0 || length > peer.transfer_mru {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid segmented transfer limits",
        ));
    }
    send_segments(stream, transfer_id, bundle, cap)
}

/// Writes segment headers and checks acknowledgements in transfer order.
fn send_segments(
    stream: &mut (impl Read + Write),
    transfer_id: u64,
    bundle: &[u8],
    cap: usize,
) -> io::Result<()> {
    let id = transfer_id.to_be_bytes();
    let mut sent = 0;
    for segment in bundle.chunks(cap) {
        let first = sent == 0;
        sent += segment.len();
        let flags = (u8::from(first) << 1) | u8::from(sent == bundle.len());
        let mut header = [0; 22];
        header[..2].copy_from_slice(&[1, flags]);
        header[2..10].copy_from_slice(&id);
        let length_offset = if first { 14 } else { 10 };
        header[length_offset..length_offset + 8]
            .copy_from_slice(&(segment.len() as u64).to_be_bytes());
        stream.write_all(&header[..length_offset + 8])?;
        stream.write_all(segment)?;
        stream.flush()?;

        let mut prefix = [0; 2];
        stream.read_exact(&mut prefix)?;
        if prefix != [2, flags] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected segment ACK flags",
            ));
        }
        let mut acknowledged = [0; 16];
        stream.read_exact(&mut acknowledged)?;
        if acknowledged[..8] != id || acknowledged[8..] != (sent as u64).to_be_bytes() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "transfer ACK ID or length mismatch",
            ));
        }
    }
    Ok(())
}

/// Receives one complete segment and acknowledges its transfer ID and byte count.
///
/// The caller sets socket timeouts and a local allocation limit, and owns
/// application validation of the returned bundle. Discard the session on error.
pub fn receive_single_segment(
    stream: &mut (impl Read + Write),
    local: &SessionInit,
    max_bundle_bytes: usize,
) -> io::Result<(u64, Vec<u8>)> {
    let mut prefix = [0; 2];
    stream.read_exact(&mut prefix)?;
    if prefix != [1, 3] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected complete transfer segment",
        ));
    }
    let mut fields = [0; 12];
    stream.read_exact(&mut fields)?;
    let id = u64::from_be_bytes(fields[..8].try_into().unwrap());
    if fields[8..] != [0; 4] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported transfer extensions",
        ));
    }
    let mut length_bytes = [0; 8];
    stream.read_exact(&mut length_bytes)?;
    let wire_length = u64::from_be_bytes(length_bytes);
    let length = usize::try_from(wire_length)
        .ok()
        .filter(|length| *length != 0 && *length <= max_bundle_bytes)
        .filter(|_| wire_length <= local.segment_mru.min(local.transfer_mru))
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "segment exceeds local limits")
        })?;

    let mut bundle = Vec::new();
    bundle.try_reserve_exact(length).map_err(io::Error::other)?;
    bundle.resize(length, 0);
    stream.read_exact(&mut bundle)?;

    let mut ack = [0; 18];
    ack[..2].copy_from_slice(&[2, 3]);
    ack[2..10].copy_from_slice(&fields[..8]);
    ack[10..].copy_from_slice(&length_bytes);
    stream.write_all(&ack)?;
    stream.flush()?;
    Ok((id, bundle))
}
