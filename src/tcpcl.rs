//! TCPCLv4 startup for the legacy BPNode lab's loopback profile.

use crate::memory::{Budget, Lease};
use std::io::{self, Read, Write};

const CONTACT: [u8; 6] = *b"dtn!\x04\0";

/// Limits and identity advertised during session initialization.
#[derive(Debug, Eq, PartialEq)]
pub struct SessionInit {
    /// Advertised keepalive interval in seconds. Zero disables keepalives.
    pub keepalive_seconds: u16,
    /// Maximum segment data length the advertising side can receive in bytes.
    pub segment_mru: u64,
    /// Maximum complete transfer size the advertising side can receive in bytes.
    pub transfer_mru: u64,
    /// Advertised node EID. Plaintext negotiation alone does not authenticate it.
    pub node_id: String,
}

/// Exchanges contact headers and session parameters and returns the peer's
/// advertisement. The caller supplies a bounded stream and discards it on error.
/// The plaintext lab advertises CAN_TLS=0. A peer offering TLS negotiates
/// plaintext only if its own security policy permits that outcome.
pub fn handshake(
    stream: &mut (impl Read + Write),
    active: bool,
    local: &SessionInit,
) -> io::Result<SessionInit> {
    exchange_contact(stream, active, false)?;
    exchange_session(stream, active, local)
}

/// Exchange the cleartext contact headers before either TLS or SESS_INIT.
pub(crate) fn exchange_contact(
    stream: &mut (impl Read + Write),
    active: bool,
    tls: bool,
) -> io::Result<bool> {
    let mut ours = CONTACT;
    ours[5] = u8::from(tls);
    if active {
        stream.write_all(&ours)?;
        stream.flush()?;
    }
    let mut header = [0; 6];
    stream.read_exact(&mut header)?;
    if header[..5] != CONTACT[..5] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported TCPCLv4 contact header",
        ));
    }
    if !active {
        stream.write_all(&ours)?;
        stream.flush()?;
    }
    Ok(header[5] & 1 != 0)
}

/// Negotiate TCPCL parameters over the transport selected by the contact headers.
pub(crate) fn exchange_session(
    stream: &mut (impl Read + Write),
    active: bool,
    local: &SessionInit,
) -> io::Result<SessionInit> {
    let id = local.node_id.as_bytes();
    let length = u16::try_from(id.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    if local.segment_mru == 0 || local.transfer_mru == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // Send SESS_INIT as a single record. A second small socket write can
    // wait for a delayed ACK while the peer is still waiting for the EID.
    // The validated u16 length bounds this local advertisement to 65,560 bytes.
    let mut init = vec![0; 25 + id.len()];
    init[0] = 7;
    init[1..3].copy_from_slice(&local.keepalive_seconds.to_be_bytes());
    init[3..11].copy_from_slice(&local.segment_mru.to_be_bytes());
    init[11..19].copy_from_slice(&local.transfer_mru.to_be_bytes());
    init[19..21].copy_from_slice(&length.to_be_bytes());
    init[21..21 + id.len()].copy_from_slice(id); // Final four extension bytes stay zero.
    let send_init = |stream: &mut dyn Write| -> io::Result<()> {
        stream.write_all(&init)?;
        stream.flush()
    };
    if active {
        send_init(stream)?;
    }
    let peer = read_init(stream)?;
    if !active {
        send_init(stream)?;
    }
    Ok(peer)
}

/// Reads one session advertisement, rejecting unsupported extensions.
fn read_init(stream: &mut (impl Read + Write)) -> io::Result<SessionInit> {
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
    if read_extensions(stream, false)?.critical {
        stream.write_all(&[5, 0, 4])?; // SESS_TERM, Contact Failure.
        stream.flush()?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "critical session extension",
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

/// Parse RFC 9174 extension items inside the advertised byte boundary.
/// Discard unknown values by streaming them, independent of their wire size.
#[derive(Default)]
struct Extensions {
    critical: bool,
    length: Option<u64>,
}

/// Read exactly one length-bounded extension list. Interpret Transfer Length only on transfers.
fn read_extensions(stream: &mut impl Read, transfer: bool) -> io::Result<Extensions> {
    let mut size = [0; 4];
    stream.read_exact(&mut size)?;
    let mut items = stream.take(u64::from(u32::from_be_bytes(size)));
    let mut result = Extensions::default();
    while items.limit() != 0 {
        let mut header = [0; 5];
        items.read_exact(&mut header)?;
        let kind = u16::from_be_bytes([header[1], header[2]]);
        let len = u64::from(u16::from_be_bytes([header[3], header[4]]));
        if len > items.limit() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "extension exceeds item list",
            ));
        }
        if transfer && kind == 1 {
            if len != 8 || result.length.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Transfer Length extension",
                ));
            }
            let mut total = [0; 8];
            items.read_exact(&mut total)?;
            result.length = Some(u64::from_be_bytes(total));
        } else {
            result.critical |= header[0] & 1 != 0;
            if io::copy(&mut items.by_ref().take(len), &mut io::sink())? != len {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
    Ok(result)
}

// Acknowledge the peer's session termination before closing the contact.
fn ack_termination(stream: &mut (impl Read + Write)) -> io::Result<()> {
    let mut term = [0; 2];
    stream.read_exact(&mut term)?;
    if term[0] & 1 == 0 {
        stream.write_all(&[5, 1, term[1]])?;
        stream.flush()?;
    }
    Ok(())
}
/// Read a transfer message without consuming the next message after a single-byte
/// KEEPALIVE. Complete a peer-initiated termination before returning to the caller.
fn transfer_prefix(stream: &mut (impl Read + Write)) -> io::Result<[u8; 2]> {
    loop {
        let mut kind = [0];
        stream.read_exact(&mut kind)?;
        match kind[0] {
            4 => continue,
            1..=3 => {
                let mut flags = [0];
                stream.read_exact(&mut flags)?;
                return Ok([kind[0], if kind[0] == 3 { flags[0] } else { flags[0] & 3 }]);
            }
            5 => {
                ack_termination(stream)?;
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            6 => {
                let mut reject = [0; 2];
                stream.read_exact(&mut reject)?;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer rejected TCPCL message",
                ));
            }
            other => {
                stream.write_all(&[6, if other == 7 { 3 } else { 1 }, other])?;
                stream.flush()?;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected TCPCL message",
                ));
            }
        }
    }
}

/// A commit callback may return this typed cause only after a temporary
/// storage conflict with no admitted data. Other errors end the exchange.
#[derive(Debug)]
pub struct StorageBusy;

impl std::fmt::Display for StorageBusy {
    /// Describe the recoverable local admission failure.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TCPCL admission storage busy")
    }
}
impl std::error::Error for StorageBusy {}

/// Refuse the identified transfer. Framing errors still end the contact.
fn refuse(stream: &mut impl Write, id: u64, reason: u8) -> io::Result<()> {
    let mut refusal = [0; 10];
    refusal[..2].copy_from_slice(&[3, reason]);
    refusal[2..].copy_from_slice(&id.to_be_bytes());
    stream.write_all(&refusal)?;
    stream.flush()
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

    send_segments(stream, transfer_id, bundle, bundle.len(), None)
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
    let cap = segment_size(peer, segment_cap, bundle)?;
    send_segments(stream, transfer_id, bundle, cap, None)
}

/// Validate the negotiated transfer and segment limits for either transmit mode.
fn segment_size(peer: &SessionInit, segment_cap: usize, bundle: &[u8]) -> io::Result<usize> {
    let length = u64::try_from(bundle.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let peer_cap = usize::try_from(peer.segment_mru).unwrap_or(usize::MAX);
    let cap = segment_cap.min(peer_cap);
    if cap == 0 || length == 0 || length > peer.transfer_mru {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid segmented transfer limits",
        ));
    }
    Ok(cap)
}

/// Bounded receive state for a contact that can send in both directions.
#[derive(Default)]
pub struct DuplexInbox {
    transfer: InboundTransfer,
    ready: std::collections::VecDeque<Received>,
}

/// Keep queued transfers charged until ownership passes to the caller.
struct Received(u64, Vec<u8>, Lease);
impl Received {
    /// Transfer ownership to the consumer and retire the duplex queue charge.
    fn into_parts(self) -> (u64, Vec<u8>) {
        let Self(id, bytes, _permit) = self;
        (id, bytes)
    }
}

impl DuplexInbox {
    /// Apply the same pool to partial and complete transfers on this contact,
    /// including reverse traffic while an outbound transfer is awaiting ACK.
    pub fn with_budget(budget: &Budget) -> Self {
        Self {
            transfer: InboundTransfer {
                budget: budget.clone(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// A dedicated ingress worker can defer a fresh transfer briefly instead
    /// of refusing it immediately. Never enable this on an outbound session
    /// holding a data reservation. Growth of a partial transfer never waits.
    pub fn with_ingress_wait(budget: &Budget, wait: std::time::Duration) -> Self {
        let mut inbox = Self::with_budget(budget);
        inbox.transfer.admission_wait = wait;
        inbox
    }

    /// Return an already received bundle or continue reading its segments.
    pub fn receive(
        &mut self,
        stream: &mut (impl Read + Write),
        local: &SessionInit,
        limit: usize,
    ) -> io::Result<(u64, Vec<u8>)> {
        if let Some(bundle) = self.ready.pop_front() {
            return Ok(bundle.into_parts());
        }
        loop {
            let prefix = transfer_prefix(stream)?;
            if let Some(bundle) =
                self.transfer
                    .read_segment(stream, prefix, local, limit, false, &mut |_| Ok(()))?
            {
                return Ok(bundle.into_parts());
            }
        }
    }

    /// Send segmented data and commit completed inbound transfers before their
    /// final ACK. The callback consumes the data, so no second delivery is queued.
    #[allow(clippy::too_many_arguments)] // Preserve the public TCPCL API.
    // Interleave outbound segments with inbound transfers and commit before acknowledging them.
    pub fn send_with_commit(
        &mut self,
        stream: &mut (impl Read + Write),
        local: &SessionInit,
        peer: &SessionInit,
        id: u64,
        segment_cap: usize,
        bundle: &[u8],
        commit: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let cap = segment_size(peer, segment_cap, bundle)?;
        let limit = usize::try_from(local.transfer_mru).unwrap_or(usize::MAX);
        send_segments(
            stream,
            id,
            bundle,
            cap,
            Some((self, local, limit, commit, false)),
        )
    }

    /// Complete one inbound transfer, including segments already received while sending.
    pub fn receive_with_commit(
        &mut self,
        stream: &mut (impl Read + Write),
        local: &SessionInit,
        commit: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let limit = usize::try_from(local.transfer_mru).unwrap_or(usize::MAX);
        loop {
            let prefix = transfer_prefix(stream)?;
            if self
                .transfer
                .read_segment(stream, prefix, local, limit, false, commit)?
                .is_some()
            {
                return Ok(());
            }
        }
    }

    /// Send a one-segment response while accepting concurrent peer transfers.
    pub fn send_reply(
        &mut self,
        stream: &mut (impl Read + Write),
        local: &SessionInit,
        peer: &SessionInit,
        limit: usize,
        id: u64,
        bundle: &[u8],
    ) -> io::Result<()> {
        self.send_reply_with_commit(stream, local, peer, limit, id, bundle, &mut |_| Ok(()))
    }

    /// Commit concurrent inbound bundles before acknowledging them during a reply.
    #[allow(clippy::too_many_arguments)] // Preserve the public TCPCL API.
    // Use the commit callback before reporting successful transfer.
    pub fn send_reply_with_commit(
        &mut self,
        stream: &mut (impl Read + Write),
        local: &SessionInit,
        peer: &SessionInit,
        limit: usize,
        id: u64,
        bundle: &[u8],
        commit: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if bundle.is_empty() || bundle.len() as u64 > peer.segment_mru.min(peer.transfer_mru) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "reply exceeds single-segment limits",
            ));
        }
        send_segments(
            stream,
            id,
            bundle,
            bundle.len(),
            Some((self, local, limit, commit, true)),
        )
    }
}

// Verify the transfer identifier and cumulative acknowledged length.
fn check_segment_ack(
    stream: &mut impl Read,
    prefix: [u8; 2],
    flags: u8,
    transfer_id: u64,
    sent: usize,
) -> io::Result<()> {
    let id = transfer_id.to_be_bytes();
    if prefix[0] == 3 {
        let mut refused = [0; 8];
        stream.read_exact(&mut refused)?;
        if refused != id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected refusal transfer ID",
            ));
        }
        return Err(io::Error::other(format!(
            "peer refused transfer {transfer_id}, reason {}",
            prefix[1]
        )));
    }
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
    Ok(())
}
/// Writes segment headers and checks acknowledgements in transfer order.
#[allow(clippy::type_complexity)] // One optional duplex callback and its session state.
// Write a transfer in segments within the negotiated limits.
fn send_segments(
    stream: &mut (impl Read + Write),
    transfer_id: u64,
    bundle: &[u8],
    cap: usize,
    mut inbound: Option<(
        &mut DuplexInbox,
        &SessionInit,
        usize,
        &mut dyn FnMut(&[u8]) -> io::Result<()>,
        bool,
    )>,
) -> io::Result<()> {
    let id = transfer_id.to_be_bytes();
    let mut sent = 0;
    for segment in bundle.chunks(cap) {
        let first = sent == 0;
        sent += segment.len();
        let flags = (u8::from(first) << 1) | u8::from(sent == bundle.len());
        // Keep a short custody signal together with its header on buffered
        // and unbuffered transports. Copy at most one bounded prefix, even
        // when the negotiated segment is much larger than a network packet.
        let mut header = [0; 256];
        header[..2].copy_from_slice(&[1, flags]);
        header[2..10].copy_from_slice(&id);
        let length_offset = if first { 14 } else { 10 };
        header[length_offset..length_offset + 8]
            .copy_from_slice(&(segment.len() as u64).to_be_bytes());
        let start = length_offset + 8;
        let (prefix, rest) = segment.split_at(segment.len().min(header.len() - start));
        let end = start + prefix.len();
        header[start..end].copy_from_slice(prefix);
        stream.write_all(&header[..end])?;
        stream.write_all(rest)?;
        stream.flush()?;

        let prefix = loop {
            let prefix = transfer_prefix(stream)?;
            if prefix[0] != 1 {
                break prefix;
            }
            let Some((inbox, local, limit, commit, queue)) = inbound.as_mut() else {
                break prefix;
            };
            if *queue && inbox.ready.len() >= 8 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TCPCL receive queue is full",
                ));
            }
            if let Some(bundle) = inbox
                .transfer
                .read_segment(stream, prefix, local, *limit, false, commit)?
            {
                if *queue {
                    inbox.ready.push_back(bundle);
                }
            }
        };
        check_segment_ack(stream, prefix, flags, transfer_id, sent)?;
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
    receive_segments(stream, local, max_bundle_bytes, true, |_| Ok(()))
}

/// Reassembles one bounded, non-interleaved TCPCLv4 bundle transfer.
/// Acknowledges each complete segment with the cumulative byte count.
/// The caller configures socket timeouts and discards the session on error.
pub fn receive_bundle(
    stream: &mut (impl Read + Write),
    local: &SessionInit,
    max_bundle_bytes: usize,
) -> io::Result<(u64, Vec<u8>)> {
    receive_segments(stream, local, max_bundle_bytes, false, |_| Ok(()))
}

/// Receives a bundle and commits the completed bytes before the final acknowledgment.
/// A commit failure leaves the final segment unacknowledged.
pub fn receive_bundle_with_commit(
    stream: &mut (impl Read + Write),
    local: &SessionInit,
    max_bundle_bytes: usize,
    commit: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<(u64, Vec<u8>)> {
    receive_segments(stream, local, max_bundle_bytes, false, commit)
}

/// Validates segment order and size before appending data and acknowledging it.
fn receive_segments(
    stream: &mut (impl Read + Write),
    local: &SessionInit,
    max_bundle_bytes: usize,
    single_only: bool,
    mut commit: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<(u64, Vec<u8>)> {
    let mut transfer = InboundTransfer::default();
    loop {
        let prefix = transfer_prefix(stream)?;
        if let Some(bundle) = transfer.read_segment(
            stream,
            prefix,
            local,
            max_bundle_bytes,
            single_only,
            &mut commit,
        )? {
            return Ok(bundle.into_parts());
        }
    }
}

/// Bounded reassembly state for one non-interleaved inbound transfer.
#[derive(Default)]
struct InboundTransfer {
    budget: Budget,
    admission_wait: std::time::Duration,
    lease: Option<Lease>,
    declared_length: Option<u64>,
    bundle: Vec<u8>,
    transfer_id: Option<u64>,
}

impl InboundTransfer {
    // Read the transfer identifier for response correlation.
    fn read_transfer_id(
        &mut self,
        stream: &mut (impl Read + Write),
        first: bool,
        ceiling: u64,
    ) -> io::Result<u64> {
        let mut id_bytes = [0; 8];
        stream.read_exact(&mut id_bytes)?;
        let id = u64::from_be_bytes(id_bytes);
        if self.transfer_id.is_some_and(|current| current != id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "interleaved transfer ID",
            ));
        }
        if first {
            let extensions = read_extensions(stream, true)?;
            if extensions.critical {
                refuse(stream, id, 5)?;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "critical transfer extension",
                ));
            }
            self.declared_length = extensions.length;
            if extensions.length.is_some_and(|n| n > ceiling) {
                refuse(stream, id, 2)?;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "declared transfer exceeds MRU",
                ));
            }
            self.transfer_id = Some(id);
        }
        Ok(id)
    }
    // Check the receive allocation bound before growing the transfer buffer.
    fn reserve_segment(
        &mut self,
        stream: &mut impl Write,
        id: u64,
        local: &SessionInit,
        max_bundle_bytes: usize,
        length: usize,
    ) -> io::Result<usize> {
        let offset = self.bundle.len();
        if offset + length > self.bundle.capacity() {
            // Grow geometrically without reserving above the receiver's local cap.
            let ceiling =
                max_bundle_bytes.min(usize::try_from(local.transfer_mru).unwrap_or(usize::MAX));
            let next = self
                .bundle
                .capacity()
                .saturating_mul(2)
                .min(ceiling)
                .max(offset + length);
            // Reserve before allocating or reading a segment. RFC 9174
            // XFER_REFUSE 0x02: no resources. Never ACK refused bytes.
            let reserve = match self.lease.as_mut() {
                Some(permit) => permit.grow(next),
                None => self
                    .budget
                    .reserve_wait(next, self.admission_wait)
                    .map(|permit| self.lease = Some(permit)),
            };
            if let Err(error) = reserve {
                refuse(stream, id, 2)?;
                return Err(error);
            }
            self.bundle
                .try_reserve_exact(next - offset)
                .map_err(io::Error::other)?;
        }
        self.bundle.resize(offset + length, 0);
        Ok(offset)
    }
    /// Only a completely consumed transfer with a typed storage conflict
    /// can be refused without dropping the session. Preserve budget and timeout.
    fn commit_error(
        &mut self,
        stream: &mut impl Write,
        id: u64,
        error: io::Error,
    ) -> io::Result<Option<Received>> {
        match error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<StorageBusy>())
        {
            None => Err(error),
            Some(_) => {
                // RFC 9174 table 6. A failed refusal write is still fatal.
                self.bundle = Vec::new();
                self.lease = None;
                self.declared_length = None;
                self.transfer_id = None;
                refuse(stream, id, 2)?;
                Ok(None)
            }
        }
    }

    /// Consume the rest of one segment and acknowledge its cumulative size.
    fn read_segment(
        &mut self,
        stream: &mut (impl Read + Write),
        prefix: [u8; 2],
        local: &SessionInit,
        max_bundle_bytes: usize,
        single_only: bool,
        commit: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<Option<Received>> {
        let flags = prefix[1];
        let first = self.transfer_id.is_none();
        if !segment_order(
            prefix[0] == 1,
            flags & !3 == 0,
            (flags & 2 != 0) == first,
            single_only,
            flags == 3,
        ) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid transfer segment order",
            ));
        }
        let id = self.read_transfer_id(
            stream,
            first,
            local.transfer_mru.min(max_bundle_bytes as u64),
        )?;
        let id_bytes = id.to_be_bytes();
        let mut length_bytes = [0; 8];
        stream.read_exact(&mut length_bytes)?;
        let wire_length = u64::from_be_bytes(length_bytes);
        let remaining = local.transfer_mru.saturating_sub(self.bundle.len() as u64);
        let length = usize::try_from(wire_length)
            .ok()
            .filter(|length| {
                *length != 0 && *length <= max_bundle_bytes.saturating_sub(self.bundle.len())
            })
            .filter(|_| wire_length <= local.segment_mru.min(remaining))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "segment exceeds local limits")
            })?;

        let cumulative = self.bundle.len() as u64 + wire_length;
        if self
            .declared_length
            .is_some_and(|n| cumulative > n || (flags & 1 != 0 && cumulative != n))
        {
            refuse(stream, id, 4)?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "declared transfer length mismatch",
            ));
        }
        let offset = self.reserve_segment(stream, id, local, max_bundle_bytes, length)?;
        stream.read_exact(&mut self.bundle[offset..])?;

        if flags & 1 != 0 {
            match commit(&self.bundle) {
                Ok(()) => (),
                Err(error) => return self.commit_error(stream, id, error),
            }
        }

        let mut ack = [0; 18];
        ack[..2].copy_from_slice(&[2, flags]);
        ack[2..10].copy_from_slice(&id_bytes);
        ack[10..].copy_from_slice(&(self.bundle.len() as u64).to_be_bytes());
        stream.write_all(&ack)?;
        stream.flush()?;
        if flags & 1 != 0 {
            self.transfer_id = None;
            return Ok(Some(Received(
                id,
                std::mem::take(&mut self.bundle),
                self.lease.take().expect("nonempty transfer"),
            )));
        }
        Ok(None)
    }
}

// Check start and continuation flags against the current reassembly state.
fn segment_order(
    data: bool,
    reserved_clear: bool,
    start_matches: bool,
    single: bool,
    complete: bool,
) -> bool {
    data && reserved_clear && start_matches && (!single || complete)
}

// [TCP16] Enforce transfer segment order and single-segment constraints.
#[test]
fn mcdc_tcpcl_policy() {
    crate::decision::observe(
        "segment_order",
        |[data, reserved_clear, start_matches, single, complete]| {
            segment_order(data, reserved_clear, start_matches, single, complete)
        },
        &[28, 29, 31],
    );
}

// [T358] Independently enforce negotiated session and transmission limits.
#[test]
fn negotiation_and_segmentation_boundaries() {
    use std::io::Cursor;
    let mut fixed = [0; 25];
    fixed[0] = 7;
    fixed[10] = 1;
    fixed[18] = 2;
    let peer = read_init(&mut Cursor::new(fixed)).unwrap();
    for field in [0, 10, 18] {
        let mut invalid = fixed;
        invalid[field] = 0;
        assert_eq!(
            read_init(&mut Cursor::new(invalid)).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    assert_eq!(segment_size(&peer, 2, b"ab").unwrap(), 1);
    for (cap, data) in [(0, &b"a"[..]), (1, b""), (1, b"abc")] {
        assert_eq!(
            segment_size(&peer, cap, data).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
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
    // Record physical writes as well as bytes. Limit each write to test
    // short-write recovery without relying on TCP packet boundaries.
    struct Duplex(io::Cursor<Vec<u8>>, Vec<u8>, Vec<usize>, usize);
    impl Read for Duplex {
        // Read available bytes into the caller's buffer and report progress.
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            self.0.read(b)
        }
    }
    impl Write for Duplex {
        // Write the supplied bytes to the active stream and report the number consumed.
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            let n = self.1.write(&b[..b.len().min(self.3)])?;
            self.2.push(n);
            Ok(n)
        }
        // Flush pending output and propagate the underlying I/O result.
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    // Provide a full-write transport unless a test limits its progress.
    fn link(data: Vec<u8>) -> Duplex {
        Duplex(io::Cursor::new(data), Vec::new(), Vec::new(), usize::MAX)
    }
    // Provide transfer limits for the simulated session.
    fn limits() -> SessionInit {
        SessionInit {
            keepalive_seconds: 0,
            segment_mru: 8,
            transfer_mru: 16,
            node_id: "ipn:10.0".into(),
        }
    }
    // Process one segment within its transfer boundaries.
    fn segment(flags: u8, id: u64, declared: Option<u64>, bytes: &[u8]) -> Vec<u8> {
        let mut data = vec![1, flags];
        data.extend(id.to_be_bytes());
        if flags & 2 != 0 {
            if let Some(n) = declared {
                data.extend([0, 0, 0, 13, 0, 0, 1, 0, 8]);
                data.extend(n.to_be_bytes());
            } else {
                data.extend([0; 4]);
            }
        }
        data.extend((bytes.len() as u64).to_be_bytes());
        data.extend(bytes);
        data
    }
    /// T501 checks byte identity independently of the number of writes.
    /// Exercise the 58-byte retry from T462 and both sides of the prefix cap.
    fn retry_write_boundaries() {
        let mut init = vec![7, 0, 0];
        init.extend(8_u64.to_be_bytes());
        init.extend(16_u64.to_be_bytes());
        init.extend(b"\0\x08ipn:10.0\0\0\0\0");
        for active in [true, false] {
            let mut io = link(init.clone());
            assert_eq!(
                exchange_session(&mut io, active, &limits()).unwrap(),
                limits()
            );
            assert_eq!(io.1, init);
            assert_eq!(io.2, [33]);
        }
        let mut io = link(vec![]);
        refuse(&mut io, 1, 2).unwrap();
        assert_eq!(io.1, [3, 2, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(io.2, [10]);

        let peer = SessionInit {
            segment_mru: 4096,
            transfer_mru: 4096,
            ..limits()
        };
        for len in [1_usize, 58, 233, 234, 235, 4096] {
            let frame = vec![0x5a; len];
            let mut ack = vec![2, 3];
            ack.extend(2_u64.to_be_bytes());
            ack.extend((len as u64).to_be_bytes());
            for progress in [usize::MAX, 7] {
                let mut io = link(ack.clone());
                io.3 = progress;
                send_single_segment(&mut io, &peer, 2, &frame).unwrap();
                assert_eq!(io.1, segment(3, 2, None, &frame));
                if progress == usize::MAX {
                    assert_eq!(io.2.len(), if len <= 234 { 1 } else { 2 });
                    assert_eq!(io.2[0], (22 + len).min(256));
                }
            }
            // A valid prefix never excuses a wrong cumulative ACK.
            ack[17] ^= 1;
            assert!(send_single_segment(&mut link(ack), &peer, 2, &frame).is_err());
        }
    }

    // [T501] Check negotiated limits and TCPCL control replies.
    #[test]
    fn negotiation_and_control_replies() {
        retry_write_boundaries();
        let mut invalid = CONTACT;
        invalid[4] = 3;
        assert!(exchange_contact(&mut link(invalid.to_vec()), false, false).is_err());
        for (a, b) in [(0, 1), (1, 0)] {
            let local = SessionInit {
                segment_mru: a,
                transfer_mru: b,
                ..limits()
            };
            assert_eq!(
                exchange_session(&mut link(vec![]), true, &local)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for (msg, reply) in [
            (vec![5, 0, 4], vec![5, 1, 4]),
            (vec![5, 1, 4], vec![]),
            (vec![7], vec![6, 3, 7]),
            (vec![9], vec![6, 1, 9]),
        ] {
            let mut io = link(msg);
            assert!(transfer_prefix(&mut io).is_err());
            assert_eq!(io.1, reply);
        }
        for id in [4u64, 5] {
            let mut io = link([&[3, 7][..], &id.to_be_bytes()].concat());
            let prefix = transfer_prefix(&mut io).unwrap();
            assert_eq!(prefix, [3, 7]);
            assert_eq!(
                check_segment_ack(&mut io, prefix, 3, 4, 1)
                    .unwrap_err()
                    .kind(),
                if id == 4 {
                    io::ErrorKind::Other
                } else {
                    io::ErrorKind::InvalidData
                }
            );
        }
    }
    // [T499] Enforce declared TCPCL extension boundaries.
    #[test]
    fn declared_extension_boundaries() {
        for mut list in [
            vec![0, 0, 1, 0, 7],
            vec![0, 0, 1, 0, 8],
            vec![0, 0, 2, 0, 2],
        ] {
            let mut n = list.len();
            if list[4] == 7 {
                list.extend([0; 7]);
                n += 7;
            } else if list[4] == 8 {
                list.extend([0; 8]);
                list.extend_from_within(..);
                n = 26;
            } else {
                n += 2;
            }
            let mut data = (n as u32).to_be_bytes().to_vec();
            data.extend(list);
            assert!(read_extensions(&mut data.as_slice(), true).is_err());
        }
        assert!(read_extensions(&mut &[0, 0, 0, 5, 0, 0, 1, 0, 8][..], true).is_err());
    }
    // [T502] Require completed reassembly before transfer commitment.
    #[test]
    fn transfer_reassembly_commit_barrier() {
        let local = limits();
        for prefix in [[2, 3], [1, 7], [1, 1]] {
            assert!(InboundTransfer::default()
                .read_segment(
                    &mut link(vec![]),
                    prefix,
                    &local,
                    16,
                    false,
                    &mut |_| Ok(())
                )
                .is_err());
        }
        for (data, cap) in [
            (segment(3, 1, None, &[]), 16),
            (segment(3, 1, None, &[1; 9]), 16),
            (segment(3, 1, None, b"ab"), 1),
            (segment(3, 1, Some(1), b"ab"), 16),
            (segment(3, 1, Some(3), b"ab"), 16),
            (
                [segment(2, 1, Some(2), b"a"), segment(1, 2, None, b"b")].concat(),
                16,
            ),
        ] {
            let mut published = false;
            assert!(
                receive_bundle_with_commit(&mut link(data), &local, cap, |_| {
                    published = true;
                    Ok(())
                })
                .is_err()
            );
            assert!(!published);
        }
        let mut data = link([segment(2, 1, Some(2), b"a"), segment(1, 1, None, b"b")].concat());
        assert_eq!(
            receive_bundle(&mut data, &local, 16).unwrap(),
            (1, b"ab".to_vec())
        );
    }
    // [T500] Bound duplex buffering and check ordered recovery.
    #[test]
    fn duplex_limit_and_ordered_recovery() {
        let local = limits();
        let mut inbox = DuplexInbox::default();
        for b in [b"".as_slice(), &[0; 9]] {
            let mut io = link(vec![]);
            assert!(send_single_segment(&mut io, &local, 1, b).is_err());
            assert!(inbox.send_reply(&mut io, &local, &local, 16, 1, b).is_err());
            assert!(io.1.is_empty());
        }
        let mut io = link(
            (1..=9u8)
                .flat_map(|id| segment(3, id.into(), None, &[id]))
                .collect(),
        );
        let mut committed = Vec::new();
        let err = inbox
            .send_reply_with_commit(&mut io, &local, &local, 16, 1, b"a", &mut |bytes| {
                committed.extend_from_slice(bytes);
                Ok(())
            })
            .unwrap_err();
        assert_eq!(err.to_string(), "TCPCL receive queue is full");
        assert_eq!(committed, (1..=8).collect::<Vec<u8>>());
        for id in committed {
            assert_eq!(
                inbox.receive(&mut io, &local, 16).unwrap(),
                (id.into(), vec![id])
            );
        }
        assert!(inbox.ready.is_empty());
    }
}
