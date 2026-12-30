// SPDX-License-Identifier: Apache-2.0
//! Bounded all-red LTP over UDP or EPI 1. Raw BP or service-4 CBOR sequences.
//! Keep report admission independent of BP custody. This profile assumes
//! a trusted managed channel and one configured engine per induct.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    time::{Duration, Instant},
};

#[path = "ltp_priority.rs"]
pub mod priority;

/// Per-owner traffic policy. Use Custody only on a dedicated signal outduct.
/// A marking is never evidence of signature validity or transfer of custody.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Traffic {
    Unmarked,
    Data,
    Custody,
}

thread_local! {
    static TRAFFIC: std::cell::Cell<Traffic> = const { std::cell::Cell::new(Traffic::Unmarked) };
}

/// Set before opening an induct or starting an outduct on this thread.
/// The default leaves ordinary LTP sockets unchanged. Workers opt in separately.
pub fn set_thread_traffic(traffic: Traffic) {
    TRAFFIC.set(traffic);
}

// Apply the selected traffic class before sending a control or data datagram.
fn mark(socket: &UdpSocket, control: bool) -> io::Result<()> {
    let class = TRAFFIC.get();
    if class == Traffic::Unmarked {
        return Ok(());
    }
    let dscp = if control {
        40
    } else if class == Traffic::Custody {
        32
    } else {
        0
    };
    set_tos(socket, dscp << 2)
}

// Set the socket traffic field for subsequent transmissions and report OS failures.
fn set_tos(socket: &UdpSocket, value: libc::c_int) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: the exclusively owned IPv4 socket and integer remain live
        // for the synchronous setsockopt call. No raw descriptor escapes.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_TOS,
                std::ptr::addr_of!(value).cast(),
                std::mem::size_of_val(&value) as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (socket, value);
        Err(io::ErrorKind::Unsupported.into())
    }
}

// A successfully completed outduct may move between owners.
fn clear_mark(socket: &UdpSocket) -> io::Result<()> {
    if TRAFFIC.get() != Traffic::Unmarked {
        set_tos(socket, 0)?;
    }
    Ok(())
}

/// Match the native C mission limit, including all encoded BP headers.
pub const MAX_BLOCK: usize = 17_000;
const HEADER: usize = 96;
const RED: u8 = 3;
const REPORT: u8 = 8;
const ACK: u8 = 9;
const CLAIMS: usize = 136;
const CONTROL: usize = HEADER + 6 * CLAIMS;
const DATA: u8 = 0;
const REPAIR: u8 = 1;
const CS: u8 = 12;
const CAS: u8 = 13;
const CR: u8 = 14;
const CAR: u8 = 15;

/// Link-specific policy. Zero timer overrides mean twice the one-way light
/// time plus the processing margin. All durations are in milliseconds.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Configured one-way propagation delay.
    pub one_way_ms: u32,
    /// Includes serialization, scheduling, processing and queue uncertainty.
    pub margin_ms: u32,
    /// Override for the data checkpoint timer.
    pub checkpoint_ms: u32,
    /// Override for the receiver's report timer.
    pub report_ms: u32,
    /// Additional timeouts per checkpoint and maximum repair cycles.
    pub max_retries: u32,
    /// Maximum data bytes before the LTP and optional EPP headers.
    pub segment_bytes: usize,
    /// Bound on concurrent incomplete blocks and cached receipts per induct.
    pub sessions: usize,
    /// Keep a live session across a temporary link closure.
    pub suspend: bool,
}
impl Default for Options {
    /// Conservative packet size and the historic local one-second interval.
    fn default() -> Self {
        Self {
            one_way_ms: 0,
            margin_ms: 1000,
            checkpoint_ms: 0,
            report_ms: 0,
            max_retries: 2,
            segment_bytes: 1024,
            sessions: 2,
            suspend: true,
        }
    }
}

impl Options {
    /// Resolve the two timers independently and validate before opening a session.
    pub fn resolve(mut self) -> io::Result<Self> {
        let bad = || io::Error::from(io::ErrorKind::InvalidInput);
        let auto = self
            .one_way_ms
            .checked_mul(2)
            .and_then(|v| v.checked_add(self.margin_ms))
            .ok_or_else(bad)?;
        if self.checkpoint_ms == 0 {
            self.checkpoint_ms = auto;
        }
        if self.report_ms == 0 {
            self.report_ms = auto;
        }
        if auto > 86_400_000
            || !(1..=86_400_000).contains(&self.checkpoint_ms)
            || !(1..=86_400_000).contains(&self.report_ms)
            || !(64..=MAX_BLOCK).contains(&self.segment_bytes)
            || !(1..=16).contains(&self.sessions)
            || self.max_retries > 32
        {
            return Err(bad());
        }
        Ok(self)
    }
}

/// A temporary gap is distinct from permanent shutdown.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    /// Send data and advance deadlines.
    Open,
    /// Freeze timers if requested by the contact policy.
    Paused,
    /// Cancel the active link session and return ownership to the caller.
    Stop,
}

/// Uniform nonzero random start in a power-of-two field.
fn initial(mask: u32) -> io::Result<u64> {
    loop {
        let mut bytes = [0; 4];
        bpsec_crypto::random(&mut bytes).map_err(io::Error::other)?;
        let n = u32::from_ne_bytes(bytes) & mask;
        if n != 0 {
            return Ok(n.into());
        }
    }
}

// Allocate a session identifier for a new outbound block, preserving the engine's numbering policy.
fn session_id() -> io::Result<u64> {
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let mut current = COUNTER.load(Relaxed);
    loop {
        let next = if current == 0 {
            initial(u32::MAX)? as u32
        } else {
            current.wrapping_add(1).max(1)
        };
        match COUNTER.compare_exchange_weak(current, next, Relaxed, Relaxed) {
            Ok(_) => return Ok(next.into()),
            Err(v) => current = v,
        }
    }
}

/// Encode SDNVs with the most significant group first, omitting leading zeros.
fn header(kind: u8, fields: &[u64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER);
    encode_header(&mut out, kind, fields);
    out
}

/// Append the header directly into the reusable segment buffer.
fn encode_header(out: &mut Vec<u8>, kind: u8, fields: &[u64]) {
    out.push(kind);
    for (index, &value) in fields.iter().enumerate() {
        let groups = (63 - value.leading_zeros().min(63)) / 7;
        for shift in (1..=groups).rev() {
            out.push((value >> (shift * 7)) as u8 | 0x80);
        }
        out.push((value & 127) as u8);
        if index == 1 {
            out.push(0); // No header or trailer extensions.
        }
    }
}

/// Consume one canonical SDNV with checked arithmetic before narrowing.
fn number(input: &mut &[u8]) -> Option<u64> {
    if input.first() == Some(&0x80) {
        return None;
    }
    let mut v = 0u64;
    loop {
        let (&b, tail) = input.split_first()?;
        *input = tail;
        v = v.checked_mul(128)? | u64::from(b & 127);
        if b < 128 {
            return Some(v);
        }
    }
}

// Consume exactly the declared extension fields or stop on a truncated tag or length.
fn skip_tlvs(input: &mut &[u8], count: u8) -> Option<()> {
    for _ in 0..count {
        let (&tag, tail) = input.split_first()?;
        // No authentication provider. Never ignore known security extensions.
        if tag < 2 {
            return None;
        }
        *input = tail;
        let n = usize::try_from(number(input)?).ok()?;
        *input = input.get(n..)?;
    }
    Some(())
}

// Locate the segment body after framing and extension checks.
fn content(kind: u8, input: &[u8], trailers: u8) -> Option<&[u8]> {
    if trailers == 0 {
        return Some(input);
    }
    let mut tail = input;
    let size = content_size(kind, &mut tail)?;
    tail = tail.get(size..)?;
    let n = input.len() - tail.len();
    skip_tlvs(&mut tail, trailers)?;
    tail.is_empty().then_some(&input[..n])
}

// Advance past the declared reception claims without reading beyond the segment.
fn skip_report_claims(tail: &mut &[u8], count: u64) -> Option<()> {
    if count > CLAIMS as u64 {
        return None;
    }
    for _ in 0..2 * count {
        number(tail)?;
    }
    Some(())
}

// Compute the encoded body extent before accepting trailing fields.
fn content_size(kind: u8, tail: &mut &[u8]) -> Option<usize> {
    let mut size = 0;
    let fields = match kind {
        DATA => 3,
        RED | REPAIR | REPORT => 5,
        ACK => 1,
        CS | CR => {
            size = 1;
            0
        }
        CAS | CAR => 0,
        _ => return None,
    };
    for field in 0..fields {
        let v = number(tail)?;
        if kind == REPORT && field == 4 {
            skip_report_claims(tail, v)?;
        } else if field == 2 && kind != REPORT {
            size = usize::try_from(v).ok()?;
        }
    }
    Some(size)
}

/// Parse a known segment shape without allocating based on remote lengths.
fn parse<const N: usize>(packet: &[u8], kind: u8) -> Option<([u64; N], &[u8])> {
    let (&actual, mut input) = packet.split_first()?;
    if actual != kind {
        return None;
    }
    let mut fields = [0u64; N];
    for (index, value) in fields.iter_mut().enumerate() {
        *value = number(&mut input)?;
        if index == 1 {
            let (&ext, tail) = input.split_first()?;
            input = tail;
            skip_tlvs(&mut input, ext >> 4)?;
            input = content(kind, input, ext & 15)?;
        }
    }
    Some((fields, input))
}

/// Validate one complete positive claim. A wrong checkpoint, truncated range,
/// unexpected extension or trailing bytes must never retire a queued frame.
#[cfg(test)]
fn report_id(bytes: &[u8], engine: u64, session: u64, cp: u64, len: u64) -> Option<u64> {
    let (f, []) = parse::<9>(bytes, REPORT)? else {
        return None;
    };
    (f[2] != 0 && f == [engine, session, f[2], cp, len, 0, 1, 0, len]).then_some(f[2])
}

/// The link profile is fixed for the entire exchange. A raw response
/// cannot acknowledge an encapsulated checkpoint or vice versa.
#[derive(Clone, Copy)]
enum Link {
    Raw,
    #[cfg(feature = "epp")]
    Encapsulated,
}
/// A successful datagram write must account for the entire segment.
fn sent_segment(sent: usize, expected: usize) -> io::Result<()> {
    if sent != expected {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

impl Link {
    /// Wrap one complete LTP segment, including control traffic (734.1-B-1 B2).
    fn packet(self, data: Vec<u8>) -> io::Result<Vec<u8>> {
        match self {
            Self::Raw => Ok(data),
            #[cfg(feature = "epp")]
            Self::Encapsulated => crate::epp::encapsulate(crate::epp::Protocol::Ltp, &data),
        }
    }
    /// Borrow the payload for EPI 1, including selective and timer retries.
    /// For raw UDP, keep the original contiguous datagram across retries.
    fn send_data(
        self,
        socket: &UdpSocket,
        packet: &mut Vec<u8>,
        payload: &[u8],
        retry: bool,
    ) -> io::Result<()> {
        match self {
            Self::Raw => {
                if !retry {
                    packet.extend_from_slice(payload);
                }
                sent_segment(socket.send(packet)?, packet.len())
            }
            #[cfg(feature = "epp")]
            Self::Encapsulated => {
                crate::epp::send_packet(socket, crate::epp::Protocol::Ltp, packet, payload)
            }
        }
    }
    /// Ignore malformed, idle and wrong-service packets before parsing LTP.
    fn segment(self, data: &[u8]) -> Option<&[u8]> {
        match self {
            Self::Raw => Some(data),
            #[cfg(feature = "epp")]
            Self::Encapsulated => crate::epp::decapsulate(data, crate::epp::Protocol::Ltp)
                .ok()
                .flatten(),
        }
    }
}

/// Send a single encoded BP bundle to a trusted peer. Retry the same checkpoint
/// at most twice, with a fixed deadline per attempt. The UDP socket filters
/// replies by peer address and port. An error leaves ownership with the caller.
pub fn send(peer: SocketAddrV4, engine: u64, wire: &[u8], timeout: Duration) -> io::Result<()> {
    send_via(Link::Raw, peer, engine, wire, timeout)
}

/// Send LTP over the CCSDS packet service simulator. All three segment
/// types use EPI 1, with identical deadline and full-report requirements.
#[cfg(feature = "epp")]
pub fn send_epp(peer: SocketAddrV4, engine: u64, wire: &[u8], timeout: Duration) -> io::Result<()> {
    send_via(Link::Encapsulated, peer, engine, wire, timeout)
}

/// Preserve the single-datagram entry points for existing lab peers.
fn send_via(
    link: Link,
    peer: SocketAddrV4,
    engine: u64,
    wire: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    if !(Duration::from_millis(1)..=Duration::from_secs(60)).contains(&timeout) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let options = Options {
        segment_bytes: MAX_BLOCK,
        checkpoint_ms: timeout.as_millis() as u32,
        ..Options::default()
    };
    exchange(
        &mut Outduct {
            link,
            peer,
            engine,
            options,
            socket: None,
            service: client_service()?,
        },
        wire,
        || Availability::Open,
        None::<fn()>,
    )
}

/// Combine the scopes of one synchronous reception report. An
/// out-of-bounds, overlapping or truncated claim cannot complete a send.
#[derive(Default)]
struct Reports {
    parts: Vec<(u64, std::ops::Range<usize>)>,
    gaps: Vec<std::ops::Range<usize>>,
    covered: usize,
}

// Track checkpoint and report progress for one outbound block.
enum Progress {
    Partial,
    Complete(Vec<std::ops::Range<usize>>),
}

/// Correlation and bounds are checked before any scope enters the accumulator.
struct ReportContext<'a> {
    engine: u64,
    session: u64,
    checkpoint: u64,
    trigger: u64,
    size: usize,
    cp: &'a std::ops::Range<usize>,
}

// Check that a report refers to the expected live session before applying its claims.
fn report_matches(engine_ok: bool, session_ok: bool, checkpoint_ok: bool, fresh: bool) -> bool {
    engine_ok && session_ok && checkpoint_ok && fresh
}

// Validate the reported interval against the block before deriving missing bytes.
fn report_bounds(numbered: bool, in_block: bool, ordered: bool, count_ok: bool) -> bool {
    numbered && in_block && ordered && count_ok
}

// Check a reception claim against its authorized range before offset arithmetic.
fn claim_fits(ordered: bool, separated: bool, nonempty: bool, fits: bool) -> bool {
    ordered && separated && nonempty && fits
}

// Detect intersecting ranges before adding a new extent.
fn overlaps(a: &std::ops::Range<usize>, b: &std::ops::Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

/// Offsets are relative to the scope's lower bound. Use checked arithmetic
/// even for claims that will subsequently fail the block-size test.
fn report_gaps(
    mut tail: &[u8],
    lo: u64,
    hi: u64,
    count: u64,
    cp: &std::ops::Range<usize>,
) -> Option<Vec<std::ops::Range<usize>>> {
    let mut gaps = Vec::new();
    let mut lower = lo;
    for i in 0..count {
        let start = lo.checked_add(number(&mut tail)?)?;
        let length = number(&mut tail)?;
        if !claim_fits(
            start >= lower,
            i == 0 || start != lower,
            length != 0,
            length <= hi.saturating_sub(start),
        ) {
            return None;
        }
        if start > lower {
            let gap = lower as usize..start as usize;
            if overlaps(&gap, cp) {
                return None;
            }
            gaps.push(gap);
        }
        lower = start + length;
    }
    (lower == hi && tail.is_empty()).then_some(gaps)
}

impl Reports {
    // Check report claims against the current session and return serial and progress.
    fn add(&mut self, packet: &[u8], ctx: ReportContext<'_>) -> Option<(u64, Progress)> {
        let ([id, s, serial, c, hi, lo, count], tail) = parse::<7>(packet, REPORT)?;
        if !report_matches(
            id == ctx.engine,
            s == ctx.session,
            c == ctx.checkpoint,
            serial != ctx.trigger,
        ) || !report_bounds(
            serial != 0,
            hi <= ctx.size as u64,
            lo < hi,
            (1..=CLAIMS as u64).contains(&count),
        ) {
            return None;
        }
        let gaps = report_gaps(tail, lo, hi, count, ctx.cp)?;
        let scope = lo as usize..hi as usize;
        let progress = self.merge(serial, scope, gaps, ctx.size)?;
        Some((serial, progress))
    }

    /// Keep duplicate subreports idempotent. Count only disjoint scopes,
    /// and merge their gaps in wire order after the last scope arrives.
    fn merge(
        &mut self,
        serial: u64,
        scope: std::ops::Range<usize>,
        gaps: Vec<std::ops::Range<usize>>,
        size: usize,
    ) -> Option<Progress> {
        if scope.len() == size {
            return Some(Progress::Complete(gaps));
        }
        for (number, prev) in &self.parts {
            if *number == serial {
                return (*prev == scope).then_some(Progress::Partial);
            }
            if overlaps(&scope, prev) {
                return None;
            }
        }
        if self.parts.len() >= 32 || self.gaps.len() + gaps.len() > CLAIMS {
            return None;
        }
        self.covered += scope.len();
        self.parts.push((serial, scope));
        self.gaps.extend(gaps);
        if self.covered != size {
            return Some(Progress::Partial);
        }
        self.gaps.sort_unstable_by_key(|g| g.start);
        Some(Progress::Complete(std::mem::take(&mut self.gaps)))
    }
}
// Return the gaps still requiring transmission after accounting for reception claims.
#[cfg(test)]
fn missing(
    packet: &[u8],
    engine: u64,
    session: u64,
    checkpoint: u64,
    size: usize,
    cp: &std::ops::Range<usize>,
) -> Option<(u64, Vec<std::ops::Range<usize>>)> {
    let (s, Progress::Complete(gaps)) = Reports::default().add(
        packet,
        ReportContext {
            engine,
            session,
            checkpoint,
            trigger: 0,
            size,
            cp,
        },
    )?
    else {
        return None;
    };
    Some((s, gaps))
}

/// Send a bounded red block with optional EPI 1 framing. The gate must
/// return promptly. No application lock is needed while awaiting reports.
pub fn transfer(
    peer: SocketAddrV4,
    engine: u64,
    wire: &[u8],
    epp: bool,
    options: Options,
    gate: impl FnMut() -> Availability,
) -> io::Result<()> {
    transfer_started(peer, engine, wire, epp, options, gate, || {})
}

/// Notify a managed source once, immediately after its first successful
/// data send. A blocked or cancelled session with no bytes sent stays staged.
pub fn transfer_started(
    peer: SocketAddrV4,
    engine: u64,
    wire: &[u8],
    epp: bool,
    options: Options,
    gate: impl FnMut() -> Availability,
    started: impl FnOnce(),
) -> io::Result<()> {
    Outduct::new(peer, engine, epp, options)?.transfer_started(wire, gate, started)
}

/// A serial sender bound to one peer. Only completed exchanges can lend
/// their connected UDP socket to the next independent block.
pub struct Outduct {
    service: u64,
    link: Link,
    peer: SocketAddrV4,
    engine: u64,
    options: Options,
    socket: Option<UdpSocket>,
}
impl Outduct {
    /// Fix the peer, engine and framing for the worker lifetime.
    pub fn new(peer: SocketAddrV4, engine: u64, epp: bool, options: Options) -> io::Result<Self> {
        let link = if epp {
            #[cfg(feature = "epp")]
            {
                Link::Encapsulated
            }
            #[cfg(not(feature = "epp"))]
            {
                return Err(io::ErrorKind::Unsupported.into());
            }
        } else {
            Link::Raw
        };
        Ok(Self {
            link,
            peer,
            engine,
            options: options.resolve()?,
            socket: None,
            service: client_service()?,
        })
    }

    /// Send one aggregate containing 1..16 serialized bundles on a service-4 link.
    pub fn transfer_bundles(
        &mut self,
        items: &[&[u8]],
        gate: impl FnMut() -> Availability,
    ) -> io::Result<()> {
        if self.service != 4 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        exchange_block(self, &aggregate(items)?, gate, Some(|| {}))
    }

    /// Return the validated timers and resource bounds.
    pub fn options(&self) -> Options {
        self.options
    }

    /// Start a fresh session and notify the caller after the first send.
    pub fn transfer_started(
        &mut self,
        wire: &[u8],
        gate: impl FnMut() -> Availability,
        started: impl FnOnce(),
    ) -> io::Result<()> {
        exchange(self, wire, gate, Some(started))
    }
}

/// Wait for an available contact, excluding only time spent in a known
/// blackout. A stopped worker must never wait through a propagation timer.
fn available(gate: &mut impl FnMut() -> Availability, suspend: bool) -> io::Result<Duration> {
    let mut paused = None;
    loop {
        match gate() {
            Availability::Open => {
                return Ok(paused.map_or(Duration::ZERO, |i: Instant| i.elapsed()))
            }
            Availability::Paused if suspend => {
                paused.get_or_insert_with(Instant::now);
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => return Err(io::ErrorKind::Interrupted.into()),
        }
    }
}

/// After exhausting checkpoints, repeat the sender cancel until a
/// matching acknowledgment, shutdown or the local retry bound.
fn cancel_sender(
    socket: &UdpSocket,
    link: Link,
    ids: [u64; 2],
    reason: u64,
    o: &Options,
    gate: &mut impl FnMut() -> Availability,
) -> io::Result<()> {
    let packet = link.packet(header(CS, &[ids[0], ids[1], reason]))?;
    let mut input = [0; HEADER + 1];
    for _ in 0..=o.max_retries {
        if gate() != Availability::Open {
            return Ok(());
        }
        mark(socket, true)?;
        socket.send(&packet)?;
        let deadline = Instant::now() + Duration::from_millis(o.checkpoint_ms.into());
        loop {
            if gate() != Availability::Open {
                return Ok(());
            }
            let wait = deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                break;
            }
            socket.set_read_timeout(Some(wait.min(Duration::from_millis(25))))?;
            match socket.recv(&mut input) {
                Ok(n) if n <= HEADER => {
                    if link.segment(&input[..n]).and_then(|p| parse::<2>(p, CAS))
                        == Some((ids, &[][..]))
                    {
                        return Ok(());
                    }
                }
                Ok(_) => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

/// Maximum number of simultaneously outstanding one-segment sessions.
pub const WINDOW_MAX: usize = 16;

/// Keep the test port adapter shared by serial and windowed senders.
fn bind_sender(peer: SocketAddrV4) -> io::Result<UdpSocket> {
    let _ = peer;
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    Ok(socket)
}

// Track work that still needs a response or retransmission.
struct Pending {
    reports: Reports,
    id: u64,
    checkpoint: u64,
    deadline: Instant,
    attempts: u32,
    complete: bool,
}

// Require usable addressing, engine identity and a supported block size before sending.
fn sender_ready(engine_set: bool, port_set: bool, addressed: bool, size_ok: bool) -> bool {
    engine_set && port_set && addressed && size_ok
}

/// All socket state belongs to one attempt. The caller returns the socket
/// to the outduct only after success and after clearing its traffic marking.
struct SenderIo {
    socket: UdpSocket,
    link: Link,
    engine: u64,
    service: u64,
    options: Options,
}

impl SenderIo {
    // Transfer the sender's I/O state into the active exchange.
    fn take(sender: &mut Outduct) -> io::Result<Self> {
        let socket = match sender.socket.take() {
            Some(socket) => socket,
            None => {
                let socket = bind_sender(sender.peer)?;
                socket.connect(sender.peer)?;
                socket.set_write_timeout(Some(Duration::from_millis(25)))?;
                socket
            }
        };
        Ok(Self {
            socket,
            link: sender.link,
            engine: sender.engine,
            service: sender.service,
            options: sender.options,
        })
    }

    // Return the configured wait budget for this exchange.
    fn timeout(&self) -> Duration {
        Duration::from_millis(self.options.checkpoint_ms.into())
    }

    // Return I/O state to the outduct once the exchange is complete.
    fn finish(self, sender: &mut Outduct) -> io::Result<()> {
        clear_mark(&self.socket)?;
        sender.socket = Some(self.socket);
        Ok(())
    }

    // Read incoming data for the current exchange.
    fn receive<'a>(
        &self,
        wait: Duration,
        buf: &'a mut [u8; CONTROL + 1],
    ) -> io::Result<Option<&'a [u8]>> {
        if wait.is_zero() {
            return Ok(None);
        }
        self.socket.set_read_timeout(Some(wait))?;
        match self.socket.recv(buf) {
            Ok(n) if n <= CONTROL => Ok(self.link.segment(&buf[..n])),
            Ok(_) => Ok(None),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    // Handle the control path separately from the data stream.
    fn control(&self, kind: u8, fields: &[u64]) -> io::Result<()> {
        mark(&self.socket, true)?;
        self.socket.send(&self.link.packet(header(kind, fields))?)?;
        Ok(())
    }

    /// Reject stale cancellation requests from another engine or session.
    fn check_cancel(&self, raw: &[u8], live: impl FnOnce(u64) -> bool) -> io::Result<()> {
        if let Some(([id, session], [_])) = parse::<2>(raw, CR) {
            if id == self.engine && live(session) {
                self.control(CAR, &[id, session])?;
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
        }
        Ok(())
    }

    // Transmit the prepared message to the selected peer.
    fn send(&self, packet: &mut Vec<u8>, bytes: &[u8], retry: bool) -> io::Result<()> {
        mark(&self.socket, false)?;
        self.link.send_data(&self.socket, packet, bytes, retry)
    }
}

impl Pending {
    // Prepare bounded outstanding state for the requested number of simultaneous transfers.
    fn window(count: usize) -> io::Result<Vec<Self>> {
        Self::allocate(count, session_id)
    }

    /// Build the whole window before sending anything. A repeated ID would
    /// make report attribution ambiguous, even for two identical bundles.
    fn allocate(count: usize, mut next: impl FnMut() -> io::Result<u64>) -> io::Result<Vec<Self>> {
        let mut sessions = Vec::<Self>::with_capacity(count);
        for _ in 0..count {
            let id = next()?;
            if sessions.iter().any(|s| s.id == id) {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            sessions.push(Self {
                reports: Reports::default(),
                id,
                checkpoint: initial(16383)?,
                deadline: Instant::now(),
                attempts: 0,
                complete: false,
            });
        }
        Ok(sessions)
    }

    // Serialize the current data extent and update send progress after submission.
    fn transmit(&mut self, io: &SenderIo, wire: &[u8]) -> io::Result<usize> {
        let mut data = header(
            RED,
            &[
                io.engine,
                self.id,
                io.service,
                0,
                wire.len() as u64,
                self.checkpoint,
                0,
            ],
        );
        io.send(&mut data, wire, false)?;
        self.deadline = Instant::now() + io.timeout();
        self.attempts += 1;
        Ok(usize::from(self.attempts > 1))
    }

    /// A single-segment checkpoint covers the entire block. A partial
    /// receipt may be acknowledged but cannot free a window slot.
    fn report(&mut self, io: &SenderIo, raw: &[u8], size: usize) -> io::Result<()> {
        let ctx = ReportContext {
            engine: io.engine,
            session: self.id,
            checkpoint: self.checkpoint,
            trigger: 0,
            size,
            cp: &(0..size),
        };
        let Some((serial, progress)) = self.reports.add(raw, ctx) else {
            return Ok(());
        };
        self.apply_report(io, serial, progress)
    }

    /// Only gap-free completion can retire a single-segment checkpoint.
    fn apply_report(&mut self, io: &SenderIo, serial: u64, progress: Progress) -> io::Result<()> {
        if matches!(&progress,Progress::Complete(g) if !g.is_empty()) {
            return Ok(());
        }
        io.control(ACK, &[io.engine, self.id, serial])?;
        if matches!(progress, Progress::Complete(_)) {
            self.complete = true;
        }
        Ok(())
    }
}

// Bound the set of active LTP transfers.
struct Window<'a> {
    frames: &'a [&'a [u8]],
    sessions: Vec<Pending>,
    repeats: usize,
}

impl Window<'_> {
    // Cancel sessions still awaiting confirmation when the window exits early.
    fn cancel_pending(&self, io: &SenderIo) {
        for pending in self.sessions.iter().filter(|p| !p.complete) {
            let _ = cancel_sender(
                &io.socket,
                io.link,
                [io.engine, pending.id],
                2,
                &io.options,
                &mut || Availability::Open,
            );
        }
    }

    /// Deadlines belong to individual frames. Progress on a different
    /// session cannot delay retransmission or replenish its retry budget.
    fn send_due(&mut self, io: &SenderIo) -> io::Result<Instant> {
        let mut next = Instant::now() + io.timeout();
        for (s, wire) in self.sessions.iter_mut().zip(self.frames) {
            if s.complete {
                continue;
            }
            if Instant::now() >= s.deadline {
                if s.attempts > io.options.max_retries {
                    self.cancel_pending(io);
                    return Err(io::ErrorKind::TimedOut.into());
                }
                self.repeats += s.transmit(io, wire)?;
            }
            next = next.min(s.deadline);
        }
        Ok(next)
    }

    // Dispatch an incoming control packet to the matching active transfer.
    fn incoming(&mut self, io: &SenderIo, raw: &[u8]) -> io::Result<()> {
        io.check_cancel(raw, |id| {
            self.sessions.iter().any(|s| s.id == id && !s.complete)
        })?;
        let Some(([engine, session], _)) = parse::<2>(raw, REPORT) else {
            return Ok(());
        };
        if engine != io.engine {
            return Ok(());
        }
        if let Some((s, wire)) = self
            .sessions
            .iter_mut()
            .zip(self.frames)
            .find(|(s, _)| s.id == session)
        {
            s.report(io, raw, wire.len())?;
        }
        Ok(())
    }

    // Run the active session window and return the count completed.
    fn run(mut self, io: &SenderIo) -> io::Result<usize> {
        let mut reply = [0; CONTROL + 1];
        while self.sessions.iter().any(|s| !s.complete) {
            let next = self.send_due(io)?;
            if let Some(raw) =
                io.receive(next.saturating_duration_since(Instant::now()), &mut reply)?
            {
                self.incoming(io, raw)?;
            }
        }
        Ok(self.repeats)
    }
}

impl Outduct {
    // Reject an unusable local or remote endpoint before reserving session state.
    fn validate_sender(&self, size_ok: bool) -> io::Result<()> {
        if !sender_ready(
            self.engine != 0,
            self.peer.port() != 0,
            !self.peer.ip().is_unspecified(),
            size_ok,
        ) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(())
    }

    /// Send a bounded window of single-segment blocks on one connected socket.
    /// Frames stay borrowed until all reports validate. Errors can leave partial
    /// delivery. A report is never an authenticated BP custody release.
    /// Returns the number of checkpoint retransmissions across this window.
    pub fn send_window(&mut self, frames: &[&[u8]]) -> io::Result<usize> {
        self.validate_sender((1..=WINDOW_MAX).contains(&frames.len()))?;
        if frames
            .iter()
            .any(|wire| !(1..=self.options.segment_bytes).contains(&wire.len()))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if self.service == 4 {
            let storage = frames
                .iter()
                .map(|item| aggregate(&[*item]))
                .collect::<io::Result<Vec<_>>>()?;
            if storage.iter().any(|v| v.len() > self.options.segment_bytes) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let refs = storage.iter().map(Vec::as_slice).collect::<Vec<_>>();
            self.send_prepared(&refs)
        } else {
            self.send_prepared(frames)
        }
    }

    // Send the prepared block under the current contact and cancellation policy.
    fn send_prepared(&mut self, frames: &[&[u8]]) -> io::Result<usize> {
        let window = Window {
            frames,
            sessions: Pending::window(frames.len())?,
            repeats: 0,
        };
        let io = SenderIo::take(self)?;
        let repeats = window.run(&io)?;
        io.finish(self)?;
        Ok(repeats)
    }
}

/// Read the BP client service selector before opening the session.
fn client_service() -> io::Result<u64> {
    match std::env::var_os("BPNODE_LTP_CLIENT_SERVICE") {
        None => Ok(1),
        Some(v) if v == "1" => Ok(1),
        Some(v) if v == "4" => Ok(4),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

// CCSDS 734.20 B2.1.4. The managed block ceiling fits a two-byte CBOR length.
fn aggregate(items: &[&[u8]]) -> io::Result<Vec<u8>> {
    if !(1..=WINDOW_MAX).contains(&items.len()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut data = Vec::new();
    for item in items {
        let n = item.len();
        if !(1..=MAX_BLOCK).contains(&n) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        match n {
            1..=23 => data.push(0x40 + n as u8),
            24..=255 => data.extend_from_slice(&[0x58, n as u8]),
            _ => data.extend_from_slice(&[0x59, (n >> 8) as u8, n as u8]),
        }
        if data.len() + n > MAX_BLOCK {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        data.extend_from_slice(item);
    }
    Ok(data)
}

// Select the next item for service without advancing past pending work.
fn next_item(data: &[u8], offset: usize) -> Option<std::ops::Range<usize>> {
    let mut pos = 0;
    let mut next = None;
    for _ in 0..WINDOW_MAX {
        let (h, n) = match *data.get(pos)? {
            v @ 0x41..=0x57 => (1, usize::from(v - 0x40)),
            0x58 if *data.get(pos + 1)? >= 24 => (2, usize::from(data[pos + 1])),
            0x59 if *data.get(pos + 1)? != 0 => (
                3,
                usize::from(data[pos + 1]) * 256 + usize::from(*data.get(pos + 2)?),
            ),
            _ => return None,
        };
        if pos == offset {
            next = Some(pos + h..pos + h + n);
        }
        pos += h + n;
        if pos == data.len() {
            return next;
        }
    }
    None
}

// Run the outbound protocol exchange and propagate cancellation and timeout.
fn exchange(
    sender: &mut Outduct,
    wire: &[u8],
    gate: impl FnMut() -> Availability,
    started: Option<impl FnOnce()>,
) -> io::Result<()> {
    if sender.service == 4 {
        exchange_block(sender, &aggregate(&[wire])?, gate, started)
    } else {
        exchange_block(sender, wire, gate, started)
    }
}

// Keep the serial number used to correlate protocol messages.
struct Serial<'a> {
    io: &'a SenderIo,
    wire: &'a [u8],
    session: u64,
    checkpoint: u64,
    trigger: u64,
    cancel: bool,
    packet: Vec<u8>,
    cp: std::ops::Range<usize>,
}

// Keep the scope and progress of a retransmission separate from new data.
struct Repair {
    serial: u64,
    gaps: Vec<std::ops::Range<usize>>,
}

impl Serial<'_> {
    // Check contact availability and send a cancellation on failure when enabled.
    fn check(&self, gate: &mut impl FnMut() -> Availability) -> io::Result<Duration> {
        available(gate, self.io.options.suspend).inspect_err(|_| {
            if self.cancel {
                let _ = self.io.control(CS, &[self.io.engine, self.session, 0]);
            }
        })
    }

    // Process one segment within its transfer boundaries.
    fn segment(
        &mut self,
        range: std::ops::Range<usize>,
        last: bool,
        gate: &mut impl FnMut() -> Availability,
    ) -> io::Result<()> {
        let fields = [
            self.io.engine,
            self.session,
            self.io.service,
            range.start as u64,
            range.len() as u64,
            self.checkpoint,
            self.trigger,
        ];
        let kind = if !last {
            DATA
        } else if self.trigger == 0 {
            RED
        } else {
            REPAIR
        };
        self.packet.clear();
        encode_header(&mut self.packet, kind, &fields[..if last { 7 } else { 5 }]);
        self.check(gate)?;
        self.io
            .send(&mut self.packet, &self.wire[range.clone()], false)?;
        self.cp = range;
        Ok(())
    }

    /// Emit each requested byte once per repair cycle. Keep the final wire
    /// image for a timer retry and fire the application callback only once.
    fn send_ranges(
        &mut self,
        ranges: &[std::ops::Range<usize>],
        gate: &mut impl FnMut() -> Availability,
        started: &mut Option<impl FnOnce()>,
    ) -> io::Result<()> {
        let chunk = self.io.options.segment_bytes;
        for (i, gap) in ranges.iter().enumerate() {
            for start in gap.clone().step_by(chunk) {
                let end = gap.end.min(start + chunk);
                self.segment(start..end, i + 1 == ranges.len() && end == gap.end, gate)?;
                if let Some(notify) = started.take() {
                    notify();
                }
            }
        }
        Ok(())
    }

    // Validate and acknowledge a report before scheduling repairs.
    fn on_report(&self, raw: &[u8], reports: &mut Reports) -> io::Result<Option<Repair>> {
        self.io.check_cancel(raw, |id| id == self.session)?;
        let ctx = ReportContext {
            engine: self.io.engine,
            session: self.session,
            checkpoint: self.checkpoint,
            trigger: self.trigger,
            size: self.wire.len(),
            cp: &self.cp,
        };
        let Some((serial, progress)) = reports.add(raw, ctx) else {
            return Ok(None);
        };
        self.io
            .control(ACK, &[self.io.engine, self.session, serial])?;
        match progress {
            Progress::Complete(gaps) => Ok(Some(Repair { serial, gaps })),
            Progress::Partial => Ok(None),
        }
    }

    // Wait within the active checkpoint deadline for a matching report or cancellation.
    fn wait_report(
        &self,
        gate: &mut impl FnMut() -> Availability,
        reports: &mut Reports,
    ) -> io::Result<Option<Repair>> {
        let mut reply = [0; CONTROL + 1];
        let mut deadline = Instant::now() + self.io.timeout();
        loop {
            // A declared contact pause freezes the timer. Invalid traffic does not.
            deadline += self.check(gate)?;
            let wait = deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                return Ok(None);
            }
            if let Some(raw) = self
                .io
                .receive(wait.min(Duration::from_millis(25)), &mut reply)?
            {
                if let Some(repair) = self.on_report(raw, reports)? {
                    return Ok(Some(repair));
                }
            }
        }
    }

    // Handle the outstanding checkpoint until confirmed, cancelled or out of retries.
    fn await_checkpoint(
        &mut self,
        gate: &mut impl FnMut() -> Availability,
    ) -> io::Result<Option<Repair>> {
        let mut reports = Reports::default();
        for attempt in 0..=self.io.options.max_retries {
            if attempt != 0 {
                self.check(gate)?;
                self.io
                    .send(&mut self.packet, &self.wire[self.cp.clone()], true)?;
            }
            if let Some(repair) = self.wait_report(gate, &mut reports)? {
                return Ok(Some(repair));
            }
        }
        Ok(None)
    }

    // Notify the peer that the current session cannot continue.
    fn cancel_session(
        &self,
        reason: u64,
        gate: &mut impl FnMut() -> Availability,
    ) -> io::Result<()> {
        cancel_sender(
            &self.io.socket,
            self.io.link,
            [self.io.engine, self.session],
            reason,
            &self.io.options,
            gate,
        )
    }

    // Drive the selected protocol operation until completion or error.
    fn run(
        mut self,
        mut gate: impl FnMut() -> Availability,
        mut started: Option<impl FnOnce()>,
    ) -> io::Result<()> {
        let mut ranges = Vec::from_iter(std::iter::once(0..self.wire.len()));
        for _ in 0..=self.io.options.max_retries {
            self.send_ranges(&ranges, &mut gate, &mut started)?;
            let Some(repair) = self.await_checkpoint(&mut gate)? else {
                break;
            };
            if repair.gaps.is_empty() {
                return Ok(());
            }
            self.trigger = repair.serial;
            self.checkpoint += 1;
            if self.checkpoint > 1u64 << 32 {
                self.cancel_session(4, &mut gate)?;
                return Err(io::ErrorKind::InvalidData.into());
            }
            ranges = repair.gaps;
        }
        if self.cancel {
            let _ = self.cancel_session(2, &mut gate);
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}

// Drive one complete block until receipt or terminal failure.
fn exchange_block(
    sender: &mut Outduct,
    wire: &[u8],
    gate: impl FnMut() -> Availability,
    started: Option<impl FnOnce()>,
) -> io::Result<()> {
    sender.validate_sender((1..=MAX_BLOCK).contains(&wire.len()))?;
    let mut io = SenderIo::take(sender)?;
    io.options = io.options.resolve()?;
    Serial {
        io: &io,
        wire,
        session: session_id()?,
        checkpoint: initial(16383)?,
        trigger: 0,
        cancel: started.is_some(),
        packet: Vec::with_capacity(HEADER + wire.len().min(io.options.segment_bytes)),
        cp: 0..0,
    }
    .run(gate, started)?;
    io.finish(sender)
}

/// Per-session reassembly and last synchronous reply. Storage depends only
/// on configured session limits and the fixed BP block ceiling.
struct Block {
    source: SocketAddr,
    session: u64,
    bytes: Vec<u8>,
    have: Vec<bool>,
    count: usize,
    size: usize,
    admitted: bool,
    touched: Instant,
    reply: Option<Receipt>,
    cancellation: Option<(Instant, u32, u64)>,
    delivered: usize,
}
/// Snapshot of a report. Duplicate checkpoints elicit the same bytes.
struct Receipt {
    checkpoint: u64,
    trigger: u64,
    extent: std::ops::Range<usize>,
    serial: u64,
    packet: Vec<u8>,
    sent: Instant,
    remaining: u32,
    awaiting: u8,
    second: Option<Vec<u8>>,
    final_cp: bool,
}

impl Receipt {
    // Transmit the prepared message to the selected peer.
    fn send(&self, socket: &UdpSocket, source: SocketAddr) -> io::Result<()> {
        if self.awaiting == 0 || self.awaiting & 1 != 0 {
            socket.send_to(&self.packet, source)?;
        }
        if let Some(second) = &self.second {
            if self.awaiting == 0 || self.awaiting & 2 != 0 {
                socket.send_to(second, source)?;
            }
        }
        Ok(())
    }
}

impl Block {
    /// Allocate a bounded slot only after validating the first data header.
    fn new(source: SocketAddr, session: u64) -> Self {
        Self {
            source,
            session,
            bytes: Vec::with_capacity(MAX_BLOCK),
            have: Vec::new(),
            count: 0,
            size: 0,
            admitted: false,
            touched: Instant::now(),
            reply: None,
            cancellation: None,
            delivered: 0,
        }
    }

    // Terminate the selected session and signal cancellation to its peer.
    fn cancel(
        &mut self,
        socket: &UdpSocket,
        link: Link,
        engine: u64,
        reason: u64,
        retries: u32,
    ) -> io::Result<()> {
        if let Some(r) = &mut self.reply {
            r.awaiting = 0;
        }
        self.cancellation = Some((Instant::now(), retries, reason));
        socket.send_to(
            &link.packet(header(CR, &[engine, self.session, reason]))?,
            self.source,
        )?;
        Ok(())
    }

    /// A validated, in-order prefix needs no coverage map. On a gap or
    /// overlap seed the map from the entire prefix before comparing bytes.
    /// Keep that representation until eviction, including after a repair.
    fn insert(&mut self, start: usize, data: &[u8]) -> bool {
        let end = start + data.len();
        debug_assert!(end <= MAX_BLOCK);
        if self.have.is_empty() {
            if start == self.bytes.len() {
                self.bytes.extend_from_slice(data);
                self.count = end;
                return true;
            }
            self.have = vec![false; MAX_BLOCK];
            self.have[..self.bytes.len()].fill(true);
        }
        if (start..end)
            .zip(data)
            .any(|(i, &v)| self.have[i] && self.bytes[i] != v)
        {
            return false;
        }
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
        }
        for seen in &mut self.have[start..end] {
            if !*seen {
                self.count += 1;
                *seen = true;
            }
        }
        self.bytes[start..end].copy_from_slice(data);
        true
    }

    // Build the reception claims for the current report interval.
    #[cfg(test)]
    fn claims(&self, engine: u64, checkpoint: u64, serial: u64) -> io::Result<Vec<u8>> {
        Ok(self.reports(engine, checkpoint, serial)?.0)
    }

    /// Keep the full-block fast path. Split large reports at a claim
    /// boundary with relative offsets and independent acknowledgments.
    fn reports(
        &self,
        engine: u64,
        checkpoint: u64,
        serial: u64,
    ) -> io::Result<(Vec<u8>, Option<Vec<u8>>)> {
        let scope = if self.size == 0 {
            self.bytes.len()
        } else {
            self.size
        };
        if self.count == scope && scope != 0 {
            let size = scope as u64;
            return Ok((
                header(
                    REPORT,
                    &[
                        engine,
                        self.session,
                        serial,
                        checkpoint,
                        size,
                        0,
                        1,
                        0,
                        size,
                    ],
                ),
                None,
            ));
        }
        let mut fields = vec![engine, self.session, serial, checkpoint, scope as u64, 0, 0];
        let mut i = 0;
        while i < scope {
            if !self.have[i] {
                i += 1;
                continue;
            }
            let start = i;
            while i < scope && self.have[i] {
                i += 1;
            }
            if fields[6] >= CLAIMS as u64 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            fields[6] += 1;
            fields.extend_from_slice(&[start as u64, (i - start) as u64]);
        }
        if fields[6] <= (CLAIMS / 2) as u64 {
            return Ok((header(REPORT, &fields), None));
        }
        if serial >= 1u64 << 32 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let split = 7 + CLAIMS;
        let lo = fields[split - 2] + fields[split - 1];
        let mut second = vec![
            engine,
            self.session,
            serial + 1,
            checkpoint,
            scope as u64,
            lo,
            fields[6] - (CLAIMS / 2) as u64,
        ];
        for pair in fields[split..].as_chunks::<2>().0 {
            second.extend_from_slice(&[pair[0] - lo, pair[1]]);
        }
        fields[4] = lo;
        fields[6] = (CLAIMS / 2) as u64;
        Ok((
            header(REPORT, &fields[..split]),
            Some(header(REPORT, &second)),
        ))
    }
}

/// Untrusted bytes are decoded and bounded before allocating or evicting a session.
enum Control {
    CancelAck,
    Cancel,
    Ack(u64),
}
// Represent an inbound LTP message before applying it to session state.
enum Incoming<'a> {
    Control(Control),
    Data(RedData<'a>),
}

// Borrow the validated reliable-data fields for one receive turn.
struct RedData<'a> {
    kind: u8,
    extent: std::ops::Range<usize>,
    cp: u64,
    trigger: u64,
    bytes: &'a [u8],
}

// Check the offset and length before copying any bytes into the receive buffer.
fn valid_extent(start_in_block: bool, nonempty: bool, fits: bool, exact: bool) -> bool {
    start_in_block && nonempty && fits && exact
}

// Validate checkpoint fields against the segment type and block bounds.
fn valid_checkpoint(
    correct_service: bool,
    numbered: bool,
    final_red: bool,
    triggered: bool,
) -> bool {
    correct_service && numbered && (!final_red || !triggered)
}

// Classify an incoming LTP segment and reject malformed framing before dispatch.
fn decode_inbound(packet: &[u8], engine: u64, service: u64) -> Option<(u64, Incoming<'_>)> {
    let kind = *packet.first()?;
    let ([id, session], tail) = parse::<2>(packet, kind)?;
    if id != engine || session == 0 {
        return None;
    }
    let segment = match kind {
        CAR if tail.is_empty() => Incoming::Control(Control::CancelAck),
        CS if tail.len() == 1 => Incoming::Control(Control::Cancel),
        ACK => {
            let ([_, _, serial], []) = parse::<3>(packet, ACK)? else {
                return None;
            };
            Incoming::Control(Control::Ack(serial))
        }
        DATA | RED | REPAIR => Incoming::Data(RedData::decode(packet, kind, service)?),
        _ => return None,
    };
    Some((session, segment))
}

impl<'a> RedData<'a> {
    // Parse the input into a protocol message before dispatch.
    fn decode(packet: &'a [u8], kind: u8, service: u64) -> Option<Self> {
        let (start, len, cp, trigger, bytes) = if kind == DATA {
            let ([_, _, client, start, len], bytes) = parse::<5>(packet, kind)?;
            if client != service {
                return None;
            }
            (start, len, 0, 0, bytes)
        } else {
            let ([_, _, client, start, len, cp, t], bytes) = parse::<7>(packet, kind)?;
            if !valid_checkpoint(client == service, cp != 0, kind == RED, t != 0) {
                return None;
            }
            (start, len, cp, t, bytes)
        };
        let ceiling = MAX_BLOCK as u64;
        if !valid_extent(
            start < ceiling,
            len != 0,
            len <= ceiling.saturating_sub(start),
            len == bytes.len() as u64,
        ) {
            return None;
        }
        Some(Self {
            kind,
            extent: start as usize..(start + len) as usize,
            cp,
            trigger,
            bytes,
        })
    }
}

// Reserve bounded receive state before admitting a new block.
fn reserve_block(
    blocks: &mut Vec<Block>,
    capacity: usize,
    source: SocketAddr,
    session: u64,
    trigger: u64,
) -> Option<usize> {
    if trigger != 0 {
        return None;
    }
    if blocks.len() >= capacity {
        let (i, _) = blocks
            .iter()
            .enumerate()
            .filter(|(_, b)| b.admitted)
            .min_by_key(|(_, b)| b.touched)?;
        blocks.swap_remove(i);
    }
    blocks.push(Block::new(source, session));
    Some(blocks.len() - 1)
}

impl Receipt {
    // Look up an earlier segment to distinguish replay from new data.
    fn previous_part(&self, serial: u64) -> bool {
        self.second.is_some() && self.serial - 1 == serial
    }

    // Send the acknowledgment for the validated control item.
    fn acknowledge(&mut self, serial: u64) {
        if self.serial == serial {
            self.awaiting &= if self.second.is_some() { !2 } else { !1 };
        } else if self.previous_part(serial) {
            self.awaiting &= !1;
        }
        if self.awaiting == 0 {
            self.remaining = 0;
        }
    }
}

impl Block {
    /// Retry only overdue unacknowledged reports. Exhaustion starts cancellation.
    fn report_exhausted(&mut self, socket: &UdpSocket, timeout: Duration) -> io::Result<bool> {
        let Some(r) = &mut self.reply else {
            return Ok(false);
        };
        if r.awaiting == 0 || r.sent.elapsed() < timeout {
            return Ok(false);
        }
        if r.remaining == 0 {
            return Ok(true);
        }
        r.remaining -= 1;
        r.sent = Instant::now();
        r.send(socket, self.source)?;
        Ok(false)
    }

    // Check that the proposed segment fits the receiver's accepted extent.
    fn allows_extent(&self, d: &RedData<'_>) -> bool {
        let end = d.extent.end;
        if self.cancellation.is_some() || (self.size != 0 && end > self.size) {
            return false;
        }
        // The first final checkpoint can establish size. A later one must
        // agree with it and cannot truncate data already buffered.
        d.kind != RED || (end >= self.bytes.len() && (self.size == 0 || end == self.size))
    }

    // Check receive limits before allocating state for another segment.
    fn allows_new_segment(&self, d: &RedData<'_>) -> bool {
        if self.admitted {
            return false;
        }
        if self.size != 0 {
            if d.kind == RED && self.reply.as_ref().is_some_and(|r| r.final_cp) {
                return false;
            }
            if d.kind == REPAIR && d.trigger == 0 {
                return false;
            }
        }
        d.trigger == 0
            || self
                .reply
                .as_ref()
                .is_some_and(|r| r.serial == d.trigger || r.previous_part(d.trigger))
    }

    /// Replays may resend the prior report, never admit the block a second time.
    fn accept_segment(&mut self, d: &RedData<'_>, socket: &UdpSocket) -> io::Result<bool> {
        if !self.allows_extent(d) {
            return Ok(false);
        }
        if let Some(r) = self.reply.as_ref().filter(|r| r.checkpoint == d.cp) {
            if r.extent == d.extent
                && r.trigger == d.trigger
                && &self.bytes[d.extent.clone()] == d.bytes
            {
                r.send(socket, self.source)?;
            }
            return Ok(false);
        }
        if !self.allows_new_segment(d) || !self.insert(d.extent.start, d.bytes) {
            return Ok(false);
        }
        self.touched = Instant::now();
        if d.kind == RED {
            self.size = d.extent.end;
        }
        Ok(d.kind != DATA)
    }

    /// A serial ceiling or unrepresentable report cancels the session.
    fn checkpoint(&self, d: RedData<'_>, engine: u64, link: Link) -> io::Result<Option<Receipt>> {
        let serial = match &self.reply {
            Some(r) if r.serial >= 1u64 << 32 => return Ok(None),
            Some(r) => r.serial + 1,
            None => initial(16383)?,
        };
        let Ok((first, second)) = self.reports(engine, d.cp, serial) else {
            return Ok(None);
        };
        let packet = link.packet(first)?;
        let second = second.map(|part| link.packet(part)).transpose()?;
        Ok(Some(Receipt {
            checkpoint: d.cp,
            trigger: d.trigger,
            extent: d.extent,
            serial: serial + u64::from(second.is_some()),
            packet,
            sent: Instant::now(),
            remaining: 0,
            awaiting: if second.is_some() { 3 } else { 1 },
            second,
            final_cp: d.kind == RED,
        }))
    }
}

/// An IPv4 induct for one authorized source engine, with bounded simultaneous
/// sessions. Continue polling to service report acknowledgments and retries.
pub struct Receiver {
    service: u64,
    queued: Option<(usize, Receipt)>,
    link: Link,
    socket: UdpSocket,
    expected: (Ipv4Addr, u64),
    buffer: Vec<u8>,
    options: Options,
    blocks: Vec<Block>,
    paused: Option<Instant>,
}

impl Receiver {
    /// Bind raw LTP. A zero port requests an ephemeral port for tests.
    pub fn bind(local: SocketAddrV4, peer: Ipv4Addr, engine: u64) -> io::Result<Self> {
        if engine == 0 || peer.is_unspecified() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let socket = UdpSocket::bind(local)?;
        // Induct sockets emit only reports and cancellation controls.
        mark(&socket, true)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            link: Link::Raw,
            socket,
            expected: (peer, engine),
            service: client_service()?,
            queued: None,
            buffer: vec![0; MAX_BLOCK + HEADER + 1],
            options: Options::default().resolve()?,
            blocks: Vec::new(),
            paused: None,
        })
    }

    /// Bind a strict EPI 1 channel including return traffic.
    #[cfg(feature = "epp")]
    pub fn bind_epp(local: SocketAddrV4, peer: Ipv4Addr, engine: u64) -> io::Result<Self> {
        let mut rx = Self::bind(local, peer, engine)?;
        rx.link = Link::Encapsulated;
        Ok(rx)
    }

    /// Resolve the link policy before any block is received.
    pub fn configure(&mut self, options: Options) -> io::Result<()> {
        if !self.blocks.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.options = options.resolve()?;
        Ok(())
    }

    /// Return the bound address, including the port assigned by the kernel.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Preserve the receiver's remaining report and idle time across
    /// known outages. Unannounced loss continues to consume retry budgets.
    pub fn set_available(&mut self, open: bool) {
        if !open {
            self.paused.get_or_insert_with(Instant::now);
            return;
        }
        if let Some(since) = self.paused.take() {
            if self.options.suspend {
                let gap = since.elapsed();
                for b in &mut self.blocks {
                    b.touched += gap;
                    if let Some((sent, _, _)) = &mut b.cancellation {
                        *sent += gap;
                    }
                    if let Some(r) = &mut b.reply {
                        r.sent += gap;
                    }
                }
            }
        }
    }

    /// Sleep until input, a report retry, partial-session expiry or the caller's cap.
    /// Re-poll after either readiness (true) or timeout/interruption (false).
    /// Intended for a single owner. Do not hold an application lock while waiting.
    #[cfg(unix)]
    pub fn wait_readable(&self, wait: Duration) -> io::Result<bool> {
        self.wait_readable_pair(None, wait)
    }

    /// As for wait_readable, with an optional second induct owned by the same
    /// worker. Service both after waking, including on a protocol deadline.
    #[cfg(unix)]
    pub fn wait_readable_pair(&self, other: Option<&Self>, mut wait: Duration) -> io::Result<bool> {
        use std::os::fd::AsRawFd;
        let mut fds = [libc::pollfd {
            fd: -1,
            events: libc::POLLIN,
            revents: 0,
        }; 2];
        let count = 1 + usize::from(other.is_some());
        for (fd, rx) in fds.iter_mut().zip(std::iter::once(self).chain(other)) {
            if rx.paused.is_some() {
                return Err(io::ErrorKind::NotConnected.into());
            }
            if rx.queued.is_some() {
                return Ok(true);
            }
            fd.fd = rx.socket.as_raw_fd();
            let o = rx.options;
            let ttl = rx.idle_ttl();
            let retry = Duration::from_millis(o.report_ms.into());
            for b in &rx.blocks {
                if let Some((sent, _, _)) = b.cancellation {
                    wait = wait.min(retry.saturating_sub(sent.elapsed()));
                    continue;
                }
                if !b.admitted {
                    wait = wait.min(ttl.saturating_sub(b.touched.elapsed()));
                }
                if let Some(r) = &b.reply {
                    if r.awaiting != 0 {
                        wait = wait.min(retry.saturating_sub(r.sent.elapsed()));
                    }
                }
            }
        }
        let ms = wait.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
        // SAFETY: count is one or two. The initialized descriptors and their
        // borrowed sockets remain live through poll.
        if unsafe { libc::poll(fds.as_mut_ptr(), count as _, ms) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                return Ok(false);
            }
            return Err(error);
        }
        if fds
            .iter()
            .any(|fd| fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0)
        {
            return Err(io::Error::other("LTP socket poll error"));
        }
        Ok(fds.iter().any(|fd| fd.revents & libc::POLLIN != 0))
    }

    // Compute how long inactive session state can remain eligible for reuse.
    fn idle_ttl(&self) -> Duration {
        let o = self.options;
        Duration::from_millis(
            u64::from(o.checkpoint_ms + o.report_ms) * u64::from(o.max_retries + 2),
        )
    }

    /// Service unacknowledged reports and reclaim abandoned partial sessions.
    fn maintain(&mut self) -> io::Result<()> {
        let o = self.options;
        let ttl = self.idle_ttl();
        let mut i = 0;
        while i < self.blocks.len() {
            let b = &mut self.blocks[i];
            let timeout = Duration::from_millis(o.report_ms.into());
            if let Some((sent, left, reason)) = b.cancellation {
                if sent.elapsed() >= timeout {
                    if left == 0 {
                        b.cancellation = None;
                        if !b.admitted {
                            self.blocks.swap_remove(i);
                            continue;
                        }
                    } else {
                        b.cancel(&self.socket, self.link, self.expected.1, reason, left - 1)?;
                    }
                }
            } else if (!b.admitted && b.touched.elapsed() >= ttl)
                || b.report_exhausted(&self.socket, timeout)?
            {
                b.cancel(&self.socket, self.link, self.expected.1, 2, o.max_retries)?;
            }
            i += 1;
        }
        Ok(())
    }

    /// Consume one segment. Only a complete, locally admitted block earns
    /// a full positive report. No admission callback runs on replay.
    pub fn poll(&mut self, admit: impl FnOnce(&[u8]) -> io::Result<()>) -> io::Result<bool> {
        if self.queued.is_some() && self.paused.is_none() {
            return self.deliver(admit);
        }
        match self.next_datagram()? {
            Some((n, source)) => self.process_datagram(n, source, admit),
            None => Ok(false),
        }
    }

    /// Drain at most 32 queued datagrams, including control and rejected
    /// input. Stop at the first admitted block, error, or empty socket.
    /// As with [Self::poll], admission runs at most once per call.
    pub fn poll_burst(&mut self, admit: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<bool> {
        self.poll_limited(32, admit)
    }

    /// Process 1..=32 datagrams at most, counting even rejected input.
    /// Stop on the first admission, error or empty socket.
    pub fn poll_limited(
        &mut self,
        budget: usize,
        mut admit: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<bool> {
        if !(1..=32).contains(&budget) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if self.queued.is_some() && self.paused.is_none() {
            return self.deliver(admit);
        }
        for _ in 0..budget {
            let Some((n, source)) = self.next_datagram()? else {
                break;
            };
            if self.process_datagram(n, source, &mut admit)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // Read one pending datagram or return control to the timer loop.
    fn next_datagram(&mut self) -> io::Result<Option<(usize, SocketAddr)>> {
        if self.paused.is_some() {
            return Ok(None);
        }
        self.maintain()?;
        match self.socket.recv_from(&mut self.buffer) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            other => other.map(Some),
        }
    }

    // Dispatch one received packet under the current admission policy.
    fn process_datagram(
        &mut self,
        n: usize,
        source: SocketAddr,
        admit: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<bool> {
        let (ip, engine) = self.expected;
        if source.ip() != ip || n >= self.buffer.len() {
            return Ok(false);
        }
        let Some(packet) = self.link.segment(&self.buffer[..n]) else {
            return Ok(false);
        };
        let Some((session, segment)) = decode_inbound(packet, engine, self.service) else {
            return Ok(false);
        };
        let index = self.blocks.iter().position(|b| b.session == session);
        if index.is_some_and(|i| self.blocks[i].source != source) {
            return Ok(false);
        }
        let data = match segment {
            Incoming::Data(data) => data,
            Incoming::Control(control) => {
                self.control(control, index, session, source)?;
                return Ok(false);
            }
        };
        let Some(i) = index.or_else(|| {
            reserve_block(
                &mut self.blocks,
                self.options.sessions,
                source,
                session,
                data.trigger,
            )
        }) else {
            return Ok(false);
        };
        let block = &mut self.blocks[i];
        if !block.accept_segment(&data, &self.socket)? {
            return Ok(false);
        }
        let Some(receipt) = block.checkpoint(data, engine, self.link)? else {
            block.cancel(&self.socket, self.link, engine, 4, self.options.max_retries)?;
            return Ok(false);
        };
        self.respond(i, receipt, admit)
    }

    // Send the required protocol response on the session's return path.
    fn respond(
        &mut self,
        index: usize,
        mut receipt: Receipt,
        admit: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<bool> {
        let block = &mut self.blocks[index];
        receipt.remaining = self.options.max_retries;
        if block.size != 0 && block.count == block.size {
            self.queued = Some((index, receipt));
            return self.deliver(admit);
        }
        receipt.send(&self.socket, block.source)?;
        block.reply = Some(receipt);
        Ok(false)
    }

    // Handle the control path separately from the data stream.
    fn control(
        &mut self,
        segment: Control,
        index: Option<usize>,
        session: u64,
        source: SocketAddr,
    ) -> io::Result<()> {
        match segment {
            Control::CancelAck => {
                if let Some(i) = index {
                    let b = &mut self.blocks[i];
                    if b.cancellation.take().is_some() && !b.admitted {
                        self.blocks.swap_remove(i);
                    }
                }
            }
            Control::Cancel => {
                if let Some(i) = index {
                    let b = &mut self.blocks[i];
                    b.cancellation = None;
                    if !b.admitted {
                        self.blocks.swap_remove(i);
                    } else if let Some(r) = &mut b.reply {
                        r.remaining = 0;
                        r.awaiting = 0;
                    }
                }
                self.socket.send_to(
                    &self.link.packet(header(CAS, &[self.expected.1, session]))?,
                    source,
                )?;
            }
            Control::Ack(serial) => {
                if let Some(r) = index.and_then(|i| self.blocks[i].reply.as_mut()) {
                    r.acknowledge(serial);
                }
            }
        }
        Ok(())
    }

    // Validate the entire CBOR envelope before the first callback. Keep the
    // admission cursor across a retry, without re-delivering accepted items.
    fn deliver(&mut self, admit: impl FnOnce(&[u8]) -> io::Result<()>) -> io::Result<bool> {
        let (i, mut receipt) = self.queued.take().expect("pending LTP block");
        let b = &mut self.blocks[i];
        let range = if self.service == 4 {
            let Some(range) = next_item(&b.bytes, b.delivered) else {
                b.cancel(
                    &self.socket,
                    self.link,
                    self.expected.1,
                    4,
                    self.options.max_retries,
                )?;
                return Ok(false);
            };
            range
        } else {
            0..b.size
        };
        let end = range.end;
        admit(&b.bytes[range])?;
        b.delivered = end;
        if end < b.size {
            self.queued = Some((i, receipt));
        } else {
            b.admitted = true;
            receipt.sent = Instant::now();
            let r = b.reply.insert(receipt);
            r.send(&self.socket, b.source)?;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bundle::{Bundle, Ipn},
        flight_ingress,
        host_custody::Store,
    };
    use std::thread;

    /// A delayed control from the previous session cannot cancel the next.
    /// A missing report still requires the same checkpoint in the same
    /// session. Retrying must never fire the first-send callback again.
    #[test]
    fn missing_report_repeats_the_checkpoint() {
        check_repeat(Link::Raw, false);
    }

    // [LTP07] Repeat a vectored checkpoint after a missing report.
    #[test]
    #[cfg(feature = "epp")]
    fn missing_report_repeats_the_vectored_checkpoint() {
        check_repeat(Link::Encapsulated, true);
    }

    // Check a repeated segment against stored state before reporting it again.
    fn check_repeat(link: Link, wrapped: bool) {
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let SocketAddr::V4(addr) = peer.local_addr().unwrap() else {
            unreachable!()
        };
        let responder = thread::spawn(move || {
            let mut buf = [0; 256];
            let (n, remote) = peer.recv_from(&mut buf).unwrap();
            let checkpoint = buf[..n].to_vec();
            let ([engine, session, _, _, len, cp, _], _) =
                parse::<7>(link.segment(&checkpoint).unwrap(), RED).unwrap();
            // No reply to the first checkpoint.
            let (n, source) = peer.recv_from(&mut buf).unwrap();
            assert_eq!(source, remote);
            assert_eq!(&buf[..n], checkpoint);
            peer.send_to(
                &link
                    .packet(header(REPORT, &[engine, session, 1, cp, len, 0, 1, 0, len]))
                    .unwrap(),
                remote,
            )
            .unwrap();
            loop {
                let (n, source) = peer.recv_from(&mut buf).unwrap();
                assert_eq!(source, remote);
                if buf[..n] != checkpoint {
                    assert_eq!(
                        &buf[..n],
                        link.packet(header(ACK, &[engine, session, 1])).unwrap()
                    );
                    break;
                }
            }
        });
        let mut sender = Outduct::new(addr, 1, wrapped, Options::default()).unwrap();
        let mut starts = 0;
        sender
            .transfer_started(b"block", || Availability::Open, || starts += 1)
            .unwrap();
        responder.join().unwrap();
        assert_eq!(starts, 1);
    }

    // [T207] Reuse a serial sender socket only after completion.
    #[test]
    fn serial_sender_reuses_only_completed_socket() {
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let std::net::SocketAddr::V4(addr) = peer.local_addr().unwrap() else {
            unreachable!()
        };
        let mut sender = Outduct::new(addr, 1, false, Options::default()).unwrap();
        let responder = thread::spawn(move || {
            let mut buf = [0; 256];
            let mut previous = None;
            for _ in 0..2 {
                let (n, remote) = peer.recv_from(&mut buf).unwrap();
                let ([engine, session, _, _, len, cp, _], _) = parse::<7>(&buf[..n], RED).unwrap();
                if let Some((old, source)) = previous {
                    assert_eq!(source, remote);
                    assert_ne!(old, session);
                    peer.send_to(&header(CR, &[engine, old, 2]), remote)
                        .unwrap();
                }
                previous = Some((session, remote));
                peer.send_to(
                    &header(REPORT, &[engine, session, 1, cp, len, 0, 1, 0, len]),
                    remote,
                )
                .unwrap();
                let (n, source) = peer.recv_from(&mut buf).unwrap();
                assert_eq!(remote, source);
                assert_eq!(&buf[..n], header(ACK, &[engine, session, 1]));
            }
        });
        for _ in 0..2 {
            sender
                .transfer_started(b"ok", || Availability::Open, || {})
                .unwrap();
            assert!(sender.socket.is_some());
        }
        responder.join().unwrap();
        assert!(sender
            .transfer_started(b"stop", || Availability::Stop, || panic!())
            .is_err());
        assert!(sender.socket.is_none());
    }

    /// Timer arithmetic, independent overrides and bounded resources must fail closed.
    #[test]
    fn lunar_timer_limits() {
        let mut o = Options {
            one_way_ms: 1300,
            margin_ms: 500,
            report_ms: 4000,
            ..Default::default()
        };
        let policy = o.resolve().unwrap();
        assert_eq!((policy.checkpoint_ms, policy.report_ms), (3100, 4000));
        o.sessions = 17;
        assert!(o.resolve().is_err());
        o.sessions = 1;
        o.segment_bytes = 63;
        assert!(o.resolve().is_err());
        o.segment_bytes = 64;
        o.one_way_ms = u32::MAX;
        assert!(o.resolve().is_err());
    }

    /// Claims for disjoint data may request repairs but cannot acknowledge
    /// a missing checkpoint, overlap an earlier run or extend beyond EOB.
    #[test]
    fn aggregate_limits_and_trailing_bytes() {
        for n in [1, 23, 24, 255, 256, MAX_BLOCK - 3] {
            let item = vec![1; n];
            let block = aggregate(&[&item]).unwrap();
            assert_eq!(block[next_item(&block, 0).unwrap()], item);
        }
        assert!(aggregate(&[&[0; MAX_BLOCK - 2]]).is_err());
        assert!(aggregate(&[&b"x"[..]; WINDOW_MAX + 1]).is_err());
        for bad in [
            &[0x41, 1, 0x42, 0][..],
            &[0x58, 1, 2],
            &[0x40],
            &[0x5f, 0xff],
            &[0x59, 1],
        ] {
            assert_eq!(next_item(bad, 0), None);
        }
    }

    // [LTP02] Reject incomplete coverage on reordered reports.
    #[test]
    fn reordered_reports_do_not_retire_uncovered_bytes() {
        let mut state = Reports::default();
        let mut add = |serial, lo, hi, start| {
            state.add(
                &header(
                    REPORT,
                    &[7, 8, serial, 10, hi, lo, 1, start, hi - lo - start],
                ),
                ReportContext {
                    engine: 7,
                    session: 8,
                    checkpoint: 10,
                    trigger: 0,
                    size: 12,
                    cp: &(9..12),
                },
            )
        };
        assert!(matches!(add(4, 6, 12, 0), Some((4, Progress::Partial))));
        assert!(matches!(add(4, 6, 12, 0), Some((4, Progress::Partial))));
        assert!(add(4, 0, 6, 0).is_none());
        assert!(add(5, 4, 8, 0).is_none());
        assert!(
            matches!(add(3,0,6,1),Some((3,Progress::Complete(g))) if matches!(g.as_slice(), [gap] if *gap == (0..1)))
        );
    }

    // [T204] Enforce report gap bounds.
    #[test]
    fn report_gap_bounds() {
        let packet = |fields: &[u64]| {
            let mut v = vec![7, 8, 9, 10, 12, 0, 2];
            v.extend_from_slice(fields);
            header(REPORT, &v)
        };
        let decode = |fields: &[u64]| missing(&packet(fields), 7, 8, 10, 12, &(9..12));
        assert_eq!(decode(&[1, 2, 6, 6]), Some((9, vec![0..1, 3..6])));
        for invalid in [
            &[0, 8, 7, 5][..],
            &[0, 3, 11, 1],
            &[0, 0, 3, 9],
            &[0, 4, 6, 7],
            &[0, 2, 6],
            &[0, 3, 6, 6, 1],
            &[0, 3, u64::MAX, 4],
        ] {
            assert_eq!(decode(invalid), None);
        }
    }

    // [T196] Preserve retry progress with a bounded readiness budget.
    #[cfg(unix)]
    #[test]
    fn limited_readiness_and_retry() {
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let mut rx = Receiver::bind(bind, Ipv4Addr::LOCALHOST, 1).unwrap();
        rx.configure(Options {
            report_ms: 30,
            sessions: 1,
            ..Default::default()
        })
        .unwrap();
        let peer = UdpSocket::bind(bind).unwrap();
        peer.connect(rx.local_addr().unwrap()).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        assert!(!rx.wait_readable(Duration::from_millis(2)).unwrap());
        rx.set_available(false);
        assert!(rx.wait_readable(Duration::ZERO).is_err());
        let other = Receiver::bind(bind, Ipv4Addr::LOCALHOST, 2).unwrap();
        assert!(other.wait_readable_pair(Some(&rx), Duration::ZERO).is_err());
        rx.set_available(true);
        peer.send(&[]).unwrap();
        peer.send(&[3, 1, 2, 0, 1, 0, 1, 1, 0, 4]).unwrap();
        for budget in [0, 33] {
            assert!(rx.poll_limited(budget, |_| panic!()).is_err());
        }
        assert!(!rx.poll_limited(1, |_| panic!()).unwrap());
        assert!(rx.wait_readable(Duration::from_secs(1)).unwrap());
        assert!(other.wait_readable_pair(Some(&rx), Duration::ZERO).unwrap());
        assert!(rx.wait_readable_pair(Some(&other), Duration::ZERO).unwrap());
        assert!(rx
            .poll_limited(1, |block| {
                assert_eq!(block, &[4]);
                Ok(())
            })
            .unwrap());
        let mut first = [0u8; 100];
        let n = peer.recv(&mut first).unwrap();
        let start = Instant::now();
        assert!(!other
            .wait_readable_pair(Some(&rx), Duration::from_secs(4))
            .unwrap());
        assert!(start.elapsed() < Duration::from_secs(3));
        assert!(!rx.poll_limited(2, |_| panic!()).unwrap());
        let mut retry = [0u8; 100];
        assert_eq!(peer.recv(&mut retry).unwrap(), n);
        assert_eq!(first, retry);
    }

    // [LTP09] Bound receive processing at admission.
    #[test]
    fn burst_bounds_work_and_stops_at_each_admission() {
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let mut rx = Receiver::bind(bind, Ipv4Addr::LOCALHOST, 1).unwrap();
        let peer = UdpSocket::bind(bind).unwrap();
        peer.connect(rx.local_addr().unwrap()).unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let data = [0, 1, 2, 0, 1, 0, 2, 1, 2];
        let checkpoint = [3, 1, 2, 0, 1, 2, 1, 1, 0, 3];
        peer.send(&[]).unwrap();
        for _ in 0..30 {
            peer.send(&[127]).unwrap();
        }
        peer.send(&data).unwrap();
        peer.send(&checkpoint).unwrap();
        peer.send(&checkpoint).unwrap();
        peer.send(&[3, 1, 3, 0, 1, 0, 1, 1, 0, 4]).unwrap();
        rx.set_available(false);
        assert!(!rx.poll_burst(|_| panic!()).unwrap());
        rx.set_available(true);
        assert!(!rx.poll_burst(|_| panic!("exceeded 32 datagrams")).unwrap());
        let rejected = rx
            .poll_burst(|_| Err(io::ErrorKind::WouldBlock.into()))
            .unwrap_err();
        assert_eq!(rejected.kind(), io::ErrorKind::WouldBlock);
        let mut report = [0; 96];
        assert!(matches!(
            peer.recv(&mut report).unwrap_err().kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
        for expected in [&[1, 2, 3][..], &[4]] {
            assert!(rx
                .poll_burst(|block| {
                    assert_eq!(block, expected);
                    Ok(())
                })
                .unwrap());
            assert!(peer.recv(&mut report).unwrap() > 0);
            assert_eq!(report[0], REPORT);
        }
        peer.send(&checkpoint).unwrap();
        assert!(!rx.poll_burst(|_| panic!("replayed admission")).unwrap());
        assert!(peer.recv(&mut report).unwrap() > 0);
    }

    /// A gap after a contiguous prefix must preserve claims. A conflicted
    /// overlap must not commit even the previously missing part.
    #[test]
    fn lazy_coverage_handles_gaps_and_conflicting_repairs() {
        let mut b = Block::new("127.0.0.1:42".parse().unwrap(), 2);
        assert!(b.insert(0, b"ab") && b.insert(2, b"cd"));
        assert!(b.have.is_empty());
        b.size = 4;
        assert_eq!(report_id(&b.claims(1, 3, 4).unwrap(), 1, 2, 3, 4), Some(4));
        b.size = 8;
        assert!(b.insert(6, b"gh"));
        assert_eq!(
            b.claims(1, 3, 4).unwrap(),
            header(REPORT, &[1, 2, 4, 3, 8, 0, 2, 0, 4, 6, 2])
        );
        assert!(!b.insert(3, b"defx"));
        assert_eq!(b.count, 6);
        assert!(!b.have[4] && !b.have[5]);
        assert!(!b.insert(1, b"X"));
        assert!(b.insert(3, b"defg"));
        assert!(b.insert(4, b"ef"));
        assert_eq!(b.count, 8);
        assert_eq!(b.bytes, b"abcdefgh");
        assert_eq!(report_id(&b.claims(1, 3, 4).unwrap(), 1, 2, 3, 8), Some(4));
    }

    /// Pin partial sessions to the original UDP port. A conflicting duplicate
    /// and a second session cannot displace the first at capacity one.
    #[test]
    fn overlap_bound_and_cancel() {
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let mut rx = Receiver::bind(bind, Ipv4Addr::LOCALHOST, 1).unwrap();
        rx.configure(Options {
            sessions: 1,
            ..Default::default()
        })
        .unwrap();
        let s = UdpSocket::bind(bind).unwrap();
        s.connect(rx.local_addr().unwrap()).unwrap();
        let mut arrivals = vec![];
        let mut consume = |bytes: &[u8]| {
            s.send(bytes).unwrap();
            rx.poll(|data| {
                arrivals.push(data.to_vec());
                Ok(())
            })
            .unwrap()
        };
        assert!(!consume(&[0, 1, 2, 0, 1, 0, 2, 1, 2]));
        assert!(!consume(&[0, 1, 2, 0, 1, 1, 2, 7, 9]));
        assert!(!consume(&[3, 1, 3, 0, 1, 0, 1, 1, 0, 8]));
        assert!(consume(&[3, 1, 2, 0, 1, 2, 1, 1, 0, 3]));
        assert!(!consume(&[0, 1, 3, 0, 1, 0, 1, 4]));
        assert!(!consume(&[12, 1, 3, 0, 0]));
        assert!(consume(&[3, 1, 4, 0, 1, 0, 1, 1, 0, 8]));
        assert_eq!(arrivals, [vec![1, 2, 3], vec![8]]);
    }

    /// A shutdown cue must interrupt a long sender wait, including a paused link.
    #[test]
    fn stopped_during_blackout() {
        let start = Instant::now();
        let mut calls = 0;
        let result = transfer_started(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40123),
            1,
            &[42],
            false,
            Options {
                checkpoint_ms: 60000,
                ..Default::default()
            },
            || {
                calls += 1;
                if calls < 3 {
                    Availability::Paused
                } else {
                    Availability::Stop
                }
            },
            || panic!("cancelled before sending"),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    /// Check byte order and canonical encoding at SDNV boundaries, including
    /// the protocol maximum. Truncated and overflowing input must fail.
    #[test]
    fn segment_vectors_and_bounds() {
        let prefix = header(RED, &[128, 2, 1, 0, 3, 4, 0]);
        assert_eq!(prefix, [3, 129, 0, 2, 0, 1, 0, 3, 4, 0]);
        for i in 0..prefix.len() {
            assert!(parse::<7>(&prefix[..i], RED).is_none());
        }
        for n in [0, 1, 127, 128, 16383, 16384, u64::MAX] {
            let v = header(ACK, &[1, n, 1]);
            assert_eq!(parse(&v, ACK), Some(([1, n, 1], &[][..])));
        }
        assert!(parse::<1>(&[3, 128, 0], RED).is_none());
        assert!(parse::<1>(&[3, 130, 255, 255, 255, 255, 255, 255, 255, 255, 127], RED).is_none());
        assert!(parse::<3>(&[9, 1, 1, 1, 1], ACK).is_none());
        let good = [8, 1, 2, 0, 7, 4, 3, 0, 1, 0, 3];
        assert_eq!(report_id(&good, 1, 2, 4, 3), Some(7));
        for i in 0..good.len() {
            let mut bad = good;
            bad[i] = if i == 4 { 0 } else { bad[i] ^ 1 };
            assert_eq!(report_id(&bad, 1, 2, 4, 3), None);
        }
        assert_eq!(report_id(&[&good[..], &[0]].concat(), 1, 2, 4, 3), None);
    }

    /// Simulate an admission failure. Only the repeated checkpoint may be
    /// acknowledged. An oversize block is rejected locally without a send.
    #[test]
    fn retry_after_refusal_at_maximum_size() {
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let mut rx = Receiver::bind(bind, Ipv4Addr::LOCALHOST, 128).unwrap();
        let SocketAddr::V4(addr) = rx.local_addr().unwrap() else {
            unreachable!()
        };
        assert!(send(addr, 128, &[1; MAX_BLOCK + 1], Duration::from_secs(1)).is_err());
        let worker =
            thread::spawn(move || send(addr, 128, &[42; MAX_BLOCK], Duration::from_millis(150)));
        let mut attempts = 0;
        let until = Instant::now() + Duration::from_secs(3);
        while Instant::now() < until && !worker.is_finished() {
            let _ = rx.poll(|wire| {
                assert_eq!(wire, &[42; MAX_BLOCK]);
                attempts += 1;
                if attempts == 1 {
                    Err(io::ErrorKind::WouldBlock.into())
                } else {
                    Ok(())
                }
            });
            thread::sleep(Duration::from_millis(1));
        }
        worker.join().unwrap().unwrap();
        assert_eq!(attempts, 2);
    }

    /// A repeated checkpoint elicits the same report once admitted. A report
    /// ACK stops retransmission. Conflicting or wrong-engine input is ignored.
    #[test]
    fn replay_keeps_serial_and_does_not_readmit() {
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let mut rx = Receiver::bind(bind, Ipv4Addr::LOCALHOST, 1).unwrap();
        let s = UdpSocket::bind(bind).unwrap();
        s.connect(rx.local_addr().unwrap()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut packet = [3, 1, 2, 0, 1, 0, 1, 4, 0, 42];
        s.send(&packet).unwrap();
        assert!(rx
            .poll(|wire| {
                assert_eq!(wire, [42]);
                Ok(())
            })
            .unwrap());
        let mut first = [0; HEADER];
        let n = s.recv(&mut first).unwrap();
        s.send(&packet).unwrap();
        assert!(!rx.poll(|_| panic!("duplicate admitted")).unwrap());
        let mut second = [0; HEADER];
        assert_eq!(s.recv(&mut second).unwrap(), n);
        assert_eq!(first, second);
        let serial = report_id(&first[..n], 1, 2, 4, 1).unwrap();
        s.send(&header(ACK, &[1, 2, serial])).unwrap();
        assert!(!rx.poll(|_| panic!("control admitted")).unwrap());
        assert_eq!(rx.blocks[0].reply.as_ref().unwrap().remaining, 0);
        for i in [9, 1] {
            packet[i] ^= 1;
            s.send(&packet).unwrap();
            assert!(!rx.poll(|_| panic!("invalid admission")).unwrap());
        }
    }

    /// A link report may clear only non-custodial rows. In particular,
    /// switching a node from TCPCL must not leak or retire a retained offer.
    #[test]
    fn link_report_cannot_release_a_custody_offer() {
        let store = Store::open(":memory:".as_ref()).unwrap();
        let b = Bundle {
            destination: Ipn(20, 1),
            source: Ipn(10, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 10,
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"abc",
        };
        assert!(flight_ingress::admit_bounded(&store, &b, 3).is_err());
        assert!(store.oldest().unwrap().is_none());
        flight_ingress::admit(&store, &b).unwrap();
        let frame = store.oldest().unwrap().unwrap();
        store.check_ltp_send(&frame).unwrap();
        assert!(store.arm_peer_offer(&frame, "ipn:20.0", 10, 110).unwrap());
        assert!(store.check_ltp_send(&frame).is_err());
        assert!(store.complete_ltp(&frame).is_err());
        assert!(store.is_pending(&frame).unwrap());
    }
}

#[cfg(test)]
#[path = "../tests/support/mcdc.rs"]
mod mcdc;

// [LTP14] Demonstrate independent influence on the extent and checkpoint decisions.
#[test]
fn mcdc_receive_decisions() {
    mcdc::observe("valid_extent", valid_extent, &[15]);
    mcdc::observe("valid_checkpoint", valid_checkpoint, &[12, 13, 14]);
}

// [LTP13] Validate service and segment range and checkpoint fields before session admission.
#[test]
fn red_data_boundaries_before_reservation() {
    let valid = |kind, service, offset, len, cp, trigger| {
        let mut packet = header(kind, &[7, 8, service, offset, len, cp, trigger]);
        packet.push(42);
        decode_inbound(&packet, 7, 1).is_some()
    };
    assert!(valid(RED, 1, MAX_BLOCK as u64 - 1, 1, 1, 0));
    assert!(valid(REPAIR, 1, 0, 1, 1, 2));
    assert!(!valid(RED, 1, u64::MAX, 1, 1, 0));
    assert!(!valid(RED, 1, MAX_BLOCK as u64, 1, 1, 0));
    assert!(!valid(RED, 1, 0, 0, 1, 0));
    assert!(!valid(RED, 1, 0, 2, 1, 0));
    assert!(!valid(RED, 1, 0, 1, 1, 2));
    assert!(!valid(REPAIR, 1, 0, 1, 0, 0));
    assert!(!valid(REPAIR, 2, 0, 1, 1, 0));
}

/// Exhaust the actual arguments of the sender and report decisions, including
/// invalid combinations that a well-behaved peer would never produce.
#[test]
fn mcdc_sender_decisions() {
    mcdc::observe("sender_ready", sender_ready, &[15]);
    mcdc::observe("report_matches", report_matches, &[15]);
    mcdc::observe("report_bounds", report_bounds, &[15]);
    mcdc::observe("claim_fits", claim_fits, &[15]);
}

/// A stale report with a matching checkpoint must not inject a second scope
/// into the next repair cycle, even when its claims look internally valid.
#[test]
fn fault_stale_trigger_cannot_supply_missing_scope() {
    let mut reports = Reports::default();
    let mut part = |serial, lo, hi| {
        reports.add(
            &header(REPORT, &[7, 8, serial, 10, hi, lo, 1, 0, hi - lo]),
            ReportContext {
                engine: 7,
                session: 8,
                checkpoint: 10,
                trigger: 3,
                size: 12,
                cp: &(9..12),
            },
        )
    };
    assert!(part(3, 0, 6).is_none());
    assert!(matches!(part(4, 6, 12), Some((4, Progress::Partial))));
    assert!(matches!(part(5,0,6),Some((5,Progress::Complete(g))) if g.is_empty()));
}

/// Drop the first data segment. The checkpoint is delivered, so the sender
/// must repair only the gap and use a fresh checkpoint bound to the report.
#[test]
fn fault_dropped_data_requests_only_missing_range() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    let SocketAddr::V4(addr) = peer.local_addr().unwrap() else {
        unreachable!()
    };
    let mut sender = Outduct::new(
        addr,
        7,
        false,
        Options {
            segment_bytes: 64,
            ..Default::default()
        },
    )
    .unwrap();
    sender.service = 1;
    let worker = std::thread::spawn(move || {
        let mut data = [1; 128];
        data[64..].fill(2);
        let mut started = 0;
        sender
            .transfer_started(&data, || Availability::Open, || started += 1)
            .unwrap();
        assert_eq!(started, 1);
    });
    let mut buf = [0; 256];
    let (n, remote) = peer.recv_from(&mut buf).unwrap();
    let ([7, id, 1, 0, 64], first) = parse::<5>(&buf[..n], DATA).unwrap() else {
        panic!("first segment")
    };
    assert_eq!(first, [1; 64]);
    peer.connect(remote).unwrap();
    let n = peer.recv(&mut buf).unwrap();
    let ([7, session, 1, 64, 64, cp, 0], last) = parse::<7>(&buf[..n], RED).unwrap() else {
        panic!("checkpoint")
    };
    assert_eq!(id, session);
    assert_eq!(last, [2; 64]);
    peer.send(&header(REPORT, &[7, id, 4, cp, 128, 0, 1, 64, 64]))
        .unwrap();
    let n = peer.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], header(ACK, &[7, id, 4]));
    let n = peer.recv(&mut buf).unwrap();
    let ([7, s, 1, 0, 64, repair, 4], bytes) = parse::<7>(&buf[..n], REPAIR).unwrap() else {
        panic!("repair")
    };
    assert_eq!((s, repair), (id, cp + 1));
    assert_eq!(bytes, [1; 64]);
    peer.send(&header(REPORT, &[7, id, 5, repair, 128, 0, 1, 0, 128]))
        .unwrap();
    let n = peer.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], header(ACK, &[7, id, 5]));
    worker.join().unwrap();
}

/// A missing first report must not retransmit a completed neighbor or close
/// both sessions on a stale cancellation for that neighbor.
#[test]
fn fault_window_loses_one_report() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    let SocketAddr::V4(addr) = peer.local_addr().unwrap() else {
        unreachable!()
    };
    let mut sender = Outduct::new(addr, 7, false, Options::default()).unwrap();
    sender.service = 1;
    let worker = std::thread::spawn(move || sender.send_window(&[b"a", b"b"]).unwrap());
    let mut buf = [0; 128];
    let (n, remote) = peer.recv_from(&mut buf).unwrap();
    let lost = buf[..n].to_vec();
    let ([7, a, 1, 0, 1, cp_a, 0], [b'a']) = parse::<7>(&lost, RED).unwrap() else {
        panic!("first")
    };
    peer.connect(remote).unwrap();
    let n = peer.recv(&mut buf).unwrap();
    let ([7, b, 1, 0, 1, cp_b, 0], [b'b']) = parse::<7>(&buf[..n], RED).unwrap() else {
        panic!("second")
    };
    assert_ne!(a, b);
    peer.send(&header(REPORT, &[7, b, 3, cp_b, 1, 0, 1, 0, 1]))
        .unwrap();
    let n = peer.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], header(ACK, &[7, b, 3]));
    peer.send(&header(CR, &[7, b, 2])).unwrap();
    let n = peer.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], lost);
    peer.send(&header(REPORT, &[7, a, 4, cp_a, 1, 0, 1, 0, 1]))
        .unwrap();
    let n = peer.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], header(ACK, &[7, a, 4]));
    assert_eq!(worker.join().unwrap(), 1);
}

// [T359] Validate timer retry size and session budgets independently.
#[test]
fn independent_session_budget_limits() {
    let good = Options {
        one_way_ms: 0,
        margin_ms: 1,
        checkpoint_ms: 1,
        report_ms: 86_400_000,
        sessions: 16,
        max_retries: 32,
        segment_bytes: 64,
        suspend: true,
    };
    assert!(good.resolve().is_ok());
    for bad in [
        Options {
            margin_ms: 86_400_001,
            ..good
        },
        Options {
            checkpoint_ms: 86_400_001,
            ..good
        },
        Options {
            report_ms: 86_400_001,
            ..good
        },
        Options {
            segment_bytes: 63,
            ..good
        },
        Options {
            sessions: 17,
            ..good
        },
        Options {
            max_retries: 33,
            ..good
        },
        Options {
            one_way_ms: u32::MAX,
            ..good
        },
        Options {
            margin_ms: 0,
            report_ms: 0,
            ..good
        },
    ] {
        assert_eq!(
            bad.resolve().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

#[cfg(test)]
mod assurance {
    use super::*;
    // Create a local socket endpoint for an isolated exchange.
    fn local() -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
    }
    // Build the peer settings used for the local protocol exchange.
    fn peer() -> UdpSocket {
        let socket = UdpSocket::bind(local()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
    }
    // Read incoming data for the current exchange.
    fn receive(socket: &UdpSocket) -> Vec<u8> {
        let mut bytes = vec![0; CONTROL];
        let n = socket.recv(&mut bytes).unwrap();
        bytes.truncate(n);
        bytes
    }
    // Build a reliable red-data segment for the test.
    fn red<'a>(bytes: &'a [u8]) -> RedData<'a> {
        RedData {
            kind: RED,
            cp: 7,
            trigger: 0,
            extent: 0..bytes.len(),
            bytes,
        }
    }
    // [T370] Reject uncorrelated reports and enforce claim and part limits before merging.
    #[test]
    fn report_scope_and_identity_before_merge() {
        let mut state = Reports::default();
        let context = || ReportContext {
            engine: 1,
            session: 2,
            checkpoint: 3,
            trigger: 8,
            size: 10,
            cp: &(9..10),
        };
        let good = [1, 2, 4, 3, 10, 0, 1, 0, 10];
        for (i, value) in [
            (0, 2),
            (1, 1),
            (2, 8),
            (2, 0),
            (3, 2),
            (4, 11),
            (5, 10),
            (6, 0),
            (6, 137),
        ] {
            let mut fields = good;
            fields[i] = value;
            assert!(state.add(&header(REPORT, &fields), context()).is_none());
            assert_eq!(state.covered, 0);
        }
        assert!(
            matches!(state.add(&header(REPORT,&good),context()),Some((4,Progress::Complete(g))) if g.is_empty())
        );
        for tail in [&[0, 5, 5, 5][..], &[0, 4, 5, 4], &[0, 4, 5, 5, 0]] {
            assert!(report_gaps(tail, 0, 10, 2, &(9..10)).is_none());
        }
        assert_eq!(
            report_gaps(&[0, 4, 5, 5], 0, 10, 2, &(9..10)).unwrap(),
            std::iter::once(4..5).collect::<Vec<_>>()
        );
        assert!(!overlaps(&(4..6), &(2..4)));
        assert!(!overlaps(&(2..4), &(4..6)));
        for i in 0..32 {
            assert!(matches!(
                state.merge(i as u64 + 1, i..i + 1, vec![], 34),
                Some(Progress::Partial)
            ));
        }
        assert!(state.merge(33, 32..33, vec![], 34).is_none());
        assert_eq!(state.covered, 32);
        let mut state = Reports::default();
        let gaps = (0..CLAIMS).map(|i| 2 * i..2 * i + 1).collect();
        assert!(state.merge(1, 0..300, gaps, 400).is_some());
        assert!(state
            .merge(2, 300..350, std::iter::once(302..304).collect(), 400)
            .is_none());
        assert_eq!(state.covered, 300);
    }
    // [T371] Retry only the unacknowledged report half and cancel on exhaustion.
    #[test]
    fn split_report_retries_only_the_outstanding_part() {
        let remote = peer();
        let socket = peer();
        let mut b = Block::new(remote.local_addr().unwrap(), 2);
        for i in 0..=CLAIMS / 2 {
            assert!(b.insert(i * 2, b"a"));
        }
        assert!(b.reports(1, 7, 1u64 << 32).is_err());
        let mut receipt = b.checkpoint(red(b"a"), 1, Link::Raw).unwrap().unwrap();
        let second = receipt.second.clone().unwrap();
        let serial = receipt.serial;
        assert_eq!(receipt.awaiting, 3);
        receipt.acknowledge(serial + 1);
        assert_eq!(receipt.awaiting, 3);
        receipt.send(&socket, b.source).unwrap();
        assert_eq!(receive(&remote), receipt.packet);
        assert_eq!(receive(&remote), second);
        receipt.acknowledge(serial);
        assert_eq!(receipt.awaiting, 1);
        receipt.send(&socket, b.source).unwrap();
        assert_eq!(receive(&remote), receipt.packet);
        receipt.awaiting = 3;
        receipt.acknowledge(serial - 1);
        assert_eq!(receipt.awaiting, 2);
        receipt.remaining = 1;
        b.reply = Some(receipt);
        assert!(!b.report_exhausted(&socket, Duration::ZERO).unwrap());
        assert_eq!(receive(&remote), second);
        assert!(b.report_exhausted(&socket, Duration::ZERO).unwrap());
        let r = b.reply.as_mut().unwrap();
        r.acknowledge(serial);
        assert_eq!(r.awaiting, 0);
        r.send(&socket, b.source).unwrap();
        assert_eq!(receive(&remote), r.packet);
        assert_eq!(receive(&remote), second);
        r.serial = 1u64 << 32;
        assert!(b.checkpoint(red(b"a"), 1, Link::Raw).unwrap().is_none());
        for i in CLAIMS / 2 + 1..=CLAIMS {
            assert!(b.insert(i * 2, b"a"));
        }
        assert!(b.reports(1, 7, 9).is_err());
    }
    // [T372] Preserve checkpoint extent and validate repair triggers during replay.
    #[test]
    fn replay_and_repair_keep_the_original_extent() {
        let remote = peer();
        let socket = peer();
        let mut b = Block::new(remote.local_addr().unwrap(), 2);
        let mut d = red(b"ab");
        assert!(b.accept_segment(&d, &socket).unwrap());
        b.reply = b.checkpoint(red(b"ab"), 1, Link::Raw).unwrap();
        let serial = b.reply.as_ref().unwrap().serial;
        assert!(!b.allows_new_segment(&d));
        assert!(!b.accept_segment(&red(b"a"), &socket).unwrap());
        assert!(!b.allows_extent(&red(b"abc")));
        d.trigger = serial;
        assert!(!b.accept_segment(&d, &socket).unwrap());
        d.kind = REPAIR;
        d.cp += 1;
        assert!(b.allows_new_segment(&d));
        d.trigger = serial + 1;
        assert!(!b.allows_new_segment(&d));
        d.trigger = 0;
        assert!(!b.allows_new_segment(&d));
        d.kind = DATA;
        assert!(b.allows_new_segment(&d));
        b.admitted = true;
        assert!(!b.allows_new_segment(&d));
        b.cancel(&socket, Link::Raw, 1, 2, 0).unwrap();
        assert!(!b.allows_extent(&d));
        assert_eq!(b.bytes, b"ab");
        assert_eq!(receive(&remote), header(CR, &[1, 2, 2]));
    }
    // [T373] Retain admitted sessions after cancellation and reclaim abandoned sessions.
    #[test]
    fn cancellation_expiry_retains_only_admitted_sessions() {
        let remote = peer();
        let src = remote.local_addr().unwrap();
        let mut rx = Receiver::bind(local(), Ipv4Addr::LOCALHOST, 1).unwrap();
        rx.configure(Options {
            report_ms: 1000,
            max_retries: 1,
            ..Options::default()
        })
        .unwrap();
        for admitted in [false, true] {
            for via_ack in [true, false] {
                rx.blocks.clear();
                let mut b = Block::new(src, 2);
                b.admitted = admitted;
                rx.blocks.push(b);
                assert!(rx.configure(Options::default()).is_err());
                rx.control(Control::CancelAck, Some(0), 2, src).unwrap();
                assert_eq!(rx.blocks.len(), 1);
                rx.blocks[0].cancellation = Some((Instant::now(), 1, 2));
                rx.maintain().unwrap();
                assert_eq!(rx.blocks[0].cancellation.unwrap().1, 1);
                rx.blocks[0].cancellation.as_mut().unwrap().0 -= Duration::from_secs(2);
                rx.maintain().unwrap();
                assert_eq!(receive(&remote), header(CR, &[1, 2, 2]));
                if via_ack {
                    rx.control(Control::CancelAck, Some(0), 2, src).unwrap();
                } else {
                    rx.blocks[0].cancellation.as_mut().unwrap().0 -= Duration::from_secs(2);
                    rx.maintain().unwrap();
                }
                assert_eq!(rx.blocks.len(), usize::from(admitted));
            }
        }
        rx.blocks.clear();
        let mut b = Block::new(src, 5);
        b.touched -= rx.idle_ttl();
        rx.blocks.push(b);
        rx.maintain().unwrap();
        assert!(rx.blocks[0].cancellation.is_some());
    }
    // [T374] Defer the service four report until every item is admitted across pause.
    #[test]
    fn service_four_queue_respects_pause_and_ack_boundary() {
        let remote = peer();
        let src = remote.local_addr().unwrap();
        let mut rx = Receiver::bind(local(), Ipv4Addr::LOCALHOST, 1).unwrap();
        rx.service = 4;
        let data = aggregate(&[b"abc", b"def", b"ghi"]).unwrap();
        let mut b = Block::new(src, 2);
        assert!(b.insert(0, &data));
        b.size = data.len();
        let r = b.checkpoint(red(&data), 1, Link::Raw).unwrap().unwrap();
        let expected = r.packet.clone();
        rx.blocks.push(b);
        rx.queued = Some((0, r));
        rx.set_available(false);
        assert!(!rx.poll(|_| panic!("paused")).unwrap());
        assert!(!rx.poll_burst(|_| panic!("paused")).unwrap());
        rx.set_available(true);
        assert!(rx.wait_readable(Duration::ZERO).unwrap());
        for i in 0..3 {
            let accept = |item: &[u8]| {
                assert_eq!(item, [b"abc", b"def", b"ghi"][i]);
                Ok(())
            };
            assert!(if i == 1 {
                rx.poll_burst(accept)
            } else {
                rx.poll(accept)
            }
            .unwrap());
            assert_eq!(rx.blocks[0].admitted, i == 2);
        }
        assert_eq!(receive(&remote), expected);
    }
    // [T375] Enforce induct identity and filter control types and unsupported TLVs.
    #[test]
    fn control_framing_and_authorized_peer() {
        let remote = peer();
        let src = remote.local_addr().unwrap();
        assert!(Receiver::bind(local(), Ipv4Addr::UNSPECIFIED, 1).is_err());
        assert!(Receiver::bind(local(), Ipv4Addr::LOCALHOST, 0).is_err());
        let mut rx = Receiver::bind(local(), Ipv4Addr::LOCALHOST, 1).unwrap();
        rx.blocks.push(Block::new(src, 2));
        let raw = header(CAR, &[1, 2]);
        rx.buffer[..raw.len()].copy_from_slice(&raw);
        let mut other = src;
        other.set_ip(Ipv4Addr::new(127, 0, 0, 2).into());
        for (n, addr) in [
            (raw.len(), other),
            (rx.buffer.len(), src),
            (raw.len(), peer().local_addr().unwrap()),
            (raw.len(), src),
        ] {
            assert!(!rx.process_datagram(n, addr, |_| panic!("control")).unwrap());
        }
        assert_eq!(rx.blocks.len(), 1);
        for (kind, fields) in [
            (CAR, &[1, 2, 0][..]),
            (CS, &[1, 2]),
            (ACK, &[1, 0, 3]),
            (RED, &[1, 2, 4, 0, 1, 2, 0, 1]),
        ] {
            assert!(decode_inbound(&header(kind, fields), 1, 1).is_none());
        }
        for tag in [0, 1, 2] {
            assert_eq!(skip_tlvs(&mut &[tag, 1, 0][..], 1).is_some(), tag == 2);
        }
        assert!(skip_report_claims(&mut &[][..], CLAIMS as u64 + 1).is_none());
        assert!(available(&mut || Availability::Paused, false).is_err());
    }
    // [T376] Enforce sender limits and acknowledge only a live cancellation.
    #[test]
    fn outduct_bounds_and_peer_cancellation() {
        let remote = peer();
        let SocketAddr::V4(addr) = remote.local_addr().unwrap() else {
            unreachable!()
        };
        let mut out = Outduct::new(addr, 1, false, Options::default()).unwrap();
        assert!(out.validate_sender(true).is_ok());
        out.engine = 0;
        assert!(out.validate_sender(true).is_err());
        out.engine = 1;
        out.peer = local();
        assert!(out.validate_sender(true).is_err());
        out.peer = addr;
        assert!(send(addr, 1, b"x", Duration::ZERO).is_err());
        out.service = 1;
        assert!(out
            .transfer_bundles(&[b"a"], || Availability::Open)
            .is_err());
        out.service = 4;
        assert!(out
            .send_window(&[&vec![0; out.options.segment_bytes]])
            .is_err());
        let io = SenderIo::take(&mut out).unwrap();
        io.check_cancel(&header(CR, &[2, 4, 1]), |_| true).unwrap();
        io.check_cancel(&header(CR, &[1, 4, 1]), |_| false).unwrap();
        assert_eq!(
            io.check_cancel(&header(CR, &[1, 4, 1]), |id| id == 4)
                .unwrap_err()
                .kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(receive(&remote), header(CAR, &[1, 4]));
    }
}

#[cfg(test)]
mod recovery {
    use super::*;
    // Create a local socket endpoint for an isolated exchange.
    fn local() -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
    }
    // Prepare both sides of the local exchange.
    fn pair() -> (UdpSocket, SenderIo) {
        let remote = UdpSocket::bind(local()).unwrap();
        remote
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let SocketAddr::V4(addr) = remote.local_addr().unwrap() else {
            unreachable!()
        };
        let mut out = Outduct::new(addr, 1, false, Options::default()).unwrap();
        let io = SenderIo::take(&mut out).unwrap();
        remote.connect(io.socket.local_addr().unwrap()).unwrap();
        (remote, io)
    }
    // Read the peer response for this protocol exchange.
    fn recv(sock: &UdpSocket) -> Vec<u8> {
        let mut buf = [0; CONTROL];
        let n = sock.recv(&mut buf).unwrap();
        buf[..n].to_vec()
    }
    // [T400] Stop cancellation before or after transmission and ignore oversized and unrelated responses.
    #[test]
    fn cancellation_gates_and_unrelated_acknowledgments() {
        let (peer, io) = pair();
        let run = |mut gate: &mut dyn FnMut() -> Availability| {
            cancel_sender(&io.socket, Link::Raw, [1, 9], 2, &io.options, &mut gate).unwrap();
        };
        run(&mut || Availability::Stop);
        peer.set_nonblocking(true).unwrap();
        assert_eq!(
            peer.recv(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        peer.set_nonblocking(false).unwrap();
        let mut gate = [Availability::Open, Availability::Stop].into_iter();
        run(&mut || gate.next().unwrap());
        assert_eq!(recv(&peer), header(CS, &[1, 9, 2]));
        for bytes in [
            vec![0; HEADER + 1],
            header(CAS, &[1, 8]),
            header(CAS, &[1, 9]),
        ] {
            peer.send(&bytes).unwrap();
        }
        let mut checks = 0;
        run(&mut || {
            checks += 1;
            Availability::Open
        });
        assert!(checks >= 4);
        assert_eq!(recv(&peer), header(CS, &[1, 9, 2]));
        let mut buf = [0; CONTROL + 1];
        peer.send(&[0; CONTROL + 1]).unwrap();
        peer.send(&header(CAS, &[1, 9])).unwrap();
        for wait in [Duration::ZERO, Duration::from_secs(1)] {
            assert!(io.receive(wait, &mut buf).unwrap().is_none());
        }
        assert_eq!(
            io.receive(Duration::from_secs(1), &mut buf)
                .unwrap()
                .unwrap(),
            header(CAS, &[1, 9])
        );
    }
    // [T401] Limit cancellation to a live session and wait for complete checkpoint coverage.
    #[test]
    fn split_window_and_session_scoped_cancellation() {
        let (peer, io) = pair();
        let mut w = Window {
            frames: &[b"abcdef"],
            sessions: Pending::window(1).unwrap(),
            repeats: 0,
        };
        let (id, cp) = (w.sessions[0].id, w.sessions[0].checkpoint);
        let cancel = header(CR, &[1, id, 2]);
        w.incoming(&io, &header(CR, &[1, id + 1, 2])).unwrap();
        assert_eq!(
            w.incoming(&io, &cancel).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(recv(&peer), header(CAR, &[1, id]));
        for (engine, serial, hi, lo) in [(2, 1, 6, 0), (1, 2, 6, 3), (1, 3, 3, 0)] {
            w.incoming(
                &io,
                &header(REPORT, &[engine, id, serial, cp, hi, lo, 1, 0, hi - lo]),
            )
            .unwrap();
            assert_eq!(w.sessions[0].complete, serial == 3);
            if engine == 1 {
                assert_eq!(recv(&peer), header(ACK, &[1, id, serial]));
            }
        }
        w.incoming(&io, &cancel).unwrap();
        assert!(w.sessions[0].complete);
    }
    // [T402] Preserve selective repair offsets and honor a stop before issuing more data.
    #[test]
    fn serial_repair_offsets_and_shutdown() {
        let (peer, mut io) = pair();
        io.options.segment_bytes = 2;
        let mut s = Serial {
            io: &io,
            wire: b"abcdefgh",
            session: 9,
            checkpoint: 4,
            trigger: 3,
            cancel: false,
            packet: Vec::new(),
            cp: 0..0,
        };
        assert!(s.check(&mut || Availability::Stop).is_err());
        s.send_ranges(&[0..1, 3..8], &mut || Availability::Open, &mut Some(|| {}))
            .unwrap();
        for (offset, bytes) in [(0, b"a".as_slice()), (3, b"de"), (5, b"fg"), (7, b"h")] {
            let mut expected = if offset == 7 {
                header(REPAIR, &[1, 9, 1, 7, 1, 4, 3])
            } else {
                header(DATA, &[1, 9, 1, offset, bytes.len() as u64])
            };
            expected.extend(bytes);
            assert_eq!(recv(&peer), expected);
        }
        let mut reports = Reports::default();
        assert!(s
            .on_report(&header(CR, &[1, 10, 2]), &mut reports)
            .unwrap()
            .is_none());
        assert!(
            matches!(s.on_report(&header(CR,&[1,9,2]),&mut reports),Err(e) if e.kind()==io::ErrorKind::ConnectionAborted)
        );
        assert_eq!(recv(&peer), header(CAR, &[1, 9]));
    }
    // [T403] Withhold admission until complete and reclaim a cancelled incomplete block on acknowledgment.
    #[test]
    fn incomplete_checkpoint_and_report_exhaustion() {
        let (peer, _io) = pair();
        let src = peer.local_addr().unwrap();
        let mut rx = Receiver::bind(local(), Ipv4Addr::LOCALHOST, 1).unwrap();
        peer.connect(rx.local_addr().unwrap()).unwrap();
        assert!(reserve_block(&mut rx.blocks, 1, src, 2, 9).is_none());
        let mut b = Block::new(src, 2);
        let data = |kind, cp, trigger| RedData {
            kind,
            extent: 2..4,
            bytes: b"cd",
            cp,
            trigger,
        };
        assert!(b.accept_segment(&data(REPAIR, 7, 0), &rx.socket).unwrap());
        let receipt = b
            .checkpoint(data(REPAIR, 7, 0), 1, Link::Raw)
            .unwrap()
            .unwrap();
        assert!(!receipt.final_cp);
        rx.blocks.push(b);
        assert!(!rx.respond(0, receipt, |_| panic!("premature")).unwrap());
        assert_eq!(recv(&peer)[0], REPORT);
        let b = &mut rx.blocks[0];
        assert!(b.accept_segment(&data(RED, 8, 0), &rx.socket).unwrap());
        let r = b
            .checkpoint(data(RED, 8, 0), 1, Link::Raw)
            .unwrap()
            .unwrap();
        assert!(!rx.respond(0, r, |_| panic!("missing prefix")).unwrap());
        assert_eq!(recv(&peer)[0], REPORT);
        let b = &mut rx.blocks[0];
        let r = b.reply.as_mut().unwrap();
        r.sent -= Duration::from_millis(u64::from(rx.options.report_ms) + 1);
        r.remaining = 0;
        rx.maintain().unwrap();
        assert_eq!(recv(&peer), header(CR, &[1, 2, 2]));
        rx.control(Control::CancelAck, Some(0), 2, src).unwrap();
        assert!(rx.blocks.is_empty());
    }
    // [T404] Preserve accepted bytes across conflicting replay and constrain repair triggers and extents.
    #[test]
    fn conflict_and_repair_identity() {
        let (peer, io) = pair();
        let mut b = Block::new(peer.local_addr().unwrap(), 2);
        let d = |bytes: &'static [u8], cp| RedData {
            kind: RED,
            extent: 0..bytes.len(),
            bytes,
            cp,
            trigger: 0,
        };
        assert!(b.accept_segment(&d(b"ab", 7), &io.socket).unwrap());
        b.reply = b.checkpoint(d(b"ab", 7), 1, Link::Raw).unwrap();
        assert!(!b.accept_segment(&d(b"ax", 7), &io.socket).unwrap());
        let mut repair = d(b"ax", 8);
        repair.kind = REPAIR;
        repair.trigger = b.reply.as_ref().unwrap().serial;
        assert!(!b.accept_segment(&repair, &io.socket).unwrap());
        assert_eq!(b.bytes, b"ab");
        b.reply.as_mut().unwrap().second = Some(vec![1]);
        b.reply.as_mut().unwrap().serial = 42;
        repair.trigger = 41;
        assert!(b.allows_new_segment(&repair));
        let mut partial = Block::new(peer.local_addr().unwrap(), 3);
        partial.insert(0, b"ab");
        partial.size = 4;
        assert!(!partial.allows_extent(&d(b"abc", 1)));
        assert!(partial.allows_extent(&d(b"abcd", 1)));
        assert!(
            RedData::decode(&[header(DATA, &[1, 2, 4, 0, 1]), vec![1]].concat(), DATA, 1).is_none()
        );
        let mut rx = Receiver::bind(local(), Ipv4Addr::LOCALHOST, 1).unwrap();
        rx.options.suspend = false;
        rx.set_available(false);
        rx.set_available(true);
        assert!(rx.paused.is_none());
    }
    // [T405] Require managed service values and reject empty or overlong aggregate representations.
    #[test]
    fn service_selection_and_aggregate_boundaries() {
        if let Ok(value) = std::env::var("QUAL_SERVICE") {
            assert_eq!(
                client_service().ok(),
                value.parse::<u64>().ok().filter(|v| matches!(v, 1 | 4))
            );
            return;
        }
        for value in ["1", "4", "2", "x"] {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "ltp::recovery::service_selection_and_aggregate_boundaries",
                ])
                .env("QUAL_SERVICE", value)
                .env("BPNODE_LTP_CLIENT_SERVICE", value)
                .output()
                .unwrap();
            assert!(
                out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed")
            );
        }
        assert!(aggregate(&[&[]]).is_err());
        assert!(next_item(&[0x59, 0, 1, 1], 0).is_none());
        let (peer, _io) = pair();
        let SocketAddr::V4(addr) = peer.local_addr().unwrap() else {
            unreachable!()
        };
        let mut out = Outduct::new(addr, 1, false, Options::default()).unwrap();
        out.service = 4;
        assert_eq!(
            out.transfer_bundles(&[b"abc"], || Availability::Stop)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert!(out
            .transfer_started(b"abc", || Availability::Stop, || panic!())
            .is_err());
    }
    // [T406] Apply and clear per-thread traffic marking while preserving the control wire.
    #[cfg(unix)]
    #[test]
    fn traffic_marks_are_scoped_to_owner() {
        std::thread::spawn(|| {
            let (peer, io) = pair();
            for class in [Traffic::Data, Traffic::Custody, Traffic::Unmarked] {
                set_thread_traffic(class);
                mark(&io.socket, false).unwrap();
                mark(&io.socket, true).unwrap();
                clear_mark(&io.socket).unwrap();
                io.control(ACK, &[1, 2, 3]).unwrap();
                assert_eq!(recv(&peer), header(ACK, &[1, 2, 3]));
            }
        })
        .join()
        .unwrap();
    }

    // [T438] Preserve received data on altered checkpoint bounds and incompatible final block length.
    #[test]
    fn rejects_changed_checkpoint_extent_and_block_size() {
        let (peer, io) = pair();
        let mut block = Block::new(peer.local_addr().unwrap(), 2);
        let segment = |bytes: &'static [u8], cp| RedData {
            kind: RED,
            extent: 0..bytes.len(),
            bytes,
            cp,
            trigger: 0,
        };
        assert!(block
            .accept_segment(&segment(b"ab", 7), &io.socket)
            .unwrap());
        block.reply = block.checkpoint(segment(b"ab", 7), 1, Link::Raw).unwrap();
        let mut shorter = segment(b"a", 7);
        shorter.kind = REPAIR;
        assert!(!block.accept_segment(&shorter, &io.socket).unwrap());
        assert!(!block
            .accept_segment(&segment(b"ab", 8), &io.socket)
            .unwrap());
        assert_eq!(block.bytes, b"ab");
        let mut partial = Block::new(peer.local_addr().unwrap(), 3);
        assert!(partial.insert(0, b"ab"));
        partial.size = 4;
        assert!(!partial.allows_extent(&segment(b"abc", 1)));
        assert!(partial.allows_extent(&segment(b"abcd", 1)));
        let mut early = segment(b"a", 1);
        assert!(!partial.allows_extent(&early));
        early.kind = DATA;
        assert!(partial.allows_extent(&early));
    }
    // [T641] Reject incomplete datagram results and duplicate session IDs
    // before a frame can be counted as sent or assigned to the wrong slot.
    #[test]
    fn verify_datagram_and_window_admission() {
        sent_segment(64, 64).unwrap();
        for sent in [0, 63, 65] {
            assert_eq!(
                sent_segment(sent, 64).unwrap_err().kind(),
                io::ErrorKind::WriteZero
            );
        }
        let mut ids = [9, 10, 9].into_iter();
        let result = Pending::allocate(3, || Ok(ids.next().unwrap()));
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::AlreadyExists));
        let mut ids = [9, 10, 11].into_iter();
        let window = Pending::allocate(3, || Ok(ids.next().unwrap())).unwrap();
        assert_eq!(window.iter().map(|s| s.id).collect::<Vec<_>>(), [9, 10, 11]);
    }

    // [T642] Hold the proposed final extent constant while varying the known
    // size. Accept discovery or an exact match, never truncation or overflow.
    #[test]
    fn final_extent_must_match_known_size() {
        let mut block = Block::new("127.0.0.1:1".parse().unwrap(), 1);
        let d = RedData {
            kind: RED,
            extent: 0..3,
            bytes: b"abc",
            cp: 1,
            trigger: 0,
        };
        for (size, allowed) in [(0, true), (2, false), (3, true), (4, false)] {
            block.size = size;
            assert_eq!(block.allows_extent(&d), allowed);
        }
        block.size = 0;
        assert!(block.insert(0, b"abcd"));
        assert!(!block.allows_extent(&d));
    }

    // [T439] Do not acknowledge or complete a pending window on a claim with a gap.
    #[test]
    fn incomplete_window_claim_cannot_retire_session() {
        let (peer, io) = pair();
        let mut p = Pending::window(1).unwrap().pop().unwrap();
        let report = header(REPORT, &[1, p.id, 1, p.checkpoint, 6, 0, 1, 3, 3]);
        p.report(&io, &report, 6).unwrap();
        // The decoder rejects checkpoint overlap first. Also check the
        // retirement boundary with a complete scope that still has a hole.
        let gaps = std::iter::once(0..3).collect();
        p.apply_report(&io, 1, Progress::Complete(gaps)).unwrap();
        assert!(!p.complete);
        peer.set_nonblocking(true).unwrap();
        assert_eq!(
            peer.recv(&mut [0; CONTROL]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let full = header(REPORT, &[1, p.id, 2, p.checkpoint, 6, 0, 1, 0, 6]);
        p.report(&io, &full, 6).unwrap();
        assert!(p.complete);
        peer.set_nonblocking(false).unwrap();
        assert_eq!(recv(&peer), header(ACK, &[1, p.id, 2]));
    }
    // [T440] Draw only a nonzero initial serial in a one-bit field.
    #[test]
    fn nonzero_serial_smallest_field() {
        // Mask off all but one bit so zero must be redrawn before use.
        for _ in 0..64 {
            assert_eq!(initial(1).unwrap(), 1);
        }
    }
    // [T441] Propagate connected socket refusal while waiting for report and cancellation.
    #[cfg(target_os = "linux")]
    #[test]
    fn sender_propagates_refusal_during_report_and_cancel() {
        for cancel in [false, true] {
            let (peer, io) = pair();
            drop(peer);
            let error = if cancel {
                cancel_sender(
                    &io.socket,
                    Link::Raw,
                    [1, 2],
                    1,
                    &Options::default(),
                    &mut || Availability::Open,
                )
                .unwrap_err()
            } else {
                io.socket.send(b"probe").unwrap();
                io.receive(Duration::from_secs(2), &mut [0; CONTROL + 1])
                    .unwrap_err()
            };
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        }
    }
}

// Test-only, thread-local one-shot boundary. All other test workers use the OS.
// No global signal handlers, descriptor invalidation or process limit changes.
#[cfg(all(test, target_os = "linux"))]
mod libc {
    pub(super) use ::libc::{
        c_int, pollfd, socklen_t, IPPROTO_IP, IP_TOS, POLLERR, POLLHUP, POLLIN, POLLNVAL,
    };
    // Select a controlled I/O failure for the receiver tests.
    #[derive(Clone, Copy)]
    pub(super) enum Fault {
        Error(c_int),
        Event(usize, i16),
        Mark,
    }
    thread_local! {pub(super) static NEXT:std::cell::Cell<Option<Fault>>=const { std::cell::Cell::new(None) };}
    // Check the active contact for new data or control events.
    pub(super) unsafe fn poll(fds: *mut pollfd, count: ::libc::nfds_t, ms: c_int) -> c_int {
        match NEXT.take() {
            Some(Fault::Error(errno)) => {
                // SAFETY: Linux errno is local to this calling thread.
                unsafe {
                    *::libc::__errno_location() = errno;
                }
                -1
            }
            Some(Fault::Event(i, event)) => {
                assert!(i < count as usize);
                // SAFETY: caller passes count writable descriptors, checked above.
                unsafe {
                    (*fds.add(i)).revents = event;
                }
                1
            }
            Some(Fault::Mark) => panic!("expected socket marking"),
            // SAFETY: unchanged caller contract.
            None => unsafe { ::libc::poll(fds, count, ms) },
        }
    }
    // Apply a socket option to the supplied native descriptor.
    pub(super) unsafe fn setsockopt(
        fd: c_int,
        level: c_int,
        opt: c_int,
        value: *const ::libc::c_void,
        len: socklen_t,
    ) -> c_int {
        let fd = match NEXT.take() {
            Some(Fault::Mark) => -1,
            None => fd,
            _ => panic!("expected poll"),
        };
        // SAFETY: pass original arguments except for a deliberately invalid fd on failure.
        unsafe { ::libc::setsockopt(fd, level, opt, value, len) }
    }
}
#[cfg(all(test, target_os = "linux"))]
mod qualification {
    use super::*;
    // Create a local socket endpoint for an isolated exchange.
    fn local() -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
    }
    // Configure the receiving engine for the local exchange.
    fn receiver() -> Receiver {
        Receiver::bind(local(), Ipv4Addr::LOCALHOST, 1).unwrap()
    }
    // [T417] Preserve sessions on interrupted and failed waits and resume polling both inducts.
    #[test]
    fn poll_faults_recover_without_session_loss() {
        use super::libc::{Fault, NEXT, POLLERR, POLLHUP, POLLNVAL};
        let mut rx = receiver();
        let other = receiver();
        let remote = UdpSocket::bind(local()).unwrap();
        rx.blocks.push(Block::new(remote.local_addr().unwrap(), 7));
        let wait = || rx.wait_readable_pair(Some(&other), Duration::ZERO);
        NEXT.set(Some(Fault::Error(::libc::EINTR)));
        assert!(!wait().unwrap());
        NEXT.set(Some(Fault::Error(::libc::EIO)));
        assert_eq!(wait().unwrap_err().raw_os_error(), Some(::libc::EIO));
        for event in [POLLERR, POLLHUP, POLLNVAL] {
            for index in 0..=1 {
                NEXT.set(Some(Fault::Event(index, event)));
                assert_eq!(wait().unwrap_err().to_string(), "LTP socket poll error");
                assert!(!wait().unwrap());
            }
        }
        NEXT.set(Some(Fault::Mark));
        assert_eq!(
            set_tos(&remote, 0).unwrap_err().raw_os_error(),
            Some(::libc::EBADF)
        );
        set_tos(&remote, 0).unwrap();
        remote
            .send_to(b"event", other.local_addr().unwrap())
            .unwrap();
        assert!(rx
            .wait_readable_pair(Some(&other), Duration::from_secs(1))
            .unwrap());
        assert_eq!(rx.blocks[0].session, 7);
        assert!(!rx.blocks[0].admitted);
    }
    // [T418] Surface a loopback UDP refusal before accepting a new datagram from the rebound peer.
    #[test]
    fn connected_udp_refusal_then_rebind() {
        let mut rx = receiver();
        let peer = UdpSocket::bind(local()).unwrap();
        let dest = peer.local_addr().unwrap();
        rx.socket.connect(dest).unwrap();
        drop(peer);
        rx.socket.send(b"poll").unwrap();
        let err = rx.wait_readable(Duration::from_secs(2)).unwrap_err();
        assert_eq!(err.to_string(), "LTP socket poll error");
        assert_eq!(
            rx.next_datagram().unwrap_err().kind(),
            io::ErrorKind::ConnectionRefused
        );
        let restored = UdpSocket::bind(dest).unwrap();
        restored
            .send_to(b"ready", rx.local_addr().unwrap())
            .unwrap();
        assert!(rx.wait_readable(Duration::from_secs(2)).unwrap());
        assert_eq!(rx.next_datagram().unwrap(), Some((5, dest)));
    }
    // [T419] Keep admitted state across a peer cancel and reclaim incomplete sessions.
    #[test]
    fn admitted_session_and_peer_cancel() {
        let remote = UdpSocket::bind(local()).unwrap();
        let src = remote.local_addr().unwrap();
        let mut rx = receiver();
        let mut block = Block::new(src, 7);
        block.admitted = true;
        rx.blocks.push(block);
        rx.control(Control::Cancel, Some(0), 7, src).unwrap();
        assert!(rx.blocks[0].admitted);
        rx.blocks.push(Block::new(src, 8));
        rx.control(Control::Cancel, Some(1), 8, src).unwrap();
        assert_eq!(rx.blocks.len(), 1);
        assert_eq!(rx.blocks[0].session, 7);
    }
    // [T420] Preserve report scope and data extent while checking trailer length.
    #[test]
    fn trailers_leave_only_the_declared_report_claims() {
        for (kind, fields, bytes) in [
            (REPORT, vec![1, 2, 3, 4, 2, 0, 1, 0, 2], &b""[..]),
            (DATA, vec![1, 2, 1, 0, 2], &b"ab"[..]),
        ] {
            let mut wire = header(kind, &fields);
            wire.extend(bytes);
            let expected = wire[4..].to_vec();
            wire[3] = 1;
            wire.extend([2, 1, 77]);
            assert_eq!(parse::<2>(&wire, kind), Some(([1, 2], expected.as_slice())));
            wire.pop();
            assert!(parse::<2>(&wire, kind).is_none());
        }
        let empty = Block::new(local().into(), 1);
        assert!(empty.reports(1, 2, 3).is_ok());
    }
    // [T421] Admit service four encoded window entries within the negotiated segment size.
    #[test]
    fn service_four_encoded_window_fits() {
        let peer = UdpSocket::bind(local()).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let SocketAddr::V4(address) = peer.local_addr().unwrap() else {
            unreachable!()
        };
        let mut out = Outduct::new(address, 1, false, Options::default()).unwrap();
        out.service = 4;
        let handle = std::thread::spawn(move || out.send_window(&[b"abc"]).unwrap());
        let mut buf = [0; HEADER + 32];
        let (n, addr) = peer.recv_from(&mut buf).unwrap();
        let ([1, id, 4, 0, 4, cp, 0], payload) = parse::<7>(&buf[..n], RED).unwrap() else {
            panic!("expected service four")
        };
        assert_eq!(payload, b"\x43abc");
        peer.send_to(&header(REPORT, &[1, id, 1, cp, 4, 0, 1, 0, 4]), addr)
            .unwrap();
        assert_eq!(handle.join().unwrap(), 0);
    }
    // [T422] Acknowledge the reported scope and cancel on checkpoint overflow or exhausted retry budget.
    #[test]
    fn serial_retry_budget_and_checkpoint_ceiling() {
        for (ceiling, cancel) in [(false, false), (false, true), (true, true)] {
            let peer = UdpSocket::bind(local()).unwrap();
            let SocketAddr::V4(addr) = peer.local_addr().unwrap() else {
                unreachable!()
            };
            let mut out = Outduct::new(addr, 1, false, Options::default()).unwrap();
            let mut io = SenderIo::take(&mut out).unwrap();
            io.options.segment_bytes = 2;
            io.options.max_retries = 0;
            let checkpoint = if ceiling { 1u64 << 32 } else { 7 };
            let serial = Serial {
                io: &io,
                wire: b"abcd",
                session: 5,
                checkpoint,
                trigger: 0,
                cancel,
                packet: Vec::new(),
                cp: 0..0,
            };
            let address = io.socket.local_addr().unwrap();
            // One valid repair request consumes the final round. Prequeue the cancel ACK.
            peer.send_to(
                &header(REPORT, &[1, 5, 1, checkpoint, 4, 0, 1, 2, 2]),
                address,
            )
            .unwrap();
            peer.send_to(&header(CAS, &[1, 5]), address).unwrap();
            assert_eq!(
                serial
                    .run(|| Availability::Open, None::<fn()>)
                    .unwrap_err()
                    .kind(),
                if ceiling {
                    io::ErrorKind::InvalidData
                } else {
                    io::ErrorKind::TimedOut
                }
            );
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut data = [0; CONTROL];
            for kind in [DATA, RED, ACK] {
                let n = peer.recv(&mut data).unwrap();
                assert_eq!(data[..n][0], kind);
            }
            if cancel {
                let n = peer.recv(&mut data).unwrap();
                assert_eq!(&data[..n], header(CS, &[1, 5, if ceiling { 4 } else { 2 }]));
            }
            peer.set_nonblocking(true).unwrap();
            assert_eq!(
                peer.recv(&mut data).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }


    // [T461] Distinguish transient timeout from connected UDP refusal on a resolved cancellation interval.
    #[test]
    fn cancellation_receives_timeout_and_hard_error() {
        // Default checkpoint_ms is zero until resolution. With a zero wait the
        // refusal can reach the next send instead of the receive guard.
        let options = Options::default().resolve().unwrap();
        for refused in [false, true] {
            let peer = UdpSocket::bind(local()).unwrap();
            let socket = UdpSocket::bind(local()).unwrap();
            socket.connect(peer.local_addr().unwrap()).unwrap();
            let remote = (!refused).then_some(peer);
            let mut turns = 0;
            let result = cancel_sender(&socket, Link::Raw, [1, 2], 1, &options, &mut || {
                turns += 1;
                if turns > 2 {
                    Availability::Stop
                } else {
                    Availability::Open
                }
            });
            if refused {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
                assert_eq!(turns, 2);
            } else {
                result.unwrap();
                assert_eq!(turns, 3);
                let peer = remote.unwrap();
                peer.set_nonblocking(true).unwrap();
                let mut packet = [0; HEADER];
                let n = peer.recv(&mut packet).unwrap();
                assert_eq!(packet[..n], header(CS, &[1, 2, 1]));
            }
        }
    }
}
