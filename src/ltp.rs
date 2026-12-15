//! LTP over IPv4 UDP, RFC 5326 §§3 and 6. One complete red checkpoint per
//! Bundle Protocol block, service ID 1, no extensions. One outstanding session
//! per induct. Reports acknowledge link reception only, never BP custody.
//! Use on a trusted link where the whole datagram can be delivered.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    time::{Duration, Instant},
};

/// Match the native C mission limit, including all encoded BP headers.
pub const MAX_BLOCK: usize = 17_000;
const HEADER: usize = 96;
const RED: u8 = 3;
const REPORT: u8 = 8;
const ACK: u8 = 9;
const RETRIES: usize = 2;

/// Obtain a nonzero identifier without retaining a counter across restarts.
fn random_id() -> io::Result<u64> {
    let mut bytes = [0; 8];
    openssl::rand::rand_bytes(&mut bytes).map_err(io::Error::other)?;
    Ok((u64::from_ne_bytes(bytes) >> 1) + 1)
}

/// Encode SDNVs with the most significant group first, omitting leading zeros.
fn header(kind: u8, fields: &[u64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER);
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
    out
}

/// Parse a known segment shape without allocating based on remote lengths.
fn parse<const N: usize>(packet: &[u8], kind: u8) -> Option<([u64; N], &[u8])> {
    let (&actual, mut input) = packet.split_first()?;
    if actual != kind {
        return None;
    }
    let mut fields = [0u64; N];
    for (index, value) in fields.iter_mut().enumerate() {
        if input.first() == Some(&0x80) {
            return None;
        }
        loop {
            let (&b, rest) = input.split_first()?;
            input = rest;
            *value = value.checked_mul(128)? | u64::from(b & 127);
            if b < 128 {
                break;
            }
        }
        if index == 1 {
            input = input.strip_prefix(&[0])?;
        }
    }
    Some((fields, input))
}

/// Validate one complete positive claim. A wrong checkpoint, truncated range,
/// unexpected extension or trailing bytes must never retire a queued frame.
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
impl Link {
    /// Wrap one complete LTP segment, including control traffic (734.1-B-1 B2).
    fn packet(self, data: Vec<u8>) -> io::Result<Vec<u8>> {
        match self {
            Self::Raw => Ok(data),
            #[cfg(feature = "epp")]
            Self::Encapsulated => crate::epp::encapsulate(crate::epp::Protocol::Ltp, &data),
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

/// Drive one stop-and-wait exchange on the selected lower layer.
fn send_via(
    link: Link,
    peer: SocketAddrV4,
    engine: u64,
    wire: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    if engine == 0
        || peer.port() == 0
        || peer.ip().is_unspecified()
        || !(1..=MAX_BLOCK).contains(&wire.len())
        || !(Duration::from_millis(1)..=Duration::from_secs(60)).contains(&timeout)
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.connect(peer)?;
    socket.set_write_timeout(Some(timeout))?;
    let session = random_id()?;
    let cp = random_id()?;
    let len = wire.len() as u64;
    let mut packet = header(RED, &[engine, session, 1, 0, len, cp, 0]);
    packet.extend_from_slice(wire);
    let packet = link.packet(packet)?;
    let mut reply = [0; HEADER + 1];
    for _ in 0..=RETRIES {
        socket.send(&packet)?;
        let start = Instant::now();
        while let Some(wait) = timeout
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
        {
            socket.set_read_timeout(Some(wait))?;
            match socket.recv(&mut reply) {
                Ok(n) => {
                    if let Some(serial) = link
                        .segment(&reply[..n])
                        .and_then(|s| report_id(s, engine, session, cp, len))
                    {
                        socket.send(&link.packet(header(ACK, &[engine, session, serial]))?)?;
                        return Ok(());
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

/// Volatile state retained across loss of the report or its acknowledgment.
struct Receipt {
    source: SocketAddr,
    session: u64,
    serial: u64,
    digest: [u8; 32],
    report: Vec<u8>,
    sent: Instant,
    remaining: usize,
}

/// An IPv4 induct for one source engine. Keep polling after the last bundle
/// so the report ACK and any checkpoint retransmissions are serviced.
pub struct Receiver {
    link: Link,
    socket: UdpSocket,
    expected: (Ipv4Addr, u64),
    buffer: Vec<u8>,
    last: Option<Receipt>,
}

impl Receiver {
    /// Bind the induct. A zero port requests an ephemeral port for tests.
    pub fn bind(local: SocketAddrV4, peer: Ipv4Addr, engine: u64) -> io::Result<Self> {
        if engine == 0 || peer.is_unspecified() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let socket = UdpSocket::bind(local)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            link: Link::Raw,
            socket,
            expected: (peer, engine),
            buffer: vec![0; MAX_BLOCK + HEADER + 1],
            last: None,
        })
    }

    /// Bind a strict LTP-over-EPP channel, including report and ACK traffic.
    #[cfg(feature = "epp")]
    pub fn bind_epp(local: SocketAddrV4, peer: Ipv4Addr, engine: u64) -> io::Result<Self> {
        let mut rx = Self::bind(local, peer, engine)?;
        rx.link = Link::Encapsulated;
        Ok(rx)
    }

    /// Return the bound address, including the port assigned by the kernel.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Poll one datagram without waiting. Only acknowledge a new block after
    /// the caller accepts it. A duplicate checkpoint repeats its original
    /// report without calling the admission callback. Ignore unsupported input.
    pub fn poll(&mut self, admit: impl FnOnce(&[u8]) -> io::Result<()>) -> io::Result<bool> {
        if let Some(r) = &mut self.last {
            if r.remaining != 0 && r.sent.elapsed() >= Duration::from_secs(1) {
                r.remaining -= 1;
                r.sent = Instant::now();
                self.socket.send_to(&r.report, r.source)?;
            }
        }
        let (n, source) = match self.socket.recv_from(&mut self.buffer) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            other => other?,
        };
        let (ip, engine) = self.expected;
        if source.ip() != ip {
            return Ok(false);
        }
        let Some(packet) = self.link.segment(&self.buffer[..n]) else {
            return Ok(false);
        };
        if let Some(([id, session, serial], [])) = parse(packet, ACK) {
            if let Some(r) = &mut self.last {
                if id == engine && (r.source, r.session, r.serial) == (source, session, serial) {
                    r.remaining = 0;
                }
            }
            return Ok(false);
        }
        let Some(([id, session, 1, 0, len, cp, 0], wire)) = parse(packet, RED) else {
            return Ok(false);
        };
        if id != engine
            || session == 0
            || cp == 0
            || len != wire.len() as u64
            || !(1..=MAX_BLOCK).contains(&wire.len())
        {
            return Ok(false);
        }
        let digest = openssl::sha::sha256(packet);
        if let Some(r) = &self.last {
            if session == r.session {
                if r.source == source && digest == r.digest {
                    self.socket.send_to(&r.report, source)?;
                }
                return Ok(false);
            }
        }
        let serial = random_id()?;
        let report = self.link.packet(header(
            REPORT,
            &[engine, session, serial, cp, len, 0, 1, 0, len],
        ))?;
        admit(wire)?;
        self.last = Some(Receipt {
            source,
            session,
            serial,
            digest,
            report,
            sent: Instant::now(),
            remaining: RETRIES,
        });
        self.socket
            .send_to(&self.last.as_ref().unwrap().report, source)?;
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
        assert_eq!(rx.last.as_ref().unwrap().remaining, 0);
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
            report_to: Ipn(0, 0),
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
