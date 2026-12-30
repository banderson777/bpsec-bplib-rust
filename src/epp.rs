//! CCSDS 133.1-B-3 Encapsulation Packet Protocol for BP and LTP.
//! The caller selects the managed SDLP channel. Each request or indication
//! corresponds to one complete packet, independent of the link technology.
//! The UDP channel below models packet boundaries for native lab tests.

use std::{
    io,
    net::{SocketAddrV4, UdpSocket},
};

/// Protocol identifiers used by CCSDS BPv7 and LTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Protocol {
    /// One complete LTP segment (CCSDS 734.1-B-1 B2).
    Ltp = 1,
    /// One CBOR-serialized bundle (CCSDS 734.20-O-1 B2.1.6).
    Bundle = 4,
}

/// Native BP mission limit, measured before adding the EPP header.
pub const MAX_BUNDLE: usize = 17_000;

/// Encode the smallest usable header, including the header itself in the
/// length. A zero-length data unit cannot carry a non-idle EPI (§4.1.3.1.5).
pub fn header(protocol: Protocol, size: usize, out: &mut [u8; 8]) -> io::Result<usize> {
    let code = match size {
        1..=253 => 1,
        254..=65531 => 2,
        65532..=4_294_967_287 => 3,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let h = 1usize << code;
    let length = (size as u32 + h as u32).to_be_bytes();
    out.fill(0);
    out[0] = 0xe0 | ((protocol as u8) << 2) | code;
    out[h / 2..h].copy_from_slice(&length[4 - h / 2..]);
    Ok(h)
}

/// ENCAPSULATION.request for a managed channel. The packet service receives
/// precisely one packet. A handoff implies no end-to-end delivery or custody.
pub fn encapsulate(protocol: Protocol, data: &[u8]) -> io::Result<Vec<u8>> {
    let mut bytes = [0; 8];
    let n = header(protocol, data.len(), &mut bytes)?;
    let mut packet = Vec::new();
    packet
        .try_reserve_exact(n + data.len())
        .map_err(io::Error::other)?;
    packet.extend_from_slice(&bytes[..n]);
    packet.extend_from_slice(data);
    Ok(packet)
}

/// ENCAPSULATION.indication. Accept fixed or adaptive header lengths and
/// ignore mission user bits. This profile requires zero reserved bits and
/// rejects nonzero EPI extensions. Idle packets produce no indication.
/// All checks precede allocation or submission of data to the BPA.
pub fn decapsulate(packet: &[u8], expected: Protocol) -> io::Result<Option<&[u8]>> {
    let invalid = io::ErrorKind::InvalidData;
    let first = *packet.first().ok_or(invalid)?;
    let epi = (first >> 2) & 7;
    let h = 1usize << (first & 3);
    if first >> 5 != 7
        || packet.len() < h
        || (h >= 4 && packet[1] & 15 != 0)
        || (h == 8 && packet[2..4] != [0, 0])
    {
        return Err(invalid.into());
    }
    let total = if h == 1 {
        1
    } else {
        packet[h / 2..h]
            .iter()
            .fold(0usize, |n, &b| (n << 8) | usize::from(b))
    };
    if total != packet.len() {
        return Err(invalid.into());
    }
    if epi == 0 {
        return Ok(None);
    }
    if epi != expected as u8 || h == 1 || total == h {
        return Err(invalid.into());
    }
    Ok(Some(&packet[h..]))
}

/// Submit one datagram with a stack header and borrowed data. A short
/// write must never be retried as a second packet.
pub(crate) fn send_packet(
    socket: &UdpSocket,
    protocol: Protocol,
    prefix: &[u8],
    data: &[u8],
) -> io::Result<()> {
    let mut bytes = [0; 8];
    let size = prefix
        .len()
        .checked_add(data.len())
        .ok_or(io::ErrorKind::InvalidInput)?;
    let n = header(protocol, size, &mut bytes)?;
    send_slices(socket, [&bytes[..n], prefix, data], n + size)
}

// Send the packet regions together without concatenating their bytes.
fn send_slices(socket: &UdpSocket, parts: [&[u8]; 3], expected: usize) -> io::Result<()> {
    #[cfg(unix)]
    let sent = {
        use std::os::fd::AsRawFd;
        let vectors = parts.map(|slice| libc::iovec {
            iov_base: slice.as_ptr().cast_mut().cast(),
            iov_len: slice.len(),
        });
        // SAFETY: writev reads these three live, immutable slices synchronously
        // on a borrowed connected UDP socket. No pointers escape the call.
        let result = unsafe { libc::writev(socket.as_raw_fd(), vectors.as_ptr(), 3) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        result as usize
    };
    #[cfg(not(unix))]
    let sent = {
        let mut packet = Vec::new();
        packet
            .try_reserve_exact(expected)
            .map_err(io::Error::other)?;
        for part in parts {
            packet.extend_from_slice(part);
        }
        socket.send(&packet)?
    };
    if sent != expected {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

/// A connected IPv4 UDP socket represents a single managed packet channel.
/// Both directions share the endpoint. No port or channel ID is added on wire.
pub struct Channel(
    UdpSocket,
    #[cfg(feature = "spp")] Option<crate::spp::Channel>,
);

impl Channel {
    /// Bind one local endpoint and accept packets from the selected neighbor.
    pub fn open(local: SocketAddrV4, peer: SocketAddrV4) -> io::Result<Self> {
        if local.port() == 0 || peer.port() == 0 || peer.ip().is_unspecified() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let socket = UdpSocket::bind(local)?;
        socket.connect(peer)?;
        socket.set_nonblocking(true)?;
        Ok(Self::direct(socket))
    }

    // Exercise a direct packet contact between the two peers.
    fn direct(socket: UdpSocket) -> Self {
        Self(
            socket,
            #[cfg(feature = "spp")]
            None,
        )
    }

    /// Use only managed SPP framing on this connected packet service.
    #[cfg(feature = "spp")]
    pub fn open_spp(
        local: SocketAddrV4,
        peer: SocketAddrV4,
        channel: crate::spp::Channel,
    ) -> io::Result<Self> {
        let mut link = Self::open(local, peer)?;
        link.1 = Some(channel);
        Ok(link)
    }

    /// Submit one complete BP bundle within the native mission limit.
    pub fn send(&self, wire: &[u8]) -> io::Result<()> {
        if wire.len() > MAX_BUNDLE {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        #[cfg(feature = "spp")]
        if let Some(channel) = &self.1 {
            let mut count = channel
                .sequence()
                .lock()
                .map_err(|_| io::Error::other("SPP counter"))?;
            let header = channel
                .header(*count, wire.len())
                .ok_or(io::ErrorKind::InvalidInput)?;
            send_slices(&self.0, [&header, &[], wire], header.len() + wire.len())?;
            *count = (*count + 1) & 16383;
            return Ok(());
        }
        send_packet(&self.0, Protocol::Bundle, &[], wire)
    }

    /// Wait without consuming either channel. On timeout or interruption
    /// return false so the owner can check its timers and shutdown signal.
    #[cfg(unix)]
    pub fn wait_readable_pair(
        &self,
        other: Option<&Self>,
        wait: std::time::Duration,
    ) -> io::Result<bool> {
        use std::os::fd::AsRawFd;
        let mut fds = [libc::pollfd {
            fd: -1,
            events: libc::POLLIN,
            revents: 0,
        }; 2];
        fds[0].fd = self.0.as_raw_fd();
        if let Some(peer) = other {
            fds[1].fd = peer.0.as_raw_fd();
        }
        let ms = wait.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
        // SAFETY: poll borrows the initialized array and valid socket descriptors
        // only until it returns. Negative descriptors are ignored.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, ms) } < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::Interrupted {
                Ok(false)
            } else {
                Err(e)
            };
        }
        if fds
            .iter()
            .any(|fd| fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0)
        {
            return Err(io::Error::other("EPP socket poll error"));
        }
        Ok(fds.iter().any(|fd| fd.revents & libc::POLLIN != 0))
    }

    /// Wait for a single channel without consuming a packet.
    #[cfg(unix)]
    pub fn wait_readable(&self, wait: std::time::Duration) -> io::Result<bool> {
        self.wait_readable_pair(None, wait)
    }

    /// Handle at most 1..=32 datagrams, including idle packets, in order.
    /// Stop on empty input or first error. Earlier admissions remain valid.
    /// Recheck contact, local credits and shutdown between bounded turns.
    pub fn drain(
        &self,
        buf: &mut [u8; MAX_BUNDLE + 9],
        budget: usize,
        mut admit: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<usize> {
        if !(1..=32).contains(&budget) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut count = 0;
        for _ in 0..budget {
            let Some(data) = self.next(buf)? else { break };
            if !data.is_empty() {
                admit(data)?;
                count += 1;
            }
        }
        Ok(count)
    }

    /// Poll a single packet. The spare byte detects truncated oversized UDP
    /// input even if its header falsely claims the maximum accepted size.
    pub fn poll(
        &self,
        buf: &mut [u8; MAX_BUNDLE + 9],
        admit: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<bool> {
        match self.next(buf)? {
            Some(data) if !data.is_empty() => {
                admit(data)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    // None is an empty socket. An empty slice denotes an EPP idle packet.
    fn next<'a>(&self, buf: &'a mut [u8; MAX_BUNDLE + 9]) -> io::Result<Option<&'a [u8]>> {
        let n = match self.0.recv(buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            other => other?,
        };
        #[cfg(feature = "spp")]
        if let Some(channel) = &self.1 {
            let (_, body) = channel
                .receive(&buf[..n])
                .filter(|(_, b)| b.len() <= MAX_BUNDLE)
                .ok_or(io::ErrorKind::InvalidData)?;
            return Ok(Some(body));
        }
        let data = decapsulate(&buf[..n], Protocol::Bundle)?.unwrap_or_default();
        if data.len() > MAX_BUNDLE {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Some(data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Prepare both sides of the local exchange.
    #[cfg(unix)]
    fn pair() -> (Channel, Channel) {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        a.connect(b.local_addr().unwrap()).unwrap();
        b.connect(a.local_addr().unwrap()).unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_nonblocking(true).unwrap();
        (Channel::direct(a), Channel::direct(b))
    }

    // [SPP01] Retain sequence count when reopening channel.
    #[cfg(all(unix, feature = "spp"))]
    #[test]
    fn spp_count_survives_reopen() {
        let local = || SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 0);
        let peer = UdpSocket::bind(local()).unwrap();
        let dst = SocketAddrV4::new(
            std::net::Ipv4Addr::LOCALHOST,
            peer.local_addr().unwrap().port(),
        );
        let mut buf = [0u8; 64];
        for (apid, expected) in [(761, 0), (761, 1), (762, 0), (761, 2)] {
            let src = SocketAddrV4::new(
                std::net::Ipv4Addr::LOCALHOST,
                UdpSocket::bind(local())
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port(),
            );
            let channel = crate::spp::Channel::new(apid, 0).unwrap();
            let link = Channel::open_spp(src, dst, channel).unwrap();
            assert!(link.send(&[]).is_err());
            link.send(b"adu").unwrap();
            let n = peer.recv(&mut buf).unwrap();
            assert_eq!(channel.receive(&buf[..n]).unwrap().0, expected);
        }
    }

    // [SPP02] Reject wrong APID or incompatible encapsulation.
    #[cfg(all(unix, feature = "spp"))]
    #[test]
    fn spp_contact_rejects_wrong_channel_and_epp() {
        let (mut tx, mut rx) = pair();
        let channel = crate::spp::Channel::new(123, 0).unwrap();
        for link in [&mut tx, &mut rx] {
            link.1 = Some(channel);
        }
        let mut buf = [0; MAX_BUNDLE + 9];
        *channel.sequence().lock().unwrap() = 16383;
        for seq in [16383, 0] {
            tx.send(b"adu").unwrap();
            let n = rx.0.recv(&mut buf).unwrap();
            assert_eq!(channel.receive(&buf[..n]), Some((seq, &b"adu"[..])));
        }
        for malformed in [
            vec![0, 124, 192, 0, 0, 0, 1],
            encapsulate(Protocol::Bundle, b"x").unwrap(),
        ] {
            tx.0.send(&malformed).unwrap();
            assert!(rx.poll(&mut buf, |_| panic!("bad handoff")).is_err());
        }
        tx.send(b"ok").unwrap();
        assert!(rx
            .poll(&mut buf, |wire| {
                assert_eq!(wire, b"ok");
                Ok(())
            })
            .unwrap());
    }

    // [EPP02] Preserve reference bytes in vectored sends.
    #[cfg(unix)]
    #[test]
    fn vectored_packets_match_reference() {
        use std::time::Duration;
        let (tx, rx) = pair();
        let mut buf = [0; MAX_BUNDLE + 9];
        for n in [1, 253, 254, 4096, MAX_BUNDLE] {
            let wire = vec![0x5a; n];
            tx.send(&wire).unwrap();
            assert!(rx.wait_readable(Duration::from_secs(1)).unwrap());
            let len = rx.0.recv(&mut buf).unwrap();
            assert_eq!(&buf[..len], encapsulate(Protocol::Bundle, &wire).unwrap());
            send_packet(&tx.0, Protocol::Ltp, &wire[..1], &wire[1..]).unwrap();
            let len = rx.0.recv(&mut buf).unwrap();
            assert_eq!(&buf[..len], encapsulate(Protocol::Ltp, &wire).unwrap());
        }
        assert!(tx.send(&[]).is_err());
        assert!(tx.send(&[0; MAX_BUNDLE + 1]).is_err());
        assert!(!rx.wait_readable(Duration::ZERO).unwrap());
    }

    // [EPP03] Preserve receive credits and propagate errors.
    #[cfg(unix)]
    #[test]
    fn bounded_receive_preserves_credits_and_errors() {
        use std::time::Duration;
        let (tx, rx) = pair();
        let (_, other) = pair();
        let mut buf = [0; MAX_BUNDLE + 9];
        assert!(!rx
            .wait_readable_pair(Some(&other), Duration::from_millis(1))
            .unwrap());
        tx.0.send(&[0xe0]).unwrap();
        for n in 1..=3 {
            tx.send(&[n]).unwrap();
        }
        for budget in [0, 33] {
            assert!(rx.drain(&mut buf, budget, |_| panic!()).is_err());
        }
        assert!(other.wait_readable_pair(Some(&rx), Duration::ZERO).unwrap());
        assert_eq!(rx.drain(&mut buf, 1, |_| panic!()).unwrap(), 0);
        let mut seen = vec![];
        assert_eq!(
            rx.drain(&mut buf, 2, |data| {
                seen.push(data[0]);
                Ok(())
            })
            .unwrap(),
            2
        );
        assert_eq!(seen, [1, 2]);
        assert!(rx.wait_readable(Duration::ZERO).unwrap());
        tx.send(&[4]).unwrap();
        assert_eq!(
            rx.drain(&mut buf, 32, |_| Err(io::ErrorKind::WouldBlock.into()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(rx
            .poll(&mut buf, |data| {
                assert_eq!(data, [4]);
                Ok(())
            })
            .unwrap());
        assert_eq!(rx.drain(&mut buf, 32, |_| panic!()).unwrap(), 0);
        for bad in [
            vec![0xf1, 4, 1],
            encapsulate(Protocol::Ltp, &[1]).unwrap(),
            encapsulate(Protocol::Bundle, &[0; MAX_BUNDLE + 1]).unwrap(),
        ] {
            tx.0.send(&bad).unwrap();
            assert_eq!(
                rx.drain(&mut buf, 32, |_| panic!()).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    /// Exercise both header transitions and the full 32-bit field without
    /// allocating a multi-gigabyte packet.
    #[test]
    fn boundaries() {
        for (size, want) in [
            (1, &[0xf1, 3][..]),
            (253, &[0xf1, 255]),
            (254, &[0xf2, 0, 1, 2]),
            (65531, &[0xf2, 0, 255, 255]),
            (65532, &[0xf3, 0, 0, 0, 0, 1, 0, 4]),
            (4_294_967_287, &[0xf3, 0, 0, 0, 255, 255, 255, 255]),
        ] {
            let mut buf = [0; 8];
            let n = header(Protocol::Bundle, size, &mut buf).unwrap();
            assert_eq!(&buf[..n], want);
            if size < 100_000 {
                let wire = vec![0xa5; size];
                let packet = encapsulate(Protocol::Bundle, &wire).unwrap();
                assert_eq!(
                    decapsulate(&packet, Protocol::Bundle).unwrap(),
                    Some(wire.as_slice())
                );
            }
        }
        for n in [0, 4_294_967_288] {
            assert!(header(Protocol::Bundle, n, &mut [0; 8]).is_err());
        }
    }

    /// Check fixed headers for short data, idle handling and strict routing.
    #[test]
    fn fixed_headers_idle_and_protocol_selection() {
        for p in [
            &[0xf1, 3, 42][..],
            &[0xf2, 0xd0, 0, 5, 42],
            &[0xf3, 0, 0, 0, 0, 0, 0, 9, 42],
        ] {
            assert_eq!(decapsulate(p, Protocol::Bundle).unwrap(), Some(&[42][..]));
            for end in 0..p.len() {
                assert!(decapsulate(&p[..end], Protocol::Bundle).is_err());
            }
            assert!(decapsulate(p, Protocol::Ltp).is_err());
        }
        for p in [&[0xe0][..], &[0xe1, 2], &[0xe2, 0, 0, 5, 42]] {
            assert_eq!(decapsulate(p, Protocol::Bundle).unwrap(), None);
        }
        for p in [
            &[0xf0][..],
            &[0xf1, 2],
            &[0xf1, 3, 0, 0],
            &[0xd1, 3, 1],
            &[0xfa, 4, 0, 5, 42],
            &[0xf2, 1, 0, 5, 42],
            &[0xf3, 0, 1, 0, 0, 0, 0, 9, 42],
            &[0xe0, 0],
        ] {
            assert!(decapsulate(p, Protocol::Bundle).is_err());
        }
        assert_eq!(
            encapsulate(Protocol::Ltp, &[3, 4]).unwrap(),
            [0xe5, 4, 3, 4]
        );
    }
}

// [T361] Require nonzero managed ports and a specified peer.
#[test]
fn managed_channel_requires_fixed_peer_endpoints() {
    let addr = |ip, port| SocketAddrV4::new(ip, port);
    let local = std::net::Ipv4Addr::LOCALHOST;
    let a = addr(local, 12000);
    for (from, to) in [
        (addr(local, 0), a),
        (a, addr(local, 0)),
        (a, addr(std::net::Ipv4Addr::UNSPECIFIED, 12001)),
    ] {
        assert!(matches!(Channel::open(from,to),Err(e) if e.kind()==io::ErrorKind::InvalidInput));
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
    // [T480] Distinguish datagram accounting failure, idle, empty and valid packets.
    #[test]
    fn datagram_accounting_and_failed_io() {
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_nonblocking(true).unwrap();
        let parts: [&[u8]; 3] = [&[0xe0], &[], &[]];
        assert!(send_slices(&tx, parts, 1).is_err());
        tx.connect(rx.local_addr().unwrap()).unwrap();
        let rx = Channel::direct(rx);
        let mut buf = [0; MAX_BUNDLE + 9];
        assert_eq!(
            send_slices(&tx, parts, 2).unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
        assert!(rx.wait_readable(std::time::Duration::from_secs(2)).unwrap());
        assert!(!rx.poll(&mut buf, |_| panic!("idle packet")).unwrap());
        assert!(!rx.poll(&mut buf, |_| panic!("empty queue")).unwrap());
        tx.send(&encapsulate(Protocol::Bundle, b"data").unwrap())
            .unwrap();
        assert!(rx.wait_readable(std::time::Duration::from_secs(2)).unwrap());
        assert!(rx
            .poll(&mut buf, |adu| {
                assert_eq!(adu, b"data");
                Ok(())
            })
            .unwrap());
        tx.send(&[0]).unwrap();
        assert!(rx.wait_readable(std::time::Duration::from_secs(2)).unwrap());
        assert!(rx.poll(&mut buf, |_| panic!()).is_err());
    }
}

// Supplemental dispatch qualification.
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
mod dispatch_checks {
    use super::*;
    // [T541] Distinguish an idle channel from a socket error and enforce the application limit on valid SPP packets.
    #[test]
    fn bounded_space_packets_and_socket_failure() {
        use std::{net::Shutdown, time::Duration};
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        a.connect(b.local_addr().unwrap()).unwrap();
        b.connect(a.local_addr().unwrap()).unwrap();
        b.set_nonblocking(true).unwrap();
        let ch = crate::spp::Channel::new(123, 0).unwrap();
        let receiver = Channel(b, Some(ch));
        let wait = Duration::from_secs(2);
        let mut buf = [0; MAX_BUNDLE + 9];
        assert!(receiver.next(&mut buf).unwrap().is_none());
        for n in [MAX_BUNDLE + 1, MAX_BUNDLE] {
            let mut bytes = ch.header(0, n).unwrap().to_vec();
            bytes.resize(n + 6, 5);
            a.send(&bytes).unwrap();
            assert!(receiver.wait_readable(wait).unwrap());
            let packet = receiver.next(&mut buf);
            if n > MAX_BUNDLE {
                assert_eq!(packet.unwrap_err().kind(), io::ErrorKind::InvalidData);
            } else {
                assert_eq!(packet.unwrap().unwrap(), &bytes[6..]);
            }
        }
        socket2::SockRef::from(&receiver.0)
            .shutdown(Shutdown::Both)
            .unwrap();
        assert!(receiver.wait_readable(wait).is_err());
    }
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
    // [T569] Expose a connected UDP error without misclassifying it as an empty queue.
    #[test]
    fn failed_receive_is_distinct_from_idle() {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let placeholder = UdpSocket::bind("127.0.0.1:0").unwrap();
        a.connect(placeholder.local_addr().unwrap()).unwrap();
        a.set_nonblocking(true).unwrap();
        let rx = Channel::direct(a);
        let mut buf = [0; MAX_BUNDLE + 9];
        assert!(rx.next(&mut buf).unwrap().is_none());
        // A closed loopback destination returns ICMP port unreachable to the connected sender.
        drop(placeholder);
        rx.0.send(b"x").unwrap();
        assert!(rx.wait_readable(std::time::Duration::from_secs(2)).is_err());
        assert_eq!(
            rx.next(&mut buf).unwrap_err().kind(),
            io::ErrorKind::ConnectionRefused
        );
    }
}
