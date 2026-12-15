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

/// A connected IPv4 UDP socket represents a single managed packet channel.
/// Both directions share the endpoint. No port or channel ID is added on wire.
pub struct Channel(UdpSocket);

impl Channel {
    /// Bind one local endpoint and accept packets from the selected neighbor.
    pub fn open(local: SocketAddrV4, peer: SocketAddrV4) -> io::Result<Self> {
        if local.port() == 0 || peer.port() == 0 || peer.ip().is_unspecified() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let socket = UdpSocket::bind(local)?;
        socket.connect(peer)?;
        socket.set_nonblocking(true)?;
        Ok(Self(socket))
    }

    /// Submit one complete BP bundle within the native mission limit.
    pub fn send(&self, wire: &[u8]) -> io::Result<()> {
        if wire.len() > MAX_BUNDLE {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let packet = encapsulate(Protocol::Bundle, wire)?;
        if self.0.send(&packet)? != packet.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    /// Poll a single packet. The spare byte detects truncated oversized UDP
    /// input even if its header falsely claims the maximum accepted size.
    pub fn poll(
        &self,
        buf: &mut [u8; MAX_BUNDLE + 9],
        admit: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<bool> {
        let n = match self.0.recv(buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            other => other?,
        };
        let Some(data) = decapsulate(&buf[..n], Protocol::Bundle)? else {
            return Ok(false);
        };
        if data.len() > MAX_BUNDLE {
            return Err(io::ErrorKind::InvalidData.into());
        }
        admit(data)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
