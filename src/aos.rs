//! Managed fixed-frame AOS packet service (CCSDS 732.0-B-4 §§4.1.2 and 4.1.4.2).
//! A fresh EPP packet starts at offset zero. A short tail contains one-octet
//! encapsulation idle packets. No optional fields, channel coding or SDLS.
use crate::epp::{decapsulate, Protocol};
use std::io;

/// Includes room for a native LTP block and both encapsulation headers.
pub const MAX_PACKET: usize = 17104;
const MASK: u32 = 0xff_ffff;
const IDLE: u16 = 0x7fe;
const CONT: u16 = 0x7ff;

/// One managed duplex link with independent send and receive counters.
/// Use separate instances for different spacecraft and virtual channels.
pub struct Channel {
    id: [u8; 2],
    zone: usize,
    protocol: Protocol,
    tx: u32,
    expected: Option<u32>,
    partial: Vec<u8>,
    total: usize,
}

/// A full continuation contains no new header. A short continuation
/// points to the first idle packet, immediately after the data.
fn pointer(start: bool, n: usize, zone: usize) -> u16 {
    if start {
        0
    } else if n == zone {
        CONT
    } else {
        n as u16
    }
}

impl Channel {
    /// Select the fixed frame size and first transmit count. The minimum
    /// zone fits the longest EPP header. VC 63 is reserved for idle frames.
    pub fn new(
        scid: u8,
        vcid: u8,
        frame: usize,
        protocol: Protocol,
        initial: u32,
    ) -> io::Result<Self> {
        if vcid >= 63 || !(16..=2054).contains(&frame) || initial > MASK {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            id: (0x4000 | (u16::from(scid) << 6) | u16::from(vcid)).to_be_bytes(),
            zone: frame - 8,
            protocol,
            tx: initial,
            expected: None,
            partial: Vec::new(),
            total: 0,
        })
    }

    /// Append the primary and M_PDU headers. Replay and count cycle are off.
    fn header(&mut self, out: &mut Vec<u8>, fhp: u16) {
        out.extend(self.id);
        out.extend_from_slice(&self.tx.to_be_bytes()[1..]);
        self.tx = (self.tx + 1) & MASK;
        out.push(0);
        out.extend(fhp.to_be_bytes());
    }

    /// Generate one idle-only frame containing the laboratory zero pattern.
    pub fn idle(&mut self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.zone + 8);
        self.header(&mut out, IDLE);
        out.resize(self.zone + 8, 0);
        out
    }

    /// Encode one EPI 1 or 4 packet as a run of consecutive fixed-length
    /// frames. Reject a wrong EPI or length before advancing the counter.
    pub fn encode(&mut self, packet: &[u8]) -> io::Result<Vec<u8>> {
        if packet.len() > MAX_PACKET || decapsulate(packet, self.protocol)?.is_none() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut out = Vec::with_capacity(packet.len().div_ceil(self.zone) * (self.zone + 8));
        for (i, chunk) in packet.chunks(self.zone).enumerate() {
            self.header(&mut out, pointer(i == 0, chunk.len(), self.zone));
            out.extend_from_slice(chunk);
            out.resize(out.len() + self.zone - chunk.len(), 0xe0);
        }
        Ok(out)
    }

    /// Consume one frame. A wrong channel is ignored. A duplicate or stale
    /// count within the half-range window cannot disturb a newer assembly.
    /// Loss clears the partial packet until a new header at offset zero.
    pub fn receive(&mut self, frame: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let bad = io::ErrorKind::InvalidData;
        if frame.get(..2).ok_or(bad)? != self.id {
            return Ok(None);
        }
        if frame.len() != self.zone + 8 {
            self.partial.clear();
            return Err(bad.into());
        }
        let seq = u32::from_be_bytes([0, frame[2], frame[3], frame[4]]);
        if let Some(expected) = self.expected {
            let gap = seq.wrapping_sub(expected) & MASK;
            if gap >= 0x80_0000 {
                return Err(bad.into());
            }
            if gap != 0 {
                self.partial.clear();
            }
        }
        self.expected = Some((seq + 1) & MASK);
        let result = self.ingest(frame);
        if result.is_err() {
            self.partial.clear();
        }
        result
    }

    /// Validate the M_PDU pointer, data extent, EPI and idle bytes. Allocate
    /// incrementally only after the EPP length has passed the mission bound.
    fn ingest(&mut self, f: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let bad = io::ErrorKind::InvalidData;
        if f[5] != 0 {
            return Err(bad.into());
        }
        let fhp = u16::from_be_bytes([f[6], f[7]]);
        let z = &f[8..];
        if fhp == IDLE {
            self.partial.clear();
            return Ok(None);
        }
        if fhp == 0 {
            self.partial.clear();
            let h = 1usize << (z[0] & 3);
            if h == 1 || z[0] >> 2 != 0x38 | self.protocol as u8 {
                return Err(bad.into());
            }
            self.total = z[h / 2..h]
                .iter()
                .fold(0usize, |n, &b| n << 8 | usize::from(b));
            if self.total <= h || self.total > MAX_PACKET {
                return Err(bad.into());
            }
        } else if self.partial.is_empty() {
            return Err(bad.into());
        }
        let n = (self.total - self.partial.len()).min(self.zone);
        if fhp != pointer(self.partial.is_empty(), n, self.zone)
            || z[n..].iter().any(|&b| b != 0xe0)
        {
            return Err(bad.into());
        }
        self.partial.extend_from_slice(&z[..n]);
        if self.partial.len() < self.total {
            return Ok(None);
        }
        decapsulate(&self.partial, self.protocol)?.ok_or(bad)?;
        Ok(Some(std::mem::take(&mut self.partial)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::epp::encapsulate;

    /// Hand-computed vector independent of either encoder.
    #[test]
    fn crosses_wrap_and_filters_unrelated_traffic() {
        let mut a = Channel::new(42, 3, 16, Protocol::Bundle, MASK).unwrap();
        let packet = [0xf1, 12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let expected = [
            0x4a, 0x83, 255, 255, 255, 0, 0, 0, 0xf1, 12, 1, 2, 3, 4, 5, 6, 0x4a, 0x83, 0, 0, 0, 0,
            0, 4, 7, 8, 9, 10, 0xe0, 0xe0, 0xe0, 0xe0,
        ];
        assert_eq!(a.encode(&packet).unwrap(), expected);
        assert_eq!(a.receive(&expected[..16]).unwrap(), None);
        assert!(a.receive(&expected[..16]).is_err());
        let mut other = expected[16..].to_vec();
        other[1] ^= 1;
        assert_eq!(a.receive(&other).unwrap(), None);
        assert_eq!(a.receive(&expected[16..]).unwrap().unwrap(), packet);
    }

    /// Invalid inputs cannot consume a count. The largest allowed packet
    /// must still work across the smallest managed packet zones.
    #[test]
    fn enforces_bounds_before_transmission() {
        for (vc, frame, initial) in [(63, 16, 0), (0, 15, 0), (0, 2055, 0), (0, 16, MASK + 1)] {
            assert!(Channel::new(0, vc, frame, Protocol::Ltp, initial).is_err());
        }
        let mut a = Channel::new(255, 62, 16, Protocol::Ltp, 42).unwrap();
        let oversized = encapsulate(Protocol::Ltp, &vec![1; MAX_PACKET - 3]).unwrap();
        assert!(a.encode(&oversized).is_err());
        assert!(a.encode(&[0xf1, 3, 0]).is_err());
        assert!(a.encode(&[0xe0]).is_err());
        let packet = encapsulate(Protocol::Ltp, &vec![1; MAX_PACKET - 4]).unwrap();
        assert_eq!(packet.len(), MAX_PACKET);
        let frames = a.encode(&packet).unwrap();
        assert_eq!(&frames[2..5], &[0, 0, 42]);
        let mut chunks = frames.chunks(16);
        let last = chunks.next_back().unwrap();
        for frame in chunks {
            assert_eq!(a.receive(frame).unwrap(), None);
        }
        assert_eq!(a.receive(last).unwrap(), Some(packet));
    }

    /// Reacquire only on a fresh packet after a lost middle frame or bad tail.
    #[test]
    fn incomplete_or_corrupt_never_delivers() {
        let mut a = Channel::new(1, 1, 16, Protocol::Ltp, 7).unwrap();
        let packet = encapsulate(Protocol::Ltp, &[7; 19]).unwrap();
        let frames = a.encode(&packet).unwrap();
        assert!(a.receive(&frames[..16]).unwrap().is_none());
        assert!(a.receive(&frames[32..]).is_err());
        let mut frames = a.encode(&packet).unwrap();
        frames[47] = 0;
        for f in frames[..32].chunks(16) {
            assert!(a.receive(f).unwrap().is_none());
        }
        assert!(a.receive(&frames[32..]).is_err());
        let idle = a.idle();
        assert_eq!(&idle[6..8], &[7, 254]);
        assert!(a.receive(&idle).unwrap().is_none());
        for (i, f) in a.encode(&packet).unwrap().chunks(16).enumerate() {
            assert_eq!(a.receive(f).unwrap(), (i == 2).then(|| packet.clone()));
        }
    }
}
