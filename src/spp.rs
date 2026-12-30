// SPDX-License-Identifier: Apache-2.0
//! Managed BP space packets (CCSDS 133.0-B-2). Exactly one serialized
//! bundle, unsegmented, no secondary header. No allocation in this module.
pub const MAX_DATA: usize = 65536;
pub const HEADER: usize = 6;
pub const MAX_PACKET: usize = MAX_DATA + HEADER;

/// One direction of a channel. Each APID has its own sequence state.
#[derive(Clone, Copy, Debug)]
pub struct Channel(u16);

// Contact handles may be replaced while the same application keeps sending.
static COUNTS: [std::sync::Mutex<u16>; 2047] = [const { std::sync::Mutex::new(0) }; 2047];

impl Channel {
    // Resolve the packet sequence count for the managed channel.
    pub(crate) fn sequence(self) -> &'static std::sync::Mutex<u16> {
        &COUNTS[usize::from(self.0 & 0x7ff)]
    }

    /// Packet type is telemetry (0) or telecommand (1). Exclude idle APID.
    pub fn new(apid: u16, kind: u8) -> Option<Self> {
        (apid < 0x7ff && kind <= 1).then_some(Self(apid | (u16::from(kind) << 12)))
    }

    /// Prefix this header to the original bytes. Advance the 14-bit
    /// sequence modulo 16384 after successful local handoff.
    pub fn header(self, sequence: u16, len: usize) -> Option<[u8; HEADER]> {
        if sequence >= 16384 || !(1..=MAX_DATA).contains(&len) {
            return None;
        }
        let [a, b] = self.0.to_be_bytes();
        let [c, d] = (0xc000 | sequence).to_be_bytes();
        let [e, f] = ((len - 1) as u16).to_be_bytes();
        Some([a, b, c, d, e, f])
    }

    /// Check the managed identifier, version, flags and exact length.
    /// Reordering and duplicates remain visible to the BPA.
    pub fn receive(self, packet: &[u8]) -> Option<(u16, &[u8])> {
        let (h, body) = packet.split_at_checked(HEADER)?;
        let seq = u16::from_be_bytes([h[2], h[3]]) & 0x3fff;
        (h == self.header(seq, body.len())?).then_some((seq, body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // [SPP03] Encode the expected standalone packet within limits.
    #[test]
    fn limits_and_wire_image() {
        let c = Channel::new(123, 0).unwrap();
        assert_eq!(c.header(0x3fff, 1), Some([0, 123, 255, 255, 0, 0]));
        assert_eq!(c.header(0, 65536), Some([0, 123, 192, 0, 255, 255]));
        assert!(c.header(0, usize::MAX).is_none());
        assert!(c.header(0x4000, 1).is_none());
        assert!(c.header(0, 0).is_none());
        assert!(Channel::new(2047, 0).is_none());
        assert!(Channel::new(0, 2).is_none());
    }

    // [SPP04] Accept only managed unsegmented packets.
    #[test]
    fn only_managed_unsegmented_packets() {
        let c = Channel::new(2046, 1).unwrap();
        let mut p = [0x17, 254, 192, 1, 0, 0, 42];
        assert_eq!(c.receive(&p), Some((1, &p[6..])));
        for n in 0..p.len() {
            assert!(c.receive(&p[..n]).is_none());
        }
        for i in [0, 1, 2, 4, 5] {
            p[i] ^= 0x80;
            assert!(c.receive(&p).is_none());
            p[i] ^= 0x80;
        }
    }
}
