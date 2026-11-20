//! BPv7 codecs for the two-block IPN profile and legacy lab payload inspection.

pub(crate) const REPORT_DELETION: u64 = 1 << 18;
pub(crate) const REPORT_STATUS_TIME: u64 = 1 << 6;
pub(crate) const LAB_DATA_FLAGS: u64 = 4 | REPORT_DELETION | REPORT_STATUS_TIME;

/// A two-component IPN endpoint identifier.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Ipn(pub u64, pub u64);

/// Fields carried by the two-block interoperability profile.
#[derive(Debug, Eq, PartialEq)]
pub struct Bundle<'a> {
    pub destination: Ipn,
    pub source: Ipn,
    pub report_to: Ipn,
    pub creation_time_ms: u64,
    pub sequence: u64,
    pub lifetime_ms: u64,
    pub payload: &'a [u8],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecodeProfile {
    TwoBlock,
    LegacyData,
    LegacyAdministrative,
}

impl<'a> Bundle<'a> {
    /// Encodes a primary block and payload block using definite-length fields.
    pub fn encode(&self) -> Vec<u8> {
        self.encode_profile(false, false, &[], 0)
    }

    /// Encodes the two-block bundle with a CRC-16 on the primary block.
    pub fn encode_with_primary_crc(&self) -> Vec<u8> {
        self.encode_profile(true, false, &[], 0)
    }

    /// Encodes the bundle with a CRC-16 on both blocks.
    pub fn encode_with_block_crcs(&self) -> Vec<u8> {
        self.encode_profile(true, true, &[], 0)
    }

    /// Encodes a CRC-16 bundle with a legacy custody-transfer block.
    /// The caller must retain the sequence identifier and number for CCS matching.
    pub fn encode_with_custody(
        &self,
        sequence_id: u64,
        sequence_number: u64,
        admin: Ipn,
    ) -> Vec<u8> {
        self.encode_custodial(
            crate::custody::CustodyTransfer {
                sequence_id,
                sequence_number,
                admin,
            },
            0,
        )
    }

    /// Encodes a legacy custodial bundle requesting a BPv7 deletion report.
    pub fn encode_with_deletion_request(
        &self,
        transfer: crate::custody::CustodyTransfer,
        report_time: bool,
    ) -> Vec<u8> {
        let flags = REPORT_DELETION | (u64::from(report_time) * REPORT_STATUS_TIME);
        self.encode_custodial(transfer, flags)
    }

    /// Encodes the custody extension and selected primary flags.
    fn encode_custodial(&self, transfer: crate::custody::CustodyTransfer, flags: u64) -> Vec<u8> {
        let block = transfer.encode(2, 0);
        self.encode_profile(true, true, &block, flags)
    }

    /// Encodes an administrative bundle with validated caller-supplied payload.
    pub(crate) fn encode_admin(&self) -> Vec<u8> {
        self.encode_profile(true, true, &[], 2)
    }

    /// Writes the common fields and inserts CRCs for the selected blocks.
    fn encode_profile(
        &self,
        with_crc: bool,
        payload_crc: bool,
        extension: &[u8],
        flags: u64,
    ) -> Vec<u8> {
        let mut out = vec![0x9f, 0x88 + u8::from(with_crc), 7];
        encode_uint(&mut out, 0, flags);
        out.push(u8::from(with_crc));
        for Ipn(node, service) in [self.destination, self.source, self.report_to] {
            out.extend([0x82, 2, 0x82]);
            encode_uint(&mut out, 0, node);
            encode_uint(&mut out, 0, service);
        }
        out.push(0x82);
        for number in [self.creation_time_ms, self.sequence, self.lifetime_ms] {
            encode_uint(&mut out, 0, number);
        }
        if with_crc {
            out.push(0x42);
            let crc = crc16(out[1..].iter().copied().chain([0, 0]));
            out.extend(crc.to_be_bytes());
        }
        out.extend(extension);
        let payload_start = out.len();
        out.extend([0x85 + u8::from(payload_crc), 1, 1, 0, u8::from(payload_crc)]);
        encode_uint(&mut out, 0x40, self.payload.len() as u64);
        out.extend(self.payload);
        if payload_crc {
            out.push(0x42);
            let crc = crc16(out[payload_start..].iter().copied().chain([0, 0]));
            out.extend(crc.to_be_bytes());
        }
        out.push(0xff);
        out
    }

    /// Decodes exactly one supported bundle, borrowing the payload bytes.
    /// Returns an error on truncation, trailing input or unsupported fields.
    pub fn decode(wire: &'a [u8]) -> Result<Self, &'static str> {
        Self::decode_profile(wire, DecodeProfile::TwoBlock)
    }

    /// Inspects a legacy lab bundle with CRC-16 blocks and optional extensions.
    /// Validates block CRCs and numbering. Extension contents are opaque and are
    /// not interpreted for routing, custody, or BPSec.
    pub fn decode_legacy_lab(wire: &'a [u8]) -> Result<Self, &'static str> {
        Self::decode_profile(wire, DecodeProfile::LegacyData)
    }

    /// Parses a CRC-16 administrative bundle from the legacy IPN lab.
    pub fn decode_legacy_admin(wire: &'a [u8]) -> Result<Self, &'static str> {
        Self::decode_profile(wire, DecodeProfile::LegacyAdministrative)
    }

    /// Parses the common primary fields and the selected canonical block profile.
    fn decode_profile(mut wire: &'a [u8], profile: DecodeProfile) -> Result<Self, &'static str> {
        let legacy = profile != DecodeProfile::TwoBlock;
        let admin = profile == DecodeProfile::LegacyAdministrative;
        expect(&mut wire, &[0x9f])?;
        let primary = wire;
        let with_crc = wire.starts_with(&[0x89]);
        expect(&mut wire, &[if with_crc { 0x89 } else { 0x88 }, 7])?;
        let flags = decode_uint(&mut wire, 0)?;
        let valid_flags = match profile {
            DecodeProfile::TwoBlock => flags == 0,
            DecodeProfile::LegacyData => flags & !LAB_DATA_FLAGS == 0,
            DecodeProfile::LegacyAdministrative => flags == 2,
        };
        if !valid_flags {
            return Err("unsupported primary flags");
        }
        expect(&mut wire, &[u8::from(with_crc)])?;
        if legacy && !with_crc {
            return Err("legacy lab primary block requires CRC-16");
        }
        let destination = decode_ipn(&mut wire)?;
        let source = decode_ipn(&mut wire)?;
        let report_to = decode_ipn(&mut wire)?;
        expect(&mut wire, &[0x82])?;
        let creation_time_ms = decode_uint(&mut wire, 0)?;
        let sequence = decode_uint(&mut wire, 0)?;
        let lifetime_ms = decode_uint(&mut wire, 0)?;
        if with_crc {
            expect(&mut wire, &[0x42])?;
            let checked = &primary[..primary.len() - wire.len()];
            let expected = crc16(checked.iter().copied().chain([0, 0]));
            expect(&mut wire, &expected.to_be_bytes()).map_err(|_| "invalid primary CRC-16")?;
        }
        if legacy {
            let mut numbers = std::collections::HashSet::new();
            while wire.starts_with(&[0x86]) && !wire.starts_with(&[0x86, 1]) {
                let block = wire;
                expect(&mut wire, &[0x86])?;
                let kind = decode_uint(&mut wire, 0)?;
                let number = decode_uint(&mut wire, 0)?;
                if kind <= 1 || number <= 1 || !numbers.insert(number) {
                    return Err("invalid extension block type or number");
                }
                let block_flags = decode_uint(&mut wire, 0)?;
                if admin && (kind != 7 || number != 2 || block_flags != 0) {
                    return Err("unsupported administrative extension");
                }
                expect(&mut wire, &[1])?;
                let length = usize::try_from(decode_uint(&mut wire, 0x40)?)
                    .map_err(|_| "extension length does not fit this platform")?;
                wire = wire.get(length..).ok_or("truncated extension payload")?;
                expect(&mut wire, &[0x42])?;
                let checked = &block[..block.len() - wire.len()];
                let expected = crc16(checked.iter().copied().chain([0, 0]));
                expect(&mut wire, &expected.to_be_bytes())
                    .map_err(|_| "invalid extension CRC-16")?;
            }
        }
        let payload_block = wire;
        let payload_crc = wire.starts_with(&[0x86, 1, 1, 0, 1]);
        if legacy && !payload_crc {
            return Err("legacy lab payload block requires CRC-16");
        }
        if payload_crc {
            expect(&mut wire, &[0x86, 1, 1, 0, 1])?;
        } else {
            expect(&mut wire, &[0x85, 1, 1, 0, 0])?;
        }
        let length = usize::try_from(decode_uint(&mut wire, 0x40)?)
            .map_err(|_| "payload length does not fit this platform")?;
        let (payload, mut trailer) = wire.split_at_checked(length).ok_or("truncated payload")?;
        if payload_crc {
            expect(&mut trailer, &[0x42])?;
            let checked = &payload_block[..payload_block.len() - trailer.len()];
            let expected = crc16(checked.iter().copied().chain([0, 0]));
            expect(&mut trailer, &expected.to_be_bytes()).map_err(|_| "invalid payload CRC-16")?;
        }
        if trailer != [0xff] {
            return Err("invalid bundle terminator or trailing bytes");
        }
        Ok(Self {
            destination,
            source,
            report_to,
            creation_time_ms,
            sequence,
            lifetime_ms,
            payload,
        })
    }
}

/// Consumes a fixed wire marker.
pub(crate) fn expect(wire: &mut &[u8], marker: &[u8]) -> Result<(), &'static str> {
    *wire = wire
        .strip_prefix(marker)
        .ok_or("unsupported or truncated bundle field")?;
    Ok(())
}

/// Reads one two-component IPN endpoint.
pub(crate) fn decode_ipn(wire: &mut &[u8]) -> Result<Ipn, &'static str> {
    expect(wire, &[0x82, 2, 0x82])?;
    Ok(Ipn(decode_uint(wire, 0)?, decode_uint(wire, 0)?))
}

/// Encodes a CBOR unsigned argument using its shortest representation.
pub(crate) fn encode_uint(out: &mut Vec<u8>, kind: u8, value: u64) {
    if value < 24 {
        out.push(kind | value as u8);
        return;
    }
    let (offset, tag) = if value <= 0xff {
        (7, 24)
    } else if value <= 0xffff {
        (6, 25)
    } else if value <= 0xffff_ffff {
        (4, 26)
    } else {
        (0, 27)
    };
    out.push(kind | tag);
    out.extend(&value.to_be_bytes()[offset..]);
}

/// Reads a definite CBOR unsigned argument without allocating.
pub(crate) fn decode_uint(wire: &mut &[u8], kind: u8) -> Result<u64, &'static str> {
    let (&first, rest) = wire.split_first().ok_or("truncated CBOR argument")?;
    if first & 0xe0 != kind {
        return Err("unexpected CBOR major type");
    }
    *wire = rest;
    let additional = first & 31;
    let length = match additional {
        0..=23 => return Ok(u64::from(additional)),
        24..=27 => 1 << (additional - 24),
        _ => return Err("unsupported CBOR argument"),
    };
    let (bytes, rest) = wire
        .split_at_checked(length)
        .ok_or("truncated CBOR argument")?;
    *wire = rest;
    let mut value = [0; 8];
    value[8 - length..].copy_from_slice(bytes);
    Ok(u64::from_be_bytes(value))
}

/// Computes the reflected CRC-16/X-25 used by the primary-block profile.
pub(crate) fn crc16(bytes: impl IntoIterator<Item = u8>) -> u16 {
    let mut crc = u16::MAX;
    for byte in bytes {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x8408 * (crc & 1));
        }
    }
    !crc
}
