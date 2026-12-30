//! BPv7 codecs for the two-block IPN profile and legacy lab payload inspection.

/// Maximum total encoded bundle in the CCSDS 734.20-O-1 §3.6 forwarding profile.
/// The limit includes the primary block, extensions, payload and framing.
pub const CCSDS_BUNDLE_LIMIT: usize = 10 * 1024 * 1024;

pub(crate) const REPORT_DELETION: u64 = 1 << 18;
pub(crate) const REPORT_STATUS_TIME: u64 = 1 << 6;
pub(crate) const MAX_EXTENSIONS: usize = 5;
const FRAGMENT: u64 = 1;
const ADMIN_RECORD: u64 = 2;
const STATUS_REQUESTS: u64 = (1 << 14) | (1 << 16) | (1 << 17) | REPORT_DELETION;

/// BPLib treats other primary bits as opaque on reception. The lab cannot
/// process fragment offsets or reassemble ADUs, so reject fragments at ingress.
pub(crate) fn legacy_flags_valid(flags: u64, administrative: bool) -> bool {
    flags & FRAGMENT == 0
        && (flags & ADMIN_RECORD != 0) == administrative
        && (!administrative || flags & STATUS_REQUESTS == 0)
}

/// An IPN endpoint as a packed fully qualified node number and service.
/// Allocator zero preserves the legacy `Ipn(node, service)` representation.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Ipn(pub u64, pub u64);

impl Ipn {
    /// Normalize a numeric two- or three-component administrative URI for
    /// certificate identity binding. Reject null nodes and application services.
    pub fn administrative_uri(uri: &str) -> Option<Self> {
        let (scheme, rest) = uri.split_once(':')?;
        if !scheme.eq_ignore_ascii_case("ipn") {
            return None;
        }
        let mut parts = rest.split('.');
        let mut number = || {
            let digits = parts.next()?;
            if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            digits.parse::<u64>().ok()
        };
        let first = number()?;
        let second = number()?;
        let eid = match number() {
            None if rest.matches('.').count() == 1 => Self(first, second),
            Some(service) if parts.next().is_none() => {
                Self::from_parts(first.try_into().ok()?, second.try_into().ok()?, service)
            }
            _ => return None,
        };
        (eid.0 != 0 && eid.1 == 0).then_some(eid)
    }

    /// Construct a normalized IPN identity from its three logical fields.
    pub const fn from_parts(allocator: u32, node: u32, service: u64) -> Self {
        Self(((allocator as u64) << 32) | node as u64, service)
    }

    /// Return the allocator, node and service independently of wire encoding.
    pub const fn parts(self) -> (u32, u32, u64) {
        ((self.0 >> 32) as u32, self.0 as u32, self.1)
    }
}

/// Fields carried by the two-block interoperability profile.
#[derive(Debug, Eq, PartialEq)]
pub struct Bundle<'a> {
    /// Endpoint to which the payload is addressed.
    pub destination: Ipn,
    /// Originating endpoint used with the creation timestamp to identify the bundle.
    pub source: Ipn,
    /// None encodes dtn:none, distinct from ipn:0.0.
    pub report_to: Option<Ipn>,
    /// Milliseconds since the DTN epoch, or zero for a clockless source.
    pub creation_time_ms: u64,
    /// Disambiguates bundles from the same source with equal creation times.
    pub sequence: u64,
    /// Maximum bundle age in milliseconds, independent of the local retry timer.
    pub lifetime_ms: u64,
    /// Application bytes borrowed from the caller or the decoded wire buffer.
    pub payload: &'a [u8],
}

#[cfg(feature = "gpu")]
pub mod batch;

/// Kept private until the payload checksum and final delimiter are checked.
struct ParsedBundle<'a> {
    bundle: Bundle<'a>,
    x25: Option<(&'a [u8], u16)>,
    trailer: &'a [u8],
}

impl<'a> ParsedBundle<'a> {
    // Check the supplied authentication or integrity data before accepting the result.
    fn verify(self, checksum: impl FnOnce(&[u8]) -> u16) -> Result<Bundle<'a>, &'static str> {
        if let Some((header, received)) = self.x25 {
            if checksum(header) != received {
                return Err("invalid payload CRC-16");
            }
        }
        if self.trailer != [0xff] {
            return Err("invalid bundle terminator or trailing bytes");
        }
        Ok(self.bundle)
    }
}

/// Read exactly the CRC-16 byte string. The checksum covers the header
/// through the byte-string marker, followed by two zero octets.
fn read_x25<'a>(block: &'a [u8], wire: &mut &[u8]) -> Result<(&'a [u8], u16), &'static str> {
    expect(wire, &[0x42])?;
    let header = &block[..block.len() - wire.len()];
    let (crc, rest) = wire
        .split_first_chunk::<2>()
        .ok_or("invalid block CRC-16")?;
    *wire = rest;
    Ok((header, u16::from_be_bytes(*crc)))
}

// Calculate the 16-bit block checksum for comparison.
fn block_crc16(header: &[u8]) -> u16 {
    crc16(header.iter().copied().chain([0; 2]))
}

/// BPv7 CRC types understood by the lab codecs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum Crc {
    None = 0,
    X25 = 1,
    Crc32c = 2,
}

impl Crc {
    /// Reads the CRC type and checks whether the block array has its CRC field.
    pub(crate) fn decode(wire: &mut &[u8], has_crc: bool) -> Result<Self, &'static str> {
        match (decode_uint(wire, 0)?, has_crc) {
            (0, false) => Ok(Self::None),
            (1, true) => Ok(Self::X25),
            (2, true) => Ok(Self::Crc32c),
            _ => Err("invalid or unsupported block CRC type"),
        }
    }

    /// Writes the CRC byte string using a zeroed checksum field.
    pub(crate) fn append(self, out: &mut Vec<u8>, start: usize) {
        match self {
            Self::None => (),
            Self::X25 => {
                out.push(0x42);
                let value = crc16(out[start..].iter().copied().chain([0; 2]));
                out.extend(value.to_be_bytes());
            }
            Self::Crc32c => {
                out.push(0x44);
                let value = block_crc32c(&out[start..]);
                out.extend(value.to_be_bytes());
            }
        }
    }

    /// Validates an attached CRC and consumes the checksum on success.
    pub(crate) fn check(self, block: &[u8], wire: &mut &[u8]) -> Result<(), &'static str> {
        match self {
            Self::None => Ok(()),
            Self::X25 => {
                let (header, received) = read_x25(block, wire)?;
                if block_crc16(header) != received {
                    return Err("invalid block CRC-16");
                }
                Ok(())
            }
            Self::Crc32c => {
                expect(wire, &[0x44])?;
                let header = &block[..block.len() - wire.len()];
                let value = block_crc32c(header);
                expect(wire, &value.to_be_bytes()).map_err(|_| "invalid block CRC-32C")
            }
        }
    }

    /// Preserves the public decoder's CRC-16 errors for each block position.
    fn check_with_legacy_error(
        self,
        block: &[u8],
        wire: &mut &[u8],
        crc16_error: &'static str,
    ) -> Result<(), &'static str> {
        self.check(block, wire).map_err(|error| match error {
            "invalid block CRC-16" => crc16_error,
            _ => error,
        })
    }
}

// Select the reception rules applied to a bundle.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DecodeProfile {
    TwoBlock,
    LegacyData,
    LegacyAdministrative,
}

/// Record the singleton canonical block types defined by RFC 9171 §4.4 and
/// the DIG custody profile (DTN.6.06260). Block-number uniqueness is separate.
pub(crate) fn record_singleton(seen: &mut u16, kind: u64) -> Result<(), &'static str> {
    if matches!(kind, 1 | 6 | 7 | 10 | 13) {
        let bit = 1 << kind;
        if *seen & bit != 0 {
            return Err("duplicate singleton canonical block");
        }
        *seen |= bit;
    }
    Ok(())
}

impl<'a> Bundle<'a> {
    /// Encodes a two-block bundle with the primary CRC required by RFC 9171 §4.3.1.
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with_primary_crc()
    }

    /// Encodes the two-block bundle with a CRC-16 on the primary block.
    pub fn encode_with_primary_crc(&self) -> Vec<u8> {
        self.encode_profile(Crc::X25, Crc::None, &[], 0)
    }

    /// Encodes the bundle with a CRC-16 on both blocks.
    pub fn encode_with_block_crcs(&self) -> Vec<u8> {
        self.encode_profile(Crc::X25, Crc::X25, &[], 0)
    }

    /// Encode both blocks with CRC-16 and set the payload block processing flags.
    pub fn encode_with_payload_flags(&self, flags: u64) -> Vec<u8> {
        let mut wire = vec![0x9f];
        self.append_primary(&mut wire, Crc::X25, 0);
        append_payload(&mut wire, self.payload, flags, Crc::X25);
        wire
    }

    /// Encodes a nonfragmented legacy data bundle with the supplied BPv7 flags.
    pub fn encode_legacy_data(&self, flags: u64) -> Result<Vec<u8>, &'static str> {
        if !legacy_flags_valid(flags, false) {
            return Err("unsupported primary flags");
        }
        Ok(self.encode_profile(Crc::X25, Crc::X25, &[], flags))
    }

    /// Encodes the two-block bundle with CRC-32C on both blocks.
    pub fn encode_with_crc32c(&self) -> Vec<u8> {
        self.encode_profile(Crc::Crc32c, Crc::Crc32c, &[], 0)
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

    /// Encodes the primary, custody, and payload blocks with CRC-32C.
    pub fn encode_with_custody_crc32c(&self, transfer: crate::custody::CustodyTransfer) -> Vec<u8> {
        let block = transfer.encode(2, 0, Crc::Crc32c);
        self.encode_profile(Crc::Crc32c, Crc::Crc32c, &block, 0)
    }

    /// Encode a CRC-32C data bundle requesting a timestamped deletion report.
    pub fn encode_with_expiration_reporting(&self) -> Vec<u8> {
        self.encode_profile(
            Crc::Crc32c,
            Crc::Crc32c,
            &[],
            REPORT_DELETION | REPORT_STATUS_TIME,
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
        let block = transfer.encode(2, 0, Crc::X25);
        self.encode_profile(Crc::X25, Crc::X25, &block, flags)
    }

    /// Encodes an administrative bundle with validated caller-supplied payload.
    pub(crate) fn encode_admin(&self) -> Vec<u8> {
        self.encode_profile(Crc::X25, Crc::X25, &[], 2)
    }

    /// Writes the common fields and inserts CRCs for the selected blocks.
    fn encode_profile(
        &self,
        primary_crc: Crc,
        payload_crc: Crc,
        extension: &[u8],
        flags: u64,
    ) -> Vec<u8> {
        self.encode_prefixed(&[], primary_crc, payload_crc, extension, flags)
    }

    /// Build the host envelope and BP image in one allocation. The transport
    /// ID precedes the outer array and is never included in a block checksum.
    pub(crate) fn encode_flight_frame(&self, id: &[u8; 16]) -> Vec<u8> {
        let flags = if self.report_to.map_or(0, |eid| eid.0) == 0 {
            0
        } else {
            REPORT_DELETION | REPORT_STATUS_TIME
        };
        self.encode_prefixed(id, Crc::Crc32c, Crc::Crc32c, &[], flags)
    }

    /// Share the wire encoder between bare bundles and prefixed host frames.
    fn encode_prefixed(
        &self,
        prefix: &[u8],
        primary_crc: Crc,
        payload_crc: Crc,
        extension: &[u8],
        flags: u64,
    ) -> Vec<u8> {
        // Reserve the payload plus bounded primary and canonical headers. In
        // particular, appending the CRC and break must not double a large ADU.
        let mut out = Vec::with_capacity(prefix.len() + self.payload.len() + extension.len() + 128);
        out.extend(prefix);
        out.push(0x9f);
        self.append_primary(&mut out, primary_crc, flags);
        out.extend(extension);
        let payload_start = out.len();
        self.append_payload_body(&mut out, payload_crc);
        payload_crc.append(&mut out, payload_start);
        out.push(0xff);
        out
    }

    /// Share exactly the same payload block prefix with the optional batch encoder.
    fn append_payload_body(&self, out: &mut Vec<u8>, payload_crc: Crc) {
        out.extend([
            0x85 + u8::from(payload_crc != Crc::None),
            1,
            1,
            0,
            payload_crc as u8,
        ]);
        encode_uint(out, 0x40, self.payload.len() as u64);
        out.extend(self.payload);
    }

    /// Appends the deterministic primary block representation.
    pub(crate) fn append_primary(&self, out: &mut Vec<u8>, primary_crc: Crc, flags: u64) {
        self.append_primary_with_forms(out, primary_crc, flags, [false; 3]);
    }

    /// Encodes each IPN SSP in its specified packed or explicit form so a verifier
    /// can check deterministic CBOR while retaining the sender's endpoint representation.
    pub(crate) fn append_primary_with_forms(
        &self,
        out: &mut Vec<u8>,
        primary_crc: Crc,
        flags: u64,
        explicit: [bool; 3],
    ) {
        let start = out.len();
        out.extend([0x88 + u8::from(primary_crc != Crc::None), 7]);
        encode_uint(out, 0, flags);
        out.push(primary_crc as u8);
        for (eid, explicit) in [Some(self.destination), Some(self.source), self.report_to]
            .into_iter()
            .zip(explicit)
        {
            let Some(eid) = eid else {
                out.extend([0x82, 1, 0]);
                continue;
            };
            if explicit {
                let (allocator, node, _) = eid.parts();
                out.extend([0x82, 2, 0x83]);
                encode_uint(out, 0, allocator.into());
                encode_uint(out, 0, node.into());
            } else {
                out.extend([0x82, 2, 0x82]);
                encode_uint(out, 0, eid.0);
            }
            encode_uint(out, 0, eid.1);
        }
        out.push(0x82);
        for number in [self.creation_time_ms, self.sequence, self.lifetime_ms] {
            encode_uint(out, 0, number);
        }
        primary_crc.append(out, start);
    }

    /// Decodes exactly one supported bundle, borrowing the payload bytes.
    /// Returns an error on truncation, trailing input or unsupported fields.
    pub fn decode(wire: &'a [u8]) -> Result<Self, &'static str> {
        Self::decode_profile(wire, DecodeProfile::TwoBlock, &mut None, false)
    }

    /// Inspects a legacy lab bundle with CRC-16 or CRC-32C blocks and optional extensions.
    /// Validates block CRCs and numbering. Extension contents are opaque and are
    /// not interpreted for routing, custody, or BPSec.
    pub fn decode_legacy_lab(wire: &'a [u8]) -> Result<Self, &'static str> {
        Self::decode_profile(wire, DecodeProfile::LegacyData, &mut None, false)
    }

    /// Parses a checksummed administrative bundle from the legacy IPN lab.
    pub fn decode_legacy_admin(wire: &'a [u8]) -> Result<Self, &'static str> {
        Self::decode_profile(wire, DecodeProfile::LegacyAdministrative, &mut None, false)
    }

    /// Validate plaintext for application delivery and return any custody request.
    /// Unknown blocks requesting deletion must prevent delivery (RFC 9171 §5.6).
    pub fn decode_local_with_custody(
        wire: &'a [u8],
    ) -> Result<(Self, Option<crate::custody::CustodyTransfer>), &'static str> {
        let mut custody = None;
        let bundle = Self::decode_profile(wire, DecodeProfile::LegacyData, &mut custody, true)?;
        Ok((bundle, custody))
    }

    /// Decode legacy data and return the primary block processing flags alongside it.
    pub fn decode_legacy_data_with_flags(wire: &'a [u8]) -> Result<(Self, u64), &'static str> {
        let bundle = Self::decode_legacy_lab(wire)?;
        let mut fields = &wire[3..];
        Ok((bundle, decode_uint(&mut fields, 0)?))
    }

    /// Parses the common primary fields and the selected canonical block profile.
    fn decode_profile(
        wire: &'a [u8],
        profile: DecodeProfile,
        custody: &mut Option<crate::custody::CustodyTransfer>,
        local: bool,
    ) -> Result<Self, &'static str> {
        Self::parse_profile(wire, profile, custody, local)?.verify(block_crc16)
    }

    // Decode primary fields and check the selected CRC before exposing them.
    fn parse_primary(
        mut wire: &'a [u8],
        profile: DecodeProfile,
    ) -> Result<(Self, &'a [u8]), &'static str> {
        expect(&mut wire, &[0x9f])?;
        let primary = wire;
        let with_crc = wire.starts_with(&[0x89]);
        expect(&mut wire, &[if with_crc { 0x89 } else { 0x88 }, 7])?;
        let flags = decode_uint(&mut wire, 0)?;
        let valid_flags = match profile {
            DecodeProfile::TwoBlock => matches!(flags, 0 | 4),
            DecodeProfile::LegacyData => legacy_flags_valid(flags, false),
            DecodeProfile::LegacyAdministrative => legacy_flags_valid(flags, true),
        };
        if !valid_flags {
            return Err("unsupported primary flags");
        }
        let primary_crc = Crc::decode(&mut wire, with_crc)?;
        if !with_crc {
            return Err("payload-only bundle requires a primary CRC");
        }
        let mut identity = || {
            let destination = decode_ipn(&mut wire)?;
            let source = decode_ipn(&mut wire)?;
            let report_to = decode_report_to(&mut wire)?;
            expect(&mut wire, &[0x82])?;
            let creation_time_ms = decode_uint(&mut wire, 0)?;
            let sequence = decode_uint(&mut wire, 0)?;
            let lifetime_ms = decode_uint(&mut wire, 0)?;
            primary_crc.check_with_legacy_error(primary, &mut wire, "invalid primary CRC-16")?;
            Ok::<_, &'static str>(Self {
                destination,
                source,
                report_to,
                creation_time_ms,
                sequence,
                lifetime_ms,
                payload: &[],
            })
        };
        Ok((identity()?, wire))
    }
    // Parse the bundle under the selected validation rules.
    fn parse_profile(
        mut wire: &'a [u8],
        profile: DecodeProfile,
        custody: &mut Option<crate::custody::CustodyTransfer>,
        local: bool,
    ) -> Result<ParsedBundle<'a>, &'static str> {
        let legacy = profile != DecodeProfile::TwoBlock;
        let admin = profile == DecodeProfile::LegacyAdministrative;
        let (mut bundle, rest) = Self::parse_primary(wire, profile)?;
        wire = rest;
        if legacy {
            wire = skip_extensions(wire, admin, local, custody)?;
        }
        let payload_block = wire;
        let (payload_crc, rest) = payload_header(wire, legacy)?;
        wire = rest;
        let length = usize::try_from(decode_uint(&mut wire, 0x40)?)
            .map_err(|_| "payload length does not fit this platform")?;
        let (payload, mut trailer) = wire.split_at_checked(length).ok_or("truncated payload")?;
        let x25 = if payload_crc == Crc::X25 {
            Some(read_x25(payload_block, &mut trailer).map_err(|e| match e {
                "invalid block CRC-16" => "invalid payload CRC-16",
                _ => e,
            })?)
        } else {
            payload_crc.check(payload_block, &mut trailer)?;
            None
        };
        bundle.payload = payload;
        Ok(ParsedBundle {
            x25,
            trailer,
            bundle,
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

/// Decode either RFC 9758 IPN array into the same endpoint identity.
pub(crate) fn decode_ipn(wire: &mut &[u8]) -> Result<Ipn, &'static str> {
    expect(wire, &[0x82])?;
    if decode_uint(wire, 0)? != 2 {
        return Err("unsupported endpoint scheme");
    }
    match decode_uint(wire, 0x80)? {
        2 => Ok(Ipn(decode_uint(wire, 0)?, decode_uint(wire, 0)?)),
        3 => {
            let allocator = u32::try_from(decode_uint(wire, 0)?)
                .map_err(|_| "IPN allocator exceeds 32 bits")?;
            let node =
                u32::try_from(decode_uint(wire, 0)?).map_err(|_| "IPN node exceeds 32 bits")?;
            Ok(Ipn::from_parts(allocator, node, decode_uint(wire, 0)?))
        }
        _ => Err("IPN endpoint requires two or three elements"),
    }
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

/// Advance one reflected byte at compile time. Both polynomials use the same
/// low-bit-first recurrence; the narrower table only needs 16 bits per entry.
const fn reflected_byte(mut value: u32, polynomial: u32) -> u32 {
    let mut bits = 8;
    while bits != 0 {
        value = (value >> 1) ^ (polynomial * (value & 1));
        bits -= 1;
    }
    value
}

/// Read-only lookup tables cost 1,536 bytes across both BPv7 CRC profiles.
/// They require no runtime initialization, heap storage or CPU-specific ISA.
static X25: [u16; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        table[i] = reflected_byte(i as u32, 0x8408) as u16;
        i += 1;
    }
    table
};

/// CRC-32C uses the reflected Castagnoli polynomial, not IEEE CRC-32.
static CASTAGNOLI: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        table[i] = reflected_byte(i as u32, 0x82f6_3b78);
        i += 1;
    }
    table
};

/// Computes the reflected CRC-16/X-25 used by the primary-block profile.
fn crc16(bytes: impl IntoIterator<Item = u8>) -> u16 {
    let mut crc = u16::MAX;
    for byte in bytes {
        crc = (crc >> 8) ^ X25[usize::from(crc as u8 ^ byte)];
    }
    !crc
}

/// Include the zeroed four-byte checksum field on both encode and verify.
fn block_crc32c(header: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    if header.len() >= 64 && crc32c_acceleration_available() {
        // SAFETY: the runtime feature check covers all CRC instructions.
        return unsafe { block_crc32c_sse42(header) };
    }
    crc32c(header.iter().copied().chain([0; 4]))
}

/// Detect the hardware capability before entering the target-specific routine.
/// A unit test may suppress an available feature but can never enable a missing one.
#[cfg(target_arch = "x86_64")]
#[inline]
fn crc32c_acceleration_available() -> bool {
    let supported = std::is_x86_feature_detected!("sse4.2");
    #[cfg(test)]
    let supported = supported & !DISABLE_CRC_ONCE.replace(false);
    supported
}

#[cfg(all(test, target_arch = "x86_64"))]
thread_local! {
    static DISABLE_CRC_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// Compute CRC32C on a processor supporting SSE4.2.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn block_crc32c_sse42(header: &[u8]) -> u32 {
    use std::arch::x86_64::{_mm_crc32_u32, _mm_crc32_u64, _mm_crc32_u8};
    let (words, tail) = header.as_chunks::<8>();
    let mut crc = u64::from(u32::MAX);
    for &word in words {
        crc = _mm_crc32_u64(crc, u64::from_le_bytes(word));
    }
    let mut crc = crc as u32;
    for &byte in tail {
        crc = _mm_crc32_u8(crc, byte);
    }
    !_mm_crc32_u32(crc, 0)
}

/// Computes the reflected Castagnoli CRC-32C used by BPv7.
fn crc32c(bytes: impl IntoIterator<Item = u8>) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc = (crc >> 8) ^ CASTAGNOLI[usize::from(crc as u8 ^ byte)];
    }
    !crc
}

// Read the report destination, preserving the null endpoint representation.
pub(crate) fn decode_report_to(wire: &mut &[u8]) -> Result<Option<Ipn>, &'static str> {
    if let Some(rest) = wire.strip_prefix(&[0x82, 1, 0]) {
        *wire = rest;
        Ok(None)
    } else {
        decode_ipn(wire).map(Some)
    }
}
// Append the payload block with the requested encoding.
pub(crate) fn append_payload(out: &mut Vec<u8>, data: &[u8], flags: u64, crc: Crc) {
    let start = out.len();
    out.extend([0x85 + u8::from(crc != Crc::None), 1, 1]);
    encode_uint(out, 0, flags);
    out.push(crc as u8);
    encode_uint(out, 0x40, data.len() as u64);
    out.extend(data);
    crc.append(out, start);
    out.push(0xff);
}

/// Validates an extension before exposing the administrative record to its consumer.
fn validate_admin_extension(kind: u64, flags: u64, mut data: &[u8]) -> Result<(), &'static str> {
    match kind {
        6 => {
            decode_ipn(&mut data)?;
        }
        7 => {
            decode_uint(&mut data, 0)?;
        }
        10 => {
            data = check_admin_hops(data)?;
        }
        13 => return crate::custody::CustodyTransfer::decode(data).map(|_| ()),
        11 | 12 => return Err("security block requires BPSec processing"),
        _ if flags & 4 != 0 => return Err("unsupported administrative extension"),
        _ => return Ok(()),
    }
    if !data.is_empty() {
        return Err("trailing administrative extension data");
    }
    Ok(())
}

// Validate block numbers and singleton constraints while advancing to the payload.
fn skip_extensions<'a>(
    mut wire: &'a [u8],
    admin: bool,
    local: bool,
    custody: &mut Option<crate::custody::CustodyTransfer>,
) -> Result<&'a [u8], &'static str> {
    let mut numbers = std::collections::HashSet::new();
    let mut singleton_types = 0;
    while matches!(wire.first(), Some(0x85 | 0x86)) && wire.get(1) != Some(&1) {
        if numbers.len() >= MAX_EXTENSIONS {
            return Err("too many extension blocks");
        }
        let block = wire;

        wire = &wire[1..];
        let kind = decode_uint(&mut wire, 0)?;
        let number = decode_uint(&mut wire, 0)?;
        if kind <= 1 || number <= 1 || !numbers.insert(number) {
            return Err("invalid extension block type or number");
        }
        record_singleton(&mut singleton_types, kind)?;
        if matches!(kind, 11 | 12) {
            return Err("security block requires BPSec processing");
        }
        wire = extension_data(block, wire, kind, admin, local, custody)?;
    }
    Ok(wire)
}
// Check extension framing, flags and integrity before returning the remaining wire bytes.
fn extension_data<'a>(
    block: &'a [u8],
    mut wire: &'a [u8],
    kind: u64,
    admin: bool,
    local: bool,
    custody: &mut Option<crate::custody::CustodyTransfer>,
) -> Result<&'a [u8], &'static str> {
    let with_crc = block[0] == 0x86;
    let block_flags = decode_uint(&mut wire, 0)?;

    let crc = Crc::decode(&mut wire, with_crc)?;
    let length = usize::try_from(decode_uint(&mut wire, 0x40)?)
        .map_err(|_| "extension length does not fit this platform")?;
    let (data, rest) = wire
        .split_at_checked(length)
        .ok_or("truncated extension payload")?;
    if admin {
        validate_admin_extension(kind, block_flags, data)?;
    }
    if kind == 13 {
        *custody = Some(crate::custody::CustodyTransfer::decode(data)?);
    } else if delete_unprocessed(local, matches!(kind, 6 | 7 | 10), block_flags & 4 != 0) {
        return Err("unprocessed block requires bundle deletion");
    }
    wire = rest;
    crc.check_with_legacy_error(block, &mut wire, "invalid extension CRC-16")?;
    Ok(wire)
}

// Decide whether an unsupported local extension requires bundle deletion.
fn delete_unprocessed(local: bool, known: bool, required: bool) -> bool {
    local && !known && required
}

// Check hop count and limit before accepting an administrative extension.
fn check_admin_hops(mut data: &[u8]) -> Result<&[u8], &'static str> {
    expect(&mut data, &[0x82])?;
    let limit = decode_uint(&mut data, 0)?;
    let count = decode_uint(&mut data, 0)?;
    if !(1..=255).contains(&limit) || count > limit {
        return Err("invalid administrative hop count");
    }
    Ok(data)
}

// Parse the payload header under the selected CRC policy.
fn payload_header(mut wire: &[u8], legacy: bool) -> Result<(Crc, &[u8]), &'static str> {
    let has_crc = wire.starts_with(&[0x86]);
    expect(&mut wire, &[if has_crc { 0x86 } else { 0x85 }])?;
    if decode_uint(&mut wire, 0)? != 1 || decode_uint(&mut wire, 0)? != 1 {
        return Err("invalid payload block type or number");
    }
    let payload_flags = decode_uint(&mut wire, 0)?;
    if !legacy && payload_flags != 0 {
        return Err("unsupported payload flags");
    }

    let payload_crc = Crc::decode(&mut wire, has_crc)?;
    Ok((payload_crc, wire))
}

#[cfg(test)]
mod crc_tests {
    use super::*;

    /// [T637] Check the dispatch threshold and one-shot scalar fallback at equal
    /// input lengths. Always include the four synthetic zero checksum bytes.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn crc32c_scalar_fallback_at_threshold() {
        let data: Vec<u8> = (0..=255).collect();
        for size in [63, 64, 65, 255] {
            let header = &data[..size];
            let expected = crc32c(header.iter().copied().chain([0; 4]));
            assert_eq!(block_crc32c(header), expected);
            DISABLE_CRC_ONCE.set(true);
            assert_eq!(block_crc32c(header), expected);
            assert_eq!(DISABLE_CRC_ONCE.replace(false), size < 64);
            assert_eq!(block_crc32c(header), expected);
        }
    }

    /// Compare with the pre-optimization bit-at-a-time implementation across
    /// empty, CBOR length boundaries, and constellation-size inputs.
    #[test]
    fn both_crc_tables_match_serial_checksums() {
        assert_eq!(crc16(*b"123456789"), 0x906e);
        let data: Vec<_> = (0..=65536).map(|i| i as u8).collect();
        for size in [0, 1, 23, 24, 255, 256, 8192, 65535, 65536] {
            let bytes = &data[..size];
            let (mut x, mut c) = (u16::MAX, u32::MAX);
            for &byte in bytes {
                x ^= u16::from(byte);
                c ^= u32::from(byte);
                for _ in 0..8 {
                    x = (x >> 1) ^ (0x8408 * (x & 1));
                    c = (c >> 1) ^ (0x82f6_3b78 * (c & 1));
                }
            }
            assert_eq!(crc16(bytes.iter().copied()), !x);
            assert_eq!(crc32c(bytes.iter().copied()), !c);
        }
    }

    // [T144] Decode a CBOR unsigned IPN scheme identifier.
    #[test]
    fn accepts_ipn_scheme_encoded_as_a_cbor_unsigned_integer() {
        let canonical = include_bytes!("../tests/fixtures/bpv7-primary-crc16.cbor");
        let expected = Bundle::decode(canonical).unwrap();
        let primary_end = canonical.len() - expected.payload.len() - 8;
        for start in canonical
            .windows(3)
            .enumerate()
            .filter_map(|(i, b)| (b == [0x82, 2, 0x82]).then_some(i))
        {
            for scheme in [2, 3] {
                let mut wire = canonical[..primary_end - 3].to_vec();
                wire.splice(start + 1..start + 2, [0x18, scheme]);
                Crc::X25.append(&mut wire, 1);
                wire.extend(&canonical[primary_end..]);
                assert_eq!(Bundle::decode(&wire).is_ok(), scheme == 2);
            }
        }
    }

    // [BP06] Validate administrative extension data before custody acceptance.
    #[test]
    fn checks_administrative_extension_data_before_custody_acceptance() {
        use crate::custody::{decode_ccs_bundle_for, CcsFormat};
        let fixture = include_bytes!("../tests/fixtures/legacy-ccs-crc16.cbor");
        let admin = Bundle::decode_legacy_admin(fixture).unwrap();
        let crc_free = admin.encode_profile(Crc::X25, Crc::None, &[], ADMIN_RECORD);
        assert_eq!(
            decode_ccs_bundle_for(
                &crc_free,
                admin.source,
                admin.destination,
                CcsFormat::Legacy
            )
            .unwrap(),
            decode_ccs_bundle_for(fixture, admin.source, admin.destination, CcsFormat::Legacy)
                .unwrap()
        );
        let decode = |block: &[u8]| {
            let wire = admin.encode_profile(Crc::X25, Crc::X25, block, ADMIN_RECORD);
            decode_ccs_bundle_for(&wire, admin.source, admin.destination, CcsFormat::Legacy)
        };
        for valid in [
            &[0x85, 6, 3, 0, 0, 0x45, 0x82, 2, 0x82, 20, 0][..],
            &[0x85, 7, 3, 0, 0, 0x41, 1],
            &[0x85, 10, 3, 0, 0, 0x43, 0x82, 10, 2],
            &[0x85, 0x18, 192, 3, 16, 0, 0x41, 0],
        ] {
            assert_eq!(decode(valid).unwrap(), decode(&[]).unwrap());
        }
        for invalid in [
            &[0x85, 6, 3, 0, 0, 0x41, 0][..],
            &[0x85, 7, 3, 0, 0, 0x42, 1, 2],
            &[0x85, 10, 3, 0, 0, 0x43, 0x82, 1, 2],
            &[0x85, 0x18, 192, 3, 4, 0, 0x41, 0],
            &[0x85, 12, 3, 0, 0, 0x41, 0],
            &[0x86, 7, 3, 0, 0, 0x41, 1, 0x40],
            &[0x85, 7, 3, 0, 1, 0x41, 1],
        ] {
            assert!(decode(invalid).is_err());
        }
    }

    // [T149] Apply the legacy BPLib primary flag policy.
    #[test]
    fn legacy_primary_flag_combinations_match_bplib_reception() {
        let subject = Bundle {
            destination: Ipn(50, 1),
            source: Ipn(10, 1),
            report_to: None,
            creation_time_ms: 1,
            sequence: 0,
            lifetime_ms: 60000,
            payload: b"flags",
        };
        let bits = [1, 2, 4, 32, 64, 0x4000, 0x10000, 0x20000, 0x40000, 1 << 63];
        for selection in 0..1 << bits.len() {
            let flags = bits
                .iter()
                .enumerate()
                .filter(|(i, _)| selection & (1 << i) != 0)
                .fold(0, |flags, (_, bit)| flags | bit);
            let wire = subject.encode_profile(Crc::X25, Crc::X25, &[], flags);
            assert_eq!(
                Bundle::decode_legacy_lab(&wire).is_ok(),
                flags & 3 == 0,
                "{flags:x}"
            );
            assert_eq!(
                Bundle::decode_legacy_admin(&wire).is_ok(),
                flags & 0x74003 == 2,
                "{flags:x}"
            );
        }
        // A complete eleven-field primary, offset zero, total ADU length two,
        // one byte of payload, and valid CRC-16 on both blocks.
        let fragment = include_bytes!("../tests/fixtures/bpv7-fragment-crc16.cbor");
        assert!(Bundle::decode_legacy_lab(fragment).is_err());
        #[cfg(feature = "software")]
        {
            let key = bpsec_crypto::SoftwareCryptoProvider::generate(
                bpsec_crypto::Usage::Confidentiality,
            )
            .unwrap();
            assert!(crate::bpsec::protect(&key, fragment).is_err());
            let wire = subject.encode_legacy_data(0x74064).unwrap();
            let protected = crate::bpsec::protect(&key, &wire).unwrap();
            assert_eq!(crate::bpsec::unprotect(&key, &protected).unwrap(), wire);
        }
    }

    /// Exercise both sides of the dispatch threshold and every word tail.
    #[test]
    fn large_block_crc_matches_portable_path_for_unaligned_tails() {
        let data: Vec<u8> = (0..=255).cycle().take(262_160).collect();
        for n in [0, 1, 63, 64, 65].into_iter().chain(262_144..=262_151) {
            let bytes = &data[1..=n];
            assert_eq!(
                block_crc32c(bytes),
                crc32c(bytes.iter().copied().chain([0; 4]))
            );
        }
    }

    /// Verifies the standard Castagnoli check value and detects corruption.
    #[test]
    fn crc32c_matches_check_value_and_bundle_round_trips() {
        assert_eq!(crc32c(*b"123456789"), 0xe306_9283);
        let bundle = Bundle {
            destination: Ipn(50, 1),
            source: Ipn(10, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 300,
            sequence: 0,
            lifetime_ms: 60_000,
            payload: b"CRC-32C fixture",
        };
        let mut wire = bundle.encode_with_crc32c();
        assert_eq!(Bundle::decode(&wire).unwrap(), bundle);
        assert_eq!(Bundle::decode_legacy_lab(&wire).unwrap(), bundle);
        let last_crc_byte = wire.len() - 2;
        wire[last_crc_byte] ^= 1;
        assert_eq!(Bundle::decode(&wire), Err("invalid block CRC-32C"));
    }
}

// [BP12] Exercise deletion for required unprocessed local extensions.
#[test]
fn mcdc_bundle_policy() {
    crate::decision::observe(
        "delete_unprocessed",
        |[local, known, required]| delete_unprocessed(local, known, required),
        &[5],
    );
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
    // [T476] Validate each administrative authority component.
    #[test]
    fn administrative_authority_components() {
        for uri in ["ipn:10.0", "IpN:0.10.0"] {
            assert_eq!(Ipn::administrative_uri(uri), Some(Ipn(10, 0)));
        }
        for uri in [
            "dtn:10.0",
            "ipn:10.",
            "ipn:10.x",
            "ipn:1.2.bad",
            "ipn:1.2.0.1",
            "ipn:0.0",
            "ipn:10.1",
            "ipn:10.0.",
            "ipn:18446744073709551616.0",
        ] {
            assert_eq!(Ipn::administrative_uri(uri), None, "{uri}");
        }
    }
    // [T477] Check payload and hop block limits.
    #[test]
    fn checked_payload_and_hop_boundaries() {
        for data in [&[0x82, 0, 0][..], &[0x82, 2, 3]] {
            assert!(check_admin_hops(data).is_err());
        }
        assert!(check_admin_hops(&[0x82, 2, 2]).unwrap().is_empty());
        for data in [&[0x85, 1, 2, 0, 0][..], &[0x85, 1, 1, 1, 0]] {
            assert!(payload_header(data, false).is_err());
        }
        assert!(payload_header(&[0x85, 1, 1, 1, 0], true).is_ok());
        let b = sample();
        assert!(b.encode_legacy_data(1).is_err());
        let plain = b.encode_profile(Crc::None, Crc::None, &[], 0);
        assert!(crate::bib::split_primary(&plain).is_err());
        assert!(crate::bib::add_payload_bib_with_scope(
            &plain,
            &bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0,
            Ipn(10, 0),
            crate::bib::IntegrityScope::FULL
        )
        .is_err());
        for kind in [0, 1] {
            let ext = [0x85, kind, 2, 0, 0, 0x41, 1];
            assert!(Bundle::decode(&b.encode_profile(Crc::X25, Crc::X25, &ext, 0)).is_err());
        }
    }
    // Build a representative input for the surrounding protocol checks.
    fn sample() -> Bundle<'static> {
        Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 1,
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"sample",
        }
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
    // [T546] Enforce extension type and number constraints and require a primary CRC before originating a BIB.
    #[test]
    fn extension_boundaries_and_unsigned_primary() {
        let b = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: None,
            creation_time_ms: 1,
            sequence: 2,
            lifetime_ms: 60000,
            payload: b"data",
        };
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
        for crc in [Crc::None, Crc::X25] {
            let wire = b.encode_profile(crc, Crc::X25, &[], 0);
            let signed = crate::bib::add_payload_bib_with_scope(
                &wire,
                &key,
                Ipn(10, 0),
                crate::bib::IntegrityScope::FULL,
            );
            assert_eq!(signed.is_ok(), crc != Crc::None);
        }
        for ext in [
            vec![0x85, 0, 2, 0, 0, 0x40],
            vec![0x85, 7, 1, 0, 0, 0x41, 1],
            vec![0x84],
            vec![],
        ] {
            let wire = b.encode_profile(Crc::X25, Crc::X25, &ext, 0);
            assert_eq!(Bundle::decode(&wire).is_ok(), ext.is_empty());
        }
    }
}

// Supplemental resilience qualification.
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
mod resilience_checks {
    use super::*;
    // [T587] Stop at a payload or outer terminator and reject reserved extension type and number fields.
    #[test]
    fn extension_boundary_and_reserved_types() {
        let parse = |bytes: &'static [u8]| skip_extensions(bytes, false, false, &mut None);
        assert_eq!(parse(&[]), Ok(&[][..]));
        assert_eq!(parse(&[0xff]), Ok(&[0xff][..]));
        assert_eq!(parse(&[0x86, 1]), Ok(&[0x86, 1][..]));
        assert_eq!(
            parse(&[0x85, 0, 2]),
            Err("invalid extension block type or number")
        );
        assert_eq!(
            parse(&[0x85, 7, 1]),
            Err("invalid extension block type or number")
        );
        assert!(parse(&[0x85, 7, 2]).is_err());
    }
}
