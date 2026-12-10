//! RFC 9173 BIB-HMAC-SHA2 for one plaintext payload in a two-block IPN bundle.

use crate::bundle::{decode_ipn, decode_uint, encode_uint, expect, Bundle, Crc, Ipn};
use openssl::{hash::MessageDigest, memcmp, pkey::PKey, sign::Signer};

const LIMIT: usize = 17_000;
pub(crate) const HEADER: &[u8] = &[0x85, 11, 2, 0, 0];
const PARAMETERS: &[u8] = &[0x82, 0x82, 1, 7, 0x82, 3];
const RESULT: &[u8] = &[0x81, 0x81, 0x82, 1, 0x58, 64];

/// Selects the optional headers that HMAC binds to the payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IntegrityScope(u8);

impl IntegrityScope {
    /// Authenticates only the payload's canonical byte string.
    pub const PAYLOAD_ONLY: Self = Self(0);
    /// Includes the primary block, payload header, and BIB header.
    pub const FULL: Self = Self(7);

    /// Accepts RFC 9173 bits 0–2 for primary, payload header, and BIB header.
    pub fn from_bits(bits: u8) -> Result<Self, &'static str> {
        if bits > 7 {
            return Err("unsupported BIB integrity scope bits");
        }
        Ok(Self(bits))
    }
}

/// Adds a type-11 BIB for plaintext payload block 1 with HMAC-SHA-512.
///
/// This profile fixes integrity scope to zero. It authenticates payload bytes
/// and leaves the primary and block headers outside the MAC. Supply a key
/// dedicated to the selected security source. New bundles need a primary CRC
/// and a nonzero creation time in this two-block profile.
pub fn add_payload_bib(
    wire: &[u8],
    key: &[u8],
    security_source: Ipn,
) -> Result<Vec<u8>, &'static str> {
    add_payload_bib_with_scope(wire, key, security_source, IntegrityScope::PAYLOAD_ONLY)
}

/// Adds a single-payload HMAC-SHA-512 BIB using the selected integrity scope.
/// The primary block must be deterministically encoded when bound by the MAC.
pub fn add_payload_bib_with_scope(
    wire: &[u8],
    key: &[u8],
    security_source: Ipn,
    scope: IntegrityScope,
) -> Result<Vec<u8>, &'static str> {
    let (primary, payload, crc) = split_signable_primary(wire)?;
    let bundle = decode_signable(wire, primary)?;
    if crc == Crc::None || bundle.creation_time_ms == 0 {
        return Err("BIB creation requires a primary CRC and nonzero creation time");
    }
    if security_source.0 == 0 {
        return Err("BIB requires a nonzero security source node");
    }
    let mut asb = vec![0x81, 1, 1, 1, 0x82, 2, 0x82];
    encode_uint(&mut asb, 0, security_source.0);
    encode_uint(&mut asb, 0, security_source.1);
    asb.extend(PARAMETERS);
    asb.push(scope.0);
    asb.extend(RESULT);
    asb.extend(scoped_mac(key, &bundle, primary, crc, scope, HEADER)?);

    let mut signed = Vec::new();
    signed.extend(primary);
    signed.extend(HEADER);
    encode_uint(&mut signed, 0x40, asb.len() as u64);
    signed.extend(asb);
    signed.extend(payload);
    if signed.len() > LIMIT {
        return Err("BIB bundle exceeds lab limit");
    }
    Ok(signed)
}

/// Verifies the selected security source and MAC before returning the bundle
/// with its sole BIB removed. The caller supplies the key for that source.
pub fn verify_payload_bib(
    wire: &[u8],
    key: &[u8],
    expected_source: Ipn,
) -> Result<Vec<u8>, &'static str> {
    verify_payload_bib_with_scope(wire, key, expected_source, IntegrityScope::PAYLOAD_ONLY)
}

/// Verifies a BIB against the caller's required scope and source before
/// returning the original bundle with the integrity block removed.
pub fn verify_payload_bib_with_scope(
    wire: &[u8],
    key: &[u8],
    expected_source: Ipn,
    required_scope: IntegrityScope,
) -> Result<Vec<u8>, &'static str> {
    verify_payload_bib_header(wire, key, expected_source, required_scope, HEADER)
}

/// Verify the BIB with the canonical block header supplied by the combined profile parser.
pub(crate) fn verify_payload_bib_header(
    wire: &[u8],
    key: &[u8],
    expected_source: Ipn,
    required_scope: IntegrityScope,
    header: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let (primary, mut rest, crc) = split_signable_primary(wire)?;
    expect(&mut rest, header)?;
    let length = usize::try_from(decode_uint(&mut rest, 0x40)?)
        .map_err(|_| "BIB length exceeds platform limit")?;
    let (mut asb, payload) = rest.split_at_checked(length).ok_or("truncated BIB")?;
    expect(&mut asb, &[0x81, 1, 1, 1])?;
    if expected_source.0 == 0 || decode_ipn(&mut asb)? != expected_source {
        return Err("unexpected BIB security source");
    }
    expect(&mut asb, PARAMETERS)?;
    if decode_uint(&mut asb, 0)? != u64::from(required_scope.0) {
        return Err("BIB integrity scope does not match policy");
    }
    expect(&mut asb, RESULT)?;
    if asb.len() != 64 {
        return Err("invalid BIB MAC length");
    }
    let mut plain = Vec::with_capacity(primary.len() + payload.len());
    plain.extend(primary);
    plain.extend(payload);
    let bundle = decode_signable(&plain, primary)?;
    let mac = scoped_mac(key, &bundle, primary, crc, required_scope, header)?;
    if !memcmp::eq(&mac, asb) {
        return Err("BIB payload authentication failed");
    }
    Ok(plain)
}

/// Locates and validates the bounded primary block while preserving its bytes.
pub(crate) fn split_primary(wire: &[u8]) -> Result<(&[u8], &[u8], Crc), &'static str> {
    let parts = split_signable_primary(wire)?;
    if parts.2 == Crc::None {
        return Err("combined security requires a primary CRC");
    }
    if !matches!(parts.0[3], 0 | 4) {
        return Err("expected a data bundle");
    }
    Ok(parts)
}

/// Selects the data or administrative decoder using the checked primary flags.
fn decode_signable<'a>(wire: &'a [u8], primary: &[u8]) -> Result<Bundle<'a>, &'static str> {
    if matches!(primary[3], 0 | 4) {
        Bundle::decode(wire)
    } else {
        Bundle::decode_legacy_admin(wire)
    }
}

/// Parses a deterministic data or administrative primary for a payload BIB.
pub(crate) fn split_signable_primary(mut wire: &[u8]) -> Result<(&[u8], &[u8], Crc), &'static str> {
    if wire.len() > LIMIT {
        return Err("BIB bundle exceeds lab limit");
    }
    let frame = wire;
    expect(&mut wire, &[0x9f])?;
    let start = wire;
    let has_crc = wire.starts_with(&[0x89]);
    expect(&mut wire, &[if has_crc { 0x89 } else { 0x88 }, 7])?;
    if !matches!(wire.first(), Some(0 | 2 | 4 | 6)) {
        return Err("unsupported BIB primary flags");
    }
    wire = &wire[1..];
    let crc = Crc::decode(&mut wire, has_crc)?;
    for _ in 0..3 {
        decode_ipn(&mut wire)?;
    }
    expect(&mut wire, &[0x82])?;
    for _ in 0..3 {
        decode_uint(&mut wire, 0)?;
    }
    crc.check(start, &mut wire)?;
    Ok((&frame[..frame.len() - wire.len()], wire, crc))
}

/// Builds the RFC 9173 IPPT prefix in primary, payload, and BIB header order.
fn ippt_prefix(scope: IntegrityScope, primary: &[u8], bib_header: &[u8], len: usize) -> Vec<u8> {
    let mut prefix = vec![scope.0];
    if scope.0 & 1 != 0 {
        prefix.extend(primary);
    }
    if scope.0 & 2 != 0 {
        prefix.extend([1, 1, 0]);
    }
    if scope.0 & 4 != 0 {
        prefix.extend(bib_header);
    }
    encode_uint(&mut prefix, 0x40, len as u64);
    prefix
}

/// Computes HMAC over the selected canonical fields and payload bytes.
fn scoped_mac(
    key: &[u8],
    bundle: &Bundle<'_>,
    primary: &[u8],
    crc: Crc,
    scope: IntegrityScope,
    bib_header: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if scope.0 & 1 != 0 {
        let mut canonical = Vec::new();
        // split_signable_primary validated the five single-byte prefix fields.
        let mut endpoints = &primary[5..];
        let mut explicit = [false; 3];
        for form in &mut explicit {
            *form = endpoints.starts_with(&[0x82, 2, 0x83]);
            decode_ipn(&mut endpoints)?;
        }
        bundle.append_primary_with_forms(&mut canonical, crc, primary[3] as u64, explicit);
        if canonical != primary[1..] {
            return Err("BIB requires deterministic primary encoding");
        }
    }
    if key.len() < 16 {
        return Err("BIB lab keys must be at least 16 bytes");
    }
    let key = PKey::hmac(key).map_err(|_| "BIB key initialization failed")?;
    let mut signer =
        Signer::new(MessageDigest::sha512(), &key).map_err(|_| "BIB HMAC initialization failed")?;
    let header = ippt_prefix(
        scope,
        &primary[1..],
        &bib_header[1..4],
        bundle.payload.len(),
    );
    signer
        .update(&header)
        .map_err(|_| "BIB HMAC update failed")?;
    signer
        .update(bundle.payload)
        .map_err(|_| "BIB HMAC update failed")?;
    signer
        .sign_to_vec()
        .map_err(|_| "BIB HMAC calculation failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads the RFC example's hexadecimal wire fixture.
    fn hex(value: &str) -> Vec<u8> {
        let (pairs, trailing) = value.as_bytes().as_chunks::<2>();
        assert!(trailing.is_empty());
        pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// Verifies the independently published RFC 9173 Appendix A.1 bundle.
    #[test]
    fn verifies_rfc9173_simple_integrity_bundle() {
        let wire = hex(concat!(
            "9f88070000820282010282028202018202820201820018281a000f4240850b0200005856",
            "810101018202820201828201078203008181820158403bdc69b3a34a2b5d3a8554368bd1e808",
            "f606219d2a10a846eae3886ae4ecc83c4ee550fdfb1cc636b904e2f1a73e303d",
            "cd4b6ccece003e95e8164dcc89a156e185010100005823526561647920746f2067656e657261",
            "746520612033322d62797465207061796c6f6164ff",
        ));
        let key = hex("1a2b1a2b1a2b1a2b1a2b1a2b1a2b1a2b");
        assert!(verify_payload_bib(&wire, &key, Ipn(2, 1)).is_err());
        // RFC A.1 uses scope zero, so repairing only the primary CRC leaves
        // the published payload authentication result unchanged.
        let (original, blocks, _) = split_signable_primary(&wire).unwrap();
        let mut repaired = original.to_vec();
        repaired[1] = 0x89;
        repaired[4] = 1;
        Crc::X25.append(&mut repaired, 1);
        repaired.extend(blocks);
        let wire = repaired;
        let plain = verify_payload_bib(&wire, &key, Ipn(2, 1)).unwrap();
        assert_eq!(Bundle::decode(&plain).unwrap().sequence, 40);
        let mut changed = wire;
        let last_payload_byte = changed.len() - 2;
        changed[last_payload_byte] ^= 1;
        assert_eq!(
            verify_payload_bib(&changed, &key, Ipn(2, 1)),
            Err("BIB payload authentication failed")
        );
    }

    /// Checks the canonical full-scope input against the RFC Appendix A.4 BIB.
    #[test]
    fn full_scope_ippt_matches_rfc9173() {
        let primary = hex("88070000820282010282028202018202820201820018281a000f4240");
        let payload = hex("526561647920746f2067656e657261746520612033322d62797465207061796c6f6164");
        let mut actual = ippt_prefix(IntegrityScope::FULL, &primary, &[11, 3, 0], payload.len());
        actual.extend(payload);
        assert_eq!(
            actual,
            hex(concat!(
                "0788070000820282010282028202018202820201820018281a000f4240010100",
                "0b03005823526561647920746f2067656e657261746520612033322d62797465",
                "207061796c6f6164",
            ))
        );
    }

    /// Authenticate a mixed-form primary and reject substitution of an equivalent
    /// endpoint encoding even when the replacement primary has a valid CRC.
    #[test]
    fn authenticates_explicit_ipn_wire_form() {
        let subject = Bundle {
            destination: Ipn::from_parts(7, 50, 1),
            source: Ipn(10, 0),
            report_to: Ipn(10, 0),
            creation_time_ms: 300,
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"explicit IPN",
        };
        let packed = subject.encode_with_primary_crc();
        let (packed_primary, payload, crc) = split_primary(&packed).unwrap();
        let mut plain = vec![0x9f];
        subject.append_primary_with_forms(
            &mut plain,
            crc,
            packed_primary[3].into(),
            [true, false, true],
        );
        plain.extend(payload);
        let key = [9; 64];
        let scope = IntegrityScope::FULL;
        let signed = add_payload_bib_with_scope(&plain, &key, subject.source, scope).unwrap();
        assert_eq!(
            verify_payload_bib_with_scope(&signed, &key, subject.source, scope).unwrap(),
            plain
        );
        let mut substituted = packed_primary.to_vec();
        substituted.extend(split_primary(&signed).unwrap().1);
        assert_eq!(
            verify_payload_bib_with_scope(&substituted, &key, subject.source, scope),
            Err("BIB payload authentication failed")
        );
        let encrypted = crate::combined::seal(&plain, &key, &[3; 32], subject.source).unwrap();
        assert_eq!(
            crate::combined::open(&encrypted, &key, &[3; 32], subject.source).unwrap(),
            plain
        );
    }

    /// Exercises every defined mask and rejects a primary change under full scope.
    #[test]
    fn binds_primary_and_enforces_the_configured_scope() {
        let mut subject = Bundle {
            source: Ipn(10, 0),
            destination: Ipn(50, 1),
            report_to: Ipn(10, 0),
            creation_time_ms: 300,
            sequence: 1,
            lifetime_ms: 60_000,
            payload: b"integrity scope fixture",
        };
        let key = [9; 64];
        let plain = subject.encode_with_block_crcs();
        for bits in 0..=7 {
            let scope = IntegrityScope::from_bits(bits).unwrap();
            let signed = add_payload_bib_with_scope(&plain, &key, subject.source, scope).unwrap();
            assert_eq!(
                verify_payload_bib_with_scope(&signed, &key, subject.source, scope).unwrap(),
                plain
            );
        }
        assert!(IntegrityScope::from_bits(8).is_err());
        let signed =
            add_payload_bib_with_scope(&plain, &key, subject.source, IntegrityScope::FULL).unwrap();
        let signed_payload = split_primary(&signed).unwrap().1;
        subject.destination = Ipn(51, 1);
        let changed_primary = subject.encode_with_block_crcs();
        let (primary, _, _) = split_primary(&changed_primary).unwrap();
        let mut modified = primary.to_vec();
        modified.extend(signed_payload);
        assert_eq!(
            verify_payload_bib_with_scope(&modified, &key, subject.source, IntegrityScope::FULL),
            Err("BIB payload authentication failed")
        );

        let unsigned_scope = add_payload_bib(&plain, &key, subject.source).unwrap();
        assert_eq!(
            verify_payload_bib_with_scope(
                &unsigned_scope,
                &key,
                subject.source,
                IntegrityScope::FULL
            ),
            Err("BIB integrity scope does not match policy")
        );
    }

    /// Verifies that signing preserves a checksummed bundle and that
    /// recomputing a CRC after changing plaintext does not satisfy the BIB.
    #[test]
    fn signs_crc32c_bundle_and_rejects_wrong_key_source_and_updated_crc() {
        let mut subject = Bundle {
            source: Ipn(10, 0),
            destination: Ipn(50, 1),
            report_to: Ipn(10, 0),
            creation_time_ms: 300,
            sequence: 1,
            lifetime_ms: 60_000,
            payload: b"original",
        };
        let plain = subject.encode_with_crc32c();
        let key = [7; 64];
        let signed = add_payload_bib(&plain, &key, subject.source).unwrap();
        assert_eq!(
            verify_payload_bib(&signed, &key, subject.source).unwrap(),
            plain
        );
        assert_eq!(
            verify_payload_bib(&signed, &[8; 64], subject.source),
            Err("BIB payload authentication failed")
        );
        assert_eq!(
            verify_payload_bib(&signed, &key, Ipn(20, 0)),
            Err("unexpected BIB security source")
        );
        subject.payload = b"modified";
        let altered = subject.encode_with_crc32c();
        let (_, old_payload, _) = split_primary(&plain).unwrap();
        let (_, new_payload, _) = split_primary(&altered).unwrap();
        let mut changed = signed;
        changed.truncate(changed.len() - old_payload.len());
        changed.extend(new_payload);
        assert_eq!(
            verify_payload_bib(&changed, &key, subject.source),
            Err("BIB payload authentication failed")
        );
    }
}
