//! RFC 9173 BIB-HMAC-SHA2 for one plaintext payload in a two-block IPN bundle.

use crate::bundle::{decode_ipn, decode_uint, encode_uint, expect, Bundle, Crc, Ipn};
use bpsec_crypto::KeyHandle;

use crate::bundle::CCSDS_BUNDLE_LIMIT as LIMIT;
pub(crate) const HEADER: &[u8] = &[0x85, 11, 2, 0, 0];
const HEADER_AFTER_AGE: &[u8] = &[0x85, 11, 3, 0, 0];
pub use bpsec_crypto::ShaVariant;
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
    key: &KeyHandle,
    security_source: Ipn,
) -> Result<Vec<u8>, &'static str> {
    add_payload_bib_with_scope(wire, key, security_source, IntegrityScope::PAYLOAD_ONLY)
}

/// Adds a single-payload HMAC-SHA-512 BIB using the selected integrity scope.
/// The primary block must be deterministically encoded when bound by the MAC.
pub fn add_payload_bib_with_scope(
    wire: &[u8],
    key: &KeyHandle,
    security_source: Ipn,
    scope: IntegrityScope,
) -> Result<Vec<u8>, &'static str> {
    add_payload_bib_with_policy(wire, key, security_source, scope, ShaVariant::Sha512)
}

/// Apply the signing profile to decoded primary fields before generating a MAC.
fn require_signable_primary(crc: Crc, bundle: &Bundle<'_>) -> Result<(), &'static str> {
    if crc == Crc::None || bundle.creation_time_ms == 0 {
        return Err("BIB creation requires a primary CRC and nonzero creation time");
    }
    Ok(())
}

/// Sign a single payload with the mission-selected SHA variant and scope.
pub fn add_payload_bib_with_policy(
    wire: &[u8],
    key: &KeyHandle,
    security_source: Ipn,
    scope: IntegrityScope,
    variant: ShaVariant,
) -> Result<Vec<u8>, &'static str> {
    let (primary, payload, crc) = split_signable_primary(wire)?;
    let bundle = decode_signable(wire, primary)?;
    require_signable_primary(crc, &bundle)?;
    if security_source.0 == 0 {
        return Err("BIB requires a nonzero security source node");
    }
    let (extensions, _) = split_target(payload)?;
    let header = if extensions.is_empty() {
        HEADER
    } else {
        HEADER_AFTER_AGE
    };
    let mut asb = vec![0x81, 1, 1, 1, 0x82, 2, 0x82];
    encode_uint(&mut asb, 0, security_source.0);
    encode_uint(&mut asb, 0, security_source.1);
    asb.extend([0x82, 0x82, 1, variant as u8, 0x82, 3, scope.0]);
    let mac = key.sign_variant(
        variant,
        &scoped_input(&bundle, primary, crc, scope, header)?,
    )?;
    asb.extend([0x81, 0x81, 0x82, 1]);
    encode_uint(&mut asb, 0x40, mac.len() as u64);
    asb.extend(mac);

    let mut signed = Vec::new();
    signed.extend(primary);
    signed.extend(header);
    encode_uint(&mut signed, 0x40, asb.len() as u64);
    signed.extend(asb);
    signed.extend(extensions);
    crate::bpsec::append_payload(&mut signed, bundle.payload, Crc::None);
    if signed.len() > LIMIT {
        return Err("BIB bundle exceeds lab limit");
    }
    Ok(signed)
}

/// Locate the payload after any administrative Bundle Age block. The profile
/// decoder validates its type, number and flags before the result is used.
fn split_target(blocks: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    let mut rest = blocks;
    if rest.starts_with(&[0x86, 7]) || rest.starts_with(&[0x85, 7]) {
        let start = rest;
        rest = &rest[2..];
        if decode_uint(&mut rest, 0)? != 2 {
            return Err("expected Bundle Age block number 2 before BIB 3");
        }
        decode_uint(&mut rest, 0)?;
        let crc = Crc::decode(&mut rest, start[0] == 0x86)?;
        crate::bpsec::bytes(&mut rest)?;
        crc.check(start, &mut rest)?;
    }
    // scoped_input authenticates [type 1, number 1, flags 0]. The general
    // administrative decoder also accepts other flags and extra blocks.
    // Require the exact target here on both signing and verification.
    if !matches!(rest, [0x85 | 0x86, 1, 1, 0, ..]) {
        return Err("unsupported BIB target header");
    }
    Ok((&blocks[..blocks.len() - rest.len()], rest))
}

/// Verifies the selected security source and MAC before returning the bundle
/// with its sole BIB removed. The caller supplies the key for that source.
pub fn verify_payload_bib(
    wire: &[u8],
    key: &KeyHandle,
    expected_source: Ipn,
) -> Result<Vec<u8>, &'static str> {
    verify_payload_bib_with_scope(wire, key, expected_source, IntegrityScope::PAYLOAD_ONLY)
}

/// Verifies a BIB against the caller's required scope and source before
/// returning the verified payload and restoring the local CRC for administrative delivery.
pub fn verify_payload_bib_with_scope(
    wire: &[u8],
    key: &KeyHandle,
    expected_source: Ipn,
    required_scope: IntegrityScope,
) -> Result<Vec<u8>, &'static str> {
    verify_payload_bib_with_policy(
        wire,
        key,
        expected_source,
        required_scope,
        ShaVariant::Sha512,
    )
}

/// Verify against the caller's required algorithm and scope. Wire defaults
/// are decoded before the policy check so omission cannot lower the requirement.
pub fn verify_payload_bib_with_policy(
    wire: &[u8],
    key: &KeyHandle,
    expected_source: Ipn,
    required_scope: IntegrityScope,
    variant: ShaVariant,
) -> Result<Vec<u8>, &'static str> {
    // ION's report-status-time flag is a two-byte CBOR integer. Dispatch
    // before authentication and only under the configured ION lab policy.
    if wire.starts_with(&[0x9f, 0x89, 7, 0x18, crate::bundle::REPORT_STATUS_TIME as u8]) {
        if expected_source != Ipn(10, 0)
            || required_scope != IntegrityScope::FULL
            || variant != ShaVariant::Sha512
        {
            return Err("ION BIB does not match configured policy");
        }
        return crate::bpsec::open_ion_bib(key, wire);
    }
    let (_, rest, _) = split_signable_primary(wire)?;
    let header = if rest.starts_with(HEADER_AFTER_AGE) {
        HEADER_AFTER_AGE
    } else {
        HEADER
    };
    verify_payload_bib_header(wire, key, expected_source, required_scope, header, variant)
}

/// Verify the BIB with the canonical block header supplied by the combined profile parser.
pub(crate) fn verify_payload_bib_header(
    wire: &[u8],
    key: &KeyHandle,
    expected_source: Ipn,
    required_scope: IntegrityScope,
    header: &[u8],
    variant: ShaVariant,
) -> Result<Vec<u8>, &'static str> {
    let (primary, mut rest, crc) = split_signable_primary(wire)?;
    expect(&mut rest, header)?;
    let length = usize::try_from(decode_uint(&mut rest, 0x40)?)
        .map_err(|_| "BIB length exceeds platform limit")?;
    let (asb, mut payload) = rest.split_at_checked(length).ok_or("truncated BIB")?;
    let mut read_relay_metadata = || {
        // HDTN inserts Previous Node #2 before originating BIB #3. Validate
        // the hop-local CRC and EID, then consume it for local data delivery.
        // Keep #3 in the authenticated IPPT. Never renumber a security block.
        if matches!(primary[3], 0 | 4)
            && payload.starts_with(&[0x86, 6])
            && (header != HEADER_AFTER_AGE
                || crate::experimental_combined::take_previous_node(&mut payload)? != Some(2)
                || !payload.starts_with(&[0x85, 1, 1, 0, 0]))
        {
            return Err("invalid Previous Node or BIB payload layout");
        }
        // ION forwards an existing BIB #2 ahead of two mutable hop blocks.
        // Consume exactly this pair for local delivery, never a security block.
        // The same pair occurs on routed administrative records. The primary
        // was checked above. Never translate a report-to EID on the verifier.
        let mut relay_age = None;
        if ion_relay_header(
            header == HEADER,
            required_scope == IntegrityScope::FULL,
            variant == ShaVariant::Sha512,
            payload.starts_with(&[0x85, 6]),
        ) {
            crate::bpsec::ion_previous(&mut payload, 3)?;
            relay_age = Some(crate::bpsec::ion_age(&mut payload)?);
            if !payload.starts_with(&[0x85, 1, 1, 0, 0]) {
                return Err("invalid ION relay payload layout");
            }
        }
        Ok::<_, &'static str>(relay_age)
    };
    let relay_age = read_relay_metadata()?;
    let received_mac = read_mac(asb, expected_source, required_scope, variant)?;
    let restore_payload = || {
        let mut plain = Vec::with_capacity(primary.len() + payload.len());
        plain.extend(primary);
        let (extensions, mut target) = split_target(payload)?;
        if !extensions.is_empty() && header == HEADER {
            return Err("duplicate Bundle Age and BIB block number");
        }
        // Older senders included a checksummed payload. Validate its CRC in
        // decode_signable and verify the MAC normally for archived wire images.
        if matches!(primary[3], 2 | 6) && target.starts_with(&[0x85, 1, 1, 0, 0]) {
            expect(&mut target, &[0x85, 1, 1, 0, 0])?;
            let data = crate::bpsec::bytes(&mut target)?;
            if target != [0xff] {
                return Err("invalid BIB target terminator");
            }
            plain.extend(extensions);
            crate::bpsec::append_payload(&mut plain, data, crc);
        } else {
            plain.extend(payload);
        }
        Ok::<_, &'static str>(plain)
    };
    let plain = restore_payload()?;
    let bundle = decode_signable(&plain, primary)?;
    if matches!(primary[3], 2 | 6) && relay_age.is_some_and(|age| age >= bundle.lifetime_ms) {
        return Err("expired relayed administrative bundle");
    }
    let input = scoped_input(&bundle, primary, crc, required_scope, header)?;
    if key.verify_variant(variant, &input, received_mac).is_err() {
        return Err("BIB payload authentication failed");
    }
    Ok(plain)
}

/// Require the configured source, algorithm, scope and one complete result.
fn read_mac(
    mut asb: &[u8],
    expected_source: Ipn,
    required_scope: IntegrityScope,
    variant: ShaVariant,
) -> Result<&[u8], &'static str> {
    let count = crate::bpsec::asb_parameters(&mut asb, 1, 1, expected_source).map_err(|err| {
        if err == "unexpected security source" {
            "unexpected BIB security source"
        } else {
            err
        }
    })?;
    let (mut sha, mut scope) = (None, None);
    for _ in 0..count {
        expect(&mut asb, &[0x82])?;
        match decode_uint(&mut asb, 0)? {
            1 if sha.is_none() => sha = Some(decode_uint(&mut asb, 0)?),
            3 if scope.is_none() => scope = Some(decode_uint(&mut asb, 0)?),
            _ => return Err("unsupported or duplicate BIB parameter"),
        }
    }
    if scope.unwrap_or(7) != u64::from(required_scope.0) {
        return Err("BIB integrity scope does not match policy");
    }
    if sha.unwrap_or(6) != variant as u64 {
        return Err("BIB SHA variant does not match policy");
    }
    let received_mac = crate::bpsec::security_result(&mut asb)?;
    if received_mac.len() != variant.size() {
        return Err("invalid BIB MAC length");
    }
    Ok(received_mac)
}

/// Check a full-scope ION BIB after structural and primary validation.
pub(crate) fn verify_ion(
    key: &KeyHandle,
    primary: &[u8],
    number: u64,
    asb: &[u8],
    payload: &[u8],
    flags: u8,
) -> Result<(), &'static str> {
    let scope = IntegrityScope::FULL;
    let variant = ShaVariant::Sha512;
    let received = read_mac(asb, Ipn(10, 0), scope, variant)?;
    let mut header = vec![11];
    encode_uint(&mut header, 0, number);
    header.push(0);
    let mut prefix = ippt_prefix(scope, primary, &header, flags, payload.len());
    prefix.extend(payload);
    if key.verify_variant(variant, &prefix, received).is_err() {
        return Err("BIB payload authentication failed");
    }
    Ok(())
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
    for _ in 0..2 {
        decode_ipn(&mut wire)?;
    }
    crate::bundle::decode_report_to(&mut wire)?;
    expect(&mut wire, &[0x82])?;
    for _ in 0..3 {
        decode_uint(&mut wire, 0)?;
    }
    crc.check(start, &mut wire)?;
    Ok((&frame[..frame.len() - wire.len()], wire, crc))
}

/// Builds the RFC 9173 IPPT prefix in primary, payload, and BIB header order.
fn ippt_prefix(
    scope: IntegrityScope,
    primary: &[u8],
    bib_header: &[u8],
    payload_flags: u8,
    len: usize,
) -> Vec<u8> {
    let mut prefix = vec![scope.0];
    if scope.0 & 1 != 0 {
        prefix.extend(primary);
    }
    if scope.0 & 2 != 0 {
        prefix.extend([1, 1, payload_flags]);
    }
    if scope.0 & 4 != 0 {
        prefix.extend(bib_header);
    }
    encode_uint(&mut prefix, 0x40, len as u64);
    prefix
}

/// Computes HMAC over the selected canonical fields and payload bytes.
fn scoped_input(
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
        for (i, form) in explicit.iter_mut().enumerate() {
            *form = endpoints.starts_with(&[0x82, 2, 0x83]);
            if i == 2 {
                crate::bundle::decode_report_to(&mut endpoints)?;
            } else {
                decode_ipn(&mut endpoints)?;
            }
        }
        bundle.append_primary_with_forms(&mut canonical, crc, primary[3] as u64, explicit);
        if canonical != primary[1..] {
            return Err("BIB requires deterministic primary encoding");
        }
    }
    let mut input = ippt_prefix(
        scope,
        &primary[1..],
        &bib_header[1..4],
        0,
        bundle.payload.len(),
    );
    input.extend(bundle.payload);
    Ok(input)
}

// Prepare the forwarding header for the ION exchange.
fn ion_relay_header(standard: bool, full: bool, sha512: bool, previous: bool) -> bool {
    standard && full && sha512 && previous
}

#[cfg(all(test, feature = "software"))]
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
        let key = bpsec_crypto::SoftwareCryptoProvider::rfc9173_a1();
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
        let mut actual = ippt_prefix(
            IntegrityScope::FULL,
            &primary,
            &[11, 3, 0],
            0,
            payload.len(),
        );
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
            report_to: Some(Ipn(10, 0)),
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
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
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
        let encrypted = crate::experimental_combined::seal(
            &plain,
            &key,
            &bpsec_crypto::SoftwareCryptoProvider::lab_vector(),
            subject.source,
        )
        .unwrap();
        assert_eq!(
            crate::experimental_combined::open(
                &encrypted,
                &key,
                &bpsec_crypto::SoftwareCryptoProvider::lab_vector(),
                subject.source
            )
            .unwrap(),
            plain
        );
    }

    // [T114] Reject unbound administrative flags and block number collisions.
    #[test]
    fn administrative_bib_rejects_unbound_target_flags_and_block_collisions() {
        let source = Ipn(10, 0);
        let key = bpsec_crypto::SoftwareCryptoProvider::full_scope_vector();
        let bundle = Bundle {
            source,
            destination: Ipn(50, 0),
            report_to: None,
            creation_time_ms: 300,
            sequence: 1,
            lifetime_ms: 60_000,
            payload: b"control",
        };
        let sign =
            |wire: &[u8]| add_payload_bib_with_scope(wire, &key, source, IntegrityScope::FULL);
        let verify =
            |wire: &[u8]| verify_payload_bib_with_scope(wire, &key, source, IntegrityScope::FULL);
        let plain = bundle.encode_admin();
        let mut signed = sign(&plain).unwrap();
        assert_eq!(verify(&signed).unwrap(), plain);
        let offset = signed.len() - bundle.payload.len() - 7;
        assert_eq!(&signed[offset..offset + 5], &[0x85, 1, 1, 0, 0]);
        signed[offset + 3] = 4;
        assert!(verify(&signed).is_err());
        let (primary, payload, _) = split_signable_primary(&plain).unwrap();
        let mut changed = primary.to_vec();
        crate::bundle::append_payload(&mut changed, bundle.payload, 4, Crc::X25);
        assert!(sign(&changed).is_err());
        let mut age = [0x85, 7, 2, 0, 0, 0x41, 1];
        let aged = [primary, &age, payload].concat();
        assert_eq!(verify(&sign(&aged).unwrap()).unwrap(), aged);
        age[2] = 3; // collides with the BIB
        assert!(sign(&[primary, &age, payload].concat()).is_err());
    }

    /// Transit metadata never substitutes for an authenticated CCS or primary.
    #[test]
    fn routed_ccs_binds_null_form_and_checks_ion_metadata() {
        use crate::custody::{self, CustodyTransfer};
        let source = Ipn(50, 0);
        let transfer = CustodyTransfer {
            admin: Ipn(10, 0),
            sequence_id: 501,
            sequence_number: 17,
        };
        let key = bpsec_crypto::SoftwareCryptoProvider::full_scope_vector();
        let plain = custody::encode_routed_acceptance(source, transfer, 500, 17).unwrap();
        let direct = custody::encode_acceptance(source, transfer, 500, 17).unwrap();
        assert_eq!(Bundle::decode_legacy_admin(&plain).unwrap().report_to, None);
        assert_eq!(
            Bundle::decode_legacy_admin(&direct).unwrap().report_to,
            Some(Ipn(0, 0))
        );
        let sign = |wire: &[u8]| {
            add_payload_bib_with_scope(wire, &key, source, IntegrityScope::FULL).unwrap()
        };
        let verify =
            |wire: &[u8]| verify_payload_bib_with_scope(wire, &key, source, IntegrityScope::FULL);
        let signed = sign(&plain);
        let (primary, blocks, _) = split_signable_primary(&signed).unwrap();
        let mut rest = &blocks[HEADER.len()..];
        crate::bpsec::bytes(&mut rest).unwrap();
        let bib = &blocks[..blocks.len() - rest.len()];
        let previous = [0x85, 6, 3, 16, 0, 0x45, 0x82, 2, 0x82, 13, 0];
        let age = [0x85, 7, 4, 1, 0, 0x41, 5];
        let via = [primary, bib, &previous, &age, rest].concat();
        assert_eq!(verify(&via).unwrap(), plain);
        let signals = custody::decode_ccs_bundle(&plain, source, transfer.admin).unwrap();
        assert!(custody::confirms_acceptance_at(&signals, transfer, None));
        let other = split_signable_primary(&direct).unwrap().0;
        assert!(verify(&[other, bib, &previous, &age, rest].concat()).is_err());
        for bad in [&previous[..], &age[..]] {
            assert!(verify(&[primary, bib, &previous, bad, &age, rest].concat()).is_err());
        }
        let expired = [0x85, 7, 4, 1, 0, 0x43, 0x19, 0xea, 0x60];
        assert!(verify(&[primary, bib, &previous, &expired, rest].concat()).is_err());
        assert!(verify(&[primary, bib, &previous, rest].concat()).is_err());
        let invalid = [
            primary.len() + bib.len() + 2,
            primary.len() + bib.len() + 10,
            primary.len() + bib.len() + previous.len() + 2,
            via.len() - 2,
            primary.len() + bib.len() - 1,
        ];
        for pos in invalid {
            let mut damaged = via.clone();
            damaged[pos] ^= 1;
            assert!(verify(&damaged).is_err());
        }
        assert!(
            verify_payload_bib_with_scope(&via, &key, Ipn(51, 0), IntegrityScope::FULL).is_err()
        );
        assert!(verify_payload_bib(&via, &key, source).is_err());
    }

    /// Exercises every defined mask and rejects a primary change under full scope.
    #[test]
    fn binds_primary_and_enforces_the_configured_scope() {
        let mut subject = Bundle {
            source: Ipn(10, 0),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 300,
            sequence: 1,
            lifetime_ms: 60_000,
            payload: b"integrity scope fixture",
        };
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
        let plain = subject.encode_with_block_crcs();
        for bits in 0..=7 {
            let scope = IntegrityScope::from_bits(bits).unwrap();
            let signed = add_payload_bib_with_scope(&plain, &key, subject.source, scope).unwrap();
            assert_eq!(
                verify_payload_bib_with_scope(&signed, &key, subject.source, scope).unwrap(),
                subject.encode()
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

    /// Compare Rust output to full-scope MACs calculated with Python hmac,
    /// deterministic cbor2 encoding and the independent C test-peer CRC function.
    #[test]
    fn removes_target_crc_and_matches_independent_hmac() {
        let subject = Bundle {
            source: Ipn(10, 0),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 300,
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"original",
        };
        let cases = [
            (subject.encode_with_block_crcs(), "890b80e5ae52bd597f626a91033ac30ad5a6111d935cc2bc6e85d1616ea06f6b7ca89905ed8016e1c061eecf40720e5698dcc2c6d9a2c639a6a4df4af1cf591e"),
            (subject.encode_with_crc32c(), "e56d44035037c316dc790a828a07801a2318a0b59930b2d66176733f4529e6860d5751084d4ec5bfc3e489456e45b520bc87b24ae601a8f0c96829ad38a6f65f"),
            (subject.encode_admin(), "28094c315e91b208160cd29f0eee13388c0be0f3f59ed3fa8dbfe7a17ab74c9faa446828f851182c5cb8d82039dec9a1443b1621651b969ef6316c97b93404c2"),
        ];
        for (wire, digest) in cases {
            let signed = add_payload_bib_with_scope(
                &wire,
                &bpsec_crypto::SoftwareCryptoProvider::full_scope_vector(),
                subject.source,
                IntegrityScope::FULL,
            )
            .unwrap();
            let (primary, mut tail, _) = split_signable_primary(&signed).unwrap();
            assert_eq!(primary, split_signable_primary(&wire).unwrap().0);
            expect(&mut tail, HEADER).unwrap();
            assert!(crate::bpsec::bytes(&mut tail)
                .unwrap()
                .ends_with(&hex(digest)));
            assert_eq!(tail, b"\x85\x01\x01\x00\x00\x48original\xff");
            verify_payload_bib_with_scope(
                &signed,
                &bpsec_crypto::SoftwareCryptoProvider::full_scope_vector(),
                subject.source,
                IntegrityScope::FULL,
            )
            .unwrap();
        }
    }

    /// Verifies that signing preserves the payload and that
    /// recomputing a CRC after changing plaintext does not satisfy the BIB.
    #[test]
    fn signs_crc32c_bundle_and_rejects_wrong_key_source_and_updated_crc() {
        let mut subject = Bundle {
            source: Ipn(10, 0),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 300,
            sequence: 1,
            lifetime_ms: 60_000,
            payload: b"original",
        };
        let plain = subject.encode_with_crc32c();
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
        let signed = add_payload_bib(&plain, &key, subject.source).unwrap();
        assert_eq!(
            Bundle::decode(&verify_payload_bib(&signed, &key, subject.source).unwrap())
                .unwrap()
                .payload,
            subject.payload
        );
        assert_eq!(
            verify_payload_bib(
                &signed,
                &bpsec_crypto::SoftwareCryptoProvider::rfc9173_a1(),
                subject.source
            ),
            Err("BIB payload authentication failed")
        );
        assert_eq!(
            verify_payload_bib(&signed, &key, Ipn(20, 0)),
            Err("unexpected BIB security source")
        );
        subject.payload = b"modified";
        let altered = subject.encode_with_crc32c();
        let (_, new_payload, _) = split_primary(&altered).unwrap();
        let mut original_target = Vec::new();
        crate::bpsec::append_payload(&mut original_target, b"original", Crc::None);
        assert!(signed.ends_with(&original_target));
        let prefix = &signed[..signed.len() - original_target.len()];
        let mut with_crc = prefix.to_vec();
        with_crc.extend(new_payload);
        assert!(verify_payload_bib(&with_crc, &key, subject.source).is_err());
        let mut changed = prefix.to_vec();
        crate::bpsec::append_payload(&mut changed, subject.payload, Crc::None);
        assert_eq!(
            verify_payload_bib(&changed, &key, subject.source),
            Err("BIB payload authentication failed")
        );
    }
}

#[cfg(all(test, feature = "software"))]
mod algorithm_policy_tests {
    use super::*;

    /// Verify the MAC after removing or reordering parameters on the wire.
    #[test]
    fn policy_verifies_rfc_defaults_and_rejects_ambiguous_parameters() {
        let source = Ipn(10, 0);
        let subject = Bundle {
            source,
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 1,
            sequence: 2,
            lifetime_ms: 3000,
            payload: b"policy",
        };
        let wire = subject.encode_with_crc32c();
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
        for variant in [ShaVariant::Sha256, ShaVariant::Sha384, ShaVariant::Sha512] {
            let signed =
                add_payload_bib_with_policy(&wire, &key, source, IntegrityScope::FULL, variant)
                    .unwrap();
            let verify = |data: &[u8]| {
                verify_payload_bib_with_policy(data, &key, source, IntegrityScope::FULL, variant)
            };
            assert!(verify(&signed).is_ok());
            let (primary, mut rest, _) = split_signable_primary(&signed).unwrap();
            expect(&mut rest, HEADER).unwrap();
            let length = decode_uint(&mut rest, 0x40).unwrap() as usize;
            let (asb, end) = rest.split_at(length);
            let edit = |flags: u8, params: &[u8]| {
                let mut modified = asb[..9].to_vec();
                modified[3] = flags;
                modified.extend(params);
                modified.extend(&asb[16..]);
                let mut out = [primary, HEADER].concat();
                encode_uint(&mut out, 0x40, modified.len() as u64);
                out.extend(modified);
                out.extend(end);
                out
            };
            assert_eq!(verify(&edit(2, &[])).is_ok(), variant == ShaVariant::Sha384);
            assert!(verify(&edit(3, &[0x82, 0x82, 3, 7, 0x82, 1, variant as u8])).is_ok());
            assert!(verify(&edit(
                1,
                &[0x82, 0x82, 1, variant as u8, 0x82, 1, variant as u8]
            ))
            .is_err());
        }
    }
}

// [SEC17] Restrict previous node processing to the approved BIB header shape.
#[test]
fn mcdc_bib_policy() {
    crate::decision::observe(
        "ion_relay_header",
        |[standard, full, sha512, previous]| ion_relay_header(standard, full, sha512, previous),
        &[15],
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
    /// A validated primary cannot be reused with a different decoded subject for full-scope signing.
    #[test]
    fn bind_primary_to_decoded_subject() {
        let bundle = sample();
        let wire = bundle.encode_with_crc32c();
        let (primary, _, crc) = split_signable_primary(&wire).unwrap();
        let input = |data: &Bundle<'_>| {
            scoped_input(data, primary, crc, IntegrityScope::FULL, HEADER)
        };
        assert!(input(&bundle).is_ok());
        let other = Bundle { sequence: 2, ..sample() };
        assert_eq!(input(&other).unwrap_err(), "BIB requires deterministic primary encoding");
    }

    /// [T629] Only Previous Node #2 may precede this payload under BIB #3.
    /// Check the numbering decision before processing the incomplete test ASB.
    #[test]
    fn require_previous_node_number_two() {
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
        let wire = sample().encode();
        let (primary, payload, _) = split_signable_primary(&wire).unwrap();
        for number in [2, 4] {
            let mut node = vec![0x86, 6, number, 16, 2, 0x46, 0x82, 2, 0x82, 0x18, 40, 0];
            Crc::Crc32c.append(&mut node, 0);
            let input = [primary, HEADER_AFTER_AGE, &[0x40], &node, payload].concat();
            let error = verify_payload_bib_header(
                &input,
                &key,
                Ipn(10, 0),
                IntegrityScope::FULL,
                HEADER_AFTER_AGE,
                ShaVariant::Sha512,
            )
            .unwrap_err();
            assert_eq!(
                error == "invalid Previous Node or BIB payload layout",
                number != 2
            );
        }
    }

    // [T468] Enforce BIB signing preconditions and wire size limits.
    #[test]
    fn signing_prerequisites_and_size() {
        let mac = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
        // A missing CRC fails both the signing precondition and the public decoder.
        assert_eq!(
            require_signable_primary(Crc::None, &sample()),
            Err("BIB creation requires a primary CRC and nonzero creation time")
        );
        let b = sample();
        let mut unsigned = vec![0x9f];
        b.append_primary(&mut unsigned, Crc::None, 0);
        crate::bpsec::append_payload(&mut unsigned, b.payload, Crc::X25);
        unsigned.push(0xff);
        assert_eq!(
            add_payload_bib_with_scope(&unsigned, &mac, Ipn(10, 0), IntegrityScope::FULL),
            Err("payload-only bundle requires a primary CRC")
        );
        let sign = |b: &Bundle<'_>, id| {
            add_payload_bib_with_scope(&b.encode_with_crc32c(), &mac, id, IntegrityScope::FULL)
        };
        let source = Ipn(10, 0);
        assert!(sign(&sample(), source).is_ok());
        assert!(sign(&sample(), Ipn(0, 0)).is_err());
        assert!(sign(
            &Bundle {
                creation_time_ms: 0,
                ..sample()
            },
            source
        )
        .is_err());
        let payload = vec![0; LIMIT + 1];
        assert!(split_signable_primary(&payload).is_err());
        assert!(sign(
            &Bundle {
                payload: &payload[..LIMIT - 100],
                ..sample()
            },
            source
        )
        .is_err());
        let ion = [0x9f, 0x89, 7, 0x18, crate::bundle::REPORT_STATUS_TIME as u8];
        assert!(verify_payload_bib_with_policy(
            &ion,
            &mac,
            source,
            IntegrityScope::FULL,
            ShaVariant::Sha256
        )
        .is_err());
    }
    // [T469] Check integrity parameters and bind the age extension.
    #[test]
    fn strict_bib_parameters_and_age_binding() {
        let source = Ipn(10, 0);
        let mac = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
        let check =
            |asb: &[u8]| read_mac(asb, source, IntegrityScope::FULL, ShaVariant::Sha512).is_ok();
        let h = [0x81, 1, 1, 1, 0x82, 2, 0x82, 10, 0];
        assert!(!check(
            &[h.as_slice(), &[0x82, 0x82, 3, 7, 0x82, 3, 7]].concat()
        ));
        let mut v = [
            h.as_slice(),
            &[0x81, 0x82, 1, 7, 0x81, 0x81, 0x82, 1, 0x41, 0],
        ]
        .concat();
        assert!(!check(&v));
        v.truncate(h.len() + 8);
        v.extend([0x58, 64]);
        v.extend([0; 64]);
        assert!(check(&v));
        let admin = Bundle {
            source,
            destination: Ipn(50, 0),
            report_to: None,
            ..sample()
        }
        .encode_admin();
        let (primary, payload, _) = split_signable_primary(&admin).unwrap();
        let mut wire = primary.to_vec();
        let start = wire.len();
        wire.extend([0x86, 7, 2, 0, 1, 0x41, 1]);
        Crc::X25.append(&mut wire, start);
        wire.extend(payload);
        let mut signed =
            add_payload_bib_with_scope(&wire, &mac, source, IntegrityScope::FULL).unwrap();
        assert_eq!(
            verify_payload_bib_with_scope(&signed, &mac, source, IntegrityScope::FULL).unwrap(),
            wire
        );
        signed[primary.len() + 2] = 2;
        assert!(
            verify_payload_bib_with_scope(&signed, &mac, source, IntegrityScope::FULL).is_err()
        );
        let mut bad =
            add_payload_bib_with_scope(&admin, &mac, source, IntegrityScope::FULL).unwrap();
        bad.push(0);
        assert!(verify_payload_bib_with_scope(&bad, &mac, source, IntegrityScope::FULL).is_err());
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
    // [T575] Check legacy administrative integrity target with and without payload checksum and reject a changed CRC.
    #[test]
    fn archived_admin_target_still_requires_its_crc_and_mac() {
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
        let src = Ipn(10, 0);
        let b = Bundle {
            source: src,
            destination: Ipn(50, 0),
            report_to: None,
            creation_time_ms: 300,
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"signal",
        };
        let wire = b.encode_admin();
        let mut signed =
            add_payload_bib_with_scope(&wire, &key, src, IntegrityScope::FULL).unwrap();
        let verify = |w: &[u8]| verify_payload_bib_with_scope(w, &key, src, IntegrityScope::FULL);
        assert_eq!(verify(&signed).unwrap(), wire);
        signed.truncate(signed.len() - b.payload.len() - 7);
        signed.extend(split_signable_primary(&wire).unwrap().1);
        assert_eq!(verify(&signed).unwrap(), wire);
        let pos = signed.len() - 2;
        signed[pos] ^= 1;
        assert!(verify(&signed).is_err());
    }
}
