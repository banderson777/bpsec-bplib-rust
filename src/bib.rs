//! RFC 9173 BIB-HMAC-SHA2 for one plaintext payload in a two-block IPN bundle.

use crate::bundle::{decode_ipn, decode_uint, encode_uint, expect, Bundle, Crc, Ipn};
use openssl::{hash::MessageDigest, memcmp, pkey::PKey, sign::Signer};

const LIMIT: usize = 17_000;
const HEADER: &[u8] = &[0x85, 11, 2, 0, 0];
const PARAMETERS: &[u8] = &[0x82, 0x82, 1, 7, 0x82, 3, 0];
const RESULT: &[u8] = &[0x81, 0x81, 0x82, 1, 0x58, 64];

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
    let (primary, payload) = split_primary(wire)?;
    let bundle = Bundle::decode(wire)?;
    if primary[1] != 0x89 || bundle.creation_time_ms == 0 {
        return Err("BIB creation requires a primary CRC and nonzero creation time");
    }
    if security_source.0 == 0 {
        return Err("BIB requires a nonzero security source node");
    }
    let mut asb = vec![0x81, 1, 1, 1, 0x82, 2, 0x82];
    encode_uint(&mut asb, 0, security_source.0);
    encode_uint(&mut asb, 0, security_source.1);
    asb.extend(PARAMETERS);
    asb.extend(RESULT);
    asb.extend(payload_mac(key, bundle.payload)?);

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
    let (primary, mut rest) = split_primary(wire)?;
    expect(&mut rest, HEADER)?;
    let length = usize::try_from(decode_uint(&mut rest, 0x40)?)
        .map_err(|_| "BIB length exceeds platform limit")?;
    let (mut asb, payload) = rest.split_at_checked(length).ok_or("truncated BIB")?;
    expect(&mut asb, &[0x81, 1, 1, 1])?;
    if expected_source.0 == 0 || decode_ipn(&mut asb)? != expected_source {
        return Err("unexpected BIB security source");
    }
    expect(&mut asb, PARAMETERS)?;
    expect(&mut asb, RESULT)?;
    if asb.len() != 64 {
        return Err("invalid BIB MAC length");
    }
    let mut plain = Vec::with_capacity(primary.len() + payload.len());
    plain.extend(primary);
    plain.extend(payload);
    let bundle = Bundle::decode(&plain)?;
    let mac = payload_mac(key, bundle.payload)?;
    if !memcmp::eq(&mac, asb) {
        return Err("BIB payload authentication failed");
    }
    Ok(plain)
}

/// Locates and validates the bounded primary block while preserving its bytes.
fn split_primary(mut wire: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    if wire.len() > LIMIT {
        return Err("BIB bundle exceeds lab limit");
    }
    let frame = wire;
    expect(&mut wire, &[0x9f])?;
    let start = wire;
    let has_crc = wire.starts_with(&[0x89]);
    expect(&mut wire, &[if has_crc { 0x89 } else { 0x88 }, 7, 0])?;
    let crc = Crc::decode(&mut wire, has_crc)?;
    for _ in 0..3 {
        decode_ipn(&mut wire)?;
    }
    expect(&mut wire, &[0x82])?;
    for _ in 0..3 {
        decode_uint(&mut wire, 0)?;
    }
    crc.check(start, &mut wire)?;
    Ok((&frame[..frame.len() - wire.len()], wire))
}

/// Computes HMAC over the scope byte and canonical CBOR payload byte string.
fn payload_mac(key: &[u8], payload: &[u8]) -> Result<Vec<u8>, &'static str> {
    if key.len() < 16 {
        return Err("BIB lab keys must be at least 16 bytes");
    }
    let key = PKey::hmac(key).map_err(|_| "BIB key initialization failed")?;
    let mut signer =
        Signer::new(MessageDigest::sha512(), &key).map_err(|_| "BIB HMAC initialization failed")?;
    let mut header = vec![0];
    encode_uint(&mut header, 0x40, payload.len() as u64);
    signer
        .update(&header)
        .map_err(|_| "BIB HMAC update failed")?;
    signer
        .update(payload)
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
        let (_, old_payload) = split_primary(&plain).unwrap();
        let (_, new_payload) = split_primary(&altered).unwrap();
        let mut changed = signed;
        changed.truncate(changed.len() - old_payload.len());
        changed.extend(new_payload);
        assert_eq!(
            verify_payload_bib(&changed, &key, subject.source),
            Err("BIB payload authentication failed")
        );
    }
}
