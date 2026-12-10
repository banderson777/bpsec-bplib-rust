//! A two-block IPN bundle protected by a full-scope BIB and two AES-GCM BCBs.
//!
//! This profile uses the separate-BCB construction in RFC 9172 §3.9. One
//! BCB per target carries a distinct IV for each RFC 9173 AES-GCM invocation.
//! The shared-target wording in §3.8 complicates interoperability with peers
//! requiring both targets in one BCB. See `docs/peer-crc-interop.md`.

use crate::{
    bib::{add_payload_bib_with_scope, split_primary, verify_payload_bib_header, IntegrityScope},
    bpsec::{append_payload, bytes},
    bundle::{decode_ipn, decode_uint, encode_uint, expect, Crc, Ipn},
};
use openssl::{
    rand::rand_bytes,
    symm::{decrypt_aead, encrypt_aead, Cipher},
};

use crate::bundle::CCSDS_BUNDLE_LIMIT as LIMIT;
const BIB: &[u8] = crate::bib::HEADER;
const PAYLOAD: &[u8] = &[0x85, 1, 1, 0, 0];

/// Fixed target and security headers for one AES-GCM operation in this profile.
struct Operation<'a> {
    target: &'a [u8],
    bcb: &'a [u8],
}

const PAYLOAD_OP: Operation<'static> = Operation {
    target: PAYLOAD,
    bcb: &[0x85, 12, 3, 1, 0],
};
const BIB_OP: Operation<'static> = Operation {
    target: BIB,
    bcb: &[0x85, 12, 4, 0, 0],
};

/// Protects the payload with a full-scope BIB, then encrypts the payload and BIB
/// using separate single-target BCBs. Supply dedicated integrity and encryption
/// keys for the selected security source.
pub fn seal(
    wire: &[u8],
    integrity_key: &[u8],
    encryption_key: &[u8; 32],
    security_source: Ipn,
) -> Result<Vec<u8>, &'static str> {
    check_keys(integrity_key, encryption_key)?;
    let signed =
        add_payload_bib_with_scope(wire, integrity_key, security_source, IntegrityScope::FULL)?;
    let (primary, mut rest, _) = split_primary(&signed)?;
    expect(&mut rest, BIB)?;
    let bib = bytes(&mut rest)?;
    let mut header = rest;
    let has_crc = rest.first() == Some(&0x86);
    expect(&mut header, &[0x85 + u8::from(has_crc), 1, 1, 0])?;
    Crc::decode(&mut header, has_crc)?;
    let payload = bytes(&mut header)?;

    let mut ivs = [[0; 12]; 2];
    for iv in &mut ivs {
        rand_bytes(iv).map_err(|_| "combined BCB IV generation failed")?;
    }
    if ivs[0] == ivs[1] {
        return Err("combined BCB IV collision");
    }
    let (payload, payload_bcb) = PAYLOAD_OP.encrypt(
        &primary[1..],
        security_source,
        encryption_key,
        &ivs[0],
        payload,
    )?;
    let (bib, bib_bcb) =
        BIB_OP.encrypt(&primary[1..], security_source, encryption_key, &ivs[1], bib)?;

    let mut output = primary.to_vec();
    output.extend(BIB);
    encode_uint(&mut output, 0x40, bib.len() as u64);
    output.extend(bib);
    output.extend(payload_bcb);
    output.extend(bib_bcb);
    append_payload(&mut output, &payload, Crc::None);
    if output.len() > LIMIT {
        return Err("combined BPSec bundle exceeds lab limit");
    }
    Ok(output)
}

/// Authenticates and decrypts both ciphertexts before verifying the restored
/// BIB. Returns the verified two-block bundle with a CRC-free payload block.
pub fn open(
    wire: &[u8],
    integrity_key: &[u8],
    encryption_key: &[u8; 32],
    expected_source: Ipn,
) -> Result<Vec<u8>, &'static str> {
    open_for_delivery(wire, integrity_key, encryption_key, expected_source).map(|(plain, _)| plain)
}

/// Open the protected bundle and return its validated mutable Bundle Age if present.
/// Bundle Age is hop metadata and is outside the end-to-end security operations.
pub fn open_for_delivery(
    wire: &[u8],
    integrity_key: &[u8],
    encryption_key: &[u8; 32],
    expected_source: Ipn,
) -> Result<(Vec<u8>, Option<u64>), &'static str> {
    check_keys(integrity_key, encryption_key)?;
    let (primary, mut rest, _) = split_primary(wire)?;
    let (security, previous) = read_security_prefix(&mut rest, expected_source)?;
    let bib_header = security.bib_header;
    let (payload_iv, payload_tag) = security.payload_parameters;
    let (bib_iv, bib_tag) = security.bib_parameters;
    let bib = security.encrypted_bib;
    let payload_op = Operation {
        target: PAYLOAD,
        bcb: &security.payload_header,
    };
    let bib_op = Operation {
        target: bib_header,
        bcb: &security.bib_bcb_header,
    };
    let age = skip_lab_extensions(&mut rest, bib_header[2], previous)?;
    expect(&mut rest, PAYLOAD)?;
    let payload = bytes(&mut rest)?;
    expect(&mut rest, &[0xff])?;
    if !rest.is_empty() {
        return Err("trailing bytes after combined BPSec bundle");
    }

    let bib = bib_op.decrypt(&primary[1..], encryption_key, bib_iv, bib_tag, bib)?;
    let payload = payload_op.decrypt(
        &primary[1..],
        encryption_key,
        payload_iv,
        payload_tag,
        payload,
    )?;
    let mut signed = primary.to_vec();
    signed.extend(bib_header);
    encode_uint(&mut signed, 0x40, bib.len() as u64);
    signed.extend(bib);
    append_payload(&mut signed, &payload, Crc::None);
    verify_payload_bib_header(
        &signed,
        integrity_key,
        expected_source,
        IntegrityScope::FULL,
        bib_header,
        crate::bib::ShaVariant::Sha512,
    )
    .map(|plain| (plain, age))
}

/// Consume the CRC-protected Previous Node inserted before the BIB by HDTN.
pub(crate) fn take_previous_node(wire: &mut &[u8]) -> Result<Option<u64>, &'static str> {
    let start = *wire;
    if !wire.starts_with(&[0x86, 6]) {
        return Ok(None);
    }
    *wire = &start[2..];
    let number = decode_uint(wire, 0)?;
    decode_uint(wire, 0)?;
    let crc = Crc::decode(wire, true)?;
    let mut eid = bytes(wire)?;
    decode_ipn(&mut eid)?;
    if !eid.is_empty() {
        return Err("trailing Previous Node EID bytes");
    }
    crc.check(start, wire)?;
    Ok(Some(number))
}

/// Parsed contiguous security blocks, with borrowed target and ASB bytes.
struct SecurityPrefix<'a> {
    bib_header: &'a [u8],
    encrypted_bib: &'a [u8],
    payload_header: [u8; 5],
    bib_bcb_header: [u8; 5],
    payload_parameters: (&'a [u8], &'a [u8]),
    bib_parameters: (&'a [u8], &'a [u8]),
}

/// Validate the combined profile's security layout without processing ciphertext.
fn read_security<'a>(
    rest: &mut &'a [u8],
    expected_source: Ipn,
) -> Result<SecurityPrefix<'a>, &'static str> {
    let bib_header = rest.get(..5).ok_or("missing combined BIB header")?;
    let bib_number = bib_header[2];
    if !(2..=21).contains(&bib_number) || bib_header != [0x85, 11, bib_number, 0, 0] {
        return Err("unsupported combined BIB header");
    }
    expect(rest, bib_header)?;
    let bib = bytes(rest)?;
    let payload_header = [0x85, 12, bib_number + 1, 1, 0];
    let encrypted_bib_header = [0x85, 12, bib_number + 2, 0, 0];
    let payload_op = Operation {
        target: PAYLOAD,
        bcb: &payload_header,
    };
    let bib_op = Operation {
        target: bib_header,
        bcb: &encrypted_bib_header,
    };
    let (payload_iv, payload_tag) = payload_op.read_bcb(rest, expected_source)?;
    let (bib_iv, bib_tag) = bib_op.read_bcb(rest, expected_source)?;
    if payload_iv == bib_iv {
        return Err("combined BCB operations reuse an IV");
    }
    Ok(SecurityPrefix {
        bib_header,
        encrypted_bib: bib,
        payload_header,
        bib_bcb_header: encrypted_bib_header,
        payload_parameters: (payload_iv, payload_tag),
        bib_parameters: (bib_iv, bib_tag),
    })
}

/// Validate the optional HDTN prefix and reserve its block number alongside
/// the three security blocks before inspecting the remaining extensions.
fn read_security_prefix<'a>(
    rest: &mut &'a [u8],
    expected_source: Ipn,
) -> Result<(SecurityPrefix<'a>, Option<u64>), &'static str> {
    let previous = take_previous_node(rest)?;
    let security = read_security(rest, expected_source)?;
    if previous.is_some_and(|n| {
        n <= 1
            || (u64::from(security.bib_header[2])..=u64::from(security.bib_header[2]) + 2)
                .contains(&n)
    }) {
        return Err("previous node number overlaps the combined profile");
    }
    Ok((security, previous))
}

/// Check combined framing for the keyless custody relay and locate its mutable blocks.
/// Authentication remains the destination's responsibility.
pub(crate) fn relay_extension_offset(
    wire: &[u8],
    expected_source: Ipn,
) -> Result<usize, &'static str> {
    let (_, mut rest, _) = split_primary(wire)?;
    let (security, previous) = read_security_prefix(&mut rest, expected_source)?;
    let offset = wire.len() - rest.len();
    skip_lab_extensions(&mut rest, security.bib_header[2], previous)?;
    expect(&mut rest, PAYLOAD)?;
    bytes(&mut rest)?;
    if rest != [0xff] {
        return Err("invalid combined transfer terminator");
    }
    Ok(offset)
}

/// Validate and consume C lab Bundle Age and custody blocks before payload delivery.
/// These mutable blocks are outside the payload security operations.
fn skip_lab_extensions(
    wire: &mut &[u8],
    bib_number: u8,
    previous: Option<u64>,
) -> Result<Option<u64>, &'static str> {
    let mut age = None;
    let mut seen = [false; 2];
    let bib = u64::from(bib_number);
    let mut numbers = std::collections::HashSet::from([0, 1, bib, bib + 1, bib + 2]);
    numbers.extend(previous);
    while !wire.starts_with(PAYLOAD) {
        let start = *wire;
        expect(wire, &[0x86])?;
        let kind = decode_uint(wire, 0)?;
        let slot = match kind {
            7 => 0,
            13 => 1,
            _ => return Err("unsupported extension in combined delivery"),
        };
        let number = decode_uint(wire, 0)?;
        if !numbers.insert(number) || std::mem::replace(&mut seen[slot], true) {
            return Err("duplicate or invalid combined extension block number");
        }
        decode_uint(wire, 0)?;
        let crc = Crc::decode(wire, true)?;
        let mut data = bytes(wire)?;
        if kind == 7 {
            age = Some(decode_uint(&mut data, 0)?);
            if !data.is_empty() {
                return Err("trailing Bundle Age data");
            }
        } else {
            crate::custody::CustodyTransfer::decode(data)?;
        }
        crc.check(start, wire)?;
    }
    Ok(age)
}

/// Rejects accidental reuse of a key for both security contexts.
fn check_keys(integrity_key: &[u8], encryption_key: &[u8; 32]) -> Result<(), &'static str> {
    if integrity_key == encryption_key {
        return Err("combined BPSec requires distinct integrity and encryption keys");
    }
    Ok(())
}

impl Operation<'_> {
    /// Builds full-scope AAD for the operation's target and BCB headers.
    fn aad(&self, primary: &[u8]) -> Vec<u8> {
        let mut aad = vec![7];
        aad.extend(primary);
        aad.extend(&self.target[1..4]);
        aad.extend(&self.bcb[1..4]);
        aad
    }

    /// Encrypts the target data and returns the encoded BCB carrying the tag.
    fn encrypt(
        &self,
        primary: &[u8],
        source: Ipn,
        key: &[u8; 32],
        iv: &[u8; 12],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
        let mut tag = [0; 16];
        let ciphertext = encrypt_aead(
            Cipher::aes_256_gcm(),
            key,
            Some(iv),
            &self.aad(primary),
            plaintext,
            &mut tag,
        )
        .map_err(|_| "combined BCB encryption failed")?;

        let mut asb = vec![0x81, self.target[2], 2, 1, 0x82, 2, 0x82];
        encode_uint(&mut asb, 0, source.0);
        encode_uint(&mut asb, 0, source.1);
        asb.extend([0x83, 0x82, 1, 0x4c]);
        asb.extend(iv);
        asb.extend([0x82, 2, 3, 0x82, 4, 7, 0x81, 0x81, 0x82, 1, 0x50]);
        asb.extend(tag);
        let mut bcb = self.bcb.to_vec();
        encode_uint(&mut bcb, 0x40, asb.len() as u64);
        bcb.extend(asb);
        Ok((ciphertext, bcb))
    }

    /// Reads the fixed single-target AES-256-GCM ASB and validates its source.
    fn read_bcb<'a>(
        &self,
        wire: &mut &'a [u8],
        source: Ipn,
    ) -> Result<(&'a [u8], &'a [u8]), &'static str> {
        expect(wire, self.bcb)?;
        crate::bpsec::decode_bcb(bytes(wire)?, self.target[2], source)
    }

    /// Releases decrypted bytes only when the GCM tag verifies.
    fn decrypt(
        &self,
        primary: &[u8],
        key: &[u8; 32],
        iv: &[u8],
        tag: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        decrypt_aead(
            Cipher::aes_256_gcm(),
            key,
            Some(iv),
            &self.aad(primary),
            ciphertext,
            tag,
        )
        .map_err(|_| "combined BCB authentication failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::Bundle;

    /// A relay-added IPN Previous Node must have an intact checksum and a unique number.
    #[test]
    fn validates_hdtn_previous_node_at_delivery() {
        let plain = include_bytes!("../tests/fixtures/bpv7-primary-crc16.cbor");
        let mut bundle = Bundle::decode(plain).unwrap();
        bundle.creation_time_ms = 123;
        let key = [7; 32];
        let mac = [8; 64];
        let source = Ipn(10, 0);
        let sealed = seal(&bundle.encode(), &mac, &key, source).unwrap();
        let (primary, rest, _) = split_primary(&sealed).unwrap();
        for (number, corrupt, accepted) in [(5, false, true), (2, false, false), (5, true, false)] {
            let mut node = vec![0x86, 6, number, 16, 2];
            // Encode ipn:40.0 as the contents of the canonical byte string.
            node.extend([0x46, 0x82, 2, 0x82, 0x18, 40, 0]);
            Crc::Crc32c.append(&mut node, 0);
            if corrupt {
                *node.last_mut().unwrap() ^= 1;
            }
            let wire = [primary, &node, rest].concat();
            assert_eq!(open(&wire, &mac, &key, source).is_ok(), accepted);
            if accepted {
                let duplicate = [primary, &node, &node, rest].concat();
                assert!(crate::bpsec::prepare_forwarding(&duplicate, 0, 123).is_err());
                assert!(open(&duplicate, &mac, &key, source).is_err());
            }
            let forwarded = crate::bpsec::prepare_forwarding(&wire, 0, 123);
            assert_eq!(forwarded.is_ok(), accepted);
            if accepted {
                assert_eq!(forwarded.unwrap(), sealed);
            }
        }
    }

    /// Verifies both layers, distinct nonces, and rejection before output.
    #[test]
    fn combines_integrity_and_confidentiality_without_iv_reuse() {
        let bundle = Bundle {
            source: Ipn(10, 0),
            destination: Ipn(50, 1),
            report_to: Ipn(10, 0),
            creation_time_ms: 300,
            sequence: 7,
            lifetime_ms: 60_000,
            payload: b"combined BPSec fixture",
        };
        let integrity = [5; 64];
        let encryption = [6; 32];
        let wire = seal(
            &bundle.encode_with_crc32c(),
            &integrity,
            &encryption,
            bundle.source,
        )
        .unwrap();
        let (_, mut rest, _) = split_primary(&wire).unwrap();
        expect(&mut rest, BIB).unwrap();
        let encrypted_bib = bytes(&mut rest).unwrap();
        assert!(!encrypted_bib.starts_with(&[0x81, 1, 1, 1]));
        let (payload_iv, _) = PAYLOAD_OP.read_bcb(&mut rest, bundle.source).unwrap();
        let (bib_iv, _) = BIB_OP.read_bcb(&mut rest, bundle.source).unwrap();
        assert_ne!(payload_iv, bib_iv);
        let plain = open(&wire, &integrity, &encryption, bundle.source).unwrap();
        assert_eq!(Bundle::decode(&plain).unwrap(), bundle);
        assert_eq!(
            open(&wire, &[8; 64], &encryption, bundle.source),
            Err("BIB payload authentication failed")
        );
        assert_eq!(
            open(&wire, &integrity, &[9; 32], bundle.source),
            Err("combined BCB authentication failed")
        );

        let bib_start = encrypted_bib.as_ptr() as usize - wire.as_ptr() as usize;
        let mut changed = wire.clone();
        changed[bib_start] ^= 1;
        assert_eq!(
            open(&changed, &integrity, &encryption, bundle.source),
            Err("combined BCB authentication failed")
        );
        let mut changed = wire;
        let payload_end = changed.len() - 2;
        changed[payload_end] ^= 1;
        assert_eq!(
            open(&changed, &integrity, &encryption, bundle.source),
            Err("combined BCB authentication failed")
        );
    }
}
