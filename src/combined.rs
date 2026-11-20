//! A two-block IPN bundle protected by a full-scope BIB and two AES-GCM BCBs.

use crate::{
    bib::{
        add_payload_bib_with_scope, split_primary, verify_payload_bib_with_scope, IntegrityScope,
    },
    bpsec::{append_payload, bytes},
    bundle::{decode_ipn, encode_uint, expect, Crc, Ipn},
};
use openssl::{
    rand::rand_bytes,
    symm::{decrypt_aead, encrypt_aead, Cipher},
};

const LIMIT: usize = 17_000;
const BIB: &[u8] = crate::bib::HEADER;
const PAYLOAD: &[u8] = &[0x85, 1, 1, 0, 0];

/// Fixed target and security headers for one AES-GCM operation in this profile.
struct Operation {
    target: &'static [u8],
    bcb: &'static [u8],
}

const PAYLOAD_OP: Operation = Operation {
    target: PAYLOAD,
    bcb: &[0x85, 12, 3, 1, 0],
};
const BIB_OP: Operation = Operation {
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
    check_keys(integrity_key, encryption_key)?;
    let (primary, mut rest, _) = split_primary(wire)?;
    expect(&mut rest, BIB)?;
    let bib = bytes(&mut rest)?;
    let (payload_iv, payload_tag) = PAYLOAD_OP.read_bcb(&mut rest, expected_source)?;
    let (bib_iv, bib_tag) = BIB_OP.read_bcb(&mut rest, expected_source)?;
    if payload_iv == bib_iv {
        return Err("combined BCB operations reuse an IV");
    }
    expect(&mut rest, PAYLOAD)?;
    let payload = bytes(&mut rest)?;
    expect(&mut rest, &[0xff])?;
    if !rest.is_empty() {
        return Err("trailing bytes after combined BPSec bundle");
    }

    let bib = BIB_OP.decrypt(&primary[1..], encryption_key, bib_iv, bib_tag, bib)?;
    let payload = PAYLOAD_OP.decrypt(
        &primary[1..],
        encryption_key,
        payload_iv,
        payload_tag,
        payload,
    )?;
    let mut signed = primary.to_vec();
    signed.extend(BIB);
    encode_uint(&mut signed, 0x40, bib.len() as u64);
    signed.extend(bib);
    append_payload(&mut signed, &payload, Crc::None);
    verify_payload_bib_with_scope(
        &signed,
        integrity_key,
        expected_source,
        IntegrityScope::FULL,
    )
}

/// Rejects accidental reuse of a key for both security contexts.
fn check_keys(integrity_key: &[u8], encryption_key: &[u8; 32]) -> Result<(), &'static str> {
    if integrity_key == encryption_key {
        return Err("combined BPSec requires distinct integrity and encryption keys");
    }
    Ok(())
}

impl Operation {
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
        let mut asb = bytes(wire)?;
        expect(&mut asb, &[0x81, self.target[2], 2, 1])?;
        if source.0 == 0 || decode_ipn(&mut asb)? != source {
            return Err("unexpected combined BCB security source");
        }
        expect(&mut asb, &[0x83, 0x82, 1, 0x4c])?;
        let (iv, mut remaining) = asb
            .split_at_checked(12)
            .ok_or("truncated combined BCB IV")?;
        expect(
            &mut remaining,
            &[0x82, 2, 3, 0x82, 4, 7, 0x81, 0x81, 0x82, 1, 0x50],
        )?;
        if remaining.len() != 16 {
            return Err("invalid combined BCB tag length");
        }
        Ok((iv, remaining))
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
