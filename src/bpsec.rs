//! BCB-AES-GCM for the legacy five-node lab policy.
//!
//! Supports one payload target, AES-256-GCM, scope 7, and a shared key.
//! Mutable nonsecurity extension blocks are preserved as opaque wire bytes.

use crate::bundle::{crc16, decode_uint, encode_uint, expect, Bundle, Ipn};
use crate::custody::CustodyTransfer;
use openssl::{
    rand::rand_bytes,
    symm::{decrypt_aead, encrypt_aead, Cipher},
};

const LIMIT: usize = 17_000;
const PREFIX: &[u8] = &[0x81, 1, 2, 1, 0x82, 2, 0x82, 10, 0, 0x83, 0x82, 1, 0x4c];
const PARAMETERS: &[u8] = &[0x82, 2, 3, 0x82, 4, 7, 0x81, 0x81, 0x82, 1, 0x50];

type CustodyLocation = (usize, usize, u64, u64, CustodyTransfer);

struct Layout<'a> {
    primary: &'a [u8],
    extensions: Vec<&'a [u8]>,
    payload: &'a [u8],
    security: Option<(u64, &'a [u8])>,
    highest: u64,
    custody: Option<CustodyLocation>,
}

/// Adds one BCB with a random 96-bit IV from the system crypto provider.
/// Returns only complete encoded output of at most 17,000 bytes.
pub fn protect(key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>, &'static str> {
    let layout = parse(plain)?;
    if layout.security.is_some() {
        return Err("bundle already has a security block");
    }
    verify_plain(plain)?;
    let number = layout
        .highest
        .checked_add(1)
        .ok_or("block number overflow")?;
    let mut iv = [0; 12];
    rand_bytes(&mut iv).map_err(|_| "IV generation failed")?;
    let mut tag = [0; 16];
    let encrypted = encrypt_aead(
        Cipher::aes_256_gcm(),
        key,
        Some(&iv),
        &aad(layout.primary, number),
        layout.payload,
        &mut tag,
    )
    .map_err(|_| "payload protection failed")?;
    let mut asb = Vec::from(PREFIX);
    asb.extend(iv);
    asb.extend(PARAMETERS);
    asb.extend(tag);
    let mut out = start_bundle(&layout);
    out.extend([0x85, 12]);
    encode_uint(&mut out, 0, number);
    out.extend([1, 0]);
    encode_uint(&mut out, 0x40, asb.len() as u64);
    out.extend(asb);
    append_payload(&mut out, &encrypted);
    if out.len() > LIMIT {
        return Err("protected bundle exceeds lab limit");
    }
    Ok(out)
}

/// Verifies the BCB policy and authentication tag before returning plaintext.
pub fn unprotect(key: &[u8; 32], wire: &[u8]) -> Result<Vec<u8>, &'static str> {
    let layout = parse(wire)?;
    let (number, mut asb) = layout.security.ok_or("missing BCB")?;
    expect(&mut asb, PREFIX)?;
    let (iv, rest) = asb.split_at_checked(12).ok_or("truncated BCB IV")?;
    asb = rest;
    expect(&mut asb, PARAMETERS)?;
    if asb.len() != 16 {
        return Err("invalid BCB tag length");
    }
    let plaintext = decrypt_aead(
        Cipher::aes_256_gcm(),
        key,
        Some(iv),
        &aad(layout.primary, number),
        layout.payload,
        asb,
    )
    .map_err(|_| "payload authentication failed")?;
    let mut out = start_bundle(&layout);
    append_payload(&mut out, &plaintext);
    verify_plain(&out)?;
    Ok(out)
}

/// Replaces the hop-local custody block of a protected bundle without a key.
/// Checks the framing and CRCs and returns the previous hop's custody fields.
/// Authentication of the protected payload remains the endpoint's job.
pub fn replace_custody(
    wire: &[u8],
    replacement: CustodyTransfer,
) -> Result<(CustodyTransfer, Vec<u8>), &'static str> {
    let layout = parse(wire)?;
    let (start, end, number, flags, previous) = layout.custody.ok_or("missing custody block")?;
    if layout.security.is_none() {
        return Err("missing BCB");
    }
    let block = replacement.encode(number, flags);
    let size = wire.len() - (end - start) + block.len();
    if size > LIMIT {
        return Err("rewritten bundle exceeds lab limit");
    }
    let mut out = Vec::with_capacity(size);
    out.extend(&wire[..start]);
    out.extend(block);
    out.extend(&wire[end..]);
    Ok((previous, out))
}

/// Checks the accepted endpoint policy without exposing plaintext to callers.
fn verify_plain(wire: &[u8]) -> Result<(), &'static str> {
    let bundle = Bundle::decode_legacy_lab(wire)?;
    if bundle.source != Ipn(10, 1) || bundle.destination != Ipn(50, 1) {
        return Err("bundle endpoints do not match the lab policy");
    }
    Ok(())
}

/// Builds scope-7 AAD from the primary block and the target and BCB headers.
fn aad(primary: &[u8], number: u64) -> Vec<u8> {
    let mut bytes = vec![7];
    bytes.extend(primary);
    bytes.extend([1, 1, 0, 12]);
    encode_uint(&mut bytes, 0, number);
    bytes.push(1);
    bytes
}

/// Writes the outer array, primary block, and preserved extensions.
fn start_bundle(layout: &Layout<'_>) -> Vec<u8> {
    let mut wire = vec![0x9f];
    wire.extend(layout.primary);
    for block in &layout.extensions {
        wire.extend(*block);
    }
    wire
}

/// Writes a CRC-16 payload block and closes the bundle.
fn append_payload(out: &mut Vec<u8>, data: &[u8]) {
    let start = out.len();
    out.extend([0x86, 1, 1, 0, 1]);
    encode_uint(out, 0x40, data.len() as u64);
    out.extend(data);
    out.push(0x42);
    let crc = crc16(out[start..].iter().copied().chain([0, 0]));
    out.extend(crc.to_be_bytes());
    out.push(0xff);
}

/// Takes one definite-length byte string from a bounded bundle.
fn bytes<'a>(wire: &mut &'a [u8]) -> Result<&'a [u8], &'static str> {
    let length = usize::try_from(decode_uint(wire, 0x40)?).map_err(|_| "invalid length")?;
    let (value, rest) = wire
        .split_at_checked(length)
        .ok_or("truncated byte string")?;
    *wire = rest;
    Ok(value)
}

/// Checks a block's trailing CRC-16 using zeroed CRC bytes.
fn check_crc(block: &[u8], wire: &mut &[u8]) -> Result<(), &'static str> {
    expect(wire, &[0x42])?;
    let checked = &block[..block.len() - wire.len()];
    let crc = crc16(checked.iter().copied().chain([0, 0]));
    expect(wire, &crc.to_be_bytes()).map_err(|_| "invalid block CRC-16")
}

/// Locates the primary block, payload, and optional BCB in the bounded lab profile.
fn parse(mut wire: &[u8]) -> Result<Layout<'_>, &'static str> {
    let length = wire.len();
    if length > LIMIT {
        return Err("bundle exceeds lab limit");
    }
    expect(&mut wire, &[0x9f])?;
    let primary_start = wire;
    expect(&mut wire, &[0x89, 7])?;
    if !matches!(decode_uint(&mut wire, 0)?, 0 | 4) {
        return Err("unsupported primary flags");
    }
    expect(&mut wire, &[1])?;
    for _ in 0..3 {
        expect(&mut wire, &[0x82, 2, 0x82])?;
        decode_uint(&mut wire, 0)?;
        decode_uint(&mut wire, 0)?;
    }
    expect(&mut wire, &[0x82])?;
    for _ in 0..3 {
        decode_uint(&mut wire, 0)?;
    }
    check_crc(primary_start, &mut wire)?;
    let primary = &primary_start[..primary_start.len() - wire.len()];

    let mut numbers = std::collections::HashSet::new();
    let mut extensions = Vec::new();
    let mut security = None;
    let mut highest = 1;
    let mut custody = None;
    loop {
        let block = wire;
        let (&array, rest) = wire.split_first().ok_or("missing payload block")?;
        wire = rest;
        let kind = decode_uint(&mut wire, 0)?;
        let number = decode_uint(&mut wire, 0)?;
        let flags = decode_uint(&mut wire, 0)?;
        let crc = decode_uint(&mut wire, 0)?;
        if number == 0 || !numbers.insert(number) {
            return Err("invalid canonical block number");
        }
        highest = highest.max(number);
        let data = bytes(&mut wire)?;
        match (array, kind, number, flags, crc) {
            (0x86, 1, 1, 0, 1) => {
                check_crc(block, &mut wire)?;
                if wire != [0xff] {
                    return Err("payload must end the bundle");
                }
                return Ok(Layout {
                    primary,
                    extensions,
                    payload: data,
                    security,
                    highest,
                    custody,
                });
            }
            (0x85, 12, 2.., 1, 0) if security.is_none() => security = Some((number, data)),
            (0x86, 2..=10 | 13.., 2.., _, 1) => {
                check_crc(block, &mut wire)?;
                if kind == 13 {
                    if custody.is_some() {
                        return Err("duplicate custody block");
                    }
                    custody = Some((
                        length - block.len(),
                        length - wire.len(),
                        number,
                        flags,
                        CustodyTransfer::decode(data)?,
                    ));
                }
                extensions.push(&block[..block.len() - wire.len()]);
            }
            _ => return Err("unsupported canonical block in lab policy"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authentication_rejects_wrong_key_and_modified_ciphertext() {
        let plain = include_bytes!("../tests/fixtures/legacy-bpnode-data.cbor");
        let key = [7; 32];
        let protected = protect(&key, plain).unwrap();
        assert_eq!(unprotect(&key, &protected).unwrap(), plain);
        assert_eq!(
            unprotect(&[8; 32], &protected),
            Err("payload authentication failed")
        );
        assert_eq!(unprotect(&key, plain), Err("missing BCB"));
        assert!(protect(&key, &protected).is_err());

        // Recalculate the payload CRC so the decryption test reaches GCM
        // authentication after transport-level integrity checks pass.
        let layout = parse(&protected).unwrap();
        let start = layout.payload.as_ptr() as usize - protected.as_ptr() as usize;
        let payload_block = start - 7; // Five header bytes and a two-byte bstr header.
        let mut changed = protected[..payload_block].to_vec();
        let mut ciphertext = layout.payload.to_vec();
        ciphertext[0] ^= 1;
        append_payload(&mut changed, &ciphertext);
        assert_eq!(
            unprotect(&key, &changed),
            Err("payload authentication failed")
        );
    }
}
