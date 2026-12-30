//! A two-block IPN bundle protected by a full-scope BIB and two AES-GCM BCBs.
//!
//! Experimental compatibility only. Distinct IVs satisfy one constraint
//! of RFC 9173 §4.8.1 but do not override RFC 9172 §3.9's final paragraph
//! on originating both services at the same source. Use the strict profile
//! API for new deployments. Forwarding opaque existing blocks is separate.

use crate::{
    bib::{add_payload_bib_with_scope, split_primary, verify_payload_bib_header, IntegrityScope},
    bpsec::{append_payload, bytes},
    bundle::{decode_ipn, decode_uint, encode_uint, expect, Crc, Ipn},
};
use bpsec_crypto::{KeyHandle, Sealed};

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
    integrity_key: &KeyHandle,
    encryption_key: &KeyHandle,
    security_source: Ipn,
) -> Result<Vec<u8>, &'static str> {
    integrity_key.check_pair(encryption_key)?;
    let signed =
        add_payload_bib_with_scope(wire, integrity_key, security_source, IntegrityScope::FULL)?;
    let (primary, payload, bib) = split_signed(&signed)?;
    let data = encryption_key.encrypt(&PAYLOAD_OP.aad(&primary[1..]), payload)?;
    let mac = encryption_key.encrypt(&BIB_OP.aad(&primary[1..]), bib)?;
    assemble(primary, security_source, data, mac)
}

type SignedParts<'a> = (&'a [u8], &'a [u8], &'a [u8]);

// Locate the signed regions needed to check the combined profile.
fn split_signed(signed: &[u8]) -> Result<SignedParts<'_>, &'static str> {
    let (primary, mut rest, _) = split_primary(signed)?;
    expect(&mut rest, BIB)?;
    let bib = bytes(&mut rest)?;
    let mut header = rest;
    let has_crc = rest.first() == Some(&0x86);
    expect(&mut header, &[0x85 + u8::from(has_crc), 1, 1, 0])?;
    Crc::decode(&mut header, has_crc)?;
    let payload = bytes(&mut header)?;

    Ok((primary, payload, bib))
}

// Reconstruct the bundle from the processed blocks.
fn assemble(
    primary: &[u8],
    security_source: Ipn,
    data: Sealed,
    mac: Sealed,
) -> Result<Vec<u8>, &'static str> {
    let (payload, payload_bcb, first) = PAYLOAD_OP.encode(security_source, data);
    let (bib, bib_bcb, second) = BIB_OP.encode(security_source, mac);
    if first == second {
        return Err("combined BCB IV collision");
    }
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
    integrity_key: &KeyHandle,
    encryption_key: &KeyHandle,
    expected_source: Ipn,
) -> Result<Vec<u8>, &'static str> {
    open_for_delivery(wire, integrity_key, encryption_key, expected_source).map(|(plain, _)| plain)
}

/// Open the protected bundle and return its validated mutable Bundle Age if present.
/// Bundle Age is hop metadata and is outside the end-to-end security operations.
pub fn open_for_delivery(
    wire: &[u8],
    integrity_key: &KeyHandle,
    encryption_key: &KeyHandle,
    expected_source: Ipn,
) -> Result<(Vec<u8>, Option<u64>), &'static str> {
    integrity_key.check_pair(encryption_key)?;
    let item = prepare_open(wire, expected_source)?;
    let decrypt = |t: &Encrypted<'_>| {
        encryption_key
            .decrypt(&t.aad, t.iv, t.data, t.tag)
            .map_err(|_| "combined BCB authentication failed")
    };
    let bib = decrypt(&item.bib)?;
    let payload = decrypt(&item.payload)?;
    Ok((
        item.verify(integrity_key, expected_source, &bib, &payload)?,
        item.age,
    ))
}

// Carry the protected bytes and metadata until assembly.
struct Encrypted<'a> {
    aad: Vec<u8>,
    iv: &'a [u8],
    tag: &'a [u8],
    data: &'a [u8],
}

// Preserve checked inputs for the next security operation.
struct Prepared<'a> {
    primary: &'a [u8],
    bib_header: &'a [u8],
    bib: Encrypted<'a>,
    payload: Encrypted<'a>,
    age: Option<u64>,
}

// Validate the protected layout before attempting decryption.
fn prepare_open(wire: &[u8], expected_source: Ipn) -> Result<Prepared<'_>, &'static str> {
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

    Ok(Prepared {
        primary,
        bib_header,
        age,
        bib: Encrypted {
            aad: bib_op.aad(&primary[1..]),
            iv: bib_iv,
            tag: bib_tag,
            data: bib,
        },
        payload: Encrypted {
            aad: payload_op.aad(&primary[1..]),
            iv: payload_iv,
            tag: payload_tag,
            data: payload,
        },
    })
}

impl Prepared<'_> {
    // Check the supplied authentication or integrity data before accepting the result.
    fn verify(
        &self,
        integrity_key: &KeyHandle,
        expected_source: Ipn,
        bib: &[u8],
        payload: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        let primary = self.primary;
        let bib_header = self.bib_header;
        let mut signed = primary.to_vec();
        signed.extend(bib_header);
        encode_uint(&mut signed, 0x40, bib.len() as u64);
        signed.extend(bib);
        append_payload(&mut signed, payload, Crc::None);
        verify_payload_bib_header(
            &signed,
            integrity_key,
            expected_source,
            IntegrityScope::FULL,
            bib_header,
            crate::bib::ShaVariant::Sha512,
        )
    }
}

// Enforce the per-record, total byte and item limits before GPU submission.
#[cfg(feature = "gpu-gcm")]
fn check_group(wires: &[&[u8]]) -> Result<(), &'static str> {
    if wires.is_empty()
        || wires.len() > 16
        || wires.iter().any(|w| w.len() > LIMIT)
        || wires.iter().map(|w| w.len()).sum::<usize>() > 32 * 1024 * 1024
    {
        return Err("invalid combined CUDA group");
    }
    Ok(())
}

/// Protect 1–16 independent bundles in order with one selected CUDA handle.
/// The group is bounded to 32 MiB and every BCB receives its own IV.
#[cfg(feature = "gpu-gcm")]
pub fn seal_cuda_batch(
    wires: &[&[u8]],
    integrity_key: &KeyHandle,
    encryption_key: &KeyHandle,
    source: Ipn,
) -> Result<Vec<Vec<u8>>, &'static str> {
    integrity_key.check_pair(encryption_key)?;
    check_group(wires)?;
    let signed = wires
        .iter()
        .map(|w| add_payload_bib_with_scope(w, integrity_key, source, IntegrityScope::FULL))
        .collect::<Result<Vec<_>, _>>()?;
    let mut targets = Vec::with_capacity(2 * wires.len());
    let mut headers = Vec::with_capacity(wires.len());
    for wire in &signed {
        let (primary, payload, bib) = split_signed(wire)?;
        headers.push(primary);
        targets.push((PAYLOAD_OP.aad(&primary[1..]), payload));
        targets.push((BIB_OP.aad(&primary[1..]), bib));
    }
    let inputs = targets
        .iter()
        .map(|(aad, data)| (aad.as_slice(), *data))
        .collect::<Vec<_>>();
    let mut sealed =
        bpsec_crypto::SoftwareCryptoProvider::seal_cuda_batch(encryption_key, &inputs)?.into_iter();
    headers
        .into_iter()
        .map(|primary| {
            assemble(
                primary,
                source,
                sealed.next().ok_or("missing encrypted payload")?,
                sealed.next().ok_or("missing encrypted BIB")?,
            )
        })
        .collect()
}

/// Authenticate every BCB before CUDA decryption, then verify every restored
/// BIB. A rejected group yields no bundles. Input order is preserved.
#[cfg(feature = "gpu-gcm")]
pub fn open_cuda_batch(
    wires: &[&[u8]],
    integrity_key: &KeyHandle,
    encryption_key: &KeyHandle,
    source: Ipn,
) -> Result<Vec<Vec<u8>>, &'static str> {
    integrity_key.check_pair(encryption_key)?;
    check_group(wires)?;
    let items = wires
        .iter()
        .map(|w| prepare_open(w, source))
        .collect::<Result<Vec<_>, _>>()?;
    let inputs = items
        .iter()
        .flat_map(|item| [&item.bib, &item.payload])
        .map(|t| bpsec_crypto::CudaCiphertext {
            aad: &t.aad,
            iv: t.iv,
            tag: t.tag,
            data: t.data,
        })
        .collect::<Vec<_>>();
    let plain = bpsec_crypto::SoftwareCryptoProvider::open_cuda_batch(encryption_key, &inputs)?;
    #[cfg(test)]
    let plain = device_contract::response(plain);
    if plain.len() != items.len() * 2 {
        return Err("missing CUDA plaintext");
    }
    items
        .iter()
        .zip(plain.chunks_exact(2))
        .map(|(item, pair)| item.verify(integrity_key, source, &pair[0], &pair[1]))
        .collect()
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
        if let Some(value) = extension_age(wire, kind, start)? {
            age = Some(value);
        }
    }
    Ok(age)
}

type EncryptedTarget = (Vec<u8>, Vec<u8>, [u8; 12]);
impl Operation<'_> {
    /// Builds full-scope AAD for the operation's target and BCB headers.
    fn aad(&self, primary: &[u8]) -> Vec<u8> {
        let mut aad = vec![7];
        aad.extend(primary);
        aad.extend(&self.target[1..4]);
        aad.extend(&self.bcb[1..4]);
        aad
    }

    /// Encode one independently authenticated target.
    fn encode(&self, source: Ipn, sealed: Sealed) -> EncryptedTarget {
        let Sealed {
            iv,
            tag,
            ciphertext,
        } = sealed;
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
        (ciphertext, bcb, iv)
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
}

// Read the bundle age extension for lifetime processing.
fn extension_age(wire: &mut &[u8], kind: u64, start: &[u8]) -> Result<Option<u64>, &'static str> {
    let mut age = None;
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
    Ok(age)
}

#[cfg(all(test, feature = "software"))]
mod tests {
    use super::*;
    use crate::bundle::Bundle;

    /// A relay-added IPN Previous Node must have an intact checksum and a unique number.
    #[test]
    fn validates_hdtn_previous_node_at_delivery() {
        let plain = include_bytes!("../tests/fixtures/bpv7-primary-crc16.cbor");
        let mut bundle = Bundle::decode(plain).unwrap();
        bundle.creation_time_ms = 123;
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let mac = bpsec_crypto::SoftwareCryptoProvider::rfc9173_a1();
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
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 300,
            sequence: 7,
            lifetime_ms: 60_000,
            payload: b"combined BPSec fixture",
        };
        let integrity = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
        let encryption = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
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
            open(
                &wire,
                &bpsec_crypto::SoftwareCryptoProvider::rfc9173_a1(),
                &encryption,
                bundle.source
            ),
            Err("BIB payload authentication failed")
        );
        assert_eq!(
            open(
                &wire,
                &integrity,
                &bpsec_crypto::SoftwareCryptoProvider::lab_vector(),
                bundle.source
            ),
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
    use crate::bundle::Bundle;
    // [T481] Reject overlapping Previous Node numbers and trailing protected data.
    #[test]
    fn combined_layout_requires_distinct_numbers_and_exact_termination() {
        let plain = include_bytes!("../tests/fixtures/bpv7-primary-crc16.cbor");
        let mut bundle = Bundle::decode(plain).unwrap();
        bundle.creation_time_ms = 123;
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let mac = bpsec_crypto::SoftwareCryptoProvider::rfc9173_a1();
        let source = Ipn(10, 0);
        let mut sealed = seal(&bundle.encode(), &mac, &key, source).unwrap();
        let (primary, rest, _) = split_primary(&sealed).unwrap();
        let mut bad = rest.to_vec();
        bad[3] = 1;
        assert!(read_security(&mut bad.as_slice(), source).is_err());
        for number in [1, 5] {
            let mut node = vec![0x86, 6, number, 16, 2, 0x46, 0x82, 2, 0x82, 0x18, 40, 0];
            Crc::Crc32c.append(&mut node, 0);
            let wire = [primary, &node, rest].concat();
            assert_eq!(relay_extension_offset(&wire, source).is_ok(), number == 5);
        }
        assert!(relay_extension_offset(&sealed, source).is_ok());
        sealed.push(0);
        assert!(prepare_open(&sealed, source).is_err());
        assert!(relay_extension_offset(&sealed, source).is_err());
    }
    // [T482] Reject duplicate extensions and trailing age or EID fields.
    #[test]
    fn exact_mutable_extensions() {
        let node = &[0x86, 6, 5, 16, 2, 0x47, 0x82, 2, 0x82, 0x18, 40, 0, 0];
        assert_eq!(
            take_previous_node(&mut node.as_slice()),
            Err("trailing Previous Node EID bytes")
        );
        let mut age = vec![0x86, 7, 5, 0, 2, 0x41, 1];
        Crc::Crc32c.append(&mut age, 0);
        let mut other = vec![0x86, 7, 6, 0, 2, 0x41, 1];
        Crc::Crc32c.append(&mut other, 0);
        for second in [age.as_slice(), other.as_slice()] {
            let wire = [age.as_slice(), second, PAYLOAD].concat();
            assert_eq!(
                skip_lab_extensions(&mut wire.as_slice(), 2, None),
                Err("duplicate or invalid combined extension block number")
            );
        }
        let bad = &[0x86, 7, 5, 0, 2, 0x42, 1, 0];
        assert_eq!(
            skip_lab_extensions(&mut bad.as_slice(), 2, None),
            Err("trailing Bundle Age data")
        );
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
    use crate::bundle::Bundle;
    // [T542] Require exact HMAC length and message binding and reject inconsistent combined block headers and repeated IVs.
    #[test]
    fn short_macs_and_combined_header_identity() {
        let (key, encryption) = bpsec_crypto::SoftwareCryptoProvider::relay_vectors();
        for variant in [
            crate::bib::ShaVariant::Sha256,
            crate::bib::ShaVariant::Sha384,
        ] {
            let tag = key.sign_variant(variant, b"command").unwrap();
            key.verify_variant(variant, b"command", &tag).unwrap();
            assert!(key.verify_variant(variant, b"command", &tag[1..]).is_err());
            assert!(key.verify_variant(variant, b"other", &tag).is_err());
        }
        let source = Ipn(10, 0);
        let b = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: None,
            creation_time_ms: 1,
            sequence: 2,
            lifetime_ms: 60000,
            payload: b"command",
        };
        for wire in [b.encode_with_primary_crc(), b.encode_with_block_crcs()] {
            let sealed = seal(&wire, &key, &encryption, source).unwrap();
            let (_, rest, _) = split_primary(&sealed).unwrap();
            let params = read_security(&mut &rest[..], source).unwrap();
            for (pos, value) in [(2, 1), (3, 1)] {
                let mut invalid = rest.to_vec();
                invalid[pos] = value;
                assert!(matches!(
                    read_security(&mut invalid.as_slice(), source),
                    Err("unsupported combined BIB header")
                ));
            }
            let offset = |iv: &[u8]| iv.as_ptr() as usize - rest.as_ptr() as usize;
            let mut same = rest.to_vec();
            let at = offset(params.bib_parameters.0);
            same[at..at + params.payload_parameters.0.len()]
                .copy_from_slice(params.payload_parameters.0);
            assert!(matches!(
                read_security(&mut same.as_slice(), source),
                Err("combined BCB operations reuse an IV")
            ));
            assert_eq!(
                Bundle::decode(&open(&sealed, &key, &encryption, source).unwrap()).unwrap(),
                b
            );
        }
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
    use crate::bundle::Bundle;
    // [T576] Extract the archived CRC target without changing bytes and reject combined wire growth past the limit.
    #[test]
    fn legacy_crc_target_and_combined_wire_ceiling() {
        let (key, enc) = bpsec_crypto::SoftwareCryptoProvider::relay_vectors();
        let src = Ipn(10, 0);
        let b = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: None,
            creation_time_ms: 1,
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"science",
        };
        let wire = b.encode_with_block_crcs();
        let signed = add_payload_bib_with_scope(&wire, &key, src, IntegrityScope::FULL).unwrap();
        let (primary, data, mac) = split_signed(&signed).unwrap();
        let mut legacy =
            signed[..mac.as_ptr() as usize - signed.as_ptr() as usize + mac.len()].to_vec();
        legacy.extend(split_primary(&wire).unwrap().1);
        assert_eq!(split_signed(&legacy).unwrap(), (primary, data, mac));
        let seal_data = |n| enc.encrypt(b"fixture", &vec![0; n]).unwrap();
        assert!(assemble(primary, src, seal_data(32), seal_data(64)).is_ok());
        assert_eq!(
            assemble(primary, src, seal_data(LIMIT), seal_data(64)),
            Err("combined BPSec bundle exceeds lab limit")
        );
    }
}

#[cfg(all(test, feature = "gpu-gcm"))]
mod device_contract {
    use super::*;
    use bpsec_crypto::SoftwareCryptoProvider as Software;

    thread_local! {
        static SHORT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Simulate an omitted target only after the device has completed authentication.
    pub(super) fn response(mut plain: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        if SHORT.replace(false) {
            plain.pop();
        }
        plain
    }

    /// A missing target must reject the entire group before any bundle is returned.
    #[test]
    #[ignore = "requires the CUDA qualification driver"]
    fn incomplete_device_group_is_rejected() {
        let (mac, key) = Software::relay_vectors();
        let key = Software::enable_cuda_gcm(key, 0).unwrap();
        let source = Ipn(10, 0);
        let original = include_bytes!("../tests/fixtures/bpv7-primary-crc16.cbor");
        let mut bundle = crate::bundle::Bundle::decode(original).unwrap();
        bundle.creation_time_ms = 123;
        let wire = bundle.encode();
        let sealed = seal_cuda_batch(&[&wire, &wire], &mac, &key, source).unwrap();
        let group = [sealed[0].as_slice(), sealed[1].as_slice()];
        SHORT.set(true);
        assert_eq!(
            open_cuda_batch(&group, &mac, &key, source),
            Err("missing CUDA plaintext")
        );
        let opened = open_cuda_batch(&group, &mac, &key, source).unwrap();
        assert_eq!(opened.len(), 2);
        for data in opened {
            assert_eq!(crate::bundle::Bundle::decode(&data).unwrap(), bundle);
        }
    }
}
