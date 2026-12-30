//! BCB-AES-GCM for the legacy five-node lab policy.
//!
//! Supports one payload target, AES-256-GCM, scope 7, and a shared key.
//! Mutable nonsecurity extension blocks are preserved as opaque wire bytes.

use crate::bundle::{
    decode_ipn, decode_uint, encode_uint, expect, legacy_flags_valid, Bundle, Crc, Ipn,
    MAX_EXTENSIONS, REPORT_DELETION, REPORT_STATUS_TIME,
};
use crate::custody::CustodyTransfer;
use crate::status::{
    encode_deletion_report, DeletionReason, DeletionReportPolicy, DeletionSubject,
};
use bpsec_crypto::{KeyHandle, Sealed};

use crate::bundle::CCSDS_BUNDLE_LIMIT as LIMIT;
mod legacy_profiles;
pub use legacy_profiles::*;

/// Directed, allocator-zero application endpoints selected by local policy.
/// Security processing never learns this association from an incoming bundle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EndpointPair {
    source: u32,
    destination: u32,
}

impl EndpointPair {
    /// Original default, retained for deployments without explicit settings.
    pub const DEFAULT: Self = Self {
        source: 10,
        destination: 50,
    };

    /// Pin distinct nonzero node numbers for the service-1 application profile.
    pub fn nodes(source: u32, destination: u32) -> Result<Self, &'static str> {
        if source == 0 || destination == 0 || source == destination {
            return Err("expected distinct nonzero application nodes");
        }
        Ok(Self {
            source,
            destination,
        })
    }

    /// Return source then destination. Service 0 is reserved for administration.
    pub fn endpoints(self) -> (Ipn, Ipn) {
        (Ipn(self.source.into(), 1), Ipn(self.destination.into(), 1))
    }

    /// Check both application services independently of the BCB security source.
    fn permits(self, source: Ipn, destination: Ipn) -> bool {
        (source, destination) == self.endpoints()
    }
}
const PARAMETERS: &[u8] = &[0x82, 2, 3, 0x82, 4, 7, 0x81, 0x81, 0x82, 1, 0x50];

type CustodyLocation = (usize, usize, u64, u64, Crc, CustodyTransfer);

// Identify the encoded regions used during bundle processing.
struct Layout<'a> {
    primary: &'a [u8],
    destination: Ipn,
    subject: DeletionSubject,
    report_to: Option<Ipn>,
    flags: u64,
    lifetime_ms: u64,
    extensions: Vec<&'a [u8]>,
    payload: &'a [u8],
    payload_crc: Crc,
    payload_flags: u64,
    security: Option<(u64, &'a [u8])>,
    combined: bool,
    highest: u64,
    custody: Option<CustodyLocation>,
}

/// Adds one BCB with a random 96-bit IV from the system crypto provider.
/// Returns only complete encoded output within the configured BP bundle limit.
/// ```compile_fail
/// let _ = bpsec_bplib_rust::bpsec::protect(&[0u8; 32], b"bundle");
/// ```
pub fn protect(key: &KeyHandle, plain: &[u8]) -> Result<Vec<u8>, &'static str> {
    protect_rfc9173(key, plain)
}

/// Protects the lab's single payload target using RFC 9173 CRC handling.
/// The encrypted target is encoded with CRC type zero.
pub fn protect_rfc9173(key: &KeyHandle, plain: &[u8]) -> Result<Vec<u8>, &'static str> {
    protect_for_pair(key, plain, EndpointPair::DEFAULT)
}

/// Protect a payload only when both endpoints match the configured policy.
pub fn protect_for_pair(
    key: &KeyHandle,
    plain: &[u8],
    pair: EndpointPair,
) -> Result<Vec<u8>, &'static str> {
    protect_profile(key, plain, pair, false)
}

/// Explicit compatibility mode for historical lab ciphertext with a CRC.
pub fn protect_legacy_crc(key: &KeyHandle, plain: &[u8]) -> Result<Vec<u8>, &'static str> {
    protect_profile(key, plain, EndpointPair::DEFAULT, true)
}

// Validate both application endpoints before sealing the payload with the selected profile.
fn protect_profile(
    key: &KeyHandle,
    plain: &[u8],
    pair: EndpointPair,
    legacy: bool,
) -> Result<Vec<u8>, &'static str> {
    let (layout, number) = pair_layout(plain, pair)?;
    let crc = match (legacy, layout.payload_crc) {
        (false, _) => Crc::None,
        (true, Crc::None) => Crc::X25,
        (true, c) => c,
    };
    let Sealed {
        iv,
        tag,
        ciphertext: encrypted,
    } = key
        .encrypt(
            &aad(layout.primary, number, layout.payload_flags),
            layout.payload,
        )
        .map_err(|_| "payload protection failed")?;
    let mut out = pair_prefix(&layout, pair, number, &iv, &tag);
    crate::bundle::append_payload(&mut out, &encrypted, layout.payload_flags, crc);
    if out.len() > LIMIT {
        return Err("protected bundle exceeds lab limit");
    }
    Ok(out)
}

/// Reuse exact ciphertext only after verifying the current key, pair, primary
/// block, extension bytes (including custody), and payload. Local decryption
/// regenerates the payload CRC, so compare data rather than that CRC encoding.
/// A failed check must never fall back to a new IV for the same pending offer.
pub fn validate_protected_retry(
    key: &KeyHandle,
    plain: &[u8],
    wire: &[u8],
    pair: EndpointPair,
) -> Result<(), &'static str> {
    let (original, _) = pair_layout(plain, pair)?;
    let opened = unprotect_for_pair(key, wire, pair)?;
    let decoded = parse(&opened)?;
    if original.primary != decoded.primary
        || original.extensions != decoded.extensions
        || original.payload_flags != decoded.payload_flags
        || original.payload != decoded.payload
    {
        return Err("protected retry does not match custody subject");
    }
    Ok(())
}

/// Validate that the configured pair can protect this outbound bundle.
fn pair_layout(plain: &[u8], pair: EndpointPair) -> Result<(Layout<'_>, u64), &'static str> {
    let layout = parse(plain)?;
    if layout.security.is_some() {
        return Err("bundle already has a security block");
    }
    if !pair.permits(layout.subject.source, layout.destination) {
        return Err("bundle endpoints do not match the lab policy");
    }
    if layout.extensions.len() >= MAX_EXTENSIONS {
        return Err("no extension slot for BCB");
    }
    let number = layout
        .highest
        .checked_add(1)
        .ok_or("block number overflow")?;
    Ok((layout, number))
}

/// Encode the prefix shared by transmission and exact graph capacity accounting.
fn pair_prefix(
    layout: &Layout<'_>,
    pair: EndpointPair,
    number: u64,
    iv: &[u8; 12],
    tag: &[u8; 16],
) -> Vec<u8> {
    let mut asb = vec![0x81, 1, 2, 1, 0x82, 2, 0x82];
    let (source, _) = pair.endpoints();
    encode_uint(&mut asb, 0, source.0);
    asb.extend([0, 0x83, 0x82, 1, 0x4c]);
    asb.extend(iv);
    asb.extend(PARAMETERS);
    asb.extend(tag);
    let mut out = start_bundle(layout);
    out.extend([0x85, 12]);
    encode_uint(&mut out, 0, number);
    out.extend([1, 0]);
    encode_uint(&mut out, 0x40, asb.len() as u64);
    out.extend(asb);
    out
}

/// Return the encoded BP length without generating a nonce or encrypting the payload.
/// GCM preserves payload length. Fixed-width IV and tag contents do not change CBOR size.
pub fn protected_len_for_pair(plain: &[u8], pair: EndpointPair) -> Result<usize, &'static str> {
    let (layout, number) = pair_layout(plain, pair)?;
    let mut prefix = pair_prefix(&layout, pair, number, &[0; 12], &[0; 16]);
    append_payload_header(
        &mut prefix,
        layout.payload.len(),
        layout.payload_flags,
        Crc::None,
    );
    let len = prefix.len() + layout.payload.len() + 1; // outer break after the CRC-free ciphertext block
    (len <= LIMIT)
        .then_some(len)
        .ok_or("protected bundle exceeds lab limit")
}

/// Verifies the BCB policy and authentication tag before returning plaintext.
pub fn unprotect(key: &KeyHandle, wire: &[u8]) -> Result<Vec<u8>, &'static str> {
    unprotect_rfc9173(key, wire)
}

/// Read primary metadata from a checked protected custody bundle without opening its payload.
pub fn protected_custody_metadata(wire: &[u8]) -> Result<Bundle<'_>, &'static str> {
    let layout = parse_relay(wire)?;
    if layout.custody.is_none() || (layout.security.is_none() && !layout.combined) {
        return Err("expected a protected custody bundle");
    }
    Ok(Bundle {
        source: layout.subject.source,
        destination: layout.destination,
        report_to: layout.report_to,
        creation_time_ms: layout.subject.creation_time_ms,
        sequence: layout.subject.sequence,
        lifetime_ms: layout.lifetime_ms,
        payload: &[],
    })
}

/// Decode hop-local custody metadata from a structurally validated bundle.
pub fn custody_transfer(wire: &[u8]) -> Result<Option<CustodyTransfer>, &'static str> {
    Ok(parse_relay(wire)?.custody.map(|location| location.5))
}

/// Opens a legacy BCB for the local application queue. Consume the validated
/// hop-local custody block while preserving Bundle Age and the report request.
pub fn unprotect_for_delivery(key: &KeyHandle, wire: &[u8]) -> Result<Vec<u8>, &'static str> {
    unprotect_for_pair_delivery(key, wire, EndpointPair::DEFAULT)
}

/// Open the configured pair and consume hop-local custody metadata for delivery.
pub fn unprotect_for_pair_delivery(
    key: &KeyHandle,
    wire: &[u8],
    pair: EndpointPair,
) -> Result<Vec<u8>, &'static str> {
    open_delivery_with_custody(key, wire, pair).map(|(opened, _)| opened)
}

/// Authenticate the payload before inspecting hop-local custody metadata.
/// The transfer is outside the payload BCB and still requires independent
/// peer and local authorization. Never infer custody from a parse failure.
pub fn open_delivery_with_custody(
    key: &KeyHandle,
    wire: &[u8],
    pair: EndpointPair,
) -> Result<(Vec<u8>, Option<CustodyTransfer>), &'static str> {
    let mut opened = unprotect_for_pair(key, wire, pair)?;
    let custody = parse(&opened)?.custody;
    if let Some((start, end, ..)) = custody {
        opened.drain(start..end);
    }
    Ok((opened, custody.map(|(_, _, _, _, _, transfer)| transfer)))
}

/// Authenticates the restricted RFC 9173 wire profile and restores a local
/// plaintext CRC-16 for the lab's downstream bundle decoder.
pub fn unprotect_rfc9173(key: &KeyHandle, wire: &[u8]) -> Result<Vec<u8>, &'static str> {
    unprotect_for_pair(key, wire, EndpointPair::DEFAULT)
}

/// Authenticate the configured endpoints and security-source EID before returning plaintext.
pub fn unprotect_for_pair(
    key: &KeyHandle,
    wire: &[u8],
    pair: EndpointPair,
) -> Result<Vec<u8>, &'static str> {
    unprotect_profile(key, wire, pair, false)
}

/// Open only the historical lab profile, with an explicit ciphertext CRC.
pub fn unprotect_legacy_crc(key: &KeyHandle, wire: &[u8]) -> Result<Vec<u8>, &'static str> {
    unprotect_profile(key, wire, EndpointPair::DEFAULT, true)
}

// Verify pinned endpoints, security source and authentication tag before returning plaintext.
fn unprotect_profile(
    key: &KeyHandle,
    wire: &[u8],
    pair: EndpointPair,
    legacy: bool,
) -> Result<Vec<u8>, &'static str> {
    let layout = parse_blocks(wire, Mode::OpenBcb, None)?;
    if !pair.permits(layout.subject.source, layout.destination) {
        return Err("bundle endpoints do not match the lab policy");
    }
    let (number, asb) = layout.security.ok_or("missing BCB")?;
    if (layout.payload_crc != Crc::None) != legacy {
        return Err("encrypted payload CRC does not match the selected profile");
    }
    let (iv, ciphertext, tag) = decode_bound_asb(asb, pair.endpoints().0, layout.payload)?;
    let plaintext = key
        .decrypt(
            &aad(layout.primary, number, layout.payload_flags),
            iv,
            ciphertext,
            tag,
        )
        .map_err(|_| "payload authentication failed")?;
    let mut out = start_bundle(&layout);
    crate::bundle::append_payload(
        &mut out,
        &plaintext,
        if layout.payload_flags == 1 {
            0
        } else {
            layout.payload_flags
        },
        if legacy { layout.payload_crc } else { Crc::X25 },
    );
    Bundle::decode_legacy_lab(&out)?;
    Ok(out)
}

type EncryptedPayload<'a> = (&'a [u8], &'a [u8], &'a [u8]);
static TRANSIT_POLICY: std::sync::OnceLock<EndpointPair> = std::sync::OnceLock::new();

/// Pin this worker process to one directed transit policy before admitting traffic.
/// Repeating the same policy is safe. Run different associations in separate workers.
pub fn pin_transit_policy(pair: EndpointPair) -> Result<(), &'static str> {
    if TRANSIT_POLICY.get_or_init(|| pair) != &pair {
        return Err("a different endpoint pair is already active");
    }
    Ok(())
}

/// Validate the configured application identities before checking the security source.
fn decode_transit_asb<'a>(
    asb: &'a [u8],
    source: Ipn,
    destination: Ipn,
    payload: &'a [u8],
) -> Result<EncryptedPayload<'a>, &'static str> {
    let allowed = match TRANSIT_POLICY.get() {
        Some(pair) => pair.permits(source, destination),
        None => legacy_profiles::allowed_source(source),
    };
    if !allowed {
        return Err("unexpected BCB security source");
    }
    decode_bound_asb(asb, source, payload)
}

/// Decode a single payload target only after local policy has approved its endpoints.
fn decode_bound_asb<'a>(
    asb: &'a [u8],
    source: Ipn,
    payload: &'a [u8],
) -> Result<EncryptedPayload<'a>, &'static str> {
    let (iv, results) = bcb_fields(asb, 1, Ipn(source.0, 0))?;
    // RFC 9173 §§4.4, 4.8.2: exactly one empty result set selects a
    // trailing 128-bit tag. Never try another layout after a GCM failure.
    if results == [0x81, 0x80] {
        let pos = payload
            .len()
            .checked_sub(16)
            .ok_or("truncated appended GCM tag")?;
        let (ciphertext, tag) = payload.split_at(pos);
        Ok((iv, ciphertext, tag))
    } else {
        Ok((iv, payload, detached_tag(results)?))
    }
}

/// Read the common single-target ASB fields (RFC 9172 §3.6). Reserved
/// context flag bits have no meaning to a receiver; bit zero controls the
/// presence of the parameters field.
pub(crate) fn asb_parameters(
    data: &mut &[u8],
    target: u8,
    context: u8,
    source: Ipn,
) -> Result<u64, &'static str> {
    expect(data, &[0x81, target, context])?;
    let flags = decode_uint(data, 0)?;
    if source.0 == 0 || decode_ipn(data)? != source {
        return Err("unexpected security source");
    }
    if flags & 1 == 0 {
        return Ok(0);
    }
    let count = decode_uint(data, 0x80)?;
    if count == 0 {
        return Err("empty ASB parameter list");
    }
    Ok(count)
}

/// Return the sole result for the single target and reject trailing ASB data.
pub(crate) fn security_result<'a>(data: &mut &'a [u8]) -> Result<&'a [u8], &'static str> {
    expect(data, &[0x81, 0x81, 0x82, 1])?;
    let value = bytes(data)?;
    if !data.is_empty() {
        return Err("trailing ASB result data");
    }
    Ok(value)
}

/// Decode the full-scope AES-256 policy in both BCB paths. RFC 9173 §4.3
/// permits parameter reordering, 8–16 byte IVs and implicit AES/scope defaults.
fn bcb_fields(mut data: &[u8], target: u8, source: Ipn) -> Result<(&[u8], &[u8]), &'static str> {
    let count = asb_parameters(&mut data, target, 2, source)?;
    let (mut iv, mut variant, mut scope) = (None, None, None);
    for _ in 0..count {
        expect(&mut data, &[0x82])?;
        match decode_uint(&mut data, 0)? {
            1 if iv.is_none() => iv = Some(bytes(&mut data)?),
            2 if variant.is_none() => variant = Some(decode_uint(&mut data, 0)?),
            4 if scope.is_none() => scope = Some(decode_uint(&mut data, 0)?),
            _ => return Err("unsupported or duplicate BCB parameter"),
        }
    }
    let iv = check_bcb_policy(iv, variant, scope)?;
    Ok((iv, data))
}

/// Combined experimental blocks retain their original detached-tag profile.
pub(crate) fn decode_bcb(
    data: &[u8],
    target: u8,
    source: Ipn,
) -> Result<(&[u8], &[u8]), &'static str> {
    let (iv, results) = bcb_fields(data, target, source)?;
    Ok((iv, detached_tag(results)?))
}

/// Check the single AES-GCM security result, including its full 128-bit width.
fn detached_tag(mut data: &[u8]) -> Result<&[u8], &'static str> {
    let tag = security_result(&mut data)?;
    if tag.len() != 16 {
        return Err("invalid BCB tag length");
    }
    Ok(tag)
}

/// Checks a received protected custodial bundle before staging.
/// Authentication of the encrypted payload is performed at the endpoint.
pub fn validate_reception(wire: &[u8]) -> Result<(), &'static str> {
    let layout = parse_relay(wire)?;
    layout.custody.ok_or("missing custody block")?;
    if !layout.combined {
        decode_transit_asb(
            layout.security.ok_or("missing BCB")?.1,
            layout.subject.source,
            layout.destination,
            layout.payload,
        )?;
    }
    Ok(())
}

/// Replaces the hop-local custody block of a protected bundle without a key.
/// Checks the framing and CRCs and returns the previous hop's custody fields.
/// Authentication of the protected payload remains the endpoint's job.
pub fn replace_custody(
    wire: &[u8],
    replacement: CustodyTransfer,
) -> Result<(CustodyTransfer, Vec<u8>), &'static str> {
    let layout = parse_relay(wire)?;
    let (start, end, number, flags, crc, previous) =
        layout.custody.ok_or("missing custody block")?;
    if layout.security.is_none() && !layout.combined {
        return Err("missing BCB");
    }
    let block = replacement.encode(number, flags, crc);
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

/// Match an upstream retry without modifying the durable wire or receipt time.
/// Pending clockless bundles depend on their original age for expiration. Only
/// after downstream acceptance may an advancing age replay the previous CCS.
/// The retry is never admitted again. All other bytes must match exactly.
pub(crate) fn matches_custody_retry(
    original: &[u8],
    retry: &[u8],
    accepted: bool,
) -> Result<bool, &'static str> {
    if original == retry {
        return Ok(true);
    }
    if !accepted && parse_relay(original)?.subject.creation_time_ms == 0 {
        return Ok(false);
    }
    let (Some(first), Some(later)) = (transit_age(original)?, transit_age(retry)?) else {
        return Ok(false);
    };
    if later.value <= first.value {
        return Ok(false);
    }
    let mut restored = retry.to_vec();
    later.restore(&mut restored, 0, first.value);
    Ok(restored == original)
}

/// Authenticate a lab BCB and fingerprint the original data and forwarding metadata.
pub fn transit_retry_fingerprint(key: &KeyHandle, wire: &[u8]) -> Result<[u8; 32], &'static str> {
    transit_retry_fingerprint_for_pair(key, wire, EndpointPair::DEFAULT)
}

/// Compute a retry fingerprint only after authentication under the configured lunar pair.
pub fn transit_retry_fingerprint_for_pair(
    key: &KeyHandle,
    wire: &[u8],
    pair: EndpointPair,
) -> Result<[u8; 32], &'static str> {
    use sha2::{Digest, Sha256};

    let plaintext = unprotect_for_pair(key, wire, pair)?;
    let normalized = normalize_retry_age(&plaintext)?.map(|(bytes, _)| bytes);
    Ok(Sha256::digest(normalized.as_deref().unwrap_or(&plaintext)).into())
}

/// Canonicalize only the value of a single Bundle Age block for retry comparison.
/// Clockless bundles retain exact matching because Bundle Age drives expiration.
fn normalize_retry_age(wire: &[u8]) -> Result<Option<(Vec<u8>, u64)>, &'static str> {
    normalize_parsed_age(wire, parse_relay(wire)?)
}

/// Canonicalize a checked retry image. Every extension must borrow from this wire
/// because its byte offset determines which block is replaced.
fn normalize_parsed_age(
    wire: &[u8],
    layout: Layout<'_>,
) -> Result<Option<(Vec<u8>, u64)>, &'static str> {
    if layout.subject.creation_time_ms == 0 {
        return Ok(None);
    }
    let mut result = None;
    for block in layout.extensions {
        let mut fields = &block[1..];
        let kind = decode_uint(&mut fields, 0)?;
        if kind != 7 {
            continue;
        }
        let number = decode_uint(&mut fields, 0)?;
        let flags = decode_uint(&mut fields, 0)?;
        let crc = Crc::decode(&mut fields, block[0] == 0x86)?;
        let mut data = bytes(&mut fields)?;
        let age = decode_uint(&mut data, 0)?;
        if !data.is_empty() || result.is_some() {
            return Err("invalid or duplicate Bundle Age");
        }
        let start = block.as_ptr() as usize - wire.as_ptr() as usize;
        let mut canonical = wire[..start].to_vec();
        append_crc_block(&mut canonical, kind, number, flags, crc, &[0]);
        canonical.extend_from_slice(&wire[start + block.len()..]);
        result = Some((canonical, age));
    }
    Ok(result)
}

/// Applies BPv7 forwarding rules to mutable blocks in the supported BCB
/// profile. Removes Previous Node, adds residence time to Bundle Age, and
/// increments Hop Count. The caller measures residence time and enforces
/// bundle lifetime and routing policy separately.
pub fn update_forwarding_blocks(wire: &[u8], residence_ms: u64) -> Result<Vec<u8>, &'static str> {
    rewrite_forwarding(wire, residence_ms, None)
}

/// Forwarding error returned when bundle age exceeds its lifetime.
pub const LIFETIME_EXPIRED: &str = "bundle lifetime expired";

/// Forwarding error returned when the next hop would exceed the hop limit.
pub const HOP_LIMIT_EXCEEDED: &str = "bundle hop limit exceeded";

/// An unsupported extension block explicitly requires bundle deletion.
pub const BLOCK_UNSUPPORTED: &str = "unsupported block requests bundle deletion";

/// Checks bundle lifetime and updates mutable blocks immediately before egress.
/// `now_dtn_ms` is milliseconds since the DTN epoch. A zero creation timestamp
/// requires a Bundle Age block. Residence time must include any restart delay.
pub fn prepare_forwarding(
    wire: &[u8],
    residence_ms: u64,
    now_dtn_ms: u64,
) -> Result<Vec<u8>, &'static str> {
    rewrite_forwarding(wire, residence_ms, Some(now_dtn_ms))
}

/// Prepare a plain IPN bundle for a directly connected destination node.
/// Process previous node, age and hop count and apply flags to unknown blocks.
/// Preserve the payload CRC policy and reject expired or hop-exhausted bundles.
pub fn prepare_plain_forwarding(
    wire: &[u8],
    destination_node: u64,
    residence_ms: u64,
    now_dtn_ms: u64,
) -> Result<Vec<u8>, &'static str> {
    let layout = parse_blocks(wire, Mode::Plain, None)?;
    if layout.destination.0 != destination_node
        || destination_node == 0
        || layout.subject.source.0 == 0
    {
        return Err("plain bundle has an invalid source or no downstream route");
    }
    if layout.flags & !4 != 0 {
        return Err("unsupported primary flags in plain forwarding profile");
    }
    rewrite_forwarding_layout(wire, layout, residence_ms, Some(now_dtn_ms))
}

/// Builds a deletion report for an expired bundle whose primary flags request
/// one. Call only when local reporting is enabled. The caller supplies the
/// assertion time, a unique report sequence, and both authorization lists.
pub fn requested_expiration_report(
    wire: &[u8],
    reporter: Ipn,
    now_dtn_ms: u64,
    sequence: u64,
    policy: &DeletionReportPolicy,
) -> Result<Option<Vec<u8>>, &'static str> {
    requested_deletion_report(
        wire,
        reporter,
        now_dtn_ms,
        sequence,
        policy,
        DeletionReason::LifetimeExpired,
    )
}

/// Builds the requested deletion report if local policy permits generation.
pub fn requested_deletion_report(
    wire: &[u8],
    reporter: Ipn,
    now_dtn_ms: u64,
    sequence: u64,
    policy: &DeletionReportPolicy,
    reason: DeletionReason,
) -> Result<Option<Vec<u8>>, &'static str> {
    let layout = parse_relay(wire)?;
    if layout.report_to.is_none()
        || layout.flags & REPORT_DELETION == 0
        || !policy.report_to_nodes.contains(&layout.subject.report_to.0)
        || !policy.sources.contains(&layout.subject.source)
        || layout.subject.source.0 == 0
    {
        return Ok(None);
    }
    let time = (layout.flags & REPORT_STATUS_TIME != 0).then_some(now_dtn_ms);
    encode_deletion_report(
        reporter,
        layout.subject,
        now_dtn_ms,
        sequence,
        60_000,
        time,
        reason,
    )
    .map(Some)
}

/// Locate the one mutable age in a validated protected transit bundle. Only
/// payload-only BCB and combined payload/BIB profiles leave this block outside
/// security targets. Rebuild just its data and CRC for exact replay comparison.
pub(crate) fn transit_age(wire: &[u8]) -> Result<Option<TransitAge>, &'static str> {
    let layout = parse_relay(wire)?;
    if !layout.combined {
        decode_transit_asb(
            layout.security.ok_or("missing BCB")?.1,
            layout.subject.source,
            layout.destination,
            layout.payload,
        )?;
    }
    mutable_age(wire, layout)
}

/// Locate the age only after the destination has opened the protected
/// bundle and removed its hop custody block. The transit parser above
/// still requires a protected image for keyless forwarding.
pub(crate) fn delivery_age(wire: &[u8]) -> Result<TransitAge, &'static str> {
    local_delivery_age(wire, parse_blocks(wire, Mode::Plain, None)?)
}

/// Require the checked layout of this exact wire to describe a clockless
/// delivery with hop custody already consumed before retaining mutable offsets.
fn local_delivery_age(wire: &[u8], layout: Layout<'_>) -> Result<TransitAge, &'static str> {
    if layout.subject.creation_time_ms != 0 || layout.custody.is_some() {
        return Err("expected clockless local data without custody metadata");
    }
    mutable_age(wire, layout)?.ok_or("clockless delivery requires Bundle Age")
}

/// Retain offsets for rebuilding the original age and CRC on a retry.
fn mutable_age(wire: &[u8], layout: Layout<'_>) -> Result<Option<TransitAge>, &'static str> {
    let mut result = None;
    for block in layout.extensions {
        let mut fields = &block[1..];
        if decode_uint(&mut fields, 0)? != 7 {
            continue;
        }
        let number = decode_uint(&mut fields, 0)?;
        let flags = decode_uint(&mut fields, 0)?;
        let crc = Crc::decode(&mut fields, block[0] == 0x86)?;
        let mut data = bytes(&mut fields)?;
        let value = decode_uint(&mut data, 0)?;
        if !data.is_empty() || value > layout.lifetime_ms || result.is_some() {
            return Err("invalid, duplicate or expired Bundle Age");
        }
        let start = block.as_ptr() as usize - wire.as_ptr() as usize;
        result = Some(TransitAge {
            value,
            start,
            len: block.len(),
            number,
            flags,
            crc,
        });
    }
    Ok(result)
}

/// Checked offsets are relative to the wire immediately following the frame ID.
pub(crate) struct TransitAge {
    pub value: u64,
    start: usize,
    len: usize,
    number: u64,
    flags: u64,
    crc: Crc,
}

impl TransitAge {
    /// Restore the first age in a temporary replay candidate. The stored
    /// forwarding copy and original receipt timestamp are never overwritten.
    pub fn restore(&self, frame: &mut Vec<u8>, prefix: usize, original: u64) {
        let mut data = Vec::new();
        encode_uint(&mut data, 0, original);
        let mut block = Vec::new();
        append_crc_block(&mut block, 7, self.number, self.flags, self.crc, &data);
        let start = prefix + self.start;
        frame.splice(start..start + self.len, block);
    }
}

/// Return the advertised age from a checked IPN data bundle.
pub fn bundle_age_ms(wire: &[u8]) -> Result<Option<u64>, &'static str> {
    let layout = parse_blocks(wire, Mode::Plain, None).or_else(|_| parse_relay(wire))?;
    advertised_age(layout)
}

/// Read a single advertised age from a parsed plain or protected image.
/// Reject a second value even if it agrees with the first.
fn advertised_age(layout: Layout<'_>) -> Result<Option<u64>, &'static str> {
    let mut age = None;
    for block in layout.extensions {
        let mut fields = &block[1..];
        if decode_uint(&mut fields, 0)? != 7 {
            continue;
        }
        decode_uint(&mut fields, 0)?; // Block number.
        decode_uint(&mut fields, 0)?; // Flags.
        Crc::decode(&mut fields, block[0] == 0x86)?;
        let mut data = bytes(&mut fields)?;
        let value = decode_uint(&mut data, 0)?;
        if !data.is_empty() || age.replace(value).is_some() {
            return Err("invalid or duplicate Bundle Age");
        }
    }
    Ok(age)
}

/// Rewrites supported forwarding blocks and optionally checks expiration.
fn rewrite_forwarding(
    wire: &[u8],
    residence_ms: u64,
    now_dtn_ms: Option<u64>,
) -> Result<Vec<u8>, &'static str> {
    let layout = parse_relay(wire)?;
    rewrite_forwarding_layout(wire, layout, residence_ms, now_dtn_ms)
}

/// Update parsed mutable blocks while preserving all other wire bytes.
fn rewrite_forwarding_layout(
    wire: &[u8],
    layout: Layout<'_>,
    residence_ms: u64,
    now_dtn_ms: Option<u64>,
) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(wire.len());
    let mut offset = 0;
    let mut seen = [false; 3];
    let mut updated_age = None;
    let mut hop_limit_exceeded = false;
    let mut delete_unsupported = false;
    for block in layout.extensions {
        let mut fields = &block[1..];
        let kind = decode_uint(&mut fields, 0)?;
        let slot = match kind {
            6 => 0,
            7 => 1,
            10 => 2,
            13 => continue,
            _ => {
                let mut unknown_extension = || {
                    decode_uint(&mut fields, 0)?; // Block number.
                    let flags = decode_uint(&mut fields, 0)?;
                    delete_unsupported |= flags & 4 != 0;
                    if flags & 16 != 0 {
                        if let Some((_, asb)) = layout.security {
                            // This implementation can only prove safe removal for
                            // the supported payload-only ASB.
                            decode_transit_asb(
                                asb,
                                layout.subject.source,
                                layout.destination,
                                layout.payload,
                            )?;
                        }
                        let start = block.as_ptr() as usize - wire.as_ptr() as usize;
                        out.extend(&wire[offset..start]);
                        offset = start + block.len();
                    }
                    Ok::<_, &'static str>(())
                };
                unknown_extension()?;
                continue;
            }
        };
        if std::mem::replace(&mut seen[slot], true) {
            return Err("duplicate mutable forwarding block");
        }
        let start = block.as_ptr() as usize - wire.as_ptr() as usize;
        out.extend(&wire[offset..start]);
        offset = start + block.len();
        let mut update_mutable = || {
            let number = decode_uint(&mut fields, 0)?;
            let flags = decode_uint(&mut fields, 0)?;
            let crc = Crc::decode(&mut fields, block[0] == 0x86)?;
            let mut data = bytes(&mut fields)?;
            let mut updated = Vec::new();
            if kind == 6 {
                decode_ipn(&mut data)?;
            } else if kind == 7 {
                let age = decode_uint(&mut data, 0)?
                    .checked_add(residence_ms)
                    .ok_or("bundle age overflow")?;
                updated_age = Some(age);
                encode_uint(&mut updated, 0, age);
            } else {
                let (limit, count) = hop_fields(&mut data)?;
                hop_limit_exceeded = count >= limit;
                updated.push(0x82);
                encode_uint(&mut updated, 0, limit);
                encode_uint(&mut updated, 0, count.saturating_add(1));
            }
            if !data.is_empty() {
                return Err("trailing forwarding block data");
            }
            if kind != 6 {
                append_crc_block(&mut out, kind, number, flags, crc, &updated);
            }
            Ok::<_, &'static str>(())
        };
        update_mutable()?;
    }
    let validate_forwarding = || {
        if delete_unsupported {
            return Err(BLOCK_UNSUPPORTED);
        }
        if let Some(now) = now_dtn_ms {
            let age = if layout.subject.creation_time_ms == 0 {
                updated_age.ok_or("zero creation timestamp requires Bundle Age")?
            } else {
                now.saturating_sub(layout.subject.creation_time_ms)
            };
            if age > layout.lifetime_ms {
                return Err(LIFETIME_EXPIRED);
            }
        }
        if hop_limit_exceeded {
            return Err(HOP_LIMIT_EXCEEDED);
        }
        Ok::<_, &'static str>(())
    };
    validate_forwarding()?;
    out.extend(&wire[offset..]);
    if out.len() > LIMIT {
        return Err("forwarded bundle exceeds lab limit");
    }
    Ok(out)
}

/// Adds a canonical block using its existing CRC type.
fn append_crc_block(out: &mut Vec<u8>, kind: u64, number: u64, flags: u64, crc: Crc, data: &[u8]) {
    let start = out.len();
    out.push(if crc == Crc::None { 0x85 } else { 0x86 });
    for value in [kind, number, flags, crc as u64] {
        encode_uint(out, 0, value);
    }
    encode_uint(out, 0x40, data.len() as u64);
    out.extend(data);
    crc.append(out, start);
}

/// Builds scope-7 AAD from the primary block and the target and BCB headers.
fn aad(primary: &[u8], number: u64, flags: u64) -> Vec<u8> {
    let mut bytes = vec![7];
    bytes.extend(primary);
    bytes.extend([1, 1]);
    encode_uint(&mut bytes, 0, flags);
    bytes.push(12);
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

/// Writes the payload block with its selected CRC type and closes the bundle.
pub(crate) fn append_payload(out: &mut Vec<u8>, data: &[u8], crc: Crc) {
    let start = out.len();
    append_payload_header(out, data.len(), 0, crc);
    // Include the largest CRC byte string (five bytes) and the outer break
    // before copying the payload, so the trailer cannot force a second copy.
    out.reserve_exact(data.len() + 6);
    out.extend(data);
    crc.append(out, start);
    out.push(0xff);
}

/// Encode the canonical payload fields including the byte-string length.
fn append_payload_header(out: &mut Vec<u8>, len: usize, flags: u64, crc: Crc) {
    out.extend([0x85 + u8::from(crc != Crc::None), 1, 1]);
    encode_uint(out, 0, flags);
    out.push(crc as u8);
    encode_uint(out, 0x40, len as u64);
}

/// Takes one definite-length byte string from a bounded bundle.
pub(crate) fn bytes<'a>(wire: &mut &'a [u8]) -> Result<&'a [u8], &'static str> {
    let length = usize::try_from(decode_uint(wire, 0x40)?).map_err(|_| "invalid length")?;
    let (value, rest) = wire
        .split_at_checked(length)
        .ok_or("truncated byte string")?;
    *wire = rest;
    Ok(value)
}

/// Validate one CRC-free Previous Node, including the complete administrative EID.
pub(crate) fn ion_previous(wire: &mut &[u8], number: u8) -> Result<(), &'static str> {
    expect(wire, &[0x85, 6, number, 16, 0])?;
    let mut data = bytes(wire)?;
    let Ipn(node, service) = decode_ipn(&mut data)?;
    if node == 0 || service != 0 || !data.is_empty() {
        return Err("invalid ION Previous Node");
    }
    Ok(())
}

/// ION sends a single unsigned age in replicated block 4.
pub(crate) fn ion_age(wire: &mut &[u8]) -> Result<u64, &'static str> {
    expect(wire, &[0x85, 7, 4, 1, 0])?;
    let mut data = bytes(wire)?;
    let age = decode_uint(&mut data, 0)?;
    if !data.is_empty() {
        return Err("trailing ION Bundle Age data");
    }
    Ok(age)
}

/// Limit the new layout to the three observed metadata blocks. Type 193
/// carries ION's default quality of service. None of these grants authority.
fn validate_ion_extensions(blocks: &[&[u8]]) -> Result<(), &'static str> {
    let &[mut previous, service, mut age] = blocks else {
        return Err("unexpected ION extension count");
    };
    ion_previous(&mut previous, 2)?;
    ion_age(&mut age)?;
    if !previous.is_empty()
        || !age.is_empty()
        || service != [0x85, 0x18, 193, 3, 1, 0, 0x45, 0x84, 0, 1, 0, 0]
    {
        return Err("unsupported ION extension layout");
    }
    Ok(())
}

/// Verify received headers before producing the local CRC-protected payload.
/// Keep validated extensions and use the local payload flags, as for BCB.
pub(crate) fn open_ion_bib(key: &KeyHandle, wire: &[u8]) -> Result<Vec<u8>, &'static str> {
    let layout = parse_blocks(wire, Mode::IonBib, None)?;
    if !EndpointPair::DEFAULT.permits(layout.subject.source, layout.destination) {
        return Err("unexpected BIB application endpoints");
    }
    let (number, asb) = layout.security.ok_or("missing BIB")?;
    crate::bib::verify_ion(
        key,
        layout.primary,
        number,
        asb,
        layout.payload,
        layout.payload_flags as u8,
    )?;
    let mut out = start_bundle(&layout);
    append_payload(&mut out, layout.payload, Crc::X25);
    Bundle::decode_legacy_lab(&out)?;
    Ok(out)
}

/// The ION receive variants are unavailable to forwarding and outbound protection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Plain,
    Protected,
    OpenBcb,
    IonBib,
}

/// Locates the primary block, payload, and optional BCB in the bounded lab profile.
fn parse(wire: &[u8]) -> Result<Layout<'_>, &'static str> {
    parse_blocks(wire, Mode::Protected, None)
}

/// Parse protected relay traffic, including the narrowly scoped combined C profile.
fn parse_relay(wire: &[u8]) -> Result<Layout<'_>, &'static str> {
    if let Ok((_, mut rest, _)) = crate::bib::split_primary(wire) {
        crate::experimental_combined::take_previous_node(&mut rest)?;
        if rest.starts_with(&[0x85, 11]) {
            let offset = crate::experimental_combined::relay_extension_offset(wire, Ipn(10, 0))?;
            return parse_blocks(wire, Mode::Protected, Some(offset));
        }
    }
    parse(wire)
}

/// Parse the lab block layout and allow CRC-free mutable extensions in plain mode.
fn parse_blocks(
    mut wire: &[u8],
    mode: Mode,
    combined_offset: Option<usize>,
) -> Result<Layout<'_>, &'static str> {
    let plain = mode == Mode::Plain;
    let original = wire;
    let length = wire.len();
    if length > LIMIT {
        return Err("bundle exceeds lab limit");
    }
    expect(&mut wire, &[0x9f])?;
    let primary_start = wire;
    let mut read_identity = || {
        expect(&mut wire, &[0x89, 7])?;
        let primary_flags = decode_uint(&mut wire, 0)?;
        if !legacy_flags_valid(primary_flags, false) {
            return Err("unsupported primary flags");
        }
        let primary_crc = Crc::decode(&mut wire, true)?;
        let destination = decode_ipn(&mut wire)?;
        let source = decode_ipn(&mut wire)?;
        let report_to = crate::bundle::decode_report_to(&mut wire)?;
        expect(&mut wire, &[0x82])?;
        let creation_time_ms = decode_uint(&mut wire, 0)?;
        let sequence = decode_uint(&mut wire, 0)?;
        let subject = DeletionSubject {
            source,
            report_to: report_to.unwrap_or(Ipn(0, 0)),
            creation_time_ms,
            sequence,
        };
        let lifetime_ms = decode_uint(&mut wire, 0)?;
        Ok::<_, &'static str>((
            primary_flags,
            primary_crc,
            destination,
            subject,
            report_to,
            lifetime_ms,
        ))
    };
    let (primary_flags, primary_crc, destination, subject, report_to, lifetime_ms) =
        read_identity()?;
    primary_crc.check(primary_start, &mut wire)?;
    let primary = &primary_start[..primary_start.len() - wire.len()];

    let mut extensions = Vec::new();
    if let Some(offset) = combined_offset {
        let prefix = wire;
        if crate::experimental_combined::take_previous_node(&mut wire)?.is_some() {
            extensions.push(&prefix[..prefix.len() - wire.len()]);
        }
        wire = &original[offset..];
    }
    let mut numbers = std::collections::HashSet::new();
    let mut singleton_types = 0;
    let mut security = None;
    let mut highest = 1;
    let mut custody = None;
    loop {
        let block = wire;
        let mut canonical = || {
            let (&array, rest) = wire.split_first().ok_or("missing payload block")?;
            wire = rest;
            let kind = decode_uint(&mut wire, 0)?;
            let number = decode_uint(&mut wire, 0)?;
            let flags = decode_uint(&mut wire, 0)?;
            let crc = Crc::decode(&mut wire, array == 0x86)?;
            if kind != 1 && numbers.len() >= MAX_EXTENSIONS {
                return Err("too many extension blocks");
            }
            if number == 0 || !numbers.insert(number) {
                return Err("invalid canonical block number");
            }
            crate::bundle::record_singleton(&mut singleton_types, kind)?;
            let data = bytes(&mut wire)?;
            if plain && matches!(kind, 11..=13) {
                return Err("security or custody block requires the protected profile");
            }
            Ok::<_, &'static str>((array, kind, number, flags, crc, data))
        };
        let (array, kind, number, flags, crc, data) = canonical()?;
        highest = highest.max(number);
        match (array, kind, number, flags, crc) {
            (0x85 | 0x86, 1, 1, _, _) => {
                let mut finish_payload = || {
                    if flags == 1 || mode == Mode::IonBib {
                        // Only accept replicated payloads in the observed ION endpoint
                        // layout. Never widen custody, signing or forwarding parsers.
                        if !ion_layout(
                            matches!(mode, Mode::IonBib | Mode::OpenBcb),
                            primary_flags == REPORT_STATUS_TIME,
                            flags == 1,
                            crc == Crc::None,
                            security.is_some(),
                            custody.is_some(),
                        ) {
                            return Err("unsupported ION payload layout");
                        }
                        validate_ion_extensions(&extensions)?;
                        let bundle = Bundle {
                            destination,
                            source: subject.source,
                            report_to,
                            creation_time_ms: subject.creation_time_ms,
                            sequence: subject.sequence,
                            lifetime_ms,
                            payload: data,
                        };
                        let mut canonical = Vec::new();
                        bundle.append_primary(&mut canonical, primary_crc, primary_flags);
                        if primary != canonical {
                            return Err("noncanonical ION primary");
                        }
                    }
                    crc.check(block, &mut wire)?;
                    if wire != [0xff] {
                        return Err("payload must end the bundle");
                    }
                    Ok::<_, &'static str>(())
                };
                finish_payload()?;
                return Ok(Layout {
                    primary,
                    destination,
                    subject,
                    report_to,
                    flags: primary_flags,
                    lifetime_ms,
                    extensions,
                    payload: data,
                    payload_crc: crc,
                    payload_flags: flags,
                    security,
                    combined: combined_offset.is_some(),
                    highest,
                    custody,
                });
            }
            _ => {
                let mut record_extension = || {
                    match (array, kind, number, flags, crc) {
                        (0x85, 11, 2.., 0, Crc::None)
                            if mode == Mode::IonBib && security.is_none() =>
                        {
                            security = Some((number, data))
                        }
                        (0x85, 12, 2.., 1, Crc::None)
                            if mode != Mode::IonBib && security.is_none() =>
                        {
                            security = Some((number, data))
                        }
                        (0x85, 2.., 2.., _, Crc::None) if plain => {
                            extensions.push(&block[..block.len() - wire.len()]);
                        }
                        (0x85 | 0x86, 2..=10 | 13.., 2.., _, _) => {
                            crc.check(block, &mut wire)?;
                            if kind == 13 {
                                record_custody_location(
                                    &mut custody,
                                    length - block.len()..length - wire.len(),
                                    number,
                                    flags,
                                    crc,
                                    data,
                                )?;
                            }
                            extensions.push(&block[..block.len() - wire.len()]);
                        }
                        _ => return Err("unsupported canonical block in lab policy"),
                    }
                    Ok::<_, &'static str>(())
                };
                record_extension()?;
            }
        }
    }
}

/// After block CRC validation, retain the first custody assignment and its
/// exact wire span. Neither a duplicate nor a decode failure may overwrite it.
fn record_custody_location(
    custody: &mut Option<CustodyLocation>,
    span: std::ops::Range<usize>,
    number: u64,
    flags: u64,
    crc: Crc,
    data: &[u8],
) -> Result<(), &'static str> {
    if custody.is_some() {
        return Err("duplicate custody block");
    }
    *custody = Some((
        span.start,
        span.end,
        number,
        flags,
        crc,
        CustodyTransfer::decode(data)?,
    ));
    Ok(())
}

// Locate blocks in the supported ION wire representation.
fn ion_layout(
    mode_ok: bool,
    timed: bool,
    replicated: bool,
    unchecksummed: bool,
    secured: bool,
    custody: bool,
) -> bool {
    mode_ok && timed && replicated && unchecksummed && secured && !custody
}

// Read the hop fields needed to check forwarding metadata.
fn hop_fields(data: &mut &[u8]) -> Result<(u64, u64), &'static str> {
    expect(data, &[0x82])?;
    let limit = decode_uint(data, 0)?;
    let count = decode_uint(data, 0)?;
    if !(1..=255).contains(&limit) {
        return Err("invalid bundle hop limit");
    }
    Ok((limit, count))
}

// Check the configured confidentiality policy before processing the target block.
fn check_bcb_policy(
    iv: Option<&[u8]>,
    variant: Option<u64>,
    scope: Option<u64>,
) -> Result<&[u8], &'static str> {
    let iv = iv
        .filter(|v| bpsec_crypto::GCM_IV_LENGTHS.contains(&v.len()))
        .ok_or("invalid BCB IV")?;
    if variant.unwrap_or(3) != 3 || scope.unwrap_or(7) != 7 {
        return Err("BCB parameters do not match endpoint policy");
    }
    Ok(iv)
}

#[cfg(all(test, feature = "software"))]
mod tests {
    use super::*;

    // [T143] Preserve rover traffic direction with a shared test key.
    #[test]
    fn rover_flows_are_directional_even_under_a_shared_test_key() {
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        assert!(EndpointPair::rover("").is_err());
        for flow in ["science", "command", "suit"] {
            let pair = EndpointPair::rover(flow).unwrap();
            let (source, destination) = pair.endpoints();
            let plain = Bundle {
                source,
                destination,
                report_to: Some(Ipn(0, 0)),
                creation_time_ms: 1,
                sequence: 1,
                lifetime_ms: 1000,
                payload: b"control",
            }
            .encode_with_crc32c();
            let sealed = protect_for_pair(&key, &plain, pair).unwrap();
            assert_eq!(protected_len_for_pair(&plain, pair).unwrap(), sealed.len());
            for other in ["science", "command", "suit"] {
                assert_eq!(
                    unprotect_for_pair(&key, &sealed, EndpointPair::rover(other).unwrap()).is_ok(),
                    flow == other
                );
            }
            assert!(unprotect_for_pair(&key, &sealed, EndpointPair::DEFAULT).is_err());
            let mut bad = sealed;
            let end = bad.len() - 2;
            bad[end] ^= 1;
            assert!(unprotect_for_pair(&key, &bad, pair).is_err());
        }
    }

    /// Equal keys across missions must not make other endpoint pairs acceptable.
    #[test]
    fn lunar_policy_binds_source_destination_and_security_source() {
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        for n in 1..=4 {
            let pair = EndpointPair::new(n).unwrap();
            let mut data = Bundle {
                source: Ipn(9 + u64::from(n), 1),
                destination: Ipn(49 + u64::from(n), 1),
                report_to: Some(Ipn(0, 0)),
                creation_time_ms: 1,
                sequence: 1,
                lifetime_ms: 1000,
                payload: b"science",
            };
            let sealed = protect_for_pair(&key, &data.encode_with_crc32c(), pair).unwrap();
            for m in 1..=4 {
                assert_eq!(
                    unprotect_for_pair(&key, &sealed, EndpointPair::new(m).unwrap()).is_ok(),
                    n == m
                );
            }
            let (number, asb) = parse(&sealed).unwrap().security.unwrap();
            assert!(number > 1);
            let mut forged = sealed.clone();
            forged[asb.as_ptr() as usize - sealed.as_ptr() as usize + 7] = 10 + n % 4;
            assert!(unprotect_for_pair(&key, &forged, pair).is_err());
            data.destination = Ipn(50 + u64::from(n % 4), 1);
            assert!(protect_for_pair(&key, &data.encode_with_crc32c(), pair).is_err());
        }
        assert!(EndpointPair::new(0).is_err());
        assert!(EndpointPair::new(5).is_err());
    }

    /// Check unknown block retention, removal, and deletion across all CRC types.
    #[test]
    fn plain_forwarding_applies_unknown_block_flags() {
        let base = Bundle {
            source: Ipn(20, 1),
            destination: Ipn(40, 1),
            report_to: Some(Ipn(20, 1)),
            creation_time_ms: 1,
            sequence: 1,
            lifetime_ms: 10,
            payload: b"DTN",
        }
        .encode_with_primary_crc();
        let primary_end = 1 + parse(&base).unwrap().primary.len();
        for crc in [Crc::None, Crc::X25, Crc::Crc32c] {
            for (flags, kind) in [(0, 192), (16, 192), (20, 192), (16, 11)] {
                let mut wire = base[..primary_end].to_vec();
                append_crc_block(&mut wire, kind, 2, flags, crc, &[0]);
                wire.extend_from_slice(&base[primary_end..]);
                let forwarded = prepare_plain_forwarding(&wire, 40, 0, 1);
                match (flags, kind) {
                    (_, 11) => assert!(forwarded.is_err()),
                    (0, _) => assert_eq!(forwarded.unwrap(), wire),
                    (16, _) => assert_eq!(forwarded.unwrap(), base),
                    (20, _) => assert_eq!(forwarded, Err(BLOCK_UNSUPPORTED)),
                    _ => unreachable!(),
                }
            }
        }
    }

    /// The C source combines hop custody with Bundle Age for a clockless source.
    #[test]
    fn protected_local_delivery_preserves_age_and_consumes_custody() {
        let bundle = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 0,
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"packet",
        };
        let base = bundle.encode_with_custody(1, 2, Ipn(10, 0));
        let offset = 1 + parse(&base).unwrap().primary.len();
        let mut wire = base[..offset].to_vec();
        append_crc_block(&mut wire, 7, 3, 0, Crc::X25, &[4]);
        wire.extend_from_slice(&base[offset..]);
        let encrypted = protect(
            &bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1,
            &wire,
        )
        .unwrap();
        assert!(unprotect_for_delivery(
            &bpsec_crypto::SoftwareCryptoProvider::lab_vector(),
            &encrypted
        )
        .is_err());
        let opened = unprotect_for_delivery(
            &bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1,
            &encrypted,
        )
        .unwrap();
        assert_eq!(bundle_age_ms(&opened), Ok(Some(4)));
        assert_eq!(Bundle::decode_legacy_lab(&opened).unwrap(), bundle);
    }

    /// A clockless C retry can cross a CBOR width boundary and change
    /// the age CRC. Reopen the receipt after consumption. Never deliver
    /// twice, extend the lifetime, or mask a conflicting payload.
    #[test]
    fn clockless_local_custody_replay_restores_age_after_restart() {
        use crate::host_custody::Store;
        let opened = |age: u64, sequence: u64, payload: &[u8]| {
            let bundle = Bundle {
                source: Ipn(10, 1),
                destination: Ipn(50, 1),
                report_to: Some(Ipn(10, 0)),
                creation_time_ms: 0,
                sequence,
                lifetime_ms: 60_000,
                payload,
            };
            let base = bundle.encode_with_custody(1, 2, Ipn(40, 0));
            let offset = 1 + parse(&base).unwrap().primary.len();
            let mut wire = base[..offset].to_vec();
            let mut data = Vec::new();
            encode_uint(&mut data, 0, age);
            append_crc_block(&mut wire, 7, 3, 0, Crc::X25, &data);
            wire.extend_from_slice(&base[offset..]);
            let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
            unprotect_for_delivery(&key, &protect(&key, &wire).unwrap()).unwrap()
        };
        let mut suffix = [0u8; 16];
        bpsec_crypto::random(&mut suffix).unwrap();
        let path =
            std::env::temp_dir().join(format!("bp-local-age-{:032x}", u128::from_be_bytes(suffix)));
        let first = opened(5, 1, b"packet");
        let receipt = {
            let db = Store::open(&path).unwrap();
            db.accept_aged_delivery(&first, 0).unwrap();
            let frame = db.oldest().unwrap().unwrap();
            let time = db.receipt_time_ms(&frame).unwrap().unwrap();
            db.accept_aged_delivery(&opened(31000, 1, b"packet"), time + 31000)
                .unwrap();
            assert_eq!(&frame[16..], first);
            assert_eq!(db.oldest().unwrap(), Some(frame.clone()));
            db.release_local(&frame).unwrap();
            time
        };
        {
            let db = Store::open(&path).unwrap();
            assert!(db
                .accept_aged_delivery(&opened(30999, 1, b"packet"), receipt + 31000)
                .is_err());
            assert!(db
                .accept_aged_delivery(&opened(45000, 1, b"changed"), receipt + 32000)
                .is_err());
            // The failed conflicting admission must not advance the ledger.
            db.accept_aged_delivery(&opened(32000, 1, b"packet"), receipt + 32000)
                .unwrap();
            assert!(db
                .accept_aged_delivery(&opened(33000, 1, b"packet"), receipt + 60000)
                .is_err());
            assert!(db.oldest().unwrap().is_none());
            db.accept_aged_delivery(&opened(5, 2, b"packet"), receipt + 33000)
                .unwrap();
            assert!(db.oldest().unwrap().is_some());
        }
        std::fs::remove_file(path).unwrap();
    }

    /// A timestamped retry may advance age without changing the protected bytes.
    #[test]
    fn relay_custody_retry_preserves_original_assignment_when_age_advances() {
        let mut suffix = [0; 16];
        bpsec_crypto::random(&mut suffix).unwrap();
        let path = std::env::temp_dir().join(format!(
            "relay-age-retry-{:032x}",
            u128::from_be_bytes(suffix)
        ));
        let store = crate::relay_store::RelayStore::open(&path).unwrap();
        let downstream = CustodyTransfer {
            sequence_id: 8,
            sequence_number: 3,
            admin: Ipn(20, 0),
        };
        for creation_time_ms in [0, 1234] {
            let bundle = Bundle {
                source: Ipn(10, 1),
                destination: Ipn(50, 1),
                report_to: Some(Ipn(10, 0)),
                creation_time_ms,
                sequence: 1,
                lifetime_ms: 60_000,
                payload: b"retry",
            };
            let base = bundle.encode_with_custody(7, creation_time_ms, Ipn(10, 0));
            let offset = 1 + parse(&base).unwrap().primary.len();
            let mut wire = base[..offset].to_vec();
            append_crc_block(&mut wire, 7, 3, 0, Crc::X25, &[4]);
            wire.extend_from_slice(&base[offset..]);
            let wire = protect(
                &bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1,
                &wire,
            )
            .unwrap();
            let record = store.accept(&wire, downstream).unwrap();
            let retry = update_forwarding_blocks(&wire, 250).unwrap();
            let candidate = CustodyTransfer {
                sequence_number: 4,
                ..downstream
            };
            if creation_time_ms == 0 {
                assert!(store.find_retry(&retry, candidate).is_err());
                let signal = crate::custody::CustodySignal {
                    destination: None,
                    sequence_id: downstream.sequence_id,
                    accepted: true,
                    ranges: std::iter::once(3..=3).collect(),
                };
                assert!(store.acknowledge(&record, &[signal]).unwrap());
                let reopened = crate::relay_store::RelayStore::open(&path).unwrap();
                let (restored, accepted) = reopened.find_retry(&retry, candidate).unwrap().unwrap();
                assert!(accepted);
                assert_eq!(restored, record);
                assert!(reopened.pending().unwrap().is_empty());
                assert!(!matches_custody_retry(&retry, &wire, true).unwrap());
                let expired = update_forwarding_blocks(&wire, 60_000).unwrap();
                assert!(reopened.find_retry(&expired, candidate).is_err());
                let mut different = retry.clone();
                let last = different.len() - 2;
                different[last] ^= 1;
                assert!(reopened.find_retry(&different, candidate).is_err());
                assert_eq!(reopened.accepted().unwrap(), vec![record]);
            } else {
                let (recovered, accepted) = store.find_retry(&retry, candidate).unwrap().unwrap();
                assert!(!accepted);
                assert_eq!(recovered, record);
                assert!(!matches_custody_retry(&retry, &wire, false).unwrap());
            }
        }
        std::fs::remove_dir_all(path).unwrap();
    }

    /// Exercise the plain relay profile with a zero creation timestamp and both mutable blocks.
    #[test]
    fn plain_forwarding_applies_age_and_hop_limits() {
        let bundle = Bundle {
            source: Ipn(20, 1),
            destination: Ipn(40, 1),
            report_to: Some(Ipn(20, 1)),
            creation_time_ms: 0,
            sequence: 1,
            lifetime_ms: 10,
            payload: b"DTN",
        };
        let base = bundle.encode_with_primary_crc();
        let primary_end = 1 + parse(&base).unwrap().primary.len();
        let mut wire = base[..primary_end].to_vec();
        append_crc_block(&mut wire, 7, 2, 0, Crc::X25, &[4]);
        append_crc_block(&mut wire, 10, 3, 0, Crc::Crc32c, &[0x82, 2, 1]);
        wire.extend_from_slice(&base[primary_end..]);

        assert_eq!(bundle_age_ms(&wire), Ok(Some(4)));
        assert_eq!(bundle_age_ms(&base), Ok(None));
        let updated = prepare_plain_forwarding(&wire, 40, 6, 123).unwrap();
        let mut expected = base[..primary_end].to_vec();
        append_crc_block(&mut expected, 7, 2, 0, Crc::X25, &[10]);
        append_crc_block(&mut expected, 10, 3, 0, Crc::Crc32c, &[0x82, 2, 2]);
        expected.extend_from_slice(&base[primary_end..]);
        assert_eq!(updated, expected);
        assert_eq!(
            prepare_plain_forwarding(&wire, 40, 7, 123),
            Err(LIFETIME_EXPIRED)
        );
        assert_eq!(
            prepare_plain_forwarding(&updated, 40, 0, 123),
            Err(HOP_LIMIT_EXCEEDED)
        );
        assert!(prepare_plain_forwarding(&base, 40, 0, 123).is_err());
    }

    /// Verify authentication fails independently for a key mismatch and ciphertext corruption.
    #[test]
    fn authentication_rejects_wrong_key_and_modified_ciphertext() {
        let plain = include_bytes!("../tests/fixtures/legacy-bpnode-data.cbor");
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let protected = protect(&key, plain).unwrap();
        assert_eq!(unprotect(&key, &protected).unwrap(), plain);
        assert_eq!(
            unprotect(
                &bpsec_crypto::SoftwareCryptoProvider::lab_vector(),
                &protected
            ),
            Err("payload authentication failed")
        );
        assert_eq!(unprotect(&key, plain), Err("missing BCB"));
        assert!(protect(&key, &protected).is_err());

        // Alter the CRC-free ciphertext to exercise GCM authentication.
        let layout = parse(&protected).unwrap();
        let start = layout.payload.as_ptr() as usize - protected.as_ptr() as usize;
        let payload_block = start - 7; // Five header bytes and a two-byte bstr header.
        let mut changed = protected[..payload_block].to_vec();
        let mut ciphertext = layout.payload.to_vec();
        ciphertext[0] ^= 1;
        append_payload(&mut changed, &ciphertext, Crc::None);
        assert_eq!(
            unprotect(&key, &changed),
            Err("payload authentication failed")
        );
    }
}

#[cfg(all(test, feature = "software"))]
mod rfc9173_tests {
    use super::*;

    /// Prevent a receiver from silently changing the selected CRC policy during decryption.
    #[test]
    fn ciphertext_crc_profiles_are_explicit_and_incompatible() {
        let plain = include_bytes!("../tests/fixtures/legacy-bpnode-data.cbor");
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let standard = protect_rfc9173(&key, plain).unwrap();
        let layout = parse(&standard).unwrap();
        assert_eq!(layout.payload_crc, Crc::None);
        assert_eq!(unprotect_rfc9173(&key, &standard).unwrap(), plain);
        assert_eq!(unprotect(&key, &standard).unwrap(), plain);
        // This historical variant carries a valid checksum over authentic ciphertext.
        let mut legacy =
            standard[..layout.payload.as_ptr() as usize - standard.as_ptr() as usize - 7].to_vec();
        append_payload(&mut legacy, layout.payload, Crc::X25);
        assert!(unprotect(&key, &legacy).is_err());
        let mut changed = standard;
        let payload_tail = changed.len() - 2;
        changed[payload_tail] ^= 1;
        assert_eq!(
            unprotect_rfc9173(&key, &changed),
            Err("payload authentication failed")
        );
    }
}

#[cfg(all(test, feature = "software"))]
mod forwarding_tests {
    use super::*;

    /// Rewrites custody and Hop Count without downgrading their CRC types.
    #[test]
    fn crc32c_survives_custody_hop_count_and_bcb_processing() {
        let subject = Bundle {
            destination: Ipn(50, 1),
            source: Ipn(10, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 300,
            sequence: 0,
            lifetime_ms: 60_000,
            payload: b"protected CRC-32C fixture",
        };
        let transfer = CustodyTransfer {
            sequence_id: 5,
            sequence_number: 0,
            admin: Ipn(20, 0),
        };
        let mut plain = subject.encode_with_custody_crc32c(transfer);
        let start = parse(&plain).unwrap().custody.unwrap().0;
        let mut hop = Vec::new();
        append_crc_block(&mut hop, 10, 3, 0, Crc::Crc32c, &[0x82, 10, 0]);
        plain.splice(start..start, hop);
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let protected = protect(&key, &plain).unwrap();
        let replacement = CustodyTransfer {
            admin: Ipn(30, 0),
            ..transfer
        };
        let (previous, outgoing) = replace_custody(&protected, replacement).unwrap();
        assert_eq!(previous, transfer);
        let forwarded = prepare_forwarding(&outgoing, 10, 300).unwrap();
        let layout = parse(&forwarded).unwrap();
        assert_eq!(layout.payload_crc, Crc::None);
        assert_eq!(layout.custody.unwrap().4, Crc::Crc32c);
        assert_eq!(layout.custody.unwrap().5, replacement);
        assert!(layout
            .extensions
            .iter()
            .any(|block| block.starts_with(&[0x86, 10, 3, 0, 2, 0x43, 0x82, 10, 1, 0x44])));
        assert_eq!(
            Bundle::decode_legacy_lab(&unprotect(&key, &forwarded).unwrap()).unwrap(),
            subject,
        );
        let ext = layout.extensions[0];
        let last_crc_byte = ext.as_ptr() as usize - forwarded.as_ptr() as usize + ext.len() - 1;
        let mut corrupt = forwarded;
        corrupt[last_crc_byte] ^= 1;
        assert_eq!(validate_reception(&corrupt), Err("invalid block CRC-32C"));
    }

    /// Checks unsupported-block precedence and authentication after removal.
    #[test]
    fn applies_unsupported_block_flags_without_changing_the_bcb_target() {
        let plain = include_bytes!("../tests/fixtures/legacy-bpnode-data.cbor");
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        // Remove Previous Node before inserting a fifth extension.
        let protected = update_forwarding_blocks(&protect(&key, plain).unwrap(), 0).unwrap();
        let layout = parse(&protected).unwrap();
        let start = layout.extensions[0].as_ptr() as usize - protected.as_ptr() as usize;
        let expected = Bundle::decode_legacy_lab(plain).unwrap();
        for flags in [0, 16, 4, 20] {
            let mut extension = Vec::new();
            append_crc_block(&mut extension, 192, 20, flags, Crc::X25, &[0xf6]);
            let mut wire = protected.clone();
            wire.splice(start..start, extension.iter().copied());
            if flags & 4 != 0 {
                assert_eq!(update_forwarding_blocks(&wire, 0), Err(BLOCK_UNSUPPORTED));
            } else {
                let forwarded = update_forwarding_blocks(&wire, 0).unwrap();
                assert_eq!(
                    parse(&forwarded)
                        .unwrap()
                        .extensions
                        .contains(&extension.as_slice()),
                    flags & 16 == 0
                );
                let recovered = unprotect(&key, &forwarded).unwrap();
                assert_eq!(Bundle::decode_legacy_lab(&recovered).unwrap(), expected);
            }
        }
    }

    /// Check that hop-by-hop processing preserves authentic endpoint ciphertext.
    #[test]
    fn mutable_blocks_update_without_invalidating_bcb() {
        let plain = include_bytes!("../tests/fixtures/legacy-bpnode-data.cbor");
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let wire = protect_rfc9173(&key, plain).unwrap();
        let forwarded = update_forwarding_blocks(&wire, 5).unwrap();
        let recovered = unprotect_rfc9173(&key, &forwarded).unwrap();
        let original = Bundle::decode_legacy_lab(plain).unwrap();
        assert_eq!(Bundle::decode_legacy_lab(&recovered).unwrap(), original);
        let layout = parse(&forwarded).unwrap();
        assert!(layout.extensions.iter().all(|block| block[1] != 6));
        assert!(layout
            .extensions
            .iter()
            .any(|block| block.starts_with(&[0x86, 7, 3, 0, 1, 0x42, 0x18, 0xce])));
        assert!(layout
            .extensions
            .iter()
            .any(|block| block.starts_with(&[0x86, 10, 4, 0, 1, 0x43, 0x82, 10, 2])));
        let mut wire = forwarded;
        for _ in 0..8 {
            wire = update_forwarding_blocks(&wire, 0).unwrap();
        }
        assert_eq!(
            update_forwarding_blocks(&wire, 0),
            Err("bundle hop limit exceeded")
        );
    }
}

#[cfg(all(test, feature = "software"))]
mod parameter_tests {
    use super::*;

    /// Removing optional AES and scope parameters leaves the full-scope GCM
    /// ciphertext authenticatable. Corrupting the tag still blocks delivery.
    #[test]
    fn authenticates_bcb_with_implicit_parameters() {
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let plain = include_bytes!("../tests/fixtures/legacy-bpnode-data.cbor");
        let original = protect(&key, plain).unwrap();
        let (_, asb) = parse(&original).unwrap().security.unwrap();
        let mut encoded = Vec::new();
        encode_uint(&mut encoded, 0x40, asb.len() as u64);
        let offset = asb.as_ptr() as usize - original.as_ptr() as usize;
        let mut compact = asb.to_vec();
        compact[9] = 0x81; // IV only
        compact.drain(25..31);
        let mut wire = original[..offset - encoded.len()].to_vec();
        encode_uint(&mut wire, 0x40, compact.len() as u64);
        wire.extend(&compact);
        let last_tag = wire.len() - 1;
        wire.extend(&original[offset + asb.len()..]);
        assert_eq!(
            unprotect(&key, &wire).unwrap(),
            unprotect(&key, &original).unwrap()
        );
        wire[last_tag] ^= 1;
        assert!(unprotect(&key, &wire).is_err());
    }

    /// The do-not-fragment bit is valid on an ordinary, unfragmented bundle.
    #[test]
    fn forwards_complete_bundle_with_fragmentation_prohibited() {
        let bundle = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 1,
            sequence: 0,
            lifetime_ms: 10000,
            payload: b"data",
        };
        let mut wire = vec![0x9f];
        bundle.append_primary(&mut wire, Crc::X25, 4);
        append_payload(&mut wire, bundle.payload, Crc::None);
        assert_eq!(prepare_plain_forwarding(&wire, 50, 0, 2).unwrap(), wire);
    }

    /// Check the explicit and omitted RFC 9173 AES/scope defaults and reject duplicates.
    #[test]
    fn bcb_reordered_and_implicit_parameters_match_pinned_policy() {
        for n in [7, 8, 12, 16, 17] {
            for extra in [
                vec![],
                vec![0x82, 4, 7, 0x82, 2, 3],
                vec![0x82, 2, 3, 0x82, 2, 3],
            ] {
                let mut asb = vec![
                    0x81,
                    1,
                    2,
                    3,
                    0x82,
                    2,
                    0x82,
                    10,
                    0,
                    0x81 + (extra.len() / 3) as u8,
                ];
                asb.extend(&extra);
                asb.extend([0x82, 1, 0x40 + n]);
                asb.extend(vec![0; n as usize]);
                asb.extend([0x81, 0x81, 0x82, 1, 0x50]);
                asb.extend([0; 16]);
                assert_eq!(
                    decode_bcb(&asb, 1, Ipn(10, 0)).is_ok(),
                    (8..=16).contains(&n) && extra.get(1) != Some(&2)
                );
            }
        }
    }
}

/// Read the destination after relay parsing, without decrypting the payload.
pub fn forwarding_destination(wire: &[u8]) -> Result<Ipn, &'static str> {
    Ok(parse_relay(wire)?.destination)
}

#[cfg(all(test, feature = "software"))]
mod boundary_tests {
    use super::*;
    // Obtain the fixed key used only for the security fixture.
    fn test_key() -> KeyHandle {
        bpsec_crypto::SoftwareCryptoProvider::generate(bpsec_crypto::Usage::Confidentiality)
            .unwrap()
    }
    // [T124] Suppress reports when forwarding to a null report address.
    #[test]
    fn null_report_destination_survives_protected_forwarding_without_generating_reports() {
        let bundle = Bundle {
            destination: Ipn(50, 1),
            source: Ipn(10, 1),
            report_to: None,
            creation_time_ms: 100,
            sequence: 1,
            lifetime_ms: 500,
            payload: b"null report destination",
        };
        let transfer = CustodyTransfer {
            sequence_id: 1,
            sequence_number: 0,
            admin: Ipn(10, 0),
        };
        let plain = bundle.encode_with_deletion_request(transfer, true);
        let key = test_key();
        let protected = protect(&key, &plain).unwrap();
        let (_, outgoing) = replace_custody(
            &protected,
            CustodyTransfer {
                admin: Ipn(20, 0),
                ..transfer
            },
        )
        .unwrap();
        let forwarded = prepare_forwarding(&outgoing, 1, 110).unwrap();
        let delivered = unprotect(&key, &forwarded).unwrap();
        assert_eq!(Bundle::decode_legacy_lab(&delivered).unwrap(), bundle);
        let policy = DeletionReportPolicy {
            sources: [bundle.source].into_iter().collect(),
            report_to_nodes: [0, 10].into_iter().collect(),
        };
        assert_eq!(
            requested_expiration_report(&forwarded, Ipn(20, 0), 601, 1, &policy),
            Ok(None)
        );
    }
    // [T122] Include BCB space in the native extension limit.
    #[test]
    fn enforces_native_extension_capacity_including_the_bcb() {
        let source =
            Bundle::decode_legacy_lab(include_bytes!("../tests/fixtures/legacy-bpnode-data.cbor"))
                .unwrap();
        let plain = source.encode_with_block_crcs();
        let offset = 1 + parse(&plain).unwrap().primary.len();
        let mut wire = plain;
        let key = test_key();
        for count in 1..=MAX_EXTENSIONS + 1 {
            let mut block = Vec::new();
            append_crc_block(&mut block, 192, 100 + count as u64, 0, Crc::X25, &[0]);
            wire.splice(offset..offset, block);
            match count.cmp(&MAX_EXTENSIONS) {
                std::cmp::Ordering::Less => {
                    let protected = protect(&key, &wire).unwrap();
                    assert_eq!(unprotect(&key, &protected).unwrap(), wire);
                }
                std::cmp::Ordering::Equal => {
                    assert_eq!(Bundle::decode_legacy_lab(&wire).unwrap(), source);
                    assert_eq!(protect(&key, &wire), Err("no extension slot for BCB"));
                }
                std::cmp::Ordering::Greater => {
                    assert_eq!(
                        Bundle::decode_legacy_lab(&wire),
                        Err("too many extension blocks")
                    );
                    assert_eq!(
                        update_forwarding_blocks(&wire, 0),
                        Err("too many extension blocks")
                    );
                }
            }
        }
    }
    // [T123] Preserve CRC-free extension bytes at a keyless relay.
    #[test]
    fn keyless_forwarding_preserves_crc_free_extension_encoding() {
        let subject =
            Bundle::decode_legacy_lab(include_bytes!("../tests/fixtures/legacy-bpnode-data.cbor"))
                .unwrap();
        let mut wire = subject.encode_with_block_crcs();
        let offset = 1 + parse(&wire).unwrap().primary.len();
        let previous = CustodyTransfer {
            admin: Ipn(10, 0),
            sequence_id: 1,
            sequence_number: 2,
        };
        let next = CustodyTransfer {
            admin: Ipn(20, 0),
            ..previous
        };
        let mut blocks = previous.encode(2, 0, Crc::None);
        append_crc_block(&mut blocks, 7, 3, 0, Crc::None, &[1]);
        append_crc_block(&mut blocks, 10, 4, 0, Crc::None, &[0x82, 10, 0]);
        wire.splice(offset..offset, blocks);
        let key = test_key();
        let protected = protect(&key, &wire).unwrap();
        validate_reception(&protected).unwrap();
        let (received, staged) = replace_custody(&protected, next).unwrap();
        assert_eq!(received, previous);
        let forwarded = update_forwarding_blocks(&staged, 4).unwrap();
        let plain = unprotect(&key, &forwarded).unwrap();
        assert_eq!(Bundle::decode_legacy_lab(&plain).unwrap(), subject);
        let layout = parse(&plain).unwrap();
        assert_eq!(layout.custody.unwrap().4, Crc::None);
        assert_eq!(layout.custody.unwrap().5, next);
        assert!(layout
            .extensions
            .contains(&[0x85, 7, 3, 0, 0, 1 + 0x40, 5].as_slice()));
        assert!(layout
            .extensions
            .contains(&[0x85, 10, 4, 0, 0, 0x43, 0x82, 10, 1].as_slice()));
    }
    // [T127] Reject number collisions and duplicate singletons before forwarding.
    #[test]
    fn rejects_colliding_numbers_and_duplicate_singletons_before_forwarding() {
        let source =
            Bundle::decode_legacy_lab(include_bytes!("../tests/fixtures/legacy-bpnode-data.cbor"))
                .unwrap();
        let plain = source.encode_with_block_crcs();
        let offset = 1 + parse(&plain).unwrap().primary.len();
        for (kind, first, second) in [
            (192, 2, 0),
            (192, 2, 1),
            (192, 2, 2),
            (6, 2, 3),
            (7, 2, 3),
            (10, 2, 3),
        ] {
            let mut blocks = Vec::new();
            for number in [first, second] {
                append_crc_block(&mut blocks, kind, number, 0, Crc::X25, &[0]);
            }
            let mut wire = plain.clone();
            wire.splice(offset..offset, blocks);
            assert!(Bundle::decode_legacy_lab(&wire).is_err());
            assert!(parse(&wire).is_err());
        }
    }
    // [BP10] Authenticate retained payload processing flags.
    #[test]
    fn payload_processing_flags_are_preserved_and_authenticated() {
        let source =
            Bundle::decode_legacy_lab(include_bytes!("../tests/fixtures/legacy-bpnode-data.cbor"))
                .unwrap();
        let mut wire = source.encode_with_block_crcs();
        let offset = 1 + parse(&wire).unwrap().primary.len();
        wire.truncate(offset);
        crate::bundle::append_payload(&mut wire, source.payload, 0x100, Crc::X25);
        let key = test_key();
        let protected = protect(&key, &wire).unwrap();
        assert_eq!(unprotect(&key, &protected).unwrap(), wire);
        let layout = parse(&protected).unwrap();
        let mut changed = protected[..offset].to_vec();
        let payload_start = layout.payload.as_ptr() as usize - protected.as_ptr() as usize;
        let prefix = &protected[offset..payload_start];
        let header = [0x85, 1, 1, 0x19, 1, 0, 0];
        let pos = prefix
            .windows(header.len())
            .rposition(|bytes| bytes == header)
            .unwrap();
        changed.extend(&prefix[..pos]);
        crate::bundle::append_payload(&mut changed, layout.payload, 0x101, Crc::None);
        assert_eq!(
            unprotect(&key, &changed),
            Err("payload authentication failed")
        );
    }
    // [T126] Protect CRC-free payloads in each supported encrypted profile.
    #[test]
    fn protects_crc_free_application_data_under_each_encrypted_target_profile() {
        let subject =
            Bundle::decode_legacy_lab(include_bytes!("../tests/fixtures/legacy-bpnode-data.cbor"))
                .unwrap();
        let key = test_key();
        let plain = subject.encode_with_primary_crc();
        let legacy = protect_legacy_crc(&key, &plain).unwrap();
        let standard = protect_rfc9173(&key, &plain).unwrap();
        assert_eq!(parse(&legacy).unwrap().payload_crc, Crc::X25);
        assert_eq!(parse(&standard).unwrap().payload_crc, Crc::None);
        assert_eq!(
            unprotect_legacy_crc(&key, &legacy).unwrap(),
            subject.encode_with_block_crcs()
        );
        assert_eq!(
            unprotect_rfc9173(&key, &standard).unwrap(),
            subject.encode_with_block_crcs()
        );
        assert!(unprotect_legacy_crc(&key, &standard).is_err());
        assert!(unprotect_rfc9173(&key, &legacy).is_err());
    }
}

// [SEC16] Enforce the ION payload layout before acceptance.
#[test]
fn mcdc_bpsec_policy() {
    crate::decision::observe(
        "ion_layout",
        |[mode_ok, timed, replicated, unchecksummed, secured, custody]| {
            ion_layout(mode_ok, timed, replicated, unchecksummed, secured, custody)
        },
        &[62],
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
    // [T472] Match prior protected data to its custody subject.
    #[test]
    fn prior_ciphertext_requires_exact_custody_subject() {
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let pair = EndpointPair::DEFAULT;
        let mut b = sample();
        let plain = b.encode_with_custody(7, 1, Ipn(10, 0));
        let protected = protect(&key, &plain).unwrap();
        let retry = |wire: &[u8]| validate_protected_retry(&key, wire, &protected, pair);
        retry(&plain).unwrap();
        assert!(retry(&b.encode_with_custody(7, 2, Ipn(10, 0))).is_err());
        b.sequence += 1;
        assert!(retry(&b.encode_with_custody(7, 1, Ipn(10, 0))).is_err());
        let a = sample().encode_with_payload_flags(0);
        let sealed = protect(&key, &a).unwrap();
        assert!(protected_custody_metadata(&sealed).is_err());
        let other = sample().encode_with_payload_flags(4);
        assert!(validate_protected_retry(&key, &other, &sealed, pair).is_err());
        assert!(prepare_plain_forwarding(&a, 51, 0, 2).is_err());
        assert!(prepare_plain_forwarding(&a, 50, 0, 2).is_ok());
        assert!(delivery_age(&a).is_err());
        assert!(delivery_age(
            &Bundle {
                creation_time_ms: 0,
                ..sample()
            }
            .encode_with_custody(7, 1, Ipn(10, 0))
        )
        .is_err());
    }
    // [T475] Check ASB policy and security result encoding.
    #[test]
    fn security_result_and_asb_policy() {
        for id in [Ipn(9, 1), Ipn(10, 0)] {
            assert!(decode_transit_asb(&[], id, Ipn(50, 1), &[]).is_err());
        }
        let head = [0x81, 1, 2, 1, 0x82, 2, 0x82, 10, 0];
        assert!(asb_parameters(&mut head.as_slice(), 1, 2, Ipn(0, 0)).is_err());
        let src = Ipn(10, 0);
        for params in [
            vec![0x80],
            vec![0x82, 0x82, 1, 0x40, 0x82, 1, 0x40],
            vec![0x82, 0x82, 4, 7, 0x82, 4, 7],
        ] {
            assert!(bcb_fields(&[&head[..], &params].concat(), 1, src).is_err());
        }
        for n in [15u8, 16, 17] {
            let mut result = vec![0x81, 0x81, 0x82, 1, 0x40 + n];
            result.extend(vec![0; n.into()]);
            assert_eq!(detached_tag(&result).is_ok(), n == 16);
            result.push(0);
            assert!(security_result(&mut result.as_slice()).is_err());
        }
        assert!(check_bcb_policy(Some(&[1; 12]), Some(1), Some(7)).is_err());
    }
    // [T471] Require exact consumption of ION metadata.
    #[test]
    fn ion_metadata_is_consumed_exactly() {
        let prev = [0x85, 6, 2, 16, 0, 0x45, 0x82, 2, 0x82, 10, 0];
        let qos = [0x85, 0x18, 193, 3, 1, 0, 0x45, 0x84, 0, 1, 0, 0];
        let age = [0x85, 7, 4, 1, 0, 0x41, 2];
        let valid = [prev.as_slice(), &qos, &age];
        validate_ion_extensions(&valid).unwrap();
        for i in 0..3 {
            let mut changed = valid;
            let mut padded = valid[i].to_vec();
            padded.push(0);
            changed[i] = &padded;
            assert!(validate_ion_extensions(&changed).is_err());
        }
        let mut zero = prev;
        zero[9] = 0;
        assert!(ion_previous(&mut zero.as_slice(), 2).is_err());
        let mut extra = prev.to_vec();
        extra[5] += 1;
        extra.push(0);
        assert!(ion_previous(&mut extra.as_slice(), 2).is_err());
        assert!(ion_age(&mut &[0x85, 7, 4, 1, 0, 0x42, 0, 1][..]).is_err());
        for x in [&[0x82, 0, 0][..], &[0x82, 0x19, 1, 0, 1]] {
            assert!(hop_fields(&mut { x }).is_err());
        }
    }
    /// [T625] Deny reports about a zero source even if both lists explicitly include it.
    #[test]
    fn report_policy_rejects_zero_origin() {
        let transfer = CustodyTransfer {
            admin: Ipn(10, 0),
            sequence_id: 5,
            sequence_number: 9,
        };
        let policy = DeletionReportPolicy {
            sources: [Ipn(0, 1), Ipn(10, 1)].into(),
            report_to_nodes: [10].into(),
        };
        for node in [10, 0] {
            let subject = Bundle {
                source: Ipn(node, 1),
                ..sample()
            };
            let wire = subject.encode_with_deletion_request(transfer, true);
            let report = requested_expiration_report(&wire, Ipn(20, 0), 70000, 2, &policy).unwrap();
            assert_eq!(report.is_some(), node == 10);
        }
    }

    /// [T626] Read only the routing metadata from a combined protected custody frame.
    /// A plain custody block or a protected frame without custody cannot substitute.
    #[test]
    fn combined_custody_requires_both_layers() {
        let (mac, key) = bpsec_crypto::SoftwareCryptoProvider::relay_vectors();
        let bundle = sample();
        let source = Ipn(10, 0);
        let mut sealed =
            crate::experimental_combined::seal(&bundle.encode(), &mac, &key, source).unwrap();
        let offset = crate::experimental_combined::relay_extension_offset(&sealed, source).unwrap();
        let transfer = CustodyTransfer {
            admin: source,
            sequence_id: 7,
            sequence_number: 1,
        };
        let plain = bundle.encode_with_custody(7, 1, source);
        for wire in [&plain, &sealed] {
            assert_eq!(
                protected_custody_metadata(wire).unwrap_err(),
                "expected a protected custody bundle"
            );
        }
        sealed.splice(offset..offset, transfer.encode(5, 0, Crc::X25));
        let metadata = protected_custody_metadata(&sealed).unwrap();
        assert_eq!(metadata.source, bundle.source);
        assert_eq!(metadata.destination, bundle.destination);
        assert_eq!(metadata.sequence, bundle.sequence);
        assert!(metadata.payload.is_empty());
        assert_eq!(custody_transfer(&sealed), Ok(Some(transfer)));
        let (opened, _) =
            crate::experimental_combined::open_for_delivery(&sealed, &mac, &key, source).unwrap();
        assert_eq!(Bundle::decode(&opened).unwrap(), bundle);
    }

    // [T470] Check deletion report authority and time selection.
    #[test]
    fn deletion_authority_and_time_selection() {
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let ct = CustodyTransfer {
            admin: Ipn(10, 0),
            sequence_id: 1,
            sequence_number: 1,
        };
        let policy = DeletionReportPolicy {
            sources: [Ipn(10, 1)].into(),
            report_to_nodes: [10].into(),
        };
        for timed in [true, false] {
            let b = sample();
            let wire = b.encode_with_deletion_request(ct, timed);
            assert!(prepare_plain_forwarding(&wire, 50, 0, 2).is_err());
            let sealed = protect(&key, &wire).unwrap();
            let ask = |policy: &DeletionReportPolicy| {
                requested_expiration_report(&sealed, Ipn(20, 0), 70000, 2, policy)
            };
            assert!(ask(&policy).unwrap().is_some());
            let blocked = DeletionReportPolicy {
                sources: policy.sources.clone(),
                report_to_nodes: Default::default(),
            };
            assert!(ask(&blocked).unwrap().is_none());
        }
        let plain = sample().encode_with_custody(7, 1, Ipn(10, 0));
        let wire = protect(&key, &plain).unwrap();
        assert!(
            requested_expiration_report(&wire, Ipn(20, 0), 70000, 2, &policy)
                .unwrap()
                .is_none()
        );
    }
    // [T473] Enforce lifetime bounds when normalizing retry age.
    #[test]
    fn retry_age_normalization_and_lifetime() {
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        for time in [0, 1] {
            let b = Bundle {
                creation_time_ms: time,
                lifetime_ms: 10,
                ..sample()
            };
            let base = b.encode_with_custody(1, 2, Ipn(10, 0));
            let offset = 1 + parse(&base).unwrap().primary.len();
            for age in [vec![4], vec![11], vec![4, 0]] {
                let mut wire = base[..offset].to_vec();
                append_crc_block(&mut wire, 7, 3, 0, Crc::X25, &age);
                wire.extend_from_slice(&base[offset..]);
                let sealed = protect(&key, &wire).unwrap();
                assert_eq!(bundle_age_ms(&sealed).is_ok(), age.len() == 1);
                assert_eq!(transit_age(&sealed).is_ok(), age == [4]);
                let norm = normalize_retry_age(&sealed);
                if time == 0 {
                    assert!(norm.unwrap().is_none())
                } else if age.len() == 1 {
                    assert_eq!(norm.unwrap().unwrap().1, u64::from(age[0]));
                } else {
                    assert!(norm.is_err());
                }
            }
        }
    }
    // [T474] Apply bundle size limits including protection overhead.
    #[test]
    fn security_overhead_counts_toward_wire_limit() {
        let payload = vec![0; LIMIT - 90];
        let plain = Bundle {
            payload: &payload,
            ..sample()
        }
        .encode_with_crc32c();
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        assert!(plain.len() < LIMIT);
        assert!(protected_len_for_pair(&plain, EndpointPair::DEFAULT).is_err());
        assert!(protect(&key, &plain).is_err());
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
mod mission_checks {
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
    // [T515] Require valid endpoint and age fields before plaintext dispatch and parse the combined transit layout.
    #[test]
    fn plain_dispatch_authority_and_age() {
        for (src, dest) in [(10, 50), (0, 50), (10, 0)] {
            let b = Bundle {
                source: Ipn(src, 1),
                destination: Ipn(dest, 1),
                ..sample()
            };
            let wire = b.encode_with_block_crcs();
            assert_eq!(
                prepare_plain_forwarding(&wire, dest, 0, 2).is_ok(),
                src != 0 && dest != 0
            );
        }
        let report = sample().encode_with_expiration_reporting();
        assert!(prepare_plain_forwarding(&report, 50, 0, 2).is_err());
        let plain = sample().encode_with_block_crcs();
        let end = 1 + parse(&plain).unwrap().primary.len();
        let mut trailing = plain[..end].to_vec();
        append_crc_block(&mut trailing, 7, 2, 0, Crc::X25, &[1, 0]);
        trailing.extend_from_slice(&plain[end..]);
        assert_eq!(
            prepare_plain_forwarding(&trailing, 50, 1, 2),
            Err("trailing forwarding block data")
        );
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let mac = bpsec_crypto::SoftwareCryptoProvider::rfc9173_a1();
        let sealed = crate::experimental_combined::seal(
            &sample().encode_with_crc32c(),
            &mac,
            &key,
            Ipn(10, 0),
        )
        .unwrap();
        assert!(transit_age(&sealed).unwrap().is_none());
    }
    // [T514] Reject duplicate mutable ages in both downstream layout checks.
    #[test]
    fn forwarding_rejects_duplicate_age_defensively() {
        let plain = Bundle {
            creation_time_ms: 0,
            ..sample()
        }
        .encode_with_block_crcs();
        let end = 1 + parse(&plain).unwrap().primary.len();
        let mut wire = plain[..end].to_vec();
        append_crc_block(&mut wire, 7, 2, 0, Crc::X25, &[1]);
        wire.extend_from_slice(&plain[end..]);
        assert_eq!(delivery_age(&wire).unwrap().value, 1);
        // The public parser already rejects repeated age blocks. Exercise
        // the downstream invariant independently using a parsed local layout.
        let duplicate = || {
            let mut layout = parse_blocks(&wire, Mode::Plain, None).unwrap();
            layout.extensions.push(layout.extensions[0]);
            layout
        };
        assert!(mutable_age(&wire, duplicate()).is_err());
        assert_eq!(
            rewrite_forwarding_layout(&wire, duplicate(), 0, Some(1)),
            Err("duplicate mutable forwarding block")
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
    // Build a representative input for the surrounding protocol checks.
    fn sample() -> Bundle<'static> {
        Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 1,
            sequence: 2,
            lifetime_ms: 60000,
            payload: b"data",
        }
    }
    // [T561] Reject a replacement custody block that expands an opaque bundle past the configured wire limit.
    #[test]
    fn custody_growth_stops_at_wire_limit() {
        let transfer = CustodyTransfer {
            sequence_id: 1,
            sequence_number: 1,
            admin: Ipn(10, 0),
        };
        let (_, key) = bpsec_crypto::SoftwareCryptoProvider::relay_vectors();
        let protected = protect(&key, &sample().encode_with_custody(1, 1, transfer.admin)).unwrap();
        // Resize the opaque payload of a structural forwarding fixture. The
        // relay has no key and must reject excessive growth before publication.
        let layout = parse_relay(&protected).unwrap();
        let start = layout.payload.as_ptr() as usize - protected.as_ptr() as usize;
        let mut wire = protected[..start - 1].to_vec();
        let length = LIMIT - wire.len() - 6;
        wire.push(0x5a);
        wire.extend_from_slice(&(length as u32).to_be_bytes());
        wire.resize(LIMIT - 1, 0);
        wire.push(0xff);
        let changed = CustodyTransfer {
            sequence_number: u64::MAX,
            ..transfer
        };
        assert_eq!(
            replace_custody(&wire, changed),
            Err("rewritten bundle exceeds lab limit")
        );
        assert_eq!(replace_custody(&wire, transfer).unwrap().1, wire);
    }
    /// [T634] Reject duplicate age on the wire and a repeated extension reference
    /// at both internal consumers. A single age must still be visible and normalizable.
    #[test]
    fn duplicate_age_is_not_a_retry() {
        let plain = sample().encode_with_block_crcs();
        let start = 1 + parse(&plain).unwrap().primary.len();
        let mut wire = plain[..start].to_vec();
        append_crc_block(&mut wire, 7, 2, 0, Crc::X25, &[13]);
        wire.extend_from_slice(&plain[start..]);
        assert_eq!(bundle_age_ms(&wire), Ok(Some(13)));
        assert_eq!(normalize_retry_age(&wire).unwrap().unwrap().1, 13);
        let repeated = || {
            let mut layout = parse_relay(&wire).unwrap();
            layout.extensions.push(layout.extensions[0]);
            layout
        };
        assert_eq!(
            advertised_age(repeated()),
            Err("invalid or duplicate Bundle Age")
        );
        assert_eq!(
            normalize_parsed_age(&wire, repeated()),
            Err("invalid or duplicate Bundle Age")
        );
        let mut duplicate = plain[..start].to_vec();
        append_crc_block(&mut duplicate, 7, 3, 0, Crc::X25, &[13]);
        duplicate.extend_from_slice(&wire[start..]);
        assert_eq!(
            bundle_age_ms(&duplicate),
            Err("duplicate singleton canonical block")
        );
        assert_eq!(
            normalize_retry_age(&duplicate),
            Err("duplicate singleton canonical block")
        );
    }

    /// [T635] A second assignment cannot replace an established custodian.
    /// Verify the original span and every field survive both conflict and bad data.
    #[test]
    fn custody_slot_preserves_first_assignment() {
        let frame = sample().encode_with_custody(7, 1, Ipn(10, 0));
        let original = parse_relay(&frame).unwrap().custody.unwrap();
        let (start, end, number, flags, crc, _) = original;
        let mut fields = &frame[start + 1..end];
        for _ in 0..4 {
            decode_uint(&mut fields, 0).unwrap();
        }
        let data = bytes(&mut fields).unwrap();
        let mut slot = None;
        assert!(record_custody_location(&mut slot, start..end, number, flags, crc, &[]).is_err());
        assert!(slot.is_none());
        record_custody_location(&mut slot, start..end, number, flags, crc, data).unwrap();
        assert_eq!(slot, Some(original));
        assert_eq!(
            record_custody_location(&mut slot, 0..1, 9, flags, crc, data),
            Err("duplicate custody block")
        );
        assert_eq!(slot, Some(original));
    }

    // [T562] Exercise age normalization and reject duplicate custody and security blocks.
    #[test]
    fn administrative_age_and_extension_boundaries() {
        let b = sample();
        let plain = b.encode_with_block_crcs();
        let start = parse(&plain).unwrap().primary.len() + 1;
        for crc in [Crc::X25, Crc::None] {
            let mut wire = plain[..start].to_vec();
            append_crc_block(&mut wire, 7, 2, 0, crc, &[3]);
            wire.extend_from_slice(&plain[start..]);
            assert_eq!(bundle_age_ms(&wire), Ok(Some(3)));
            assert_eq!(normalize_retry_age(&wire).unwrap().unwrap().1, 3);
        }
        let mut clockless = Bundle {
            creation_time_ms: 0,
            ..sample()
        }
        .encode_with_custody(1, 2, Ipn(10, 0));
        assert_eq!(
            delivery_age(&clockless).err(),
            Some("security or custody block requires the protected profile")
        );
        let second = CustodyTransfer {
            sequence_id: 1,
            sequence_number: 3,
            admin: Ipn(10, 0),
        }
        .encode(4, 0, Crc::X25);
        let end = parse_relay(&clockless).unwrap().primary.len() + 1;
        clockless.splice(end..end, second);
        assert!(parse_relay(&clockless).is_err());
        for (kind, flags, mode) in [(11, 0, Mode::IonBib), (12, 1, Mode::OpenBcb)] {
            let mut wire = plain[..start].to_vec();
            for n in [2, 3] {
                append_crc_block(&mut wire, kind, n, flags, Crc::None, &[1]);
            }
            wire.extend_from_slice(&plain[start..]);
            assert!(parse_blocks(&wire, mode, None).is_err());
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
    /// [T627] Preserve the exact ION primary representation required by this profile.
    /// Both forms decode to the same EIDs and have valid, recomputed CRCs.
    #[test]
    fn ion_primary_representation_is_pinned() {
        let b = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 1,
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"x",
        };
        for explicit in [false, true] {
            let mut wire = vec![0x9f];
            b.append_primary_with_forms(
                &mut wire,
                Crc::X25,
                REPORT_STATUS_TIME,
                [explicit, false, false],
            );
            wire.extend([0x85, 6, 2, 16, 0, 0x45, 0x82, 2, 0x82, 10, 0]);
            wire.extend([0x85, 0x18, 193, 3, 1, 0, 0x45, 0x84, 0, 1, 0, 0]);
            wire.extend([0x85, 7, 4, 1, 0, 0x41, 2]);
            append_crc_block(&mut wire, 11, 5, 0, Crc::None, &[1]);
            wire.extend([0x85, 1, 1, 1, 0, 0x41, 1, 0xff]);
            let parsed = parse_blocks(&wire, Mode::IonBib, None);
            assert_eq!(parsed.err(), explicit.then_some("noncanonical ION primary"));
        }
    }

    // [T577] Bound Bundle Age growth during forwarding and reject invalid ION endpoint identity or flags.
    #[test]
    fn reject_forwarding_growth_and_unexpected_ion_identity() {
        let b = Bundle {
            source: Ipn(11, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 1,
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"science",
        };
        let (key, _) = bpsec_crypto::SoftwareCryptoProvider::relay_vectors();
        for flags in [REPORT_STATUS_TIME, 0] {
            let mut wire = vec![0x9f];
            b.append_primary(&mut wire, Crc::X25, flags);
            wire.extend([0x85, 6, 2, 16, 0, 0x45, 0x82, 2, 0x82, 10, 0]);
            wire.extend([0x85, 0x18, 193, 3, 1, 0, 0x45, 0x84, 0, 1, 0, 0]);
            wire.extend([0x85, 7, 4, 1, 0, 0x41, 2]);
            append_crc_block(&mut wire, 11, 5, 0, Crc::None, &[1]);
            wire.extend([0x85, 1, 1, 1, 0, 0x41, 1, 0xff]);
            assert_eq!(
                open_ion_bib(&key, &wire),
                Err(if flags == 0 {
                    "unsupported ION payload layout"
                } else {
                    "unexpected BIB application endpoints"
                })
            );
        }
        let mut wire = vec![0x9f];
        b.append_primary(&mut wire, Crc::X25, 0);
        append_crc_block(&mut wire, 7, 2, 0, Crc::None, &[23]);
        let size = LIMIT - wire.len() - 11;
        wire.extend([0x85, 1, 1, 0, 0, 0x5a]);
        wire.extend((size as u32).to_be_bytes());
        wire.resize(LIMIT - 1, 0);
        wire.push(0xff);
        assert_eq!(wire.len(), LIMIT);
        assert_eq!(bundle_age_ms(&wire), Ok(Some(23)));
        assert!(update_forwarding_blocks(&wire, 0).is_ok());
        assert_eq!(
            update_forwarding_blocks(&wire, 1),
            Err("forwarded bundle exceeds lab limit")
        );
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
    // [T588] Refuse a clockless plain delivery image that retains its custody extension.
    #[test]
    fn local_age_rejects_residual_custody_metadata() {
        let bundle = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 0,
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"relay",
        };
        let mut wire = bundle.encode_with_custody(1, 2, Ipn(20, 0));
        let offset = 1 + parse(&wire).unwrap().primary.len();
        wire.splice(offset..offset, [0x85, 7, 3, 0, 0, 0x41, 13]);
        assert_eq!(bundle_age_ms(&wire), Ok(Some(13)));
        // Pass the relay layout to the local consumer to simulate incomplete
        // handoff. Plain wire admission below still rejects custody independently.
        let layout = parse_relay(&wire).unwrap();
        assert_eq!(
            local_delivery_age(&wire, layout).err(),
            Some("expected clockless local data without custody metadata")
        );
        let mut local = bundle.encode();
        let at = 1 + parse(&local).unwrap().primary.len();
        local.splice(at..at, [0x85, 7, 3, 0, 0, 0x41, 13]);
        assert_eq!(delivery_age(&local).unwrap().value, 13);
        assert_eq!(
            delivery_age(&wire).err(),
            Some("security or custody block requires the protected profile")
        );
    }
}
