//! BPK1 fixed five-node transfer profile. Requires OpenSSL 3.5.
use foreign_types::ForeignType;
use openssl::{
    md::Md,
    pkey::{Id, KeyType, PKey},
    pkey_ctx::PkeyCtx,
    sha::sha256,
    sign::{Signer, Verifier},
};
use std::{error::Error, ffi::c_void, fs, ptr};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
/// Wire length in bytes including the 88-byte header, ciphertext and signature.
pub const SIZE: usize = 4485;
const SIGNED: usize = 1176;
const PREFIX: &[u8] = b"BPK1\x0a\x01\x32\x01";

// openssl 0.10.82 does not yet wrap the EVP KEM operations.
extern "C" {
    /// Initialize encapsulation on a live recipient public-key context.
    fn EVP_PKEY_encapsulate_init(c: *mut c_void, p: *const c_void) -> i32;
    /// Initialize decapsulation on a live recipient private-key context.
    fn EVP_PKEY_decapsulate_init(c: *mut c_void, p: *const c_void) -> i32;
    /// Write ciphertext and secret into disjoint caller buffers with in/out lengths.
    fn EVP_PKEY_encapsulate(
        c: *mut c_void,
        ct: *mut u8,
        n: *mut usize,
        s: *mut u8,
        m: *mut usize,
    ) -> i32;
    /// Recover the shared secret from a verified fixed-size ciphertext.
    fn EVP_PKEY_decapsulate(
        c: *mut c_void,
        s: *mut u8,
        m: *mut usize,
        ct: *const u8,
        n: usize,
    ) -> i32;
}

/// Bind the session to both public keys in DER form and the fixed endpoint pair.
fn header(session: &[u8; 16], sign: &[u8], kem: &[u8]) -> Vec<u8> {
    [PREFIX, session, &sha256(sign), &sha256(kem)].concat()
}

/// Derive separate 32-byte AES and 64-byte HMAC keys. The caller must supply at least SIGNED bytes.
fn derive(secret: &[u8; 32], packet: &[u8]) -> Result<Vec<u8>> {
    let mut keys = vec![0; 96];
    let salt = sha256(&packet[..SIGNED]);
    let (aes, bib) = keys.split_at_mut(32);
    for (label, out) in [("BPK1/AES-256-GCM", aes), ("BPK1/HMAC-SHA-512", bib)] {
        let mut k = PkeyCtx::new_id(Id::HKDF)?;
        k.derive_init()?;
        k.set_hkdf_md(Md::sha256())?;
        k.set_hkdf_salt(&salt)?;
        k.set_hkdf_key(secret)?;
        k.add_hkdf_info(label.as_bytes())?;
        if k.derive(Some(out))? != out.len() {
            return Err("short HKDF output".into());
        }
    }
    Ok(keys)
}

/// Sign a fresh encapsulation using the provisioned source identity. Persist both outputs privately before use.
pub fn create(session: &[u8; 16]) -> Result<(Vec<u8>, Vec<u8>)> {
    let sign = PKey::private_key_from_pem(&fs::read("sign.pem")?)?;
    let kem = PKey::public_key_from_pem(&fs::read("kem.pub")?)?;
    if !sign.is_a(KeyType::ML_DSA_65) || !kem.is_a(KeyType::ML_KEM_768) {
        return Err("wrong BPK1 key type".into());
    }
    let mut packet = header(
        session,
        &sign.public_key_to_der()?,
        &kem.public_key_to_der()?,
    );
    packet.resize(SIGNED, 0);
    let ctx = PkeyCtx::new(&kem)?;
    let c = ctx.as_ptr().cast();
    let mut secret = [0u8; 32];
    let (mut n, mut m) = (1088usize, 32usize);
    // SAFETY: ctx owns a live ML-KEM-768 context. The two disjoint output
    // buffers exactly match the fixed FIPS 203 ciphertext and secret sizes.
    let ok = unsafe {
        EVP_PKEY_encapsulate_init(c, ptr::null()) > 0
            && EVP_PKEY_encapsulate(
                c,
                packet[88..].as_mut_ptr(),
                &mut n,
                secret.as_mut_ptr(),
                &mut m,
            ) > 0
    };
    if !ok || n != 1088 || m != 32 {
        return Err("encapsulation failed".into());
    }
    let sig = Signer::new_without_digest(&sign)?.sign_oneshot_to_vec(&packet)?;
    if sig.len() != 3309 {
        return Err("wrong signature size".into());
    }
    packet.extend(sig);
    let keys = derive(&secret, &packet)?;
    Ok((packet, keys))
}

/// Verify the exact transcript against the pinned source and current session before decapsulating.
pub fn open(session: &[u8; 16], packet: &[u8]) -> Result<Vec<u8>> {
    let sign = PKey::public_key_from_pem(&fs::read("sign.pub")?)?;
    let kem = PKey::private_key_from_pem(&fs::read("kem.pem")?)?;
    if !sign.is_a(KeyType::ML_DSA_65)
        || !kem.is_a(KeyType::ML_KEM_768)
        || packet.len() != SIZE
        || packet[..88]
            != header(
                session,
                &sign.public_key_to_der()?,
                &kem.public_key_to_der()?,
            )
        || !Verifier::new_without_digest(&sign)?
            .verify_oneshot(&packet[SIGNED..], &packet[..SIGNED])?
    {
        return Err("invalid BPK1 signature, identity or session".into());
    }
    let ctx = PkeyCtx::new(&kem)?;
    let c = ctx.as_ptr().cast();
    let mut secret = [0u8; 32];
    let mut m = secret.len();
    // SAFETY: verified fixed-length input, live typed context, 32-byte output.
    let ok = unsafe {
        EVP_PKEY_decapsulate_init(c, ptr::null()) > 0
            && EVP_PKEY_decapsulate(
                c,
                secret.as_mut_ptr(),
                &mut m,
                packet[88..SIGNED].as_ptr(),
                1088,
            ) > 0
    };
    if !ok || m != 32 {
        return Err("decapsulation failed".into());
    }
    derive(&secret, packet)
}

/// Recheck both pinned keys and the signed transcript before forwarding saved frames.
/// The signature excludes the local key cache and timestamp. The caller must
/// protect the complete state against substitution and disclosure at rest.
pub fn check_source(session: &[u8; 16], state: &[u8]) -> Result<()> {
    let sign = PKey::private_key_from_pem(&fs::read("sign.pem")?)?;
    let kem = PKey::public_key_from_pem(&fs::read("kem.pub")?)?;
    if state.len() != SIZE + 104
        || !sign.is_a(KeyType::ML_DSA_65)
        || !kem.is_a(KeyType::ML_KEM_768)
        || state[..88]
            != header(
                session,
                &sign.public_key_to_der()?,
                &kem.public_key_to_der()?,
            )
        || !Verifier::new_without_digest(&sign)?
            .verify_oneshot(&state[SIGNED..SIZE], &state[..SIGNED])?
    {
        return Err("stale or invalid BPK1 source package".into());
    }
    Ok(())
}
