//! Safe, fixed-length bindings for OpenSSL 3.5 ML-KEM-768.
use foreign_types::ForeignType;
use openssl::{
    pkey::{KeyType, PKey, Private, Public},
    pkey_ctx::PkeyCtx,
};
use std::{error::Error, ffi::c_void, ptr};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, Box<dyn Error>>;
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
/// Encapsulate with a validated ML-KEM-768 key.
pub fn encapsulate(kem: &PKey<Public>, ciphertext: &mut [u8; 1088]) -> Result<Zeroizing<[u8; 32]>> {
    if !kem.is_a(KeyType::ML_KEM_768) {
        return Err("wrong KEM type".into());
    }
    let ctx = PkeyCtx::new(kem)?;
    let c = ctx.as_ptr().cast();
    let mut secret = Zeroizing::new([0u8; 32]);
    let (mut n, mut m) = (1088usize, 32usize);
    // SAFETY: ctx owns a live ML-KEM-768 context. The two disjoint output
    // buffers exactly match the fixed FIPS 203 ciphertext and secret sizes.
    let ok = unsafe {
        EVP_PKEY_encapsulate_init(c, ptr::null()) > 0
            && EVP_PKEY_encapsulate(
                c,
                ciphertext.as_mut_ptr(),
                &mut n,
                secret.as_mut_ptr(),
                &mut m,
            ) > 0
    };
    if !ok || n != 1088 || m != 32 {
        return Err("encapsulation failed".into());
    }
    Ok(secret)
}

/// Decapsulate with a validated ML-KEM-768 key.
pub fn decapsulate(kem: &PKey<Private>, ciphertext: &[u8; 1088]) -> Result<Zeroizing<[u8; 32]>> {
    if !kem.is_a(KeyType::ML_KEM_768) {
        return Err("wrong KEM type".into());
    }
    let ctx = PkeyCtx::new(kem)?;
    let c = ctx.as_ptr().cast();
    let mut secret = Zeroizing::new([0u8; 32]);
    let mut m = secret.len();
    // SAFETY: verified fixed-length input, live typed context, 32-byte output.
    let ok = unsafe {
        EVP_PKEY_decapsulate_init(c, ptr::null()) > 0
            && EVP_PKEY_decapsulate(c, secret.as_mut_ptr(), &mut m, ciphertext.as_ptr(), 1088) > 0
    };
    if !ok || m != 32 {
        return Err("decapsulation failed".into());
    }
    Ok(secret)
}
