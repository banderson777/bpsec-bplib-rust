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
mod provider {
    use super::c_void;
    extern "C" {
        /// Initialize encapsulation on a live recipient public-key context.
        pub(super) fn EVP_PKEY_encapsulate_init(c: *mut c_void, p: *const c_void) -> i32;
        /// Initialize decapsulation on a live recipient private-key context.
        pub(super) fn EVP_PKEY_decapsulate_init(c: *mut c_void, p: *const c_void) -> i32;
        /// Write ciphertext and secret into disjoint caller buffers with in/out lengths.
        pub(super) fn EVP_PKEY_encapsulate(
            c: *mut c_void,
            ct: *mut u8,
            n: *mut usize,
            s: *mut u8,
            m: *mut usize,
        ) -> i32;
        /// Recover the shared secret from a verified fixed-size ciphertext.
        pub(super) fn EVP_PKEY_decapsulate(
            c: *mut c_void,
            s: *mut u8,
            m: *mut usize,
            ct: *const u8,
            n: usize,
        ) -> i32;
    }
}
#[cfg(not(test))]
use provider::*;
#[cfg(test)]
use qualification::*;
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

// Only unit tests introduce the controlled provider boundary. The library
// and integration binaries bind directly to the OpenSSL functions above.
#[cfg(test)]
#[allow(non_snake_case)]
mod qualification {
    use super::{c_void, provider};
    use std::cell::Cell;

    /// Inject only failures and short output lengths. Never turn a provider error into success.
    #[derive(Clone, Copy, PartialEq)]
    enum Failure {
        None,
        Init,
        Operation,
        Ciphertext,
        Secret,
    }
    thread_local! {
        static FAILURE: Cell<Failure> = const { Cell::new(Failure::None) };
    }

    /// Simulate failed setup or pass the original arguments to the real provider.
    pub(super) unsafe fn EVP_PKEY_encapsulate_init(c: *mut c_void, p: *const c_void) -> i32 {
        if FAILURE.get() == Failure::Init {
            return 0;
        }
        // SAFETY: this wrapper preserves the caller's live context and parameters.
        unsafe { provider::EVP_PKEY_encapsulate_init(c, p) }
    }

    /// Model the corresponding setup failure on the receiving side.
    pub(super) unsafe fn EVP_PKEY_decapsulate_init(c: *mut c_void, p: *const c_void) -> i32 {
        if FAILURE.get() == Failure::Init {
            return 0;
        }
        // SAFETY: this wrapper preserves the caller's live context and parameters.
        unsafe { provider::EVP_PKEY_decapsulate_init(c, p) }
    }

    /// Return an operation failure or shorten one reported length after the real call.
    pub(super) unsafe fn EVP_PKEY_encapsulate(
        c: *mut c_void,
        ct: *mut u8,
        n: *mut usize,
        s: *mut u8,
        m: *mut usize,
    ) -> i32 {
        let fault = FAILURE.get();
        if fault == Failure::Operation {
            return 0;
        }
        // SAFETY: live context, writable length variables and the original fixed buffers.
        unsafe {
            let result = provider::EVP_PKEY_encapsulate(c, ct, n, s, m);
            if fault == Failure::Ciphertext {
                *n = 1087;
            }
            if fault == Failure::Secret {
                *m = 31;
            }
            result
        }
    }

    /// Simulate failed recovery or a short provider result without changing input bytes.
    pub(super) unsafe fn EVP_PKEY_decapsulate(
        c: *mut c_void,
        s: *mut u8,
        m: *mut usize,
        ct: *const u8,
        n: usize,
    ) -> i32 {
        let fault = FAILURE.get();
        if fault == Failure::Operation {
            return 0;
        }
        // SAFETY: caller owns the live context, fixed buffers and writable result length.
        unsafe {
            let result = provider::EVP_PKEY_decapsulate(c, s, m, ct, n);
            if fault == Failure::Secret {
                *m = 31;
            }
            result
        }
    }

    /// Require both operations to reject provider failures and unexpected lengths.
    /// A real round trip before and after each series verifies recovery.
    #[test]
    fn provider_contract_and_recovery() {
        use super::{decapsulate, encapsulate, PKey};
        let output = std::process::Command::new("openssl")
            .args(["genpkey", "-algorithm", "ML-KEM-768"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let key = PKey::private_key_from_pem(&zeroize::Zeroizing::new(output.stdout)).unwrap();
        let public = PKey::public_key_from_pem(&key.public_key_to_pem().unwrap()).unwrap();
        let mut ciphertext = [0; 1088];
        let shared = encapsulate(&public, &mut ciphertext).unwrap();
        assert!(*decapsulate(&key, &ciphertext).unwrap() == *shared);
        for fault in [
            Failure::Init,
            Failure::Operation,
            Failure::Secret,
            Failure::Ciphertext,
        ] {
            FAILURE.set(fault);
            let result = encapsulate(&public, &mut [0; 1088]);
            assert!(matches!(result, Err(e) if e.to_string() == "encapsulation failed"));
        }
        for fault in [Failure::Init, Failure::Operation, Failure::Secret] {
            FAILURE.set(fault);
            let result = decapsulate(&key, &ciphertext);
            assert!(matches!(result, Err(e) if e.to_string() == "decapsulation failed"));
        }
        FAILURE.set(Failure::None);
        let next = encapsulate(&public, &mut ciphertext).unwrap();
        assert!(*decapsulate(&key, &ciphertext).unwrap() == *next);
    }
}
