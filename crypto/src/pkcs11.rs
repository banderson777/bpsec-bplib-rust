//! PKCS #11 policy and mechanism adapter. The application supplies an
//! authenticated session backed by its token SDK. No PIN or CKA_VALUE API.
use super::{CryptoProvider, FlightCryptoProvider, KeyHandle, Result, Sealed, Usage};

/// Metadata for a secret-key object. A session must fail if any requested
/// attribute is unavailable or the object has been replaced.
#[derive(Clone, Copy)]
pub struct Attributes {
    pub usage: Usage,
    pub bytes: usize,
    pub sensitive: bool,
    pub extractable: bool,
    pub sign: bool,
    pub verify: bool,
    pub encrypt: bool,
    pub decrypt: bool,
}

/// A driver owns the login, the session and the mapping of immutable versions
/// to unique secret objects. It must serialize multi-call operations, enforce
/// token policy, and invalidate stale references across session changes.
/// GCM uses 96-bit IVs, 128-bit tags, and the token's ciphertext || tag format.
pub trait Session: Send + Sync {
    fn attributes(&self, id: u64) -> Result<Attributes>;
    fn generate_iv(&self) -> Result<[u8; 12]>;
    fn encrypt_gcm(&self, id: u64, iv: &[u8; 12], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>>;
    fn decrypt_gcm(&self, id: u64, iv: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>>;
    fn sign_sha512_hmac(&self, id: u64, input: &[u8]) -> Result<[u8; 64]>;
    fn verify_sha512_hmac(&self, id: u64, input: &[u8], mac: &[u8; 64]) -> Result<()>;
}

pub struct Pkcs11CryptoProvider(FlightCryptoProvider);
impl Pkcs11CryptoProvider {
    pub fn new(session: impl Session + 'static) -> Self {
        Self(FlightCryptoProvider::new(Token(session)))
    }
    pub fn bind(&self, id: u64, usage: Usage) -> Result<KeyHandle> {
        self.0.bind(id, usage)
    }
}

struct Token<S>(S);
impl<S: Session> Token<S> {
    fn allowed(&self, id: u64, usage: Usage) -> Result<Attributes> {
        let a = self.0.attributes(id)?;
        let valid = match usage {
            Usage::Integrity => a.bytes == 64 && (a.sign || a.verify) && !a.encrypt && !a.decrypt,
            Usage::Confidentiality => {
                a.bytes == 32 && (a.encrypt || a.decrypt) && !a.sign && !a.verify
            }
        };
        if !valid || a.usage != usage || !a.sensitive || a.extractable {
            return Err("token key policy mismatch");
        }
        Ok(a)
    }
}
impl<S: Session> CryptoProvider for Token<S> {
    fn authorize(&self, id: u64, usage: Usage) -> Result<()> {
        self.allowed(id, usage).map(|_| ())
    }
    fn encrypt(&self, id: u64, aad: &[u8], plain: &[u8]) -> Result<Sealed> {
        if !self.allowed(id, Usage::Confidentiality)?.encrypt {
            return Err("token encryption denied");
        }
        let iv = self.0.generate_iv()?;
        let mut ciphertext = self.0.encrypt_gcm(id, &iv, aad, plain)?;
        let tag = ciphertext
            .get(plain.len()..)
            .and_then(|tail| tail.try_into().ok())
            .ok_or("invalid token GCM output")?;
        ciphertext.truncate(plain.len());
        Ok(Sealed {
            iv,
            ciphertext,
            tag,
        })
    }
    fn decrypt(
        &self,
        id: u64,
        aad: &[u8],
        iv: &[u8; 12],
        ct: &[u8],
        tag: &[u8; 16],
    ) -> Result<Vec<u8>> {
        if !self.allowed(id, Usage::Confidentiality)?.decrypt {
            return Err("token decryption denied");
        }
        let mut sealed = ct.to_vec();
        sealed.extend_from_slice(tag);
        self.0.decrypt_gcm(id, iv, aad, &sealed)
    }
    fn mac(&self, id: u64, input: &[u8]) -> Result<[u8; 64]> {
        if !self.allowed(id, Usage::Integrity)?.sign {
            return Err("token signing denied");
        }
        self.0.sign_sha512_hmac(id, input)
    }
    fn verify(&self, id: u64, input: &[u8], mac: &[u8; 64]) -> Result<()> {
        if !self.allowed(id, Usage::Integrity)?.verify {
            return Err("token verification denied");
        }
        self.0.verify_sha512_hmac(id, input, mac)
    }
}

// Supplemental recovery qualification.
#[cfg(all(test, target_os = "linux", feature = "pq"))]
mod recovery_checks {
    use super::*;
    struct OneDirection;
    impl Session for OneDirection {
        fn attributes(&self, id: u64) -> Result<Attributes> {
            let auth = id < 2;
            Ok(Attributes {
                usage: if auth {
                    Usage::Integrity
                } else {
                    Usage::Confidentiality
                },
                bytes: if auth { 64 } else { 32 },
                sensitive: true,
                extractable: false,
                sign: id == 0,
                verify: id == 1,
                encrypt: id == 2,
                decrypt: id == 3,
            })
        }
        fn generate_iv(&self) -> Result<[u8; 12]> {
            Ok([1; 12])
        }
        fn encrypt_gcm(&self, id: u64, _: &[u8; 12], _: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
            assert_eq!(id, 2);
            Ok(vec![0; plain.len() + 16])
        }
        fn decrypt_gcm(&self, id: u64, _: &[u8; 12], _: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
            assert_eq!(id, 3);
            assert_eq!(sealed.len(), 17);
            Ok(vec![2])
        }
        fn sign_sha512_hmac(&self, id: u64, _: &[u8]) -> Result<[u8; 64]> {
            assert_eq!(id, 0);
            Ok([3; 64])
        }
        fn verify_sha512_hmac(&self, id: u64, _: &[u8], mac: &[u8; 64]) -> Result<()> {
            assert_eq!(id, 1);
            assert_eq!(mac, &[3; 64]);
            Ok(())
        }
    }
    #[test]
    fn token_operations_require_the_specific_permission() {
        // This mock checks dispatch and permissions only. It does not implement cryptography.
        let token = Pkcs11CryptoProvider::new(OneDirection);
        for id in 0..2 {
            let k = token.bind(id, Usage::Integrity).unwrap();
            assert_eq!(k.mac(b"cmd").is_ok(), id == 0);
            assert_eq!(k.verify(b"cmd", &[3; 64]).is_ok(), id == 1);
        }
        for id in 2..4 {
            let k = token.bind(id, Usage::Confidentiality).unwrap();
            assert_eq!(k.encrypt(b"h", b"x").is_ok(), id == 2);
            assert_eq!(k.decrypt(b"h", &[0; 12], &[0], &[0; 16]).is_ok(), id == 3);
        }
    }
}
