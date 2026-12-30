//! Capability boundary for BPSec. No export, serialization or raw key constructor.
#![forbid(unsafe_code)]
use std::sync::Arc;
#[cfg(feature = "pq")]
pub mod bpk1;
pub mod pkcs11;
#[cfg(feature = "software")]
mod software;
#[cfg(feature = "gpu-gcm")]
pub use software::CudaCiphertext;
#[cfg(feature = "software")]
pub use software::SoftwareCryptoProvider;

pub type Result<T> = std::result::Result<T, &'static str>;
// Restrict a key handle to its authorized operations.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Usage {
    Integrity,
    Confidentiality,
}

/// RFC 9173 receive range in bytes. Providers may support a subset.
/// Encryption always generates a 96-bit IV.
pub const GCM_IV_LENGTHS: std::ops::RangeInclusive<usize> = 8..=16;

// Keep ciphertext and its authentication tag together until opening.
pub struct Sealed {
    pub iv: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
}

/// Trusted mission driver contract. References are provider-local, immutable
/// key versions. The driver must enforce policy on every operation, including
/// revocation, and never return plaintext before authentication succeeds.
pub trait CryptoProvider: Send + Sync {
    // Check the required operation against the key's permitted usages.
    fn authorize(&self, id: u64, usage: Usage) -> Result<()>;
    // Seal the plaintext with the selected encryption key and authenticated context.
    fn encrypt(&self, id: u64, aad: &[u8], plain: &[u8]) -> Result<Sealed>;
    // Authenticate the protected input before returning plaintext to the caller.
    fn decrypt(
        &self,
        id: u64,
        aad: &[u8],
        iv: &[u8; 12],
        ciphertext: &[u8],
        tag: &[u8; 16],
    ) -> Result<Vec<u8>>;
    // Calculate the integrity tag using the active provider and key.
    fn mac(&self, id: u64, input: &[u8]) -> Result<[u8; 64]>;
    // Check the supplied authentication or integrity data before accepting the result.
    fn verify(&self, id: u64, input: &[u8], mac: &[u8; 64]) -> Result<()>;
}

/// One authenticated hardware session. Never resolves a missing slot in software.
pub struct FlightCryptoProvider(Arc<dyn CryptoProvider>);
impl FlightCryptoProvider {
    // Initialize the provider with the supplied driver.
    pub fn new(driver: impl CryptoProvider + 'static) -> Self {
        Self(Arc::new(driver))
    }
    // Bind the supplied key material to the requested operation before use.
    pub fn bind(&self, id: u64, usage: Usage) -> Result<KeyHandle> {
        self.0.authorize(id, usage)?;
        Ok(KeyHandle {
            usage,
            backend: Backend::Device(self.0.clone(), id),
        })
    }
}

// Select the implementation that owns the key and performs its operations.
enum Backend {
    Device(Arc<dyn CryptoProvider>, u64),
    #[cfg(feature = "software")]
    Software(software::Secret),
}

/// Opaque, role-bound capability. Dropping a handle does not delete a token key.
///
/// ```compile_fail
/// fn export(handle: &bpsec_crypto::KeyHandle) -> &[u8] { handle.as_ref() }
/// ```
/// ```compile_fail
/// fn log(handle: &bpsec_crypto::KeyHandle) { println!("{handle:?}"); }
/// ```
pub struct KeyHandle {
    usage: Usage,
    backend: Backend,
}
impl KeyHandle {
    /// Validate the configured role and current device authorization.
    /// Every cryptographic operation repeats this check.
    pub fn require(&self, usage: Usage) -> Result<()> {
        if self.usage != usage {
            return Err("wrong key usage");
        }
        match &self.backend {
            Backend::Device(provider, id) => provider.authorize(*id, usage),
            #[cfg(feature = "software")]
            Backend::Software(_) => Ok(()),
        }
    }

    /// Refuse mixed sessions, repeated device IDs, and identical software keys.
    /// Drivers must assign a single immutable ID to each provisioned key.
    pub fn check_pair(&self, encryption: &Self) -> Result<()> {
        self.require(Usage::Integrity)?;
        encryption.require(Usage::Confidentiality)?;
        self.require_distinct(encryption)
    }

    /// Require separate integrity keys on adjacent custody links.
    pub fn check_integrity_pair(&self, other: &Self) -> Result<()> {
        self.require(Usage::Integrity)?;
        other.require(Usage::Integrity)?;
        self.require_distinct(other)
            .map_err(|_| "custody links require distinct integrity keys")
    }

    // Check that independently assigned cryptographic roles use distinct keys.
    fn require_distinct(&self, other: &Self) -> Result<()> {
        let distinct = match (&self.backend, &other.backend) {
            (Backend::Device(a, i), Backend::Device(b, j)) => Arc::ptr_eq(a, b) && i != j,
            #[cfg(feature = "software")]
            (Backend::Software(a), Backend::Software(b)) => a.distinct(b),
            #[cfg(feature = "software")]
            _ => false,
        };
        if !distinct {
            return Err("combined BPSec requires distinct keys on one provider");
        }
        Ok(())
    }

    // Seal the plaintext with the selected encryption key and authenticated context.
    pub fn encrypt(&self, aad: &[u8], plain: &[u8]) -> Result<Sealed> {
        self.require(Usage::Confidentiality)?;
        let sealed = match &self.backend {
            Backend::Device(d, id) => d.encrypt(*id, aad, plain),
            #[cfg(feature = "software")]
            Backend::Software(k) => k.encrypt(aad, plain),
        }?;
        if sealed.ciphertext.len() != plain.len() {
            return Err("incorrect GCM output length");
        }
        Ok(sealed)
    }
    /// Authenticate with the complete received IV. Device sessions require
    /// exactly 96 bits and never retry unsupported inputs in software.
    pub fn decrypt(&self, aad: &[u8], iv: &[u8], ct: &[u8], tag: &[u8]) -> Result<Vec<u8>> {
        self.require(Usage::Confidentiality)?;
        if !GCM_IV_LENGTHS.contains(&iv.len()) {
            return Err("invalid IV");
        }
        let tag = tag.try_into().map_err(|_| "invalid tag")?;
        let plain = match &self.backend {
            Backend::Device(d, id) => {
                let iv = iv.try_into().map_err(|_| "unsupported device IV length")?;
                d.decrypt(*id, aad, iv, ct, tag)
            }
            #[cfg(feature = "software")]
            Backend::Software(k) => k.decrypt(aad, iv, ct, tag),
        }?;
        if plain.len() != ct.len() {
            return Err("incorrect GCM output length");
        }
        Ok(plain)
    }
    // Calculate the integrity tag using the active provider and key.
    pub fn mac(&self, input: &[u8]) -> Result<[u8; 64]> {
        self.require(Usage::Integrity)?;
        match &self.backend {
            Backend::Device(d, id) => d.mac(*id, input),
            #[cfg(feature = "software")]
            Backend::Software(k) => k.mac(input),
        }
    }
    // Check the supplied authentication or integrity data before accepting the result.
    pub fn verify(&self, input: &[u8], mac: &[u8]) -> Result<()> {
        self.require(Usage::Integrity)?;
        let mac = mac.try_into().map_err(|_| "invalid MAC")?;
        match &self.backend {
            Backend::Device(d, id) => d.verify(*id, input, mac),
            #[cfg(feature = "software")]
            Backend::Software(k) => k.verify(input, mac),
        }
    }
}

/// Unkeyed custody receipt digest. Independent of BPSec key providers.
pub fn sha256(input: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(input).into()
}
/// The RFC 9173 HMAC algorithm selected by local policy. Existing lab APIs
/// pin SHA-512. Select SHA-384 explicitly when using the RFC default policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ShaVariant {
    Sha256 = 5,
    Sha384 = 6,
    Sha512 = 7,
}

impl ShaVariant {
    // Return the length required by this operation in bytes.
    pub fn size(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

impl KeyHandle {
    // Compute the message authentication tag with the selected digest.
    pub fn sign_variant(&self, variant: ShaVariant, input: &[u8]) -> Result<Vec<u8>> {
        if variant == ShaVariant::Sha512 {
            return self.mac(input).map(Vec::from);
        }
        self.require(Usage::Integrity)?;
        match &self.backend {
            #[cfg(feature = "software")]
            Backend::Software(k) => k.short_mac(variant, input),
            Backend::Device(..) => Err("unsupported device HMAC variant"),
        }
    }
    // Verify the supplied tag using the configured digest variant.
    pub fn verify_variant(&self, variant: ShaVariant, input: &[u8], mac: &[u8]) -> Result<()> {
        if variant == ShaVariant::Sha512 {
            return self.verify(input, mac);
        }
        if mac.len() != variant.size() {
            return Err("invalid MAC");
        }
        self.require(Usage::Integrity)?;
        match &self.backend {
            #[cfg(feature = "software")]
            Backend::Software(k) => {
                use subtle::ConstantTimeEq;
                if k.short_mac(variant, input)?.ct_eq(mac).into() {
                    Ok(())
                } else {
                    Err("MAC verification failed")
                }
            }
            Backend::Device(..) => Err("unsupported device HMAC variant"),
        }
    }
}

/// OS randomness for non-key values such as temporary publication names.
pub fn random(bytes: &mut [u8]) -> Result<()> {
    getrandom::getrandom(bytes).map_err(|_| "system randomness unavailable")
}
