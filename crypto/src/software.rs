use super::{Backend, KeyHandle, Result, Sealed, Usage};
use std::{fs::File, io::Read, path::Path};
use subtle::ConstantTimeEq;
#[cfg(windows)]
use zeroize::Zeroize;
use zeroize::Zeroizing;

pub(super) struct Secret(
    Zeroizing<Vec<u8>>,
    #[cfg(feature = "gpu-gcm")] Option<std::sync::Mutex<bpsec_cuda_gcm::Engine>>,
);
impl Secret {
    pub(super) fn distinct(&self, other: &Self) -> bool {
        !bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

/// Lab only. Raw bytes exist in this process and are wiped on release.
/// Provisioning files are owned by the operator, never deleted here.
pub struct SoftwareCryptoProvider;
impl SoftwareCryptoProvider {
    pub(super) fn handle(bytes: Zeroizing<Vec<u8>>, usage: Usage) -> KeyHandle {
        KeyHandle {
            usage,
            backend: Backend::Software(Secret(
                bytes,
                #[cfg(feature = "gpu-gcm")]
                None,
            )),
        }
    }
    fn size(usage: Usage) -> usize {
        match usage {
            Usage::Integrity => 64,
            Usage::Confidentiality => 32,
        }
    }
    pub fn load(path: impl AsRef<Path>, usage: Usage) -> Result<KeyHandle> {
        let mut f = File::open(path).map_err(|_| "key file unavailable")?;
        let mut bytes = Zeroizing::new(vec![0; Self::size(usage)]);
        f.read_exact(&mut bytes)
            .map_err(|_| "short or unreadable key")?;
        let mut extra = Zeroizing::new([0; 1]);
        if !matches!(f.read(&mut *extra), Ok(0)) {
            return Err("invalid key file length");
        }
        Ok(Self::handle(bytes, usage))
    }
    /// Select a trusted CUDA device for a software confidentiality handle.
    /// No raw key leaves the provider API. Device handles cannot opt in.
    #[cfg(feature = "gpu-gcm")]
    pub fn enable_cuda_gcm(mut handle: KeyHandle, ordinal: usize) -> Result<KeyHandle> {
        handle.require(Usage::Confidentiality)?;
        let Backend::Software(secret) = &mut handle.backend else {
            return Err("CUDA GCM requires a software key");
        };
        secret.1 = Some(std::sync::Mutex::new(bpsec_cuda_gcm::Engine::new(ordinal)?));
        Ok(handle)
    }

    /// Number of completed CUDA counter transforms for this handle.
    #[cfg(feature = "gpu-gcm")]
    pub fn cuda_gcm_launches(handle: &KeyHandle) -> Result<u64> {
        let Backend::Software(Secret(_, Some(engine))) = &handle.backend else {
            return Err("not a CUDA GCM handle");
        };
        Ok(engine
            .lock()
            .map_err(|_| "CUDA GCM lock failed")?
            .launches())
    }
    pub fn generate(usage: Usage) -> Result<KeyHandle> {
        let mut bytes = Zeroizing::new(vec![0; Self::size(usage)]);
        Self::random(&mut bytes)?;
        Ok(Self::handle(bytes, usage))
    }
    /// Public, reproducible interop vectors only. Never use for deployment.
    pub fn relay_vectors() -> (KeyHandle, KeyHandle) {
        (
            Self::handle(Zeroizing::new(vec![5; 64]), Usage::Integrity),
            Self::handle(Zeroizing::new(vec![6; 32]), Usage::Confidentiality),
        )
    }
    /// Public key for the independent full-scope BIB test vectors.
    pub fn full_scope_vector() -> KeyHandle {
        Self::handle(Zeroizing::new(vec![7; 64]), Usage::Integrity)
    }
    /// Public RFC 9173 Appendix A.1 test key, outside normal file policy.
    pub fn rfc9173_a1() -> KeyHandle {
        Self::handle(Zeroizing::new([0x1a, 0x2b].repeat(8)), Usage::Integrity)
    }
    /// Public HMAC key from the independent ION and HDTN vectors.
    pub fn ion_vector() -> KeyHandle {
        Self::handle(Zeroizing::new((64..128).collect()), Usage::Integrity)
    }
    /// Public AES key for the independently encoded lab vector.
    pub fn lab_vector() -> KeyHandle {
        Self::handle(Zeroizing::new((0..32).collect()), Usage::Confidentiality)
    }
    pub fn random(buf: &mut [u8]) -> Result<()> {
        #[cfg(windows)]
        {
            use ring::rand::{SecureRandom, SystemRandom};
            SystemRandom::new()
                .fill(buf)
                .map_err(|_| "randomness unavailable")
        }
        #[cfg(not(windows))]
        openssl::rand::rand_bytes(buf).map_err(|_| "randomness unavailable")
    }
}

impl Secret {
    pub(crate) fn encrypt(&self, aad: &[u8], plain: &[u8]) -> Result<Sealed> {
        let mut iv = [0; 12];
        SoftwareCryptoProvider::random(&mut iv)?;
        #[cfg(feature = "gpu-gcm")]
        if let Some(engine) = &self.1 {
            let key = self
                .0
                .as_slice()
                .try_into()
                .map_err(|_| "invalid AES key")?;
            let (ciphertext, tag) = engine
                .lock()
                .map_err(|_| "CUDA GCM lock failed")?
                .seal(key, &iv, aad, plain)?;
            return Ok(Sealed {
                iv,
                ciphertext,
                tag,
            });
        }
        self.platform_encrypt(aad, plain, iv)
    }

    pub(crate) fn decrypt(
        &self,
        aad: &[u8],
        iv: &[u8],
        ct: &[u8],
        tag: &[u8; 16],
    ) -> Result<Vec<u8>> {
        #[cfg(feature = "gpu-gcm")]
        if let Some(engine) = &self.1 {
            let key = self
                .0
                .as_slice()
                .try_into()
                .map_err(|_| "invalid AES key")?;
            let nonce = iv
                .try_into()
                .map_err(|_| "unsupported CUDA GCM IV length")?;
            return engine
                .lock()
                .map_err(|_| "CUDA GCM lock failed")?
                .open(key, nonce, aad, ct, tag);
        }
        self.platform_decrypt(aad, iv, ct, tag)
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use ring::{aead, hmac};
    impl Secret {
        fn aes(&self) -> Result<aead::LessSafeKey> {
            aead::UnboundKey::new(&aead::AES_256_GCM, &self.0)
                .map(aead::LessSafeKey::new)
                .map_err(|_| "AES initialization failed")
        }
        pub(super) fn platform_encrypt(
            &self,
            aad: &[u8],
            plain: &[u8],
            iv: [u8; 12],
        ) -> Result<Sealed> {
            let mut ciphertext = plain.to_vec();
            let tag = self
                .aes()?
                .seal_in_place_separate_tag(
                    aead::Nonce::assume_unique_for_key(iv),
                    aead::Aad::from(aad),
                    &mut ciphertext,
                )
                .map_err(|_| "GCM encryption failed")?;
            Ok(Sealed {
                iv,
                ciphertext,
                tag: tag.as_ref().try_into().map_err(|_| "invalid tag")?,
            })
        }
        pub(super) fn platform_decrypt(
            &self,
            aad: &[u8],
            iv: &[u8],
            ct: &[u8],
            tag: &[u8; 16],
        ) -> Result<Vec<u8>> {
            let iv = iv.try_into().map_err(|_| "unsupported ring IV length")?;
            let mut data = ct.to_vec();
            data.extend(tag);
            let result = self.aes()?.open_in_place(
                aead::Nonce::assume_unique_for_key(iv),
                aead::Aad::from(aad),
                &mut data,
            );
            let len = match result {
                Ok(p) => p.len(),
                Err(_) => {
                    data.zeroize();
                    return Err("GCM verification failed");
                }
            };
            data.truncate(len);
            Ok(data)
        }
        pub(crate) fn mac(&self, input: &[u8]) -> Result<[u8; 64]> {
            hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, &self.0), input)
                .as_ref()
                .try_into()
                .map_err(|_| "invalid MAC")
        }
        pub(crate) fn verify(&self, input: &[u8], mac: &[u8; 64]) -> Result<()> {
            hmac::verify(&hmac::Key::new(hmac::HMAC_SHA512, &self.0), input, mac)
                .map_err(|_| "MAC verification failed")
        }
    }
}
#[cfg(not(windows))]
mod platform {
    use super::*;
    use openssl::{
        hash::MessageDigest,
        pkey::PKey,
        sign::Signer,
        symm::{decrypt_aead, encrypt_aead, Cipher},
    };
    impl Secret {
        pub(super) fn platform_encrypt(
            &self,
            aad: &[u8],
            plain: &[u8],
            iv: [u8; 12],
        ) -> Result<Sealed> {
            let mut tag = [0; 16];
            let ciphertext = encrypt_aead(
                Cipher::aes_256_gcm(),
                &self.0,
                Some(&iv),
                aad,
                plain,
                &mut tag,
            )
            .map_err(|_| "GCM encryption failed")?;
            Ok(Sealed {
                iv,
                ciphertext,
                tag,
            })
        }
        pub(super) fn platform_decrypt(
            &self,
            aad: &[u8],
            iv: &[u8],
            ct: &[u8],
            tag: &[u8; 16],
        ) -> Result<Vec<u8>> {
            decrypt_aead(Cipher::aes_256_gcm(), &self.0, Some(iv), aad, ct, tag)
                .map_err(|_| "GCM verification failed")
        }
        pub(crate) fn mac(&self, input: &[u8]) -> Result<[u8; 64]> {
            let key = PKey::hmac(&self.0).map_err(|_| "HMAC key error")?;
            let mut signer = Signer::new(MessageDigest::sha512(), &key)
                .map_err(|_| "HMAC initialization failed")?;
            signer.update(input).map_err(|_| "HMAC update failed")?;
            let mut mac = [0; 64];
            if signer.sign(&mut mac).map_err(|_| "HMAC failed")? != 64 {
                return Err("invalid MAC");
            }
            Ok(mac)
        }
        pub(crate) fn verify(&self, input: &[u8], mac: &[u8; 64]) -> Result<()> {
            if openssl::memcmp::eq(&self.mac(input)?, mac) {
                Ok(())
            } else {
                Err("MAC verification failed")
            }
        }
    }
}

impl Secret {
    pub(super) fn short_mac(&self, variant: super::ShaVariant, input: &[u8]) -> Result<Vec<u8>> {
        use super::ShaVariant::*;
        #[cfg(windows)]
        {
            use ring::hmac;
            let alg = match variant {
                Sha256 => hmac::HMAC_SHA256,
                Sha384 => hmac::HMAC_SHA384,
                _ => return Err("invalid short HMAC variant"),
            };
            Ok(hmac::sign(&hmac::Key::new(alg, &self.0), input)
                .as_ref()
                .to_vec())
        }
        #[cfg(not(windows))]
        {
            use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
            let digest = match variant {
                Sha256 => MessageDigest::sha256(),
                Sha384 => MessageDigest::sha384(),
                _ => return Err("invalid short HMAC variant"),
            };
            let key = PKey::hmac(&self.0).map_err(|_| "HMAC key error")?;
            let mut signer = Signer::new(digest, &key).map_err(|_| "HMAC initialization failed")?;
            signer.update(input).map_err(|_| "HMAC update failed")?;
            signer.sign_to_vec().map_err(|_| "HMAC failed")
        }
    }
}
