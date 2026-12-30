use super::{Backend, KeyHandle, Result, Sealed, Usage};
use std::{fs::File, io::Read, path::Path};
use subtle::ConstantTimeEq;
#[cfg(windows)]
use zeroize::Zeroize;
use zeroize::Zeroizing;

// Keep software key material in its owning scope until cleanup.
pub(super) struct Secret(
    Zeroizing<Vec<u8>>,
    #[cfg(feature = "gpu-gcm")] Option<std::sync::Mutex<bpsec_cuda_gcm::Engine>>,
);
impl Secret {
    // Check that different key roles do not share secret material.
    pub(super) fn distinct(&self, other: &Self) -> bool {
        !bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

/// One authenticated CUDA input with independent associated data and tag.
#[cfg(feature = "gpu-gcm")]
pub struct CudaCiphertext<'a> {
    pub aad: &'a [u8],
    pub iv: &'a [u8],
    pub data: &'a [u8],
    pub tag: &'a [u8],
}

/// Lab only. Raw bytes exist in this process and are wiped on release.
/// Provisioning files are owned by the operator, never deleted here.
pub struct SoftwareCryptoProvider;
impl SoftwareCryptoProvider {
    // Construct an opaque reference to the selected software key.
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
    // Return the length required by this operation in bytes.
    fn size(usage: Usage) -> usize {
        match usage {
            Usage::Integrity => 64,
            Usage::Confidentiality => 32,
        }
    }
    // Read the local configuration or stored material before starting the operation.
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
    pub fn enable_cuda_gcm(handle: KeyHandle, ordinal: usize) -> Result<KeyHandle> {
        Self::enable_cuda_gcm_streams(handle, ordinal, 1)
    }

    /// Select one or two CUDA streams. Two streams overlap independent
    /// GCTR ranges within large calls. The provider API stays synchronous.
    #[cfg(feature = "gpu-gcm")]
    pub fn enable_cuda_gcm_streams(
        mut handle: KeyHandle,
        ordinal: usize,
        streams: usize,
    ) -> Result<KeyHandle> {
        handle.require(Usage::Confidentiality)?;
        let Backend::Software(secret) = &mut handle.backend else {
            return Err("CUDA GCM requires a software key");
        };
        secret.1 = Some(std::sync::Mutex::new(bpsec_cuda_gcm::Engine::with_streams(
            ordinal, streams,
        )?));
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
    // Resolve key material for the optional device implementation.
    #[cfg(feature = "gpu-gcm")]
    fn cuda_secret(handle: &KeyHandle) -> Result<&Secret> {
        handle.require(Usage::Confidentiality)?;
        match &handle.backend {
            Backend::Software(k) if k.1.is_some() => Ok(k),
            _ => Err("not a CUDA GCM handle"),
        }
    }
    /// Minimum combined data length for a dual-stream launch.
    #[cfg(feature = "gpu-gcm")]
    pub const CUDA_GCM_STREAM_MIN: usize = bpsec_cuda_gcm::STREAM_MIN;

    /// Completed groups split over two streams, each adding one launch.
    #[cfg(feature = "gpu-gcm")]
    pub fn cuda_gcm_splits(handle: &KeyHandle) -> Result<u64> {
        Ok(Self::cuda_secret(handle)?.engine()?.splits())
    }

    /// Count successfully transformed nonempty targets, distinct from launches.
    #[cfg(feature = "gpu-gcm")]
    pub fn cuda_gcm_targets(handle: &KeyHandle) -> Result<u64> {
        Ok(Self::cuda_secret(handle)?.engine()?.targets())
    }
    /// Encrypt up to 32 (AAD, plaintext) pairs under one selected software key.
    #[cfg(feature = "gpu-gcm")]
    pub fn seal_cuda_batch(handle: &KeyHandle, inputs: &[(&[u8], &[u8])]) -> Result<Vec<Sealed>> {
        Self::cuda_secret(handle)?.seal_batch(inputs)
    }
    /// Authenticate all targets before launching any decryption.
    #[cfg(feature = "gpu-gcm")]
    pub fn open_cuda_batch(
        handle: &KeyHandle,
        inputs: &[CudaCiphertext<'_>],
    ) -> Result<Vec<Vec<u8>>> {
        Self::cuda_secret(handle)?.open_batch(inputs)
    }
    // Create fresh key material using the provider's random source.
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
    // Fill the requested bytes using the cryptographic random source.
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
    // Access the configured execution backend for this operation.
    #[cfg(feature = "gpu-gcm")]
    fn engine(&self) -> Result<std::sync::MutexGuard<'_, bpsec_cuda_gcm::Engine>> {
        self.1
            .as_ref()
            .ok_or("not a CUDA GCM handle")?
            .lock()
            .map_err(|_| "CUDA GCM lock failed")
    }

    // Protect the input records with the selected encryption backend, preserving order.
    #[cfg(feature = "gpu-gcm")]
    fn seal_batch(&self, inputs: &[(&[u8], &[u8])]) -> Result<Vec<Sealed>> {
        if inputs.is_empty() || inputs.len() > bpsec_cuda_gcm::MAX_TARGETS {
            return Err("invalid GCM target count");
        }
        let key = self
            .0
            .as_slice()
            .try_into()
            .map_err(|_| "invalid AES key")?;
        let mut items = Vec::with_capacity(inputs.len());
        for &(aad, data) in inputs {
            let mut iv = [0; 12];
            SoftwareCryptoProvider::random(&mut iv)?;
            items.push(bpsec_cuda_gcm::Target { iv, aad, data });
        }
        Ok(self
            .engine()?
            .seal_batch(key, &items)?
            .into_iter()
            .zip(items)
            .map(|((ciphertext, tag), t)| Sealed {
                iv: t.iv,
                ciphertext,
                tag,
            })
            .collect())
    }

    // Authenticate the input records and return plaintext only on successful verification.
    #[cfg(feature = "gpu-gcm")]
    fn open_batch(&self, inputs: &[CudaCiphertext<'_>]) -> Result<Vec<Vec<u8>>> {
        if inputs.is_empty() || inputs.len() > bpsec_cuda_gcm::MAX_TARGETS {
            return Err("invalid GCM target count");
        }
        let key = self
            .0
            .as_slice()
            .try_into()
            .map_err(|_| "invalid AES key")?;
        let mut items = Vec::with_capacity(inputs.len());
        let mut tags = Vec::with_capacity(inputs.len());
        for input in inputs {
            let iv = input
                .iv
                .try_into()
                .map_err(|_| "unsupported CUDA GCM IV length")?;
            tags.push(input.tag.try_into().map_err(|_| "invalid tag")?);
            items.push(bpsec_cuda_gcm::Target {
                iv,
                aad: input.aad,
                data: input.data,
            });
        }
        self.engine()?.open_batch(key, &items, &tags)
    }

    // Seal the plaintext with the selected encryption key and authenticated context.
    pub(crate) fn encrypt(&self, aad: &[u8], plain: &[u8]) -> Result<Sealed> {
        #[cfg(feature = "gpu-gcm")]
        if self.1.is_some() {
            return self
                .seal_batch(&[(aad, plain)])?
                .pop()
                .ok_or("missing CUDA result");
        }
        let mut iv = [0; 12];
        SoftwareCryptoProvider::random(&mut iv)?;
        self.platform_encrypt(aad, plain, iv)
    }

    // Authenticate the protected input before returning plaintext to the caller.
    pub(crate) fn decrypt(
        &self,
        aad: &[u8],
        iv: &[u8],
        ct: &[u8],
        tag: &[u8; 16],
    ) -> Result<Vec<u8>> {
        #[cfg(feature = "gpu-gcm")]
        if self.1.is_some() {
            return self
                .open_batch(&[CudaCiphertext {
                    aad,
                    iv,
                    data: ct,
                    tag,
                }])?
                .pop()
                .ok_or("missing CUDA result");
        }
        self.platform_decrypt(aad, iv, ct, tag)
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use ring::{aead, hmac};
    impl Secret {
        // Select the AES key for the requested direction.
        fn aes(&self) -> Result<aead::LessSafeKey> {
            aead::UnboundKey::new(&aead::AES_256_GCM, &self.0)
                .map(aead::LessSafeKey::new)
                .map_err(|_| "AES initialization failed")
        }
        // Seal plaintext and associated data through the platform backend.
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
        // Open ciphertext with its associated data and reject a mismatched tag.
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
        // Calculate the integrity tag using the active provider and key.
        pub(crate) fn mac(&self, input: &[u8]) -> Result<[u8; 64]> {
            hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, &self.0), input)
                .as_ref()
                .try_into()
                .map_err(|_| "invalid MAC")
        }
        // Check the supplied authentication or integrity data before accepting the result.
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
        // Seal plaintext and associated data through the platform backend.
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
        // Open ciphertext with its associated data and reject a mismatched tag.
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
        // Calculate the integrity tag using the active provider and key.
        pub(crate) fn mac(&self, input: &[u8]) -> Result<[u8; 64]> {
            let key = PKey::hmac(&self.0).map_err(|_| "HMAC key error")?;
            let mut signer = Signer::new(MessageDigest::sha512(), &key)
                .map_err(|_| "HMAC initialization failed")?;
            signer.update(input).map_err(|_| "HMAC update failed")?;
            let mut mac = [0; 64];
            let written = signer.sign(&mut mac).map_err(|_| "HMAC failed")?;
            #[cfg(test)]
            let written = contract::reported_length(written);
            if written != 64 {
                return Err("invalid MAC");
            }
            Ok(mac)
        }
        // Check the supplied authentication or integrity data before accepting the result.
        pub(crate) fn verify(&self, input: &[u8], mac: &[u8; 64]) -> Result<()> {
            if openssl::memcmp::eq(&self.mac(input)?, mac) {
                Ok(())
            } else {
                Err("MAC verification failed")
            }
        }
    }

    #[cfg(test)]
    mod contract {
        use super::*;

        thread_local! {
            static SHORT_MAC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        }

        /// Alter one reported length, only after successful provider signing.
        pub(super) fn reported_length(written: usize) -> usize {
            written - usize::from(SHORT_MAC.replace(false))
        }

        /// [T632] Stop signing and verification on incomplete output. Retry with the same key.
        #[test]
        fn reject_short_mac_before_use() {
            let key = SoftwareCryptoProvider::relay_vectors().0;
            let tag = key.mac(b"bundle").unwrap();
            SHORT_MAC.set(true);
            assert_eq!(key.mac(b"bundle"), Err("invalid MAC"));
            SHORT_MAC.set(true);
            assert_eq!(key.verify(b"bundle", &tag), Err("invalid MAC"));
            key.verify(b"bundle", &tag).unwrap();
        }
    }
}

impl Secret {
    // Supply a truncated authentication value to exercise length checks.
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
