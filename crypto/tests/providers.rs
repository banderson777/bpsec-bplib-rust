use bpsec_crypto::{
    pkcs11::{Attributes, Pkcs11CryptoProvider, Session},
    Result,
    Usage::*,
};

// Supply controlled token responses to provider tests.
struct TestToken;
impl Session for TestToken {
    // Read the token object's policy attributes before authorizing use.
    fn attributes(&self, id: u64) -> Result<Attributes> {
        if (256..512).contains(&id) {
            return Ok(Attributes {
                usage: if id & 16 != 0 { Confidentiality } else { Integrity },
                bytes: if id & 32 != 0 { 32 } else { 64 },
                sensitive: id & 64 != 0,
                extractable: id & 128 != 0,
                sign: id & 8 != 0,
                verify: id & 4 != 0,
                encrypt: id & 2 != 0,
                decrypt: id & 1 != 0,
            });
        }
        if id > 6 {
            return Err("object missing");
        }
        let aes = id == 2;
        Ok(Attributes {
            usage: if aes { Confidentiality } else { Integrity },
            bytes: if aes || id == 6 { 32 } else { 64 },
            sensitive: id != 3,
            extractable: id == 4,
            sign: false,
            verify: !aes,
            encrypt: aes || id == 5,
            decrypt: aes,
        })
    }
    // Generate the initialization vector for a new authenticated encryption operation.
    fn generate_iv(&self) -> Result<[u8; 12]> {
        Ok([1; 12])
    }
    // Seal the plaintext and associated data with the selected token key.
    fn encrypt_gcm(&self, id: u64, iv: &[u8; 12], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        assert_eq!(id, 2);
        assert_eq!(iv, &[1; 12]);
        assert_eq!(aad, b"header");
        assert_eq!(plain, b"abc");
        Ok([b"xyz".as_slice(), &[3; 16]].concat())
    }
    // Authenticate ciphertext and associated data before returning any plaintext.
    fn decrypt_gcm(&self, id: u64, iv: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        assert_eq!(id, 2);
        if iv != &[1; 12] || aad != b"header" || sealed != [b"xyz".as_slice(), &[3; 16]].concat() {
            return Err("token verification failed");
        }
        Ok(b"abc".to_vec())
    }
    // Compute the requested HMAC with the configured integrity key.
    fn sign_sha512_hmac(&self, _: u64, _: &[u8]) -> Result<[u8; 64]> {
        panic!("verify-only object must never sign")
    }
    // Verify the supplied HMAC before accepting the protected message.
    fn verify_sha512_hmac(&self, id: u64, input: &[u8], mac: &[u8; 64]) -> Result<()> {
        assert_eq!(id, 1);
        if input != b"abc" || mac != &[5; 64] {
            return Err("verification failed");
        }
        Ok(())
    }
}

// [T356] Enforce object permissions for verify-only keys.
#[test]
fn token_policy_and_verify_only_key() {
    let token = Pkcs11CryptoProvider::new(TestToken);
    for id in 2..=7 {
        assert!(token.bind(id, Integrity).is_err())
    }
    let bib = token.bind(1, Integrity).unwrap();
    assert!(bib.mac(b"abc").is_err());
    bib.verify(b"abc", &[5; 64]).unwrap();
    assert!(bib.verify(b"abc", &[4; 64]).is_err());
}

// [T355] Validate token GCM framing and failed authentication.
#[test]
fn token_gcm_framing_and_failed_authentication() {
    let token = Pkcs11CryptoProvider::new(TestToken);
    let key = token.bind(2, Confidentiality).unwrap();
    let sealed = key.encrypt(b"header", b"abc").unwrap();
    for size in [8, 16] {
        assert_eq!(
            key.decrypt(b"header", &vec![1; size], b"xyz", &[3; 16]),
            Err("unsupported device IV length")
        );
    }
    assert_eq!(sealed.ciphertext, b"xyz");
    assert_eq!(sealed.tag, [3; 16]);
    assert_eq!(
        key.decrypt(b"header", &sealed.iv, &sealed.ciphertext, &sealed.tag)
            .unwrap(),
        b"abc"
    );
    assert!(key
        .decrypt(b"header", &sealed.iv, &sealed.ciphertext, &[0; 16])
        .is_err());
}

#[cfg(feature = "software")]
mod software {
    use super::*;
    use bpsec_crypto::SoftwareCryptoProvider as Software;
    use std::fs;

    // [T353] Require exact key length and independent handle lifetime.
    #[test]
    fn load_requires_exact_size_and_handle_outlives_file() {
        let mut nonce = [0; 16];
        Software::random(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!("provider-{:x}", u128::from_be_bytes(nonce)));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("public-vector");
        for (usage, size) in [(Confidentiality, 32), (Integrity, 64)] {
            assert!(Software::load(&path, usage).is_err());
            for len in [0, size - 1, size + 1] {
                fs::write(&path, vec![7; len]).unwrap();
                assert!(Software::load(&path, usage).is_err());
            }
            fs::write(&path, vec![7; size]).unwrap();
            let key = Software::load(&path, usage).unwrap();
            fs::remove_file(&path).unwrap();
            match usage {
                Integrity => key.verify(b"test", &key.mac(b"test").unwrap()).unwrap(),
                Confidentiality => {
                    key.encrypt(b"", b"test").unwrap();
                }
            }
        }
        fs::remove_dir(&dir).unwrap();
    }

    // [SEC11] Check IV bounds before decryption.
    #[test]
    fn receive_iv_policy_rejects_out_of_range_lengths_before_opening() {
        let key = Software::generate(Confidentiality).unwrap();
        for size in [0, 7, 17, 32] {
            assert_eq!(
                key.decrypt(&[], &vec![0; size], &[], &[0; 16]),
                Err("invalid IV")
            );
        }
        #[cfg(windows)]
        for size in [8, 16] {
            assert_eq!(
                key.decrypt(&[], &vec![0; size], &[], &[0; 16]),
                Err("unsupported ring IV length")
            );
        }
    }

    // [SEC04] Reject changed authenticated data, ciphertext and tags.
    #[test]
    fn generated_keys_reject_modified_aad_ciphertext_and_tags() {
        let key = Software::generate(Confidentiality).unwrap();
        for plain in [b"".as_slice(), b"payload"] {
            let mut sealed = key.encrypt(b"header", plain).unwrap();
            assert_ne!(sealed.iv, key.encrypt(b"header", plain).unwrap().iv);
            assert_eq!(
                key.decrypt(b"header", &sealed.iv, &sealed.ciphertext, &sealed.tag)
                    .unwrap(),
                plain
            );
            assert!(key
                .decrypt(b"other", &sealed.iv, &sealed.ciphertext, &sealed.tag)
                .is_err());
            sealed.tag[0] ^= 1;
            assert!(key
                .decrypt(b"header", &sealed.iv, &sealed.ciphertext, &sealed.tag)
                .is_err());
            sealed.tag[0] ^= 1;
            sealed.ciphertext.push(0);
            assert!(key
                .decrypt(b"header", &sealed.iv, &sealed.ciphertext, &sealed.tag)
                .is_err());
        }
    }
}

// The fixture encodes declared role, size, permissions and object flags separately.
#[test]
fn token_object_attribute_matrix() {
    let token = Pkcs11CryptoProvider::new(TestToken);
    for bits in 0..=255 {
        let permissions = bits & 15;
        let safe = bits & 0xc0 == 0x40;
        let aes = matches!(permissions, 1..=3) && bits & 0x30 == 0x30;
        let mac = matches!(permissions, 4 | 8 | 12) && bits & 0x30 == 0;
        let id = 256 + bits;
        assert_eq!(token.bind(id, Integrity).is_ok(), safe && mac, "{bits}");
        assert_eq!(
            token.bind(id, Confidentiality).is_ok(),
            safe && aes,
            "{bits}"
        );
    }
}
