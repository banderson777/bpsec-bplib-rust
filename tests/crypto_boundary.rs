//! Provider dispatch tests. This test double records calls and returns synthetic
//! data. It never serves as a crypto implementation outside this test binary.
use bpsec_bplib_rust::{
    bib, bpsec,
    bundle::{Bundle, Ipn},
    experimental_combined,
};
use bpsec_crypto::{CryptoProvider, FlightCryptoProvider, Result, Sealed, Usage::*};
use std::sync::{Arc, Mutex};

// Keep observations from the mock provider for later assertions.
#[derive(Default)]
struct State {
    revoked: bool,
    fail_verify: bool,
    repeat_iv: bool,
    malformed: bool,
    calls: Vec<&'static str>,
}
// Supply predictable cryptographic responses to test the provider boundary.
#[derive(Clone, Default)]
struct MockCryptoProvider(Arc<Mutex<State>>);
impl CryptoProvider for MockCryptoProvider {
    // Check the required operation against the key's permitted usages.
    fn authorize(&self, id: u64, usage: bpsec_crypto::Usage) -> Result<()> {
        if self.0.lock().unwrap().revoked
            || !matches!((id, usage), (1, Integrity) | (2, Confidentiality) | (3, _))
        {
            return Err("unavailable key");
        }
        Ok(())
    }
    // Seal the plaintext with the selected encryption key and authenticated context.
    fn encrypt(&self, id: u64, _: &[u8], plain: &[u8]) -> Result<Sealed> {
        assert_eq!(id, 2);
        let mut s = self.0.lock().unwrap();
        s.calls.push("encrypt");
        let iv = if s.repeat_iv { 0 } else { s.calls.len() as u8 };
        Ok(Sealed {
            iv: [iv; 12],
            tag: [4; 16],
            ciphertext: if s.malformed { vec![] } else { plain.to_vec() },
        })
    }
    // Authenticate the protected input before returning plaintext to the caller.
    fn decrypt(
        &self,
        id: u64,
        _: &[u8],
        _: &[u8; 12],
        ct: &[u8],
        tag: &[u8; 16],
    ) -> Result<Vec<u8>> {
        assert_eq!(id, 2);
        let mut s = self.0.lock().unwrap();
        s.calls.push("decrypt");
        if tag != &[4; 16] {
            return Err("invalid tag");
        }
        Ok(if s.malformed { vec![] } else { ct.to_vec() })
    }
    // Calculate the integrity tag using the active provider and key.
    fn mac(&self, id: u64, _: &[u8]) -> Result<[u8; 64]> {
        assert_eq!(id, 1);
        self.0.lock().unwrap().calls.push("sign");
        Ok([2; 64])
    }
    // Check the supplied authentication or integrity data before accepting the result.
    fn verify(&self, id: u64, _: &[u8], mac: &[u8; 64]) -> Result<()> {
        assert_eq!(id, 1);
        let mut s = self.0.lock().unwrap();
        s.calls.push("verify");
        if s.fail_verify || mac != &[2; 64] {
            return Err("verification denied");
        }
        Ok(())
    }
}

const SOURCE: Ipn = Ipn(10, 0);
// Build the unprotected input to the security test.
fn plain() -> Vec<u8> {
    Bundle {
        source: SOURCE,
        destination: Ipn(50, 1),
        report_to: Some(SOURCE),
        creation_time_ms: 100,
        sequence: 1,
        lifetime_ms: 60000,
        payload: b"opaque handles",
    }
    .encode_with_crc32c()
}

// [T246] Use the bound session and separate verification for combined operations.
#[test]
fn combined_operations_use_the_bound_session_and_separate_verification() {
    let driver = MockCryptoProvider::default();
    let session = FlightCryptoProvider::new(driver.clone());
    let bib = session.bind(1, Integrity).unwrap();
    let bcb = session.bind(2, Confidentiality).unwrap();
    let wire = experimental_combined::seal(&plain(), &bib, &bcb, SOURCE).unwrap();
    let decoded = experimental_combined::open(&wire, &bib, &bcb, SOURCE).unwrap();
    assert_eq!(Bundle::decode(&decoded).unwrap().payload, b"opaque handles");
    assert_eq!(
        driver.0.lock().unwrap().calls,
        ["sign", "encrypt", "encrypt", "decrypt", "decrypt", "verify"]
    );
    driver.0.lock().unwrap().fail_verify = true;
    assert!(experimental_combined::open(&wire, &bib, &bcb, SOURCE).is_err());
    driver.0.lock().unwrap().repeat_iv = true;
    assert_eq!(
        experimental_combined::seal(&plain(), &bib, &bcb, SOURCE),
        Err("combined BCB IV collision")
    );
}

// [SEC03] Reject unauthorized roles and revoked handles.
#[test]
fn wrong_role_mixed_sessions_aliases_and_revocation_fail_closed() {
    let driver = MockCryptoProvider::default();
    let session = FlightCryptoProvider::new(driver.clone());
    assert!(session.bind(99, Integrity).is_err());
    assert!(session.bind(2, Integrity).is_err());
    let bib = session.bind(1, Integrity).unwrap();
    let bcb = session.bind(2, Confidentiality).unwrap();
    let other = FlightCryptoProvider::new(driver.clone())
        .bind(2, Confidentiality)
        .unwrap();
    assert!(bib.check_pair(&other).is_err());
    assert!(session
        .bind(3, Integrity)
        .unwrap()
        .check_pair(&session.bind(3, Confidentiality).unwrap())
        .is_err());
    assert!(bib::add_payload_bib(&plain(), &bcb, SOURCE).is_err());
    assert!(bpsec::protect(&bib, &plain()).is_err());
    assert!(bcb.verify(b"", &[0; 64]).is_err());
    assert!(bib.decrypt(&[], &[0; 12], &[], &[0; 16]).is_err());
    driver.0.lock().unwrap().revoked = true;
    assert!(bib.mac(b"data").is_err());
    assert!(bcb.encrypt(&[], b"data").is_err());
    assert!(driver.0.lock().unwrap().calls.is_empty());
}

// [SEC10] Reject malformed provider output.
#[test]
fn invalid_input_and_malformed_device_output_are_rejected() {
    let driver = MockCryptoProvider::default();
    let session = FlightCryptoProvider::new(driver.clone());
    let bib = session.bind(1, Integrity).unwrap();
    let bcb = session.bind(2, Confidentiality).unwrap();
    assert!(bib.verify(b"", &[0; 63]).is_err());
    for n in [7, 8, 11, 13, 16, 17] {
        assert!(bcb.decrypt(&[], &vec![0; n], b"data", &[4; 16]).is_err());
    }
    assert!(bcb.decrypt(&[], &[0; 12], &[], &[0; 17]).is_err());
    assert!(driver.0.lock().unwrap().calls.is_empty());
    driver.0.lock().unwrap().malformed = true;
    assert!(bcb.encrypt(&[], b"data").is_err());
    assert!(bcb.decrypt(&[], &[0; 12], b"data", &[4; 16]).is_err());
}

// [T250] Prevent mixing device keys and software handles.
#[cfg(feature = "software")]
#[test]
fn software_handles_cannot_be_mixed_with_device_keys() {
    let session = FlightCryptoProvider::new(MockCryptoProvider::default());
    let bib = session.bind(1, Integrity).unwrap();
    let bcb = bpsec_crypto::SoftwareCryptoProvider::generate(Confidentiality).unwrap();
    assert!(experimental_combined::seal(&plain(), &bib, &bcb, SOURCE).is_err());
}

// [T247] Reject unsupported device HMAC variants without fallback.
#[test]
fn device_does_not_fall_back_for_unsupported_hmac_variants() {
    use bpsec_crypto::ShaVariant;
    let driver = MockCryptoProvider::default();
    let session = FlightCryptoProvider::new(driver.clone());
    let key = session.bind(1, Integrity).unwrap();
    for variant in [ShaVariant::Sha256, ShaVariant::Sha384] {
        assert!(key.sign_variant(variant, b"data").is_err());
        assert!(key
            .verify_variant(variant, b"data", &vec![0; variant.size()])
            .is_err());
    }
    assert!(driver.0.lock().unwrap().calls.is_empty());
}

// [T248] Select handles authorized for the requested key role.
#[test]
fn endpoint_selection_requires_an_authorized_handle_for_the_selected_role() {
    use bpsec_bplib_rust::security_profile::Profile;
    let driver = MockCryptoProvider::default();
    let session = FlightCryptoProvider::new(driver.clone());
    let bib = session.bind(1, Integrity).unwrap();
    let bcb = session.bind(2, Confidentiality).unwrap();
    assert!(Profile::select(Some(&bib), None).is_err());
    assert!(Profile::select(None, Some(&bcb)).is_err());
    driver.0.lock().unwrap().revoked = true;
    assert!(Profile::select(None, Some(&bib)).is_err());
    assert!(Profile::select(Some(&bcb), None).is_err());
    assert!(driver.0.lock().unwrap().calls.is_empty());
}

/// The optional CUDA software backend cannot convert a device handle or
/// an integrity-only capability, even when the caller explicitly opts in.
#[cfg(feature = "gpu-gcm")]
#[test]
fn cuda_rejects_device_and_integrity_handles_before_initialization() {
    use bpsec_crypto::SoftwareCryptoProvider as Software;
    let session = FlightCryptoProvider::new(MockCryptoProvider::default());
    let token = session.bind(2, Confidentiality).unwrap();
    assert!(Software::enable_cuda_gcm(token, 0).is_err());
    assert!(Software::enable_cuda_gcm(Software::relay_vectors().0, 0).is_err());
}
