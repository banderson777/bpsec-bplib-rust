//! Strict endpoint selection for the two interoperable RFC 9173 services.
//! The caller supplies trusted keys before reading the bundle. Wire metadata
//! must never switch profile or authorize fallback after a failed operation.
use crate::{bib, bpsec, bundle::Ipn};

/// One payload security service for the ipn:10.0 laboratory security source.
/// RFC 9172 §3.9 requires a suitable additional-result context for a single
/// source to request independent plaintext integrity plus confidentiality.
/// The default contexts provide no such result. Refuse that configuration.
pub enum Profile<'a> {
    /// RFC 9173 §3, scope 7 HMAC-SHA-512. Payload remains visible.
    Integrity(&'a bpsec_crypto::KeyHandle),
    /// RFC 9173 §4, scope 7 AES-256-GCM authenticated encryption.
    Confidentiality(&'a bpsec_crypto::KeyHandle),
}

impl<'a> Profile<'a> {
    /// Check an endpoint configuration without dropping either requested service.
    pub fn select(
        aes: Option<&'a bpsec_crypto::KeyHandle>,
        mac: Option<&'a bpsec_crypto::KeyHandle>,
    ) -> Result<Self, &'static str> {
        match (aes, mac) {
            (Some(key), None) => {
                key.require(bpsec_crypto::Usage::Confidentiality)?;
                Ok(Self::Confidentiality(key))
            }
            (None, Some(key)) => {
                key.require(bpsec_crypto::Usage::Integrity)?;
                Ok(Self::Integrity(key))
            }
            (None, None) => Err("missing endpoint security key"),
            (Some(_), Some(_)) => Err("no combined plaintext integrity context configured"),
        }
    }

    /// Protect a checksummed, nonfragmented laboratory data bundle.
    pub fn protect(&self, plain: &[u8]) -> Result<Vec<u8>, &'static str> {
        match self {
            Self::Integrity(key) => {
                check_endpoints(crate::bundle::Bundle::decode(plain)?)?;
                bib::add_payload_bib_with_scope(plain, key, Ipn(10, 0), bib::IntegrityScope::FULL)
            }
            Self::Confidentiality(key) => bpsec::protect(key, plain),
        }
    }

    /// Return only authenticated local application data. Do not forward
    /// a decrypted target without the CRC required by RFC 9173 §4.8.2.
    pub fn accept(&self, wire: &[u8]) -> Result<Vec<u8>, &'static str> {
        match self {
            Self::Integrity(key) => {
                let plain = bib::verify_payload_bib_with_scope(
                    wire,
                    key,
                    Ipn(10, 0),
                    bib::IntegrityScope::FULL,
                )?;
                // Authenticated ION deliveries retain validated hop metadata.
                check_endpoints(crate::bundle::Bundle::decode_legacy_lab(&plain)?)?;
                Ok(plain)
            }
            Self::Confidentiality(key) => bpsec::unprotect(key, wire),
        }
    }
}

/// Pin the same application endpoints as the C laboratory bridge.
/// Security source and application source use distinct service numbers.
fn check_endpoints(data: crate::bundle::Bundle<'_>) -> Result<(), &'static str> {
    if data.source != Ipn(10, 1) || data.destination != Ipn(50, 1) {
        return Err("unexpected BIB application endpoints");
    }
    Ok(())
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
    // [T497] Bind source and destination independently.
    #[test]
    fn independently_bind_both_application_eids() {
        let mac = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
        let service = Profile::select(None, Some(&mac)).unwrap();
        for (src, dest, valid) in [(10, 50, true), (20, 50, false), (10, 51, false)] {
            let b = crate::bundle::Bundle {
                source: Ipn(src, 1),
                destination: Ipn(dest, 1),
                creation_time_ms: 1,
                sequence: 1,
                lifetime_ms: 5000,
                report_to: Some(Ipn(0, 0)),
                payload: b"science",
            };
            assert_eq!(service.protect(&b.encode_with_crc32c()).is_ok(), valid);
        }
    }
}
