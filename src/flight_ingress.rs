//! Durable admission of application data units into the flight node's outbound queue.

use crate::{
    bundle::Bundle,
    host_custody::{Store, MAX_FRAME},
};
use sha2::{Digest, Sha256};
use std::io;

/// Admit one complete application data unit with the identity assigned by the calling node.
/// Retrying the same identity and payload is idempotent. Reuse with different data fails.
pub fn admit(store: &Store, bundle: &Bundle<'_>) -> io::Result<()> {
    admit_bounded(store, bundle, MAX_FRAME - 16)
}

/// Reject a bundle larger than the selected CLA permits before committing
/// it to the head of the queue. The 16-byte local identity stays off the link.
pub fn admit_bounded(store: &Store, bundle: &Bundle<'_>, max_wire: usize) -> io::Result<()> {
    if bundle.payload.len() > MAX_FRAME - 16 || bundle.lifetime_ms == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid flight bundle payload size or lifetime",
        ));
    }

    // Allow for the transport ID and encoded primary/header/CRC fields.
    let _lease = crate::memory::Budget::node()?.reserve(bundle.payload.len() + 256)?;
    let mut identity = Sha256::new();
    for field in [
        bundle.source.0,
        bundle.source.1,
        bundle.creation_time_ms,
        bundle.sequence,
    ] {
        identity.update(field.to_be_bytes());
    }
    let mut id = [0; 16];
    id.copy_from_slice(&identity.finalize()[..16]);
    let frame = bundle.encode_flight_frame(&id);
    if frame.len() - 16 > max_wire {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    store.accept(&frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::Ipn;

    /// Require a decodable queue entry and reject reuse of its ID for different content.
    #[test]
    fn queues_a_decodable_bundle_and_rejects_conflicting_replays() {
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let mut bundle = Bundle {
            source: Ipn(42, 3),
            destination: Ipn(43, 3),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 123_456,
            sequence: 7,
            lifetime_ms: 60_000,
            payload: b"flight application data",
        };
        admit(&store, &bundle).unwrap();
        admit(&store, &bundle).unwrap();
        let frame = store.oldest().unwrap().unwrap();
        assert_eq!(&frame[16..], bundle.encode_with_crc32c());
        let reporting = Bundle {
            report_to: Some(Ipn(42, 0)),
            ..bundle
        };
        assert_eq!(
            &reporting.encode_flight_frame(&[0xff; 16])[16..],
            reporting.encode_with_expiration_reporting()
        );
        assert_eq!(Bundle::decode(&frame[16..]).unwrap(), bundle);
        bundle.payload = b"different application data";
        assert!(admit(&store, &bundle).is_err());
    }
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
    // [T483] Reject expired or oversized application input before queuing.
    #[test]
    fn no_queue_entry_for_oversize_or_expired_adu() {
        use crate::bundle::Ipn;
        let store = Store::open(":memory:".as_ref()).unwrap();
        let huge = vec![0; MAX_FRAME - 15];
        for (data, life, valid) in [
            (huge.as_slice(), 100, false),
            (b"ok".as_slice(), 0, false),
            (b"ok", 100, true),
        ] {
            let b = Bundle {
                source: Ipn(10, 1),
                destination: Ipn(50, 1),
                report_to: Some(Ipn(0, 0)),
                creation_time_ms: 1,
                lifetime_ms: life,
                sequence: 1,
                payload: data,
            };
            assert_eq!(admit(&store, &b).is_ok(), valid);
            assert_eq!(store.oldest().unwrap().is_some(), valid);
        }
    }
}
