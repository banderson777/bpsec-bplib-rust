//! Experimental one-hop congestion notification for the host custody transport.
use crate::bundle::{Bundle, Ipn};
use std::{
    collections::BTreeMap,
    fs, io,
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Site-private service endpoints must agree on the configured adjacent node numbers.
#[derive(Clone)]
pub struct Policy {
    encryption_key: Option<std::sync::Arc<bpsec_crypto::KeyHandle>>,
    /// Optional fallback socket address and associated next-hop node number.
    pub alternate: Option<(std::net::SocketAddr, u64)>,
    /// Local node number used to address control traffic.
    pub local: u64,
    /// Neighbor to notify of local congestion.
    pub upstream: u64,
    /// Primary next hop permitted to request a send pause.
    pub downstream: u64,
    /// Configured storage capacity in bytes used to compute the congestion threshold.
    pub storage_bytes: u64,
    /// Reference ingress rate in bytes per second for congestion detection.
    pub ingress_bytes_per_second: u64,
    /// Storage utilization percentage that triggers notification.
    pub storage_percent: u64,
    /// Ingress utilization percentage that triggers notification.
    pub ingress_percent: u64,
    /// Minimum seconds between attempts per peer. Defaults to the requested duration.
    pub pause_min_interval_seconds: u64,
    /// Relative duration in seconds carried in outbound control payloads.
    pub pause_seconds: u64,
    /// Local upper bound in seconds on a pause requested by a peer.
    pub max_pause_seconds: u64,
}
/// Tracks the last notification attempt per configured neighbor across contacts.
#[derive(Default)]
pub struct PauseLimiter(BTreeMap<u64, Instant>);

impl PauseLimiter {
    /// Reserve the interval before transmission so an ambiguous send cannot cause a burst.
    pub fn signal(
        &mut self,
        policy: Policy,
        key: &[u8],
        stored: u64,
        ingress: u64,
        sequence: u64,
        now: Instant,
    ) -> io::Result<Option<Vec<u8>>> {
        if self.0.get(&policy.upstream).is_some_and(|last| {
            now.duration_since(*last) < Duration::from_secs(policy.pause_min_interval_seconds)
        }) {
            return Ok(None);
        }
        let signal = policy.signal(key, stored, ingress, sequence)?;
        if signal.is_some() {
            self.0.insert(policy.upstream, now);
        }
        Ok(signal)
    }
}
/// Construct a configuration or control-record validation error for the caller.
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid pause configuration or control bundle",
    )
}
/// Authenticate the profile and decoded routing, creation and freshness fields in network order.
fn associated_data(b: &Bundle<'_>) -> Vec<u8> {
    let mut aad = b"DTN-Pause-v2".to_vec();
    for n in [
        b.source.0,
        b.source.1,
        b.destination.0,
        b.destination.1,
        b.report_to.unwrap_or(Ipn(0, 0)).0,
        b.report_to.unwrap_or(Ipn(0, 0)).1,
        b.creation_time_ms,
        b.sequence,
        b.lifetime_ms,
    ] {
        aad.extend(n.to_be_bytes())
    }
    aad
}
impl Policy {
    /// Select the expected control sender for a configured alternate route.
    pub fn for_downstream(self, downstream: u64) -> Self {
        Self { downstream, ..self }
    }
    /// Parse a strict key=value file. Missing configuration disables the extension.
    pub fn load(path: &Path) -> io::Result<Option<Self>> {
        let input = fs::read_to_string(path)?;
        let parse_settings = || {
            let mut settings = BTreeMap::new();
            for line in input
                .lines()
                .map(|s| s.split('#').next().unwrap().trim())
                .filter(|s| !s.is_empty())
            {
                let (k, v) = line.split_once('=').ok_or_else(invalid)?;
                if settings.insert(k.trim(), v.trim()).is_some() {
                    return Err(invalid());
                }
            }
            let enabled = settings
                .remove("enabled")
                .ok_or_else(invalid)?
                .parse::<bool>()
                .map_err(|_| invalid())?;
            Ok::<_, io::Error>((settings, enabled))
        };
        let (mut settings, enabled) = parse_settings()?;
        if !enabled && settings.is_empty() {
            return Ok(None);
        }
        let mut read_alternate = || {
            let alternate = match (
                settings.remove("alternate_addr"),
                settings.remove("alternate_node"),
            ) {
                (None, None) => None,
                (Some(addr), Some(node)) => Some((
                    addr.parse().map_err(|_| invalid())?,
                    node.parse::<u64>()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or_else(invalid)?,
                )),
                _ => return Err(invalid()),
            };
            Ok::<_, io::Error>(alternate)
        };
        let alternate = read_alternate()?;
        let encryption_key = settings
            .remove("encryption_key_file")
            .map(|name| {
                let file = path.parent().unwrap_or(Path::new(".")).join(name);
                #[cfg(feature = "software")]
                {
                    bpsec_crypto::SoftwareCryptoProvider::load(
                        file,
                        bpsec_crypto::Usage::Confidentiality,
                    )
                    .map(std::sync::Arc::new)
                    .map_err(|_| invalid())
                }
                #[cfg(not(feature = "software"))]
                {
                    let _ = file;
                    Err(invalid())
                }
            })
            .transpose()?;
        let seconds =
            |v: Option<&str>| v.ok_or_else(invalid)?.parse::<u64>().map_err(|_| invalid());
        let pause_seconds = seconds(settings.remove("pause_seconds"))?;
        let max_pause_seconds = seconds(settings.remove("max_pause_seconds"))?;
        let pause_min_interval_seconds = match settings.remove("pause_min_interval_seconds") {
            Some(value) => value
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(invalid)?,
            None => pause_seconds,
        };
        let read_limits = || {
            let mut number = |k| {
                settings
                    .remove(k)
                    .ok_or_else(invalid)?
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(invalid)
            };
            let p = Self {
                pause_min_interval_seconds,
                encryption_key,
                alternate,
                local: number("local_node")?,
                upstream: number("upstream_node")?,
                downstream: number("downstream_node")?,
                storage_bytes: number("storage_bytes")?,
                ingress_bytes_per_second: number("ingress_bytes_per_second")?,
                storage_percent: number("storage_percent")?,
                ingress_percent: number("ingress_percent")?,
                pause_seconds,
                max_pause_seconds,
            };
            Ok::<_, io::Error>(p)
        };
        let p = read_limits()?;
        if !valid_limits(
            settings.is_empty(),
            p.storage_percent <= 100,
            p.ingress_percent <= 100,
        ) {
            return Err(invalid());
        }
        Ok(enabled.then_some(p))
    }
    /// Build a short-lived, CRC-protected BP application bundle bound to the accepted transfer.
    pub fn signal(
        &self,
        key: &[u8],
        stored: u64,
        ingress: u64,
        sequence: u64,
    ) -> io::Result<Option<Vec<u8>>> {
        let above = |used: u64, budget: u64, pct: u64| {
            u128::from(used) * 100 >= u128::from(budget) * u128::from(pct)
        };
        let flags = u8::from(above(stored, self.storage_bytes, self.storage_percent))
            | (u8::from(above(
                ingress,
                self.ingress_bytes_per_second,
                self.ingress_percent,
            )) << 1);
        if flags == 0 {
            return Ok(None);
        }
        let mut data = b"DPA2".to_vec();
        data.push(flags);
        data.extend(self.pause_seconds.to_be_bytes());
        data.extend(key);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis() as u64;
        let mut bundle = Bundle {
            source: Ipn(self.local, 65000),
            destination: Ipn(self.upstream, 65000),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: now.checked_sub(946684800000).ok_or_else(invalid)?,
            sequence,
            lifetime_ms: 60000,
            payload: &data,
        };
        let mut envelope = Vec::new();
        if let Some(secret) = &self.encryption_key {
            let bpsec_crypto::Sealed {
                iv,
                ciphertext,
                tag,
            } = secret
                .encrypt(&associated_data(&bundle), &data)
                .map_err(io::Error::other)?;
            envelope.extend(iv);
            envelope.extend(ciphertext);
            envelope.extend(tag);
            bundle.payload = &envelope;
        }
        Ok(Some(bundle.encode_with_crc32c()))
    }
    /// Accept a fresh signal only on the active downstream connection for this transfer.
    pub fn delay(&self, wire: &[u8], key: &[u8]) -> io::Result<Duration> {
        let b = Bundle::decode(wire).map_err(|_| invalid())?;
        let clear;
        let p = if let Some(secret) = &self.encryption_key {
            let e = b.payload;
            if e.len() != 57 {
                return Err(invalid());
            }
            clear = secret
                .decrypt(&associated_data(&b), &e[..12], &e[12..41], &e[41..])
                .map_err(|_| invalid())?;
            clear.as_slice()
        } else {
            b.payload
        };
        if b.source != Ipn(self.downstream, 65000)
            || b.destination != Ipn(self.local, 65000)
            || p.len() != 29
            || &p[..4] != b"DPA2"
            || !(1..=3).contains(&p[4])
            || &p[13..] != key
        {
            return Err(invalid());
        }
        let seconds = u64::from_be_bytes(p[5..13].try_into().unwrap());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis()
            .saturating_sub(946684800000);
        if b.lifetime_ms != 60000
            || now < u128::from(b.creation_time_ms)
            || now - u128::from(b.creation_time_ms) >= u128::from(b.lifetime_ms)
        {
            return Err(invalid());
        }
        Ok(Duration::from_secs(seconds.min(self.max_pause_seconds)))
    }
}

// Check queue thresholds before enabling pause and resume.
fn valid_limits(complete: bool, storage_ok: bool, ingress_ok: bool) -> bool {
    complete && storage_ok && ingress_ok
}

#[cfg(all(test, feature = "software"))]
mod tests {
    use super::*;
    /// An omitted resend interval follows the advertised lease, including a zero lease.
    #[test]
    fn resend_interval_defaults_to_configured_lease() {
        let mut random = [0; 8];
        bpsec_crypto::random(&mut random).unwrap();
        let path =
            std::env::temp_dir().join(format!("pause-policy-{}", u64::from_be_bytes(random)));
        for (lease, setting, expected) in [
            (72, "", Some(72)),
            (0, "", Some(0)),
            (72, "pause_min_interval_seconds=5", Some(5)),
            (0, "pause_min_interval_seconds=0", None),
        ] {
            fs::write(&path, format!("enabled=true\nlocal_node=2\nupstream_node=1\ndownstream_node=3\nstorage_bytes=100\ningress_bytes_per_second=1000\nstorage_percent=75\ningress_percent=90\npause_seconds={lease}\nmax_pause_seconds=10\n{setting}")).unwrap();
            assert_eq!(
                Policy::load(&path)
                    .ok()
                    .flatten()
                    .map(|p| p.pause_min_interval_seconds),
                expected
            );
        }
        fs::remove_file(path).unwrap();
    }

    /// Exercise the threshold boundaries and matching rules with serialized BP bundles.
    #[test]
    fn threshold_identity_and_duration() {
        let rx = Policy {
            pause_min_interval_seconds: 30,
            encryption_key: None,
            alternate: None,
            local: 2,
            upstream: 1,
            downstream: 3,
            storage_bytes: 100,
            ingress_bytes_per_second: 1000,
            storage_percent: 75,
            ingress_percent: 90,
            pause_seconds: 2000,
            max_pause_seconds: 100,
        };
        let tx = Policy {
            local: 1,
            downstream: 2,
            ..rx.clone()
        };
        let id = [7; 16];
        let mut limiter = PauseLimiter::default();
        let now = Instant::now();
        assert!(limiter
            .signal(rx.clone(), &id, 0, 0, 1, now)
            .unwrap()
            .is_none());
        assert!(limiter
            .signal(rx.clone(), &id, 75, 0, 2, now)
            .unwrap()
            .is_some());
        assert!(limiter
            .signal(rx.clone(), &id, 75, 0, 3, now + Duration::from_secs(29))
            .unwrap()
            .is_none());
        assert!(limiter
            .signal(
                Policy {
                    upstream: 4,
                    ..rx.clone()
                },
                &id,
                75,
                0,
                4,
                now
            )
            .unwrap()
            .is_some());
        assert!(limiter
            .signal(rx.clone(), &id, 75, 0, 5, now + Duration::from_secs(30))
            .unwrap()
            .is_some());

        assert!(rx.signal(&id, 74, 899, 1).unwrap().is_none());
        for (stored, ingress, reason) in [(75, 0, 1), (0, 900, 2), (80, 999, 3)] {
            let wire = rx.signal(&id, stored, ingress, 1).unwrap().unwrap();
            assert_eq!(Bundle::decode(&wire).unwrap().payload[4], reason);
            assert_eq!(tx.delay(&wire, &id).unwrap(), Duration::from_secs(100));
            assert!(tx.delay(&wire, &[8; 16]).is_err());
            assert!(rx.delay(&wire, &id).is_err());
            for seconds in [0, 864000, u64::MAX] {
                let a = Policy {
                    encryption_key: Some(std::sync::Arc::new(
                        bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1,
                    )),
                    pause_seconds: seconds,
                    ..rx.clone()
                };
                let b = Policy {
                    encryption_key: a.encryption_key.clone(),
                    max_pause_seconds: u64::MAX,
                    ..tx
                };
                let sealed = a.signal(&id, stored, ingress, 1).unwrap().unwrap();
                assert_eq!(Bundle::decode(&sealed).unwrap().lifetime_ms, 60000);
                assert_eq!(b.delay(&sealed, &id).unwrap(), Duration::from_secs(seconds));
                assert!(tx.delay(&sealed, &id).is_err());
                assert!(b.delay(&wire, &id).is_err());
                assert!(Policy {
                    encryption_key: Some(std::sync::Arc::new(
                        bpsec_crypto::SoftwareCryptoProvider::lab_vector()
                    )),
                    ..b
                }
                .delay(&sealed, &id)
                .is_err());
            }
        }
    }
}

// [MEM06] Reject incomplete or over-limit storage and ingress preferences.
#[test]
fn mcdc_pause_policy() {
    crate::decision::observe(
        "valid_limits",
        |[complete, storage_ok, ingress_ok]| valid_limits(complete, storage_ok, ingress_ok),
        &[7],
    );
}

// [T393] Verify PAUSE policy ranges and the identity and freshness of control signals.
#[test]
fn lease_settings_and_control_freshness() {
    let dir = std::env::temp_dir().join(format!("lease-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let file = dir.join("policy");
    let text="enabled=true\nlocal_node=2\nupstream_node=1\ndownstream_node=3\nstorage_bytes=100\ningress_bytes_per_second=1000\nstorage_percent=75\ningress_percent=90\npause_seconds=1\nmax_pause_seconds=10\nalternate_addr=127.0.0.1:1\nalternate_node=4\n";
    for (was, now) in [
        ("true", "false"),
        ("=75", "=101"),
        ("=90", "=101"),
        ("node=4", "node=0"),
        ("node=1", "node=0"),
        ("=75", "=75\nextra=1"),
        ("=75", "=75\nstorage_percent=75"),
    ] {
        fs::write(&file, text.replace(was, now)).unwrap();
        if now == "false" {
            assert!(Policy::load(&file).unwrap().is_none());
        } else {
            assert!(Policy::load(&file).is_err());
        }
    }
    fs::write(&file, text).unwrap();
    let policy = Policy::load(&file).unwrap().unwrap();
    fs::remove_dir_all(dir).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        - 946684800000;
    let key = [1; 16];
    for field in 0..10 {
        let mut payload = b"DPA2".to_vec();
        payload.push(1);
        payload.extend(3u64.to_be_bytes());
        payload.extend(key);
        let mut b = Bundle {
            source: Ipn(3, 65000),
            destination: Ipn(2, 65000),
            creation_time_ms: now,
            sequence: 1,
            report_to: Some(Ipn(0, 0)),
            payload: &[],
            lifetime_ms: 60000,
        };
        match field {
            0 => (),
            1 => b.source = Ipn(4, 65000),
            2 => b.destination = Ipn(4, 65000),
            3 => payload.truncate(28),
            4 => payload[0] = 0,
            5 => payload[4] = 4,
            6 => payload[28] = 0,
            7 => b.lifetime_ms = 59999,
            8 => b.creation_time_ms += 60000,
            _ => b.creation_time_ms -= 60000,
        }
        b.payload = &payload;
        let result = policy.delay(&b.encode_with_crc32c(), &key);
        if field == 0 {
            assert_eq!(result.unwrap(), Duration::from_secs(3));
        } else {
            assert!(result.is_err());
        }
    }
}
