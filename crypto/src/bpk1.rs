//! BPK1 fixed five-node transfer profile. Requires OpenSSL 3.5.
use super::{KeyHandle, SoftwareCryptoProvider as Software, Usage};
use zeroize::Zeroizing;

use openssl::{
    md::Md,
    pkey::{Id, KeyType, PKey, Private},
    pkey_ctx::PkeyCtx,
    sha::sha256,
    sign::{Signer, Verifier},
};
use std::{error::Error, fs};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
/// Wire length in bytes including the 88-byte header, ciphertext and signature.
pub const SIZE: usize = 4485;
const SIGNED: usize = 1176;
const SIGNATURE: usize = SIZE - SIGNED;
const CACHE_BODY: usize = SIZE + 96 + 8;
const CACHE_SIZE: usize = CACHE_BODY + SIGNATURE;
const CACHE_DOMAIN: &[u8] = b"BPK1/source-cache/v1";
const PREFIX: &[u8] = b"BPK1\x0a\x01\x32\x01";

/// Bind the session to both public keys in DER form and the fixed endpoint pair.
fn header(session: &[u8; 16], sign: &[u8], kem: &[u8]) -> Vec<u8> {
    [PREFIX, session, &sha256(sign), &sha256(kem)].concat()
}

/// Derive separate 32-byte AES and 64-byte HMAC keys. The caller must supply at least SIGNED bytes.
fn derive(secret: &[u8; 32], packet: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut keys = Zeroizing::new(vec![0; 96]);
    let salt = sha256(&packet[..SIGNED]);
    let (aes, bib) = keys.split_at_mut(32);
    for (label, out) in [("BPK1/AES-256-GCM", aes), ("BPK1/HMAC-SHA-512", bib)] {
        let mut k = PkeyCtx::new_id(Id::HKDF)?;
        k.derive_init()?;
        k.set_hkdf_md(Md::sha256())?;
        k.set_hkdf_salt(&salt)?;
        k.set_hkdf_key(secret)?;
        k.add_hkdf_info(label.as_bytes())?;
        let written = k.derive(Some(out))?;
        #[cfg(all(test, unix))]
        let written = contract::reported_length(written);
        if written != out.len() {
            return Err("short HKDF output".into());
        }
    }
    Ok(keys)
}

// Read the configured private key for the selected algorithm.
fn private_key(path: &str) -> Result<PKey<Private>> {
    let pem = Zeroizing::new(fs::read(path)?);
    Ok(PKey::private_key_from_pem(&pem)?)
}

/// Sign a fresh encapsulation using the provisioned source identity. Persist both outputs privately before use.
fn create(session: &[u8; 16], sign: &PKey<Private>) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let kem = PKey::public_key_from_pem(&fs::read("kem.pub")?)?;
    if !sign.is_a(KeyType::ML_DSA_65) || !kem.is_a(KeyType::ML_KEM_768) {
        return Err("wrong BPK1 key type".into());
    }
    let mut packet = header(
        session,
        &sign.public_key_to_der()?,
        &kem.public_key_to_der()?,
    );
    packet.resize(SIGNED, 0);
    let secret = bpsec_kem::encapsulate(&kem, (&mut packet[88..SIGNED]).try_into()?)?;
    let sig = Signer::new_without_digest(sign)?.sign_oneshot_to_vec(&packet)?;
    #[cfg(all(test, unix))]
    let sig = contract::signature(sig);
    if sig.len() != SIGNATURE {
        return Err("wrong signature size".into());
    }
    packet.extend(sig);
    let keys = derive(&secret, &packet)?;
    Ok((packet, keys))
}

/// Verify the exact transcript against the pinned source and current session before decapsulating.
fn open(session: &[u8; 16], packet: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let sign = PKey::public_key_from_pem(&fs::read("sign.pub")?)?;
    let kem = private_key("kem.pem")?;
    if !sign.is_a(KeyType::ML_DSA_65)
        || !kem.is_a(KeyType::ML_KEM_768)
        || packet.len() != SIZE
        || packet[..88]
            != header(
                session,
                &sign.public_key_to_der()?,
                &kem.public_key_to_der()?,
            )
        || !Verifier::new_without_digest(&sign)?
            .verify_oneshot(&packet[SIGNED..], &packet[..SIGNED])?
    {
        return Err("invalid BPK1 signature, identity or session".into());
    }
    let secret = bpsec_kem::decapsulate(&kem, packet[88..SIGNED].try_into()?)?;
    derive(&secret, packet)
}

/// Separate the local signature from the wire protocol. Neither the
/// private cache nor its signature is transmitted to the recipient.
fn cache_message(body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut message = Zeroizing::new(Vec::with_capacity(CACHE_DOMAIN.len() + body.len()));
    message.extend_from_slice(CACHE_DOMAIN);
    message.extend_from_slice(body);
    message
}

// Locate the cached signed package for reuse after restart.
fn signed_cache(
    sign: &PKey<Private>,
    packet: &[u8],
    keys: &[u8],
    timestamp: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut state = Zeroizing::new(Vec::with_capacity(CACHE_SIZE));
    state.extend_from_slice(packet);
    state.extend_from_slice(keys);
    state.extend_from_slice(&timestamp.to_be_bytes());
    let signature =
        Signer::new_without_digest(sign)?.sign_oneshot_to_vec(&cache_message(&state))?;
    #[cfg(all(test, unix))]
    let signature = contract::signature(signature);
    if signature.len() != SIGNATURE {
        return Err("wrong cache signature size".into());
    }
    state.extend(signature);
    Ok(state)
}

/// Recheck both pinned keys, the transmitted packet and the local key cache.
fn check_source(session: &[u8; 16], state: &[u8]) -> Result<()> {
    let sign = private_key("sign.pem")?;
    let kem = PKey::public_key_from_pem(&fs::read("kem.pub")?)?;
    if state.len() != CACHE_SIZE
        || !sign.is_a(KeyType::ML_DSA_65)
        || !kem.is_a(KeyType::ML_KEM_768)
        || state[..88]
            != header(
                session,
                &sign.public_key_to_der()?,
                &kem.public_key_to_der()?,
            )
        || !verify_source_signatures(&sign, state)?
    {
        return Err("stale or invalid BPK1 source package".into());
    }
    Ok(())
}

/// Confidentiality and integrity capabilities, in BPK1 derivation order.
pub type Keys = (KeyHandle, KeyHandle);
// Bind the supplied key material to the requested operation before use.
fn bind(bytes: &[u8]) -> Result<Keys> {
    if bytes.len() != 96 {
        return Err("invalid BPK1 key length".into());
    }
    Ok((
        Software::handle(Zeroizing::new(bytes[..32].to_vec()), Usage::Confidentiality),
        Software::handle(Zeroizing::new(bytes[32..].to_vec()), Usage::Integrity),
    ))
}
/// Verify the pinned sender and recipient before installing either key.
pub fn receive(session: &[u8; 16], packet: &[u8]) -> Result<Keys> {
    bind(&open(session, packet)?)
}
/// Public transcript and opaque handles for a durable lab transfer.
pub struct Source {
    pub packet: Vec<u8>,
    pub keys: Keys,
    pub timestamp: u64,
}
/// Revalidate pinned identities before allowing queued frames to drain.
pub fn restore(session: &[u8; 16]) -> Result<Option<Source>> {
    use std::io::Read;
    let mut file = match fs::File::open("pq.source") {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != CACHE_SIZE as u64 {
        return Err("invalid BPK1 source cache size".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("BPK1 source cache must be private".into());
        }
    }
    let mut state = Zeroizing::new(vec![0; CACHE_SIZE]);
    file.read_exact(&mut state)?;
    check_source(session, &state)?;
    Ok(Some(Source {
        packet: state[..SIZE].to_vec(),
        keys: bind(&state[SIZE..SIZE + 96])?,
        timestamp: u64::from_be_bytes(state[SIZE + 96..CACHE_BODY].try_into()?),
    }))
}
/// Store the private source cache in the single-writer lab directory.
#[cfg(unix)]
pub fn start(session: &[u8; 16], timestamp: u64) -> Result<Source> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let sign = private_key("sign.pem")?;
    let (packet, keys) = create(session, &sign)?;
    let state = signed_cache(&sign, &packet, &keys, timestamp)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open("pq.source.partial")?;
    file.write_all(&state)?;
    file.sync_all()?;
    fs::hard_link("pq.source.partial", "pq.source")?;
    fs::remove_file("pq.source.partial")?;
    fs::File::open(".")?.sync_all()?;
    Ok(Source {
        packet,
        keys: bind(&keys)?,
        timestamp,
    })
}
/// Interop probe for a disposable lab session. Never returns key bytes.
pub fn probe(session: &[u8; 16], received: Option<&[u8]>) -> Result<(Vec<u8>, [u8; 32])> {
    if let Some(packet) = received {
        return Ok((Vec::new(), sha256(&open(session, packet)?)));
    }
    let sign = private_key("sign.pem")?;
    let (packet, keys) = create(session, &sign)?;
    let state = signed_cache(&sign, &packet, &keys, 0)?;
    check_source(session, &state)?;
    Ok((packet, sha256(&keys)))
}

// Authenticate the source signatures before accepting a package.
fn verify_source_signatures(sign: &PKey<openssl::pkey::Private>, state: &[u8]) -> Result<bool> {
    Ok(Verifier::new_without_digest(sign)?
        .verify_oneshot(&state[SIGNED..SIZE], &state[..SIGNED])?
        && Verifier::new_without_digest(sign)?
            .verify_oneshot(&state[CACHE_BODY..], &cache_message(&state[..CACHE_BODY]))?)
}

// Supplemental recovery qualification.
#[cfg(all(test, target_os = "linux", feature = "pq"))]
mod recovery_checks {
    use super::*;
    // [T572] Reject an unrelated key type before KEM operations and enforce the derived key length.
    #[test]
    fn reject_unrelated_keys_and_partial_material() {
        for length in [0, 95, 97] {
            assert!(bind(&vec![0; length]).is_err());
        }
        assert!(bind(&[0; 96]).is_ok());
        // Exercise the provider boundary directly with a key of an unrelated type.
        let ec =
            openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(openssl::ec::EcKey::generate(&ec).unwrap()).unwrap();
        let public = PKey::public_key_from_der(&key.public_key_to_der().unwrap()).unwrap();
        let mut out = [0x5a; 1088];
        assert_eq!(
            bpsec_kem::encapsulate(&public, &mut out)
                .unwrap_err()
                .to_string(),
            "wrong KEM type"
        );
        assert_eq!(out, [0x5a; 1088]);
        assert_eq!(
            bpsec_kem::decapsulate(&key, &out).unwrap_err().to_string(),
            "wrong KEM type"
        );
    }
    // [T573] Treat only absence as an empty source cache and reject a truncated prepared state.
    #[test]
    fn distinguish_missing_cache_from_unreadable_cache() {
        use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
        if std::env::var_os("BPK1_IO_CHILD").is_none() {
            let dir = std::env::temp_dir().join(format!("bpk-io-{}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .current_dir(&dir)
                .env("BPK1_IO_CHILD", "1")
                .arg("distinguish_missing_cache_from_unreadable_cache")
                .output()
                .unwrap();
            fs::remove_dir_all(dir).unwrap();
            assert!(
                out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
                "{out:?}"
            );
            return;
        }
        assert!(restore(&[1; 16]).unwrap().is_none());
        symlink("pq.source", "pq.source").unwrap();
        assert!(restore(&[1; 16]).is_err());
        let group =
            openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
        fs::write("sign.pem", key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        fs::set_permissions("sign.pem", fs::Permissions::from_mode(0o600)).unwrap();
        fs::write("kem.pub", key.public_key_to_pem().unwrap()).unwrap();
        assert_eq!(
            check_source(&[0; 16], &[0; 1]).unwrap_err().to_string(),
            "stale or invalid BPK1 source package"
        );
    }
}

// The real signing operation must complete before a test can shorten its output.
#[cfg(all(test, unix))]
mod contract {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        static SHORT_KEY: Cell<usize> = const { Cell::new(0) };
        static SHORT: Cell<bool> = const { Cell::new(false) };
    }

    /// Model a successful but incomplete result for the selected derivation only.
    pub(super) fn reported_length(written: usize) -> usize {
        if SHORT_KEY.get() == written {
            SHORT_KEY.set(0);
            return written - 1;
        }
        written
    }

    /// [T631] Never return partial key material, even if only the second output is short.
    #[test]
    fn reject_short_key_derivation() {
        let packet = [0x45; SIGNED];
        let secret = [0x91; 32];
        for width in [32, 64] {
            SHORT_KEY.set(width);
            assert!(
                matches!(derive(&secret, &packet), Err(e) if e.to_string() == "short HKDF output")
            );
            assert_eq!(SHORT_KEY.get(), 0);
            assert_eq!(derive(&secret, &packet).unwrap().len(), 96);
        }
    }

    /// Remove one output byte only for the calling unit test, once.
    pub(super) fn signature(mut bytes: Vec<u8>) -> Vec<u8> {
        if SHORT.replace(false) {
            bytes.pop();
        }
        bytes
    }

    /// Generate a fresh test key through the installed OpenSSL provider.
    fn key(algorithm: &str) -> PKey<Private> {
        let output = std::process::Command::new("openssl")
            .args(["genpkey", "-algorithm", algorithm])
            .output()
            .unwrap();
        assert!(output.status.success());
        PKey::private_key_from_pem(&Zeroizing::new(output.stdout)).unwrap()
    }

    /// A short source or cache signature must stop publication, even though signing succeeded.
    #[test]
    fn reject_short_signatures_before_publication() {
        let name = "bpk1::contract::reject_short_signatures_before_publication";
        if std::env::var_os("BPK_CONTRACT_CHILD").is_none() {
            use std::os::unix::fs::DirBuilderExt;
            let dir = std::env::temp_dir().join(format!("contract-{}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .current_dir(&dir)
                .env("BPK_CONTRACT_CHILD", "1")
                .args(["--exact", name])
                .output()
                .unwrap();
            fs::remove_dir_all(dir).unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{output:?}"
            );
            return;
        }
        let signer = key("ML-DSA-65");
        let recipient = key("ML-KEM-768");
        fs::write("kem.pub", recipient.public_key_to_pem().unwrap()).unwrap();
        let session = [5; 16];
        SHORT.set(true);
        assert!(
            matches!(create(&session, &signer), Err(e) if e.to_string() == "wrong signature size")
        );
        let (packet, keys) = create(&session, &signer).unwrap();
        SHORT.set(true);
        assert!(matches!(signed_cache(&signer, &packet, &keys, 1),
            Err(e) if e.to_string() == "wrong cache signature size"));
        assert!(!std::path::Path::new("pq.source").exists());
        let cache = signed_cache(&signer, &packet, &keys, 1).unwrap();
        assert!(verify_source_signatures(&signer, &cache).unwrap());
    }
}
