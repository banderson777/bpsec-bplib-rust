//! Apply the Rust lab BCB profile to one staged fixture.

use bpsec_bplib_rust::{bundle::Ipn, experimental_combined, security_profile::Profile};
use std::fs;

/// Reads a lab key and bundle, then writes output only after successful processing.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let [mode, encryption, integrity, input, output] = args.as_slice() {
        if mode == "open-combined" || mode == "seal-combined" {
            return combined(mode, encryption, integrity, input, output);
        }
    }
    let [mode, key_path, input, output] = args.as_slice() else {
        return Err("usage: lab_bpsec protect|unprotect|sign|verify KEY INPUT OUTPUT | open-combined|seal-combined BCB_KEY BIB_KEY INPUT OUTPUT".into());
    };
    if mode == "sign" || mode == "verify" {
        return integrity(mode, key_path, input, output);
    }
    let key =
        bpsec_crypto::SoftwareCryptoProvider::load(key_path, bpsec_crypto::Usage::Confidentiality)?;
    let data = fs::read(input)?;
    let profile = Profile::select(Some(&key), None)?;
    let result = match mode.to_str() {
        Some("protect") => profile.protect(&data)?,
        Some("unprotect") => profile.accept(&data)?,
        _ => return Err("expected protect or unprotect".into()),
    };
    fs::write(output, result)?;
    Ok(())
}

// Exercise the combined integrity and confidentiality profile.
fn combined(
    mode: &std::ffi::OsStr,
    encryption: &std::ffi::OsStr,
    integrity: &std::ffi::OsStr,
    input: &std::ffi::OsStr,
    output: &std::ffi::OsStr,
) -> Result<(), Box<dyn std::error::Error>> {
    let encryption = bpsec_crypto::SoftwareCryptoProvider::load(
        encryption,
        bpsec_crypto::Usage::Confidentiality,
    )?;
    let integrity =
        bpsec_crypto::SoftwareCryptoProvider::load(integrity, bpsec_crypto::Usage::Integrity)?;
    let wire = fs::read(input)?;
    let operation = if mode == "open-combined" {
        experimental_combined::open
    } else {
        experimental_combined::seal
    };
    fs::write(
        output,
        operation(&wire, &integrity, &encryption, Ipn(10, 0))?,
    )?;
    Ok(())
}

// Exercise integrity protection without payload encryption.
fn integrity(
    mode: &std::ffi::OsStr,
    key_path: &std::ffi::OsStr,
    input: &std::ffi::OsStr,
    output: &std::ffi::OsStr,
) -> Result<(), Box<dyn std::error::Error>> {
    let key = bpsec_crypto::SoftwareCryptoProvider::load(key_path, bpsec_crypto::Usage::Integrity)?;
    let profile = Profile::select(None, Some(&key))?;
    let wire = fs::read(input)?;
    fs::write(
        output,
        if mode == "sign" {
            profile.protect(&wire)?
        } else {
            profile.accept(&wire)?
        },
    )?;
    Ok(())
}
