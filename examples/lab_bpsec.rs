//! Apply the Rust lab BCB profile to one staged fixture.

use bpsec_bplib_rust::{
    bpsec::{protect, unprotect},
    bundle::Ipn,
    combined,
};
use std::fs;

/// Reads a lab key and bundle, then writes output only after successful processing.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let [mode, encryption, integrity, input, output] = args.as_slice() {
        if mode == "open-combined" || mode == "seal-combined" {
            let encryption = bpsec_crypto::SoftwareCryptoProvider::load(
                encryption,
                bpsec_crypto::Usage::Confidentiality,
            )?;
            let integrity = bpsec_crypto::SoftwareCryptoProvider::load(
                integrity,
                bpsec_crypto::Usage::Integrity,
            )?;
            let wire = fs::read(input)?;
            let operation = if mode == "open-combined" {
                combined::open
            } else {
                combined::seal
            };
            fs::write(
                output,
                operation(&wire, &integrity, &encryption, Ipn(10, 0))?,
            )?;
            return Ok(());
        }
    }
    let [mode, key_path, input, output] = args.as_slice() else {
        return Err("usage: lab_bpsec protect|unprotect KEY INPUT OUTPUT | open-combined|seal-combined BCB_KEY BIB_KEY INPUT OUTPUT".into());
    };
    let key =
        bpsec_crypto::SoftwareCryptoProvider::load(key_path, bpsec_crypto::Usage::Confidentiality)?;
    let data = fs::read(input)?;
    let result = match mode.to_str() {
        Some("protect") => protect(&key, &data)?,
        Some("unprotect") => unprotect(&key, &data)?,
        _ => return Err("expected protect or unprotect".into()),
    };
    fs::write(output, result)?;
    Ok(())
}
