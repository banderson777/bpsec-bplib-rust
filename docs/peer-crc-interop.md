# Rust, C and HDTN peer regression

The default Rust BCB now uses the same target encoding as the C BSL bridge. Sealing removes the payload CRC before AES-GCM. Opening rejects ciphertext carrying a CRC and restores CRC-16 on the returned plaintext. Both payload protection profiles require a validated primary CRC because neither BIB targets the primary. The combined destination validates the CRC and IPN EID on the Previous Node block that HDTN prepends, and checks its number against the security layout before opening the two independent BCBs.

On Ubuntu WSL2 the compiled Rust CLI and C BSL bridge opened each other's output for both BCB-only and combined BIB/BCB. A native Rust cFE source sent two protected ADUs through the C lab and the reconstructed segment matched byte for byte.

## HDTN endpoint findings

The six-case UDP regression ran against [NASA HDTN commit f92cec5](https://github.com/nasa/HDTN/tree/f92cec5cad507cb69a3a05188334ba29ffdbbf5e). It exercised node 40 as a security acceptor or transit station and node 10 as a security source. The bundle destination was `ipn:50.1`. The CCSDS BPv7 profile makes BPSec optional in §3.7. The findings below concern the RFC 9172 and 9173 services enabled for these tests. [CCSDS 734.20-O-1](https://ccsds.org/wp-content/uploads/gravity_forms/5-448e85c647331d9cbaf66c096458bdd5/2025/06/734x20o1.pdf)

| HDTN role | Payload BCB | Payload BIB and BCB protection for both payload and BIB |
| --- | --- | --- |
| Accept Rust security and forward plaintext | Opened the bundle and dropped a damaged control. Forwarded the plaintext payload with CRC type zero. | Dropped the bundle. The acceptor logged missing target mask 2048 (block type 11, the BIB). |
| Originate security for Rust | Rust rejected the security source. | HDTN emitted a multi-target BCB. Its security source and target layout both differ from the Rust endpoint profile. Rust rejected the bundle. |
| Forward intact security to Rust | Rust opened the payload at the destination. | Rust decrypted both targets and verified the payload BIB at the destination. |

**Missing CRC after decryption.** The captured output of the single-BCB acceptor test contained the original plaintext, with no remaining security block and no payload CRC. Because the acceptor was forwarding onward to node 50, RFC 9173 requires it to restore a target CRC under these conditions. The primary block CRC covers only the primary block. This is a wire-observed defect in the tested HDTN revision. [RFC 9173 §4.8.2](https://www.rfc-editor.org/rfc/rfc9173.html#section-4.8.2)

**AES-GCM key and IV reuse.** Inspection of the tested HDTN source shows that it sets the initialization vector (IV) once for the BCB, then invokes AES-GCM separately for each target with the same data-encryption key and IV. For the observed two-target layout that repeats the pair across the payload and BIB encryptions. RFC 9173 requires a unique key/IV pair for every AES-GCM encryption. Reuse compromises confidentiality and authentication. This finding concerns HDTN originating combined security. Transparent forwarding performs no encryption. [HDTN encryption loop](https://github.com/nasa/HDTN/blob/f92cec5cad507cb69a3a05188334ba29ffdbbf5e/common/bpsec/src/BpSecBundleProcessor.cpp#L949-L1069) · [RFC 9173 §4.6](https://www.rfc-editor.org/rfc/rfc9173.html#section-4.6)

**Security-source identity.** The captured HDTN blocks named `ipn:10.1`, while Rust was provisioned to accept `ipn:10.0`. Those are distinct endpoint identifiers. The rejection follows the configured trust policy. Changing an allowlist alone would still leave the combined target-layout mismatch. [RFC 9172 §3.6](https://www.rfc-editor.org/rfc/rfc9172.html#section-3.6)

## Why Rust uses two confidentiality blocks

Rust first signs the plaintext payload (block 1) using a full-scope Block Integrity Block (BIB, block 2). It then emits two Block Confidentiality Blocks (BCBs). Block 3 encrypts the payload and block 4 encrypts the BIB. Each carries a separate 96-bit IV and authentication tag. The sender draws both IVs independently and rejects a collision within the bundle. The receiver rejects equal IVs, decrypts both targets and verifies the BIB before releasing plaintext. This preserves the C endpoint wire profile and gives each AES-GCM invocation its own IV under the shared encryption key. [Rust combined codec](../src/combined.rs) · [RFC 9173 §4.6](https://www.rfc-editor.org/rfc/rfc9173.html#section-4.6)

RFC 9172 §3.9 explicitly describes adding a second BCB to encrypt an existing BIB when the payload is already the shared target. Read literally, §3.8 also requires the BCB targeting the BIB to share a target with that BIB. The Rust BIB-only BCB has no such shared target. Rust follows the separate-block construction in §3.9. This is a documented profile interpretation, and the two clauses leave an interoperability ambiguity. In the pinned HDTN acceptor, each BCB is checked against the entire configured target-type mask. The split layout therefore fails even though both blocks are encrypted. [RFC 9172 §3.8](https://www.rfc-editor.org/rfc/rfc9172.html#section-3.8) · [RFC 9172 §3.9](https://www.rfc-editor.org/rfc/rfc9172.html#section-3.9) · [HDTN target check](https://github.com/nasa/HDTN/blob/f92cec5cad507cb69a3a05188334ba29ffdbbf5e/common/bpsec/src/BpSecBundleProcessor.cpp#L895)

For a lunar route that requires both services with this HDTN revision, the verified configuration uses HDTN as the transit ground station and Rust or C as the security endpoint at mission operations. A green six-case regression means that each recorded outcome was reproduced, including the expected endpoint rejections.

## NASA BPLib routing comparison

In a separate native TX routing test, Rust sealed the bundles and authenticated each one received on UDP egress. Original NASA BPLib forwarded the two compact-IPN controls and retained the explicit destination under the incorrect key (0,200). The C fork forwarded all three. Both forwarding builds ran without BSL.

## Repeat

Build Rust with `cargo build --locked --example lab_bpsec` and run `cargo test --locked --all-targets`. Follow the C integration repository's [HDTN instructions](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/hdtn-ground.md) to build HDTN and the native C library. Pass the absolute path of the compiled Rust executable as `--rust-cli` to either `demo/test_hdtn_ground.py` or `demo/test_upstream_ipn_routing.py` in that checkout. The HDTN driver checks both directions against C before exercising the selected HDTN role. The upstream driver requires the original and fork TX installations.
