# Rust, C and HDTN peer regression

The default Rust BCB now uses the same target encoding as the C BSL bridge. Sealing removes the payload CRC before AES-GCM. Opening rejects ciphertext carrying a CRC and restores CRC-16 on the returned plaintext. Both payload protection profiles require a validated primary CRC because neither BIB targets the primary. The combined destination validates the CRC and IPN EID on the Previous Node block that HDTN prepends, and checks its number against the security layout before opening the two independent BCBs.

On Ubuntu WSL2 the compiled Rust CLI and C BSL bridge opened each other's output for both BCB-only and combined BIB/BCB. A native Rust cFE source sent two protected ADUs through the C lab and the reconstructed segment matched byte for byte.

NASA HDTN at f92cec5 forwarded both profiles intact to the Rust destination. Its acceptor opened the single BCB and rejected damaged ciphertext, but omitted the forwarded plaintext payload CRC. HDTN rejected the combined split-target BCB policy. Rust rejected HDTN-originated security blocks in both profiles under its pinned security-source policy. Successful transit does not imply bidirectional security termination.

In a separate native TX routing test, Rust sealed the bundles and authenticated each one received on UDP egress. Original NASA BPLib forwarded the two compact-IPN controls and retained the explicit destination under the incorrect key (0,200). The C fork forwarded all three. Both forwarding builds ran without BSL.

## Repeat

Build Rust with `cargo build --locked --example lab_bpsec` and run `cargo test --locked --all-targets`. Follow the C integration repository's [HDTN instructions](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/hdtn-ground.md) to build HDTN and the native C library. Pass the absolute path of the compiled Rust executable as `--rust-cli` to either `demo/test_hdtn_ground.py` or `demo/test_upstream_ipn_routing.py` in that checkout. The HDTN driver checks both directions against C before exercising the selected HDTN role. The upstream driver requires the original and fork TX installations.
