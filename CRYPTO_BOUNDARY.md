# Rust BPSec cryptographic boundary

The Rust codecs accept a borrowed `KeyHandle` for each security role. This is a breaking change for callers that used byte slices. Wire formats, target selection and source checks stay in the codecs. The [bpsec-crypto crate](crypto/src/lib.rs) owns key access, HMAC, authenticated encryption, randomness and the unkeyed custody digest. The main crate re-exports it as `bpsec_bplib_rust::crypto`.

## Responsibilities

```mermaid
flowchart TD
    App["Endpoint policy and configuration"] -->|Select source and role| Codec["BIB, BCB and combined codecs"]
    App -->|Provision or bind| Provider["Provider"]
    Provider -->|Issue handle| App
    Codec -->|Use opaque handle| Handle["KeyHandle"]
    Handle -->|Lab| Software["Software key storage"]
    Handle -->|Device| Session["Bound driver session"]
    Software --> Platform["ring or OpenSSL"]
    Session --> Flight["Mission driver"]
    Session --> Token["PKCS #11 adapter and token SDK"]
```

| Layer | Implementation and contract |
| --- | --- |
| Endpoint | Select the permitted security source, target, scope and key version from trusted configuration. Never select an arbitrary key solely from received bundle fields. |
| [BIB](src/bib.rs) | Encode the integrity-protected plaintext. Request HMAC-SHA-512 on send and a separate verification operation on receive. A verify-only token never needs permission to sign. |
| [BCB](src/bpsec.rs) | Build additional authenticated data and encode the returned ciphertext, 12-byte IV and 16-byte tag. Reject a ciphertext CRC profile mismatch. |
| [Combined](src/combined.rs) | Check the key pair, sign, then encrypt the payload and BIB separately. Reject repeated IVs in one bundle. On receipt authenticate both encrypted targets and verify the restored BIB before delivery. |
| [Handle](crypto/src/lib.rs) | Check role and device authorization on use. Check MAC, IV, tag and output lengths. Private fields prevent construction by the codec. No key-byte getter, serialization, debug formatting or raw-key import API is provided. |
| Relay and storage | Forward protected bundles without endpoint secrets. The custody SHA-256 digest identifies conflicting retries and does not authenticate a peer. |

The profile follows the existing subset of [RFC 9172](https://www.rfc-editor.org/rfc/rfc9172.html) and [RFC 9173](https://www.rfc-editor.org/rfc/rfc9173.html). The upstream BIB policy API also supports HMAC-SHA-256 and HMAC-SHA-384 through software handles. The device contract remains SHA-512 only. A request for a different variant on a device fails without invoking software. TCPCL TLS credentials remain separate from bundle keys.

The default BCB APIs use CRC-free ciphertext. Only the explicit `protect_legacy_crc` and `unprotect_legacy_crc` functions use the older checksummed ciphertext profile. Neither decoder retries the other profile. Bundle callers use `Some(Ipn(node, service))` for IPN report destinations and `None` for `dtn:none`.

## Choosing a provider

### Local testing

All providers generate 12-byte AES-GCM IVs and 16-byte tags. On receipt the BCB parser and key handle accept IVs from 8 through 16 bytes. The OpenSSL software provider authenticates the full IV at every length in that range. Windows ring and the current device interface, including PKCS #11, require exactly 12 bytes. Unsupported lengths fail without padding, truncation or fallback. Use 12-byte IVs when sending to these endpoints.

The default `software` feature retains the host and cFE lab workflows. The [software provider](crypto/src/software.rs) uses ring on Windows and OpenSSL on other targets. It reads exactly 64 binary bytes for integrity and 32 for confidentiality. Short, trailing, missing and unreadable data fail. Hex text and newline termination are unsupported. Public test vectors have dedicated constructors, including the short RFC Appendix A.1 example.

```rust
use bpsec_bplib_rust::{
    bundle::Ipn, experimental_combined,
    crypto::{SoftwareCryptoProvider as Software, Usage},
};

fn protect_for_lab(wire: &[u8]) -> Result<Vec<u8>, &'static str> {
    let bib = Software::load("integrity.key", Usage::Integrity)?;
    let bcb = Software::load("video.key", Usage::Confidentiality)?;
    experimental_combined::seal(wire, &bib, &bcb, Ipn(10, 0))
}
```

Use `Software::generate(usage)` for an ephemeral handle. File loading and generation use zeroizing buffers, including on failed reads. Dropping the handle wipes the owned software key buffer. This provides API isolation within one process. It cannot guarantee erasure of library internals, kernel buffers, dumps or provisioning files. The lab operator must protect and retire those files. Named public test keys are unsuitable for operational traffic.

### Optional CUDA software keys

The separate [gpu-gcm backend](docs/gpu-gcm.md) requires both a Cargo feature
and an explicitly selected software confidentiality handle. CUDA receives
the key and the target bytes. The host authenticates ciphertext before
launching receive-side AES. This experimental path requires a trusted GPU,
12-byte IVs and 16-byte tags. Ordinary handles retain their platform backend.

### Device integration

Build with `--no-default-features` to omit the software key provider and lab examples that require it. Confirm the deployed dependency graph with `cargo tree -e features`. Another dependent crate can enable features in a shared build. The unkeyed custody digest remains available.

A trusted mission driver implements `CryptoProvider` and is installed through `FlightCryptoProvider::new(driver)`. Bind an immutable provider-local identifier for each role with `bind(id, usage)`. Handles retain the same session by reference. The combined codec rejects repeated device IDs and mixed sessions, including software/device pairs. Drivers must prevent different IDs from aliasing the same key and must enforce permissions atomically during operations. Device errors propagate without a software retry.

The [PKCS #11 adapter](crypto/src/pkcs11.rs) accepts an authenticated `Session`. The mission supplies the SDK binding and owns module loading, login, synchronization, object lookup and logout. The adapter checks sensitive, non-extractable secret objects, exact sizes, mutually exclusive role permissions and per-operation flags. Map signing and verification to `CKM_SHA512_HMAC`, and encryption and decryption to `CKM_AES_GCM`. The adapter splits or joins the token's ciphertext and trailing tag. It never requests `CKA_VALUE`. See the [OASIS PKCS #11 specification](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html).

The application must bind a new handle for each rotation and invalidate revoked versions in the driver. Dropping a handle does not destroy a token object. Provisioning, destruction, session recovery and durable per-key IV uniqueness across senders and restarts remain deployment responsibilities. Random IVs and the within-bundle duplicate check alone do not establish that property. A driver must withhold plaintext until authentication succeeds. No hardware certification, FIPS validation or flight qualification is implied.

## Verification

From the repository root, run `python3 examples/check_crypto.py` on Linux. The [runner](examples/check_crypto.py) logs every stage to a unique file under `target/crypto-check-*.log` and exits with a failure if any stage fails. Use `--host-only` on Windows or to omit native cFE. The [host exchange checks](examples/check_host_bib.py) use private temporary files, start separate source and destination processes, and verify both delivery and rejection.

The native stages use the legacy checkout's `build/native` directory. The runner checks the documented Linux checkout under `~/src/bpsec-bplib-integration` before the parent of this Rust checkout. It needs readable files on disk, including `install/cpu1/core-cpu1`, a matching application's `flags.make`, and the legacy checkout's `demo/five_node.py`. Supply `--legacy PATH --build PATH` for a different layout. To select another paired core and flags file, also supply `--core FILE --flags FILE`. The independent Python peer requires `cbor2` and `cryptography`. Native harnesses keep per-run evidence and lab keys under the temporary directory. Share only reviewed logs.

To run individual Rust checks, use the following commands.

```sh
cargo test --locked --workspace --all-targets
cargo test --locked --workspace --all-targets --no-default-features
cargo test --locked --workspace --doc
cargo clippy --locked --workspace --all-targets -- -D warnings
```

- [Provider tests](crypto/tests/providers.rs) exercise key-file sizes, generated keys, authenticated data, token permissions, verify-only dispatch and tag framing.
- [Boundary tests](tests/crypto_boundary.rs) use a test-only mock to check call order, role separation, revocation, malformed output, IV collisions, mixed sessions and failure before delivery. Compile-fail doctests cover raw keys, debug output and key export.
- [IV compatibility tests](tests/standards_profiles.rs) cover both tag placements at every receive length, mixed IV lengths in a combined bundle and rejection of modified inputs. Regenerate the checked-in public vectors with `python3 tests/fixtures/generate_gcm_iv.py` using `cbor2` and `cryptography`.
- [Profile tests](tests/bpsec_profile.rs) include independent BCB and combined fixtures. The combined fixture uses the public relay vectors, the Python reference peer's wire logic, a small deterministic CBOR encoder and Node's AES-GCM implementation. It can be verified offline with Rust alone.
- [Host task](examples/host_bib.rs) runs the same exchange function as the cFE shim. Build with `cargo build --example host_bib`. Set `RUST_BPSEC_BIB_KEY_FILE` on both sides and add both `RUST_BPSEC_EXPERIMENTAL_COMBINED=1` and `RUST_BPSEC_BCB_KEY_FILE` for experimental combined mode. Run the destination with `RUST_BPSEC_BIB_ROLE=destination`. Give the source the printed loopback address in `RUST_BPSEC_BIB_PEER` and use role `source`. For rejection use a different integrity file and role `source-expect-rejection`.
- On a configured cFS host, run the [native exchange harness](examples/check_cfs_bib.sh) and [five-node harness](examples/check_bpsec_five_node.sh). Before deployment repeat the device tests with the actual token or mission driver, including logout, key rotation, concurrent sends, restart and token removal.

On Windows the [relay store](src/relay_store.rs) opens writable directory handles for metadata flushes and uses same-volume write-through moves without replacement to publish new files. It writes a separate accepted record before pending cleanup. Other targets retain hard-link publication. [Store tests](tests/relay_store.rs) check crash recovery and rejection of conflicting writes.

### Local validation on December 16, 2026

Windows host run on the working tree based on `59fcb0a`. The two configurations share tests, so counts are reported separately.

| Check | Result |
| --- | --- |
| Default workspace, all targets | 62 passed |
| Software provider disabled, all eligible targets | 32 passed |
| Compile-fail documentation examples | 3 passed |
| Workspace Clippy with warnings treated as errors | Passed |
| Host BIB and combined exchanges | Valid payloads delivered. Wrong integrity key yielded no delivery in either mode |
| BCB command-line tool | Round trip matched. Wrong encryption key produced no output file |
| Independent combined exchange | Both directions passed on loopback using the host task and Python peer logic with a local CBOR subset and Node AES-GCM in place of unavailable Python packages |

The Windows C ABI check linked the actual cFE application shim to the Rust static library with simulated Executive Services calls. Source and destination exchanged authenticated payloads and rejected wrong HMAC or AES keys. Missing integrity files and short or oversized files for either role failed before the destination started listening.

### Ubuntu 26.04 under WSL2 before upstream integration

Rust 1.100.1 compiled the OpenSSL provider and application static library. The default Linux suite passed 67 tests, the software-disabled suite passed 37 tests and all three compile-fail examples passed. Linux includes five Unix socket tests excluded on Windows.

Run `python3 examples/check_crypto.py --interop-only --prepare-peer` for the two interoperability checks. Omit `--interop-only` for the full suite. The runner found the native core and flags under `~/src/bpsec-bplib-integration/build/native`. System Python lacked `cbor2`, so the runner used the native checkout's `.venv/bin/python3`. The Python peer and cFE exchanged combined bundles successfully in both directions.

The five-node sink rejects a CRC on the encrypted payload before checking the key. The Rust source uses `protect_rfc9173` for new records and `unprotect_rfc9173` when validating saved records. This keeps the primary CRC and restores the payload CRC on decryption. Outbox files created with the previous ciphertext CRC profile fail validation and remain untouched. Use a fresh run directory for the lab.

The complete suite passed, including Clippy, host exchanges, cFE integrity and combined exchanges, and byte-for-byte five-node delivery. The wrong-key run rejected both records without publishing output. A separate `restart-source` run verified the saved ciphertext and sink receipt hashes and completed delivery.

The device tests used simulated sessions. No physical token or flight SDK was attached.

### Upstream integration on December 16, 2026

The integration uses the 63 commits from `59fcb0a` through `a71067d` (excluding the starting commit). Upstream changed 27 of the 29 locally edited tracked files. All 16 previously untracked files, including the provider crate, were absent upstream.

| Upstream changes | Reconciliation |
| --- | --- |
| Plain forwarding, allocator-aware IPN and combined security (`b149b5a`, `a81debf`, `59c0dd1`) | Preserve explicit IPN forms and optional report destinations. Keep the local extension limit and bind payload flags into the BCB authenticated data. The default encoder includes a primary CRC. |
| Native TCPCL custody, TLS and CRC alignment (`94d4442`, `7a28d53`) | Keep CRC-free ciphertext for native transfers, including retry validation. Use opaque handles for BIB and BCB, including configured node keys and encrypted Pause messages. Keep TLS in the transport layer. |
| Concurrent contacts and routing (`647e420`, `6660fa6`, `a71067d`) | Share handles across worker threads through reference counting. Preserve the live relay's route withdrawal, reconnect and durable recovery behavior. |
| Storage and replay (`d7ee870`, `ff871b1`, `019049e`) | Keep the upstream bundled SQLite version, bounded stores and clockless retry handling. Retain the local Windows file publication logic. |
| Feature selection (`c8e934d`) | Select `software` explicitly for file-backed native lab applications when disabling defaults. A minimal library build still exposes device sessions. |

The WSL suite passed 210 default tests, 67 software-disabled tests and three documentation checks. Counts exclude nested subprocess reruns. Clippy, both host exchanges, native cFE and the independent combined peer passed. The five-node baseline matched the original bytes and the wrong-key run produced no output. The combined five-node source restart separately preserved the saved ciphertext and receipt hashes.

Four default test entries require separate harnesses. The SQLite upgrade harness passed the two old-database checks, including live WAL recovery over TCPCL. The HDTN and constellation drivers were outside this run. Ten additional feature combinations passed `cargo check --locked --workspace --all-targets --no-default-features` with their respective feature lists. The merged tree was validated on Linux only.

## Upstream integration through `0266d45`

ION, EPP and LTP use the same opaque handles as the other transports. Secure EPP requires distinct integrity keys for its two roles. The combined BIB/BCB codec is exposed as `experimental_combined`. The host and cFE fixtures require explicit opt-in on both peers.

The optional Linux `pq` lab profile requires OpenSSL 3.5. [BPK1](crypto/src/bpk1.rs) verifies pinned identities and session data and installs derived keys as software handles. The [KEM bindings](bpsec-kem/src/lib.rs) isolate the two unsafe EVP operations. The endpoint receives the public packet and handles. The interop probe compares digests of disposable session keys.

Use a private, single-writer directory for each endpoint. The source cache `pq.source` contains plaintext key material. Keep it private (mode 0600). A local ML-DSA signature with a separate domain binds the packet, cached keys and timestamp without changing the BPK1 wire format. Restore rejects unsigned legacy caches. Finish any existing transfer with its original build or start a fresh session in new directories. The source checks its durable control record and sequence before forwarding, then continues at the first uncommitted input. The queue and immutable inputs still require trusted storage. A leftover `pq.source.partial` after an interrupted write prevents creation of a new cache until the operator checks the transfer state.

Endpoint profile selection checks the requested role and current authorization. Operations recheck authorization so revocation after selection still takes effect. Administrative BIB signing and verification require the payload header used in the integrity calculation and allow a single optional Bundle Age block numbered 2.

Draft PRs targeting main run host validation, all-feature tests and Clippy, and the BPK1 endpoint exchange with interrupted-source recovery. Native cFE and five-node checks require the separate Linux integration checkout and run with `python3 examples/check_crypto.py --prepare-peer`.

### Windows and native BPK1 validation

On Windows x64, use the MSVC toolchain, a matching OpenSSL SDK for TCPCL, and `gzip` for report archival. Put the OpenSSL DLLs and `gzip.exe` on the process search path. Use a private output directory on a volume supporting hard links. The video receiver checks the volume and file ID when acknowledging a replay. A byte-identical copy is a different publication.

Run `python examples/check_crypto.py --host-only` and `cargo test --locked --workspace --all-targets --features epp,ltp,handoff-batching`. The Windows BPSec software provider uses ring. The optional `pq` endpoint and native cFE runtime run on Linux. The Windows C ABI check uses the cFE application shim with simulated Executive Services.

For C/Rust BPK1 interoperability, use the native checkout's `scripts/pqcheck.c` and `bpnode/fsw/src/bpnode_pq.c` linked against OpenSSL 3.5. Build the Rust peer with `cargo build --release --locked --features pq --example verify_package`. Run the native `scripts/check_pq_interop.py` with the C and Rust executable paths, in that order. Set `OPENSSL_MODULES` and `OPENSSL_CONF` for the test process and its children. Verify the module configuration with `openssl fipsinstall -verify` and check that only the base and FIPS providers are active, with `default_properties = fips=yes`.

The December 16 run used a locally built OpenSSL 3.5.5 FIPS provider under WSL. Both peers derived matching traffic key digests and rejected 11 malformed inputs per direction. The BPK1 endpoint also passed interrupted-source recovery. This checks interoperability and does not establish FIPS certification.
