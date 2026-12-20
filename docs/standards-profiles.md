# Custody, endpoint security and convergence layers

Transport results from December 15 are scoped separately in the [EPP test record](epp.md) and [LunaNet assessment](lunanet-v5.md).

## Scope and decision

Custody and endpoint security were tested on December 14, 2026. Apply the CCSDS experimental profiles first,
then the referenced RFCs where the books leave the behavior unchanged.
[CCSDS 734.20-O-1 §3.7](https://ccsds.org/wp-content/uploads/gravity_forms/5-448e85c647331d9cbaf66c096458bdd5/2025/06/734x20o1.pdf#page=24)
makes BPSec optional. These endpoint tests require it. Custody uses
[CCSDS 734.6-O-1 §§3–4](https://ccsds.org/publications/orangebooks/entry/4868/).
The test profile covers nonfragmented IPN bundles with configured symmetric
keys, a single payload target and a trusted custody contact. A source EID or
CRC alone cannot authenticate a peer. Provision separate keys and authenticated
channels before using this policy outside an isolated lab.

[The final paragraph of RFC 9172 §3.9](https://www.rfc-editor.org/rfc/rfc9172.html#section-3.9)
distinguishes encryption of a pre-existing BIB from a single source adding
plaintext integrity and confidentiality to one target. The latter requires
a context with additional integrity results. [RFC 9173 §4](https://www.rfc-editor.org/rfc/rfc9173.html#section-4)
provides an authenticated encryption tag. It does not provide an independent
plaintext HMAC. Strict mode rejects a request for both keys. Independent
plaintext integrity plus confidentiality at the same source remains
unsupported until an appropriate interoperable context is agreed and tested.
Distinct IVs alone cannot qualify the historical construction. Separate
security sources and arbitrary target sets remain outside this qualification.
The extended HDTN results below require a local patch. The archived NASA
build remains a separate baseline with the original limitations.

## Requirements and evidence

Paths below are relative to the C integration or Rust repository as indicated.
The DIG identifiers are from the Preliminary Release 3 index. They bound
the evidence to the named service and test, without certifying the complete
requirement. Keep the evidence IDs stable in both copies of this matrix.

| ID | Standard and DIG | C implementation | Rust implementation | Verification and limits |
|---|---|---|---|---|
| EPP1 | 133.1-B-3 and 734.20-O-1 B2.1.6 · DTN.5.00173, DTN.6.15271 | `integration/bplib_epp_cla.c`, `bpnode/fsw/src/bpnode_epp.c` | `src/epp.rs`, `examples/support/native_packet.rs` | Partial. [Packet tests](epp.md), C five-node custody drain and native Rust/C echo. One BP bundle per EPI 4 packet. Host channel only. No AOS/USLP validation. |
| EPP2 | 734.20-O-1 B2.1.6, 734.6-O-1, RFC 9172 and 9173 · DTN.5.00173, DTN.6.15271 | `integration/bplib_bsl_security.c`, `bpnode/fsw/src/bpnode_demo.c`, `demo/test_epp_custody.py` | `examples/support/secure_epp.rs`, `src/bpsec.rs`, `src/bib.rs`, `src/host_custody.rs` | Partial. [Protected five-node tests](epp-interop.md) passed in both directions with AES-GCM, authenticated CCS and lost-response recovery on a fixed route. [Rust restart tests](epp-custody.md). |
| AOS1 | LNIS V005 §3.1.2 Table 4, CCSDS 732.0-B-4 §§4.1.2 and 4.1.4.2, 133.1-B-3 §4.1 | `integration/bplib_aos.c`, `integration/aos_test.c` | `src/aos.rs`, `examples/aos_link.py`, `examples/check_mixed_epp.py` | Partial. [Paired AOS lab](aos-packet-service.md) exercised fixed frames, counter wrap, gap recovery, virtual channel separation and EPI 1/4. Provider and USLP qualification open. |
| LTP1 | CCSDS 734.1-B-1 B2, LNIS V005 §3.1.2 Table 4 · DTN.5.00172, DTN.6.15161 | `integration/bplib_ltp_cla.c`, `bpnode/fsw/src/bpnode_ltp.c` | `src/ltp.rs`, `examples/support/native_packet.rs` | Partial. [All-red BP service 1](ltp.md) over UDP or EPI 1. One block per bundle. No AOS/USLP bearer qualification. |
| LTP2 | RFC 5326 §§6.11–6.13, CCSDS 734.1-B-1 · DTN.6.15201, DTN.6.15235 | `BP_LtpTransfer`, `BP_LtpPoll`, `BP_LtpFinish`, `BPNode_LtpReceive` | `ltp::transfer`, `Receiver::poll`, `Store::complete_ltp` | [Mixed tests](ltp-lunar.md) show selective repair and exact admission in both directions. Single report scope. The synchronous completion path does not expose independent BPA session notices. |
| LTP3 | RFC 5326 timer and cancellation procedures · DTN.6.15221, DTN.6.15241 | `BP_LtpAvailable`, `BPNode_LtpSetAvailable`, `BPNode_LtpStop` | `Availability`, `Receiver::set_available`, packet worker stop cue | [Lunar delay and disruption tests](ltp-lunar.md) include lost signal, blackout, cancel retry and hard-stop checks. Volatile receipt cache. Receiver cancellation is best effort. Full session lifecycle notifications remain open. |
| LTP4 | LNIS V005 §3.1.2 Table 4, 734.6-O-1, RFC 9172 and 9173 · DTN.5.00172, DTN.6.15161 | `BPNode_DemoPacketPolicy`, `BPNode_LtpReceive`, `BPNode_LtpSend`, `BPLib_BSL_EppCcs` | `secure_epp.rs`, `Store::accept_aged_delivery`, `examples/check_mixed_epp.py` | Partial. [Protected five-node tests](ltp-interop.md) passed with signed CCS, changed Bundle Age, bad MACs, repair and endpoint restart on UDP and EPI 1. [Native Rust custody](ltp-custody.md). |
| CCS1 | 734.6 §§3.3.3, 4.2.1–4.2.4 · DTN.6.08390, .08393, .08395, .08465 | `bplib/ci/cbor/src/bplib_cbor_encode_types.c` and `bplib_cbor_decode_types.c` | `src/custody.rs` | PASS. Type-13 administrative record, disposition 1 or −1, definite collection around each triple, empty periodic collection, duplicate map keys and malformed tails. C storage_ccs_parse_regression and Rust independent_ccsds_collections. BPLib Test_BPLib_CBOR_DecodeCanonical_CCS also rejects an unconfigured legacy peer, wrong service and a wide record type whose low bits equal 13. |
| CCS2 | 734.6 §§3.2, 3.3.1, 4.1, 4.2.4 · DTN.6.08391, .26310 | `bplib/bpa/ct/src/bplib_ct_ccs.c` and `bplib_ct.c` | `src/custody.rs`, `examples/cfs_bpnode_app.rs` | PASS within IPN profile. BSID zero selects the original destination EID, including service. C scoped_replies separates destinations on refusal and acceptance. Numeric C offers cannot be released by an EID. See DIG conflict below. |
| CCS3 | 734.6 §3.3.2 · DTN.6.08397, .08401 | `bplib/ci/cbor/src/bplib_cbor_decode_types.c` | `src/custody.rs`, `tests/relay_store.rs` | PASS. Test compact lengths, positive odd runs, excluded gaps, conflicts, overflow, truncation and exact authority matching. C aggregates runs. Rust emits single-sequence replies and reads aggregate replies. |
| SEC1 | RFC 9171 §4.3.1, RFC 9172 §§3.6, 3.9, RFC 9173 §§3.7–3.8 · DTN.3.00090, .00180 | `integration/bplib_bsl_security.c` | `src/security_profile.rs`, `src/bib.rs` | PASS. Full-scope SHA-512 BIB, pinned security source, primary CRC, CRC-free target, exact independent bytes and rejection of absent, modified or different operations. |
| SEC2 | RFC 9172 §3.9, RFC 9173 §§4.3.1, 4.7–4.8 · DTN.3.00080 | `integration/bplib_bsl_security.c` | `src/security_profile.rs`, `src/bpsec.rs` | PASS. AES-256-GCM, scope 7, 96-bit IV, 128-bit tag. Tested fixed decryptions and fresh encryptions with mutation and repeated-start checks. Sampling cannot prove global IV uniqueness. |
| REC1 | 734.6 §§4.3.3–4.3.6, 4.3.9 · DTN.3.00020 | `bplib/bpa/ct/src/bplib_ct.c`, `demo/test_custody_edges.py` | `src/host_custody.rs`, `examples/cfs_bpnode_app.rs` | PASS. Durable acceptance before reply, duplicate replay after local release, failed admission, retry, recovery and zero held custody. TCPCL transfer ACK alone cannot release a held offer. |
| HSEC1 | RFC 9171 §§4.2.5, 4.3, RFC 9172 §§3.6, 3.9, RFC 9173 §§3.8, 4.3, 4.4, 4.8 · DTN.3.00080, .00090, .00180 | `demo/test_hdtn_profiles.py`, `demo/test_security.py`, `integration/bplib_bsl_security.c`, HDTN `Bpv7BpSecExtensionBlocks.cpp`, `receive.cpp`, `BpSecPolicyManager.cpp` | `src/bib.rs`, `src/bpsec.rs`, `tests/standards_profiles.rs`, `examples/lab_bpsec.rs` | Both tag placements from C to all three receivers. Four role/service pairs with each peer. Exact source, hop-aware verification, missing or tampered service rejection, forwarded plaintext CRC-32C and fresh GCM IVs across restart. |
| HCT1 | 734.6 §§3.3, 4.1–4.2 · DTN.6.08390, .08391, .08393, .08395, .08397, .08401, .08465, .26310 | `demo/test_hdtn_native.py`, HDTN `Bpv7CanonicalBlock.cpp`, `CcsCustody.cpp` | `src/bundle.rs`, `src/custody.rs`, `tests/standards_profiles.rs` | Preserve CTEB at passive transit, replace once on acceptance, use destination EID for stream zero, reject conflicting or malformed ranges. Test dtn:none report-to while checking exact IPN peers. |
| HCT2 | 734.6 §§4.3.2–4.3.9, RFC 9171 §4.4.2, RFC 9174 §§5, 6.1 · DTN.3.00010, .00020 | HDTN `CcsCustody.cpp`, `demo/test_hdtn_native.py`, native C BPNode, `integration/bplib_tcp_cla.c`, `integration/tcp_cla_regression.c` | `examples/cfs_bpnode_app.rs`, `examples/check_five_node_source_restart.py` | Direct TCPCLv4, HDTN at node 3 with Rust upstream, downstream or neither. Verify bytes, EOF, no duplicate publication and database drain. Check peer termination and interrupted sends. Separate UDP controls cover age growth, rollback, refusal, restart, missed or invalid replies, selective release and expiry. |

**Open DIG interpretation.** Extracted DTN.6.26310 lists start, length and
identifier. The published book specifies identifier, first BSN and range.
DTN.6.08401 also needs confirmation against the PDF for gap order. This
implementation follows the book's included, excluded, included order.
Do not mark those DIG texts fully satisfied without reconciling the originals.
The complete 964-row index remains in the C integration repository at
`docs/dig-requirements-trace.csv`.

## Wire and configuration guide

Rebuild and install the bridge, BPLib and BPNode together, then rebuild Rust
cFS modules. The C custody structures changed size. Drain existing traffic
before changing a contact's format. Keep original databases backed up.
No new wire negotiation or database migration is performed by these options.

* For standard CCS leave both sides at defaults. C and Rust encode one
  acceptance for stream 7, sequence 5 as `[13, {1: [[7, 5, [1]]]}]`.
  The C parser flattens at most five sequences and limits range arrays to
  eleven items and total span to `BPLIB_CT_MAX_CCS_SEQUENCE_SPAN`. Rust
  bounds its lab frame to 17,000 bytes and compares compact intervals.
  Zero BSID is legal in a CTEB. In the CCS the destination EID replaces
  that zero. Omit the block source AEID there.
* For the direct triple only, Rust node 40 uses
  `RUST_BPNODE_CCS_FORMAT=legacy` and `RUST_BPNODE_LEGACY_CCS_PEER=ipn:30.0`.
  Matching updated C node 30 uses `BPNODE_DEMO_LEGACY_CCS_PEER=40`.
  All other peers stay strict. This option cannot represent zero BSID.
  Remove both Rust variables and the C peer override together to revert.
  Unknown formats, mixed layouts and ambiguous zero stream IDs fail closed.
* To accept protected custody at a Rust destination enable
  `RUST_BPNODE_ACCEPT_LOCAL_CUSTODY=1` and configure the authenticated
  upstream identity, inbound key and a return route. Alternatively set
  `RUST_BPNODE_TRANSIT_DUPLEX_CCS=1` to return acceptance on that session.
  A lost duplex reply requires an upstream retry. The receiver can regenerate
  the CCS after a durable commit. The legacy codec grants no delivery exception.
* C five-node endpoints use `BPNODE_DEMO_SECURITY_PROFILE=bcb` by default
  with the 32-byte `video.key`. Select `bib` and set `BPNODE_DEMO_BIB_KEY_FILE`
  to a dedicated 64-byte binary file for visible authenticated data. Use
  `BPLib_BSL_SecurityInitProfile(aes, mac, allocator, false)` with exactly
  one non-null key. Old general-purpose initializers reject two keys.
  The bridge is an endpoint. Restore a target CRC before forwarding if
  protection is removed and the rules of RFC 9173 §§3.8.2 or 4.8.2 apply.
* Rust `security_profile::Profile::select` takes exactly one trusted key.
  The `lab_bpsec` CLI pairs `sign` with `verify` and `protect` with
  `unprotect`. Both strict endpoints use source ipn:10.1, security source
  ipn:10.0 and destination ipn:50.1. The native Rust BPNode protected
  TCPCL delivery path uses BCB. The BIB endpoint test uses the library and
  CLI. This does not qualify arbitrary native Rust BIB transit.
* Historical combined fixtures explicitly select
  `BPNODE_DEMO_SECURITY_PROFILE=experimental-combined` in C with both
  keys, or the Rust `experimental_combined` module (formerly `combined`).
  The Rust five-node and BIB-exchange source harnesses also require
  `RUST_BPSEC_EXPERIMENTAL_COMBINED=1` when using the second key.
  The dedicated combined sink, full_endpoint demo, lunar and BPK1 fixtures
  and combined CLI commands are for compatibility tests. Never use them
  as an automatic fallback from a failed strict operation.

## Reproduce the qualification

Use isolated loopback ports. Run the HDTN tests sequentially because the
test station binds UDP 4556 and 4558. Set C, R, BUILD and HDTN_SOURCE_ROOT
to absolute paths for the C checkout, Rust checkout, rebuilt five-node
build and HDTN source. Use the integration virtual environment with cbor2
and cryptography. Follow the C quickstart and HDTN build guide first.
The test credentials are disposable. Keep local databases and run directories private.

```bash
set -eu
cd "$C"
source .venv/bin/activate
python docs/check_documentation.py
ctest --test-dir "$BUILD/integration" --no-tests=error -N | grep hdtn_native_six_block_custody
ctest --test-dir "$BUILD/integration" --no-tests=error --output-on-failure --timeout 180
umask 077
evidence=$(mktemp -d)
head -c 64 /dev/urandom > "$evidence/mac"
BPNODE_DEMO_SECURITY_PROFILE=bib BPNODE_DEMO_BIB_KEY_FILE="$evidence/mac" \
  python demo/test_five_node.py --build-dir "$BUILD" --run-dir "$evidence/bib" --bundles 8 --port-base 36380
python demo/test_five_node.py --build-dir "$BUILD" --run-dir "$evidence/restart" \
  --audit-ivs-across-node1-restart --port-base 36410
cd "$R"
cargo test --locked --release --all-features --all-targets --no-fail-fast
cargo build --locked --example lab_bpsec
python "$C/demo/bsl_reference_peer.py" > "$evidence/vectors"
cmp "$evidence/vectors" tests/fixtures/ccsds-vectors.txt
python examples/check_standard_profiles.py "$C" "$BUILD/integration/libbplib_bsl_security.so" target/debug/examples/lab_bpsec
bash examples/check_sqlite_upgrade.sh
core="$BUILD/install/cpu1/core-cpu1"
flags="$BUILD/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make"
bash examples/check_cfs_bib.sh "$core" "$flags"
bash examples/check_cfs_bib.sh "$core" "$flags" combined
bash examples/check_bpnode_relay.sh "$C" "$BUILD" 39830 "$core" "$flags" combined
RUST_BPNODE_SMOKE_REJECTION=1 bash examples/check_cfs_bpnode_legacy_source.sh "$C" "$BUILD" 39420 "$flags"
bash examples/check_cfs_bpnode_legacy_source.sh "$C" "$BUILD" 39420 \
  "$BUILD/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make"
for mode in ccsds legacy; do
  python examples/compare_native_relay.py "$C" "$BUILD" --ccs-format "$mode" --security-profile bcb --segments 16 --port-base 38290
  python examples/compare_native_relay.py "$C" "$BUILD" --ccs-format "$mode" --security-profile bcb --segments 16 --rust-first --port-base 38590
done
for cap in 1 8; do
  python examples/check_five_node_source_restart.py "$C" "$BUILD" "$HDTN_SOURCE_ROOT" \
    --session-bundles "$cap" --port-base "$((39530 + cap * 50))"
done
python examples/check_hdtn_custody.py "$C" "$BUILD" "$HDTN_SOURCE_ROOT"
python examples/constellation/scenario.py "$evidence/network" --tcpcl-only --count 12 --bytes 8192 --session-bundles 4
```

The Python oracle uses independent CBOR construction, HMAC and AESGCM.
These are derived known answers for the mission profile, not standards
body certification vectors. Review any changed oracle against the normative
sections before replacing checked-in bytes. The cross-language test also
checks regeneration, a missing operation, wrong service, and data tampering.

## December 15, 2026 · BSL and cFS integration candidate

The BSL merge includes [NASA-AMMOS #391](https://github.com/NASA-AMMOS/BSL/pull/391)
and [#393](https://github.com/NASA-AMMOS/BSL/pull/393). The cFS merge
includes [NASA #1226](https://github.com/nasa/cFS/pull/1226). The local
candidate uses BSL `360b8ff` and cFS `38dc973`. The original pinned cFE
`724fc6a` and OSAL `4558fd3` remain in place.

### HSEC1 · AES-GCM tag placement

[RFC 9173 §§4.4 and 4.8](https://www.rfc-editor.org/rfc/rfc9173.html#section-4.4)
allows the 16-byte tag in either the security result or the target.
Leave `BPNODE_DEMO_APPEND_AUTHTAG` unset or set it to `0` for the default
ASB result. Set it to `1` on a standalone C BCB source **before** launch
to append the tag. The demo reads this option at security initialization.
Other values and enabling it with an integrity key fail initialization.
The C call `BPLib_BSL_ProtectBCB(append_tag, …)` selects placement for
one protection operation. Rust and HDTN still originate detached tags.
Use the default unless all receivers and relays support the other layout.

The strict C, Rust and extended HDTN receivers authenticated both forms
from the same C source. The independent Python test checked GCM using
the actual received headers. An appended tag requires exactly one empty
target result set encoded as `81 80` and at least 16 target bytes.
A failed authentication never triggers a second interpretation.
Changed, missing and short appended tags produced no plaintext. The
initial Rust receiver required a detached result and the original HDTN
decoder rejected the empty set even at a transit node. Rebuild both
peers and reapply the **current** HDTN patch to clean archived sources.
The C test driver sends the original frame unchanged to each peer.

### HCT2 · Delivery and retention

Six native routes each delivered a 1,024-byte segment and EOF exactly
once. The C neighbors used standalone BIB in the baseline and appended
BCB in the additional test. With Rust upstream or downstream, both BCB
forms were tested. All 34 database checks passed with zero live custody.
HDTN retained two replay identities per run. The archived control uses
a separate adapter. The patch does not change NASA's archived binary.

The separate C and Rust relay comparison covered CCSDS and legacy custody
signaling with both relay orders. Each of the eight BCB runs delivered 16
segments (21,508 bytes) and drained all five custodians. The source restart
runs passed at TCPCL session caps of one and eight. The C restart check
observed 13 unique IVs for 13 encryptions. Dedicated storage refusal,
outage expiration and disconnect cases recovered without retained custody.
The expired subject was intentionally withheld and its live controls arrived.

### Rust regression results

The four-MOC handover test twice reported SQLite contention followed by
an early TCPCL close. A quiet session now allows up to 250 ms for a writer.
Pending offers or replies retain the 25 ms cap. Both limits are bounded
by one tenth of the configured timeout and half the remaining exchange.
No custody timer changed. Three focused reruns, all eight feature builds
and the release suite passed. Release results include 196 tests after
excluding three nested replays. Four harness cases ran separately using
the archived HDTN peer, old WALs and the 20-node scenario. All 48 payloads
of 8,192 bytes arrived with zero outstanding custody.

### Native regression and performance record

Local Ubuntu 26.04 on WSL2 with OpenSSL 3.5.5, GCC 15, Rust 1.100.1,
Python 3.14 and loopback transport. cFS updates the LC, MD and SBN
dependencies and removes obsolete SBN links. BPLib and BPNode are
unchanged. To reproduce from the C checkout, follow the extended HDTN
runbook after building the native mission. Use the revised Rust checkout
and the supplied HDTN patch together. In the Rust checkout use
`bash examples/check_build_features.sh` in addition to the release suite.

| Check | Result |
|---|---|
| BSL unit tests with memory checking | 16/16 |
| BSL mock BPA using the merged policy parser | 129 tests and 63 subtests passed, including appended output |
| C integration including archived controls and extended HDTN | 55/55 with 10 interoperability cases |
| HDTN focused Boost suite | 28/28 cases, 9,468 assertions |
| BPLib, BPNode maintenance and OSAL shared tasks | 20/20, 1/1 and 1/1 |
| Sanitized bridge | Five C checks and 18 endpoint tests passed. Leak checking was enabled for standalone C and disabled for the Python host. |
| Native BPNode startup | 100 five-process rounds, 500 ready nodes, 6,000 child registrations, 50 delayed publications |
| C and Rust independent profiles | Eight exchanges per direction per service, 16 distinct observed GCM IVs |
| C ten-node run | 960 segments per MOC, all four MOCs correct in both runs, no extra receipts, all ten stores empty of custody |

The ten-node workload uses four C sources, eight segments per second per
source for 120 seconds, a batch limit of eight and sizes from 4,096 down
to one byte. Each run offered 2,588,384 application bytes. The native
lunar mission uses the existing lab security policy. The separate strict
five-node tests above isolate the tag setting.

| Build stage | Received by cutoff | Final | Drain after cutoff | Delivery p95 |
|---|---:|---:|---:|---:|
| After dependency merges | 2,147 | 3,840 | 121.890 s | 103.896 s |
| Rebuilt with updated bridge | 2,712 | 3,840 | 52.653 s | 49.069 s |

Each audit matched 10,571 accepted custody IDs with durable releases
across all hops, including EOF records. Concurrent host activity differed
between runs. These timings demonstrate backlog and recovery. They cannot
establish a speedup attributable to a code change.

The optional BSL benchmark ran on CPU 0 with a Release build, Google
Benchmark 1.9.1 and the upstream warmup and iteration settings. All 109
measured rows ran. AES-256 encryption reported 1,454 ns CPU for 1 KiB
and 380,451 ns for 1 MiB. The benchmark framework flagged a debug library
and the host had other workloads. These are diagnostic measurements,
unsuitable for sizing flight hardware.

From the C root, after staging BSL dependencies and installing
`libbenchmark-dev`, use a new output directory for each test.

```bash
set -eu
work=$(mktemp -d "$HOME/bsl-refresh.XXXXXXXX")
cmake -S BSL -B "$work/bench" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH="$PWD/BSL/testroot/usr" -DBUILD_BENCHMARK=ON \
  -DBUILD_DOCS_API=OFF -DBUILD_DOCS_MAN=OFF -DBUILD_MOCK_BPA=OFF \
  -DBUILD_UNITTEST=OFF -DBUILD_COVERAGE=OFF
cmake --build "$work/bench" -j2
ctest --test-dir "$work/bench" -V --no-tests=error
python demo/test_child_startup.py --build-dir "$BUILD" --run-dir "$work/start" --rounds 100
GIT_DIR=/dev/null python demo/five_node.py build --four-mocs --orbit-trace --build-dir "$work/lunar"
python demo/test_lunar_load.py --build-dir "$work/lunar" --run-dir "$work/ten" \
  --audit-releases --feed-batch 8 --seconds 120 --rate 8 --drain-seconds 480
```

## Phases 4–6 verification with the extended HDTN build

December 14, 2026, Ubuntu 26.04 WSL2 loopback. Working trees based on C
integration `2eedb99`, BPLib `2ff9db7e`, BPNode `34cde81`, Rust `5c886fb`
and HDTN `f92cec5`. The C repository supplies `patches/hdtn-ccsds.patch`
and a rebuild procedure in `docs/hdtn-native.md`. The archived HDTN binary
remains the control for the original limitations.

* HSEC1 passed eight endpoint combinations, both directions with each
  peer for standalone BIB and BCB. No same-source combined claim is made.
* HCT1 and HCT2 passed with direct TCPCLv4 to both peers. Three five-node
  routes each delivered one exact 1,024-byte file and EOF, one receipt,
  one completion and zero outstanding custody. Replay metadata remains
  until expiration. UDP fault injection is separate from the live routes.
* The final C integration run passed 52/52 tests in 156.66 seconds,
  including seven HDTN cases. Post-run SQLite integrity checks and
  independent custody counts passed on all three native routes.
* The extended HDTN Boost suite passed 28 cases and 9,468 assertions.
  Rust release tests passed 195 cases excluding nested repetitions.
  Four additional cases passed in their dedicated drivers, including
  the archived HDTN comparison, two database recovery cases and the
  20-node Rust scenario with 48/48 deliveries and zero outstanding custody.
  These test counts do not establish compliance outside the profiles above.

## Earlier phases 1–3 results with unmodified HDTN

Local Ubuntu 26.04 WSL2 x86-64, kernel 6.18.58.1, Rust 1.100.1,
Python 3.14.4 and OpenSSL 3.5.5. These are working-tree tests based on
integration f3d080f, BPLib 92274e8, BPNode d935f03 and Rust 22232a3.
HDTN f92cec5 was unchanged. No cloud, FIPS or flight-hardware qualification.

* C passed 47/47 CTests, 20/20 BPLib runners and the BPNode maintenance
  runner. Four targeted ASan/UBSan checks passed for custody admission,
  BSL boundaries and CCS parsing and transmission. A direct C source to
  Rust cFS smoke delivered the Software Bus packet and checked zero C
  custody. A separate rejection run left the Rust inbox empty.
* Rust release all-features/all-targets passed 193 tests excluding nested
  subprocess reruns. Four harness-only tests were skipped by Cargo and
  exercised separately via the HDTN, old SQLite WAL and constellation
  drivers. Minimal library, STCP-only and TCPCL-only compilation passed.
  Documentation built with missing-doc and broken-link warnings denied.
* Rust cFE BIB-only and experimental combined exchanges passed with the
  expected wrong-key rejection and no unauthorized payload returned. The
  Rust to C relay to Rust combined fixture also passed. These three cases
  validate the explicitly selected profiles independently of the strict
  endpoint vectors.
* Eight transfers per service in each direction passed between C and Rust.
  The BIB bytes matched exactly. All 16 observed GCM IVs were distinct.
  The C BIB five-node case delivered eight segments plus EOF. The separate
  C restart case observed 14 unique IVs across 14 encryptions, delivered
  three segments and drained all custodians.
* The five-node BCB comparison used C nodes 1–3 and 5. Node 4 alternated
  between C and Rust. Every arm delivered 16 files (21,508 bytes) plus EOF
  with zero held custody. Source window 32, feeder batch 8, Rust session
  cap 8 and 30-second retry interval. Wall times include drain and polling.

| Upstream format at Rust relay | Order | C control seconds | Rust relay seconds |
|---|---|---:|---:|
| CCSDS | C first | 1.140 | 5.784 |
| CCSDS | Rust first | 1.256 | 5.669 |
| Direct triple | C first | 1.295 | 33.486 |
| Direct triple | Rust first | 1.243 | 5.774 |

The slow run recorded a downstream CCS wait error and one offer repeated
after 30.002 seconds. That downstream leg used CCSDS in both modes. The
two repeats per setting do not establish causality or a throughput ranking.

* The first C HDTN recovery run timed out before the UDP station returned
  data. The station recorded zero received bundles. After gating on socket,
  route and ingress readiness, two consecutive reruns and the complete
  CTest run passed without retries added by the harness. The mixed C/Rust
  source-restart tests at caps 1 and 8 each delivered one 1,024-byte file
  plus EOF. All five custody counts reached zero. Both Rust stores had zero
  frames, retries, protected copies, offers, handoffs and pending acceptances.
  The separate HDTN/Rust driver delivered two payloads and passed its drain audit.
  These HDTN cases use a custody adapter. The pinned endpoint matrix includes
  expected failures. Neither constitutes native HDTN custody or endorsement
  of the experimental combined security layout.
* Twenty Rust processes using an accelerated 30-hour contact plan at 1,500×,
  TCPCL only and a session cap of four delivered 48/48 payloads of 8,192 bytes
  in 12.945 seconds with zero outstanding custody. All four MOCs participated.
  Loopback validates protocol and persistence behavior. Physical link loss,
  propagation delay and real-time orbital contacts were not reproduced.
