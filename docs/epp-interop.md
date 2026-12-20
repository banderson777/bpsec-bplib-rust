# Protected direct EPP between C and Rust

## Scope and trust boundaries

Use this optional lab profile for a fixed path from `ipn:10.1` through
nodes 20, 30 and 40 to `ipn:50.1`. Each EPI 4 packet carries one complete
BPv7 bundle. The reverse path carries hop-local type-13 compressed custody
signals (CCS) between service-zero EIDs. Each link has its own pair of
managed loopback UDP endpoints. The lab uses no broker, gateway conversion
or TCPCL fallback. See [packet limits and framing](epp.md).

Only the two endpoints load the common 32-byte AES-256-GCM key. The
source protects the payload with a BCB. Transit nodes forward ciphertext,
update hop metadata and take custody without access to the payload key.
A relay trusts its upstream packet channel for data admission. The BCB
does not authenticate a preceding relay. Isolate the lab network and
protect the packet service separately in a deployment. The simulator
uses the same OS account for the processes and provides no user isolation.

For each link, provision a different random 64-byte HMAC key. The accepting
custodian signs the CCS payload using a full-scope HMAC-SHA-512 BIB.
Its upstream neighbor checks the BIB using the locally configured key.
Pinning the neighbor independently of the BCB source lets a Rust relay
accept from C node 30 while the original source remains node 10. BIB
verification precedes normal BP custody processing. A successful packet
write and an invalid or missing signal do not release custody. These tests
use a trusted static route and compatible clocks or a valid Bundle Age.
They do not establish security for malicious transit nodes, key rotation
during an outstanding offer, dynamic routing, fragmentation, LTP inside
EPP, or AOS/USLP framing.

## Configure a link

Build C with `demo/five_node.py build --epp` and Rust with the `epp`
feature. Both are disabled by default. In the C five-node mission select
`BPNODE_DEMO_EPP=1`. On Rust select `RUST_BPNODE_EPP=1` and the role
`source`, `relay` or `destination` via `RUST_BPNODE_EPP_ROLE`.
The following are paths to raw binary files, without hex encoding or a
trailing newline. Use `BPNODE_DEMO_EPP_` for C and `RUST_BPNODE_EPP_`
for Rust as the prefix for both BIB settings.

| IPN node | UPSTREAM_BIB_KEY_FILE (sign) | DOWNSTREAM_BIB_KEY_FILE (verify) | BCB key |
| --- | --- | --- | --- |
| 10 | omit | hop1 | payload |
| 20 | hop1 | hop2 | omit |
| 30 | hop2 | hop3 | omit |
| 40 | hop3 | hop4 | omit |
| 50 | hop4 | omit | payload |

The C endpoints use `video.key`. Rust endpoints use
`RUST_BPNODE_EPP_BCB_KEY_FILE`. In C, setting either BIB path requires
the complete key set for the node. Omitting both preserves the old
unsigned CCS mode. Configure all participants together. The C bridge
rejects unsupported combinations including the lunar topology, PQ,
plaintext sink and combined BIB/BCB data. LTP requires a separate
[protected LTP configuration](ltp-interop.md), including for EPI 1.
Only complete BP bundles enter the shared custody security policy.

For Rust, `RUST_BPNODE_EPP_RELAY_NODE` is 20 on the source, 40 at
the destination, and 40 when running the final relay itself. Only that
relay sets `RUST_BPNODE_EPP_UPSTREAM_NODE=30`. Omission defaults to the
data source. Use `RUST_BPNODE_LISTEN` and `RUST_BPNODE_PEER` on the
primary contact and `RUST_BPNODE_EPP_UPSTREAM_LISTEN` and
`RUST_BPNODE_EPP_UPSTREAM_PEER` for the relay's additional inbound
contact. The test constructs reciprocal ports from the C mission plan.
An incoming primary can name the source administrative EID as Report-to.
A zero creation time requires a decodable Bundle Age within the lifetime.

## AlmaLinux 10.3 qualification, December 15, 2026

All [nine mixed five-node cases](epp-alma10.csv) passed on one x86-64
AlmaLinux VM with kernel FIPS mode enabled and SELinux enforcing. The
driver used ordinary test processes on IPv4 loopback. This run did not
verify a transition into the dedicated `bpnode_t` domain or establish
FIPS certification. These are functional checks with no rate target.

The build used [integration b6b6841](https://github.com/banderson777/bpsec-bplib-integration/commit/b6b6841a4616ff0717cd9f2bb906df3acb36a09b)
with its recursive pins (BPNode fead9b5, BPLib 2ff9db7e, BSL 360b8ff and
cFS 38dc973) and [Rust f2dee9b](https://github.com/banderson777/bpsec-bplib-rust/commit/f2dee9b6ac9ea66d7859db868f23130bf69d6241).
The VM rebuilt BSL, the bridge and the native cFS mission from clean
source archives using GCC 14.4.1, CMake 3.31.8, OpenSSL 3.5.10 and Rust
1.100.1. The mission enabled EPP and LTP. The mixed cases selected direct
EPI 4 with AES-256-GCM payload protection and a separate HMAC-SHA-512
custody key for each hop.

| Rust placement | Cases | Delivery and custody evidence |
|---|---:|---|
| Both endpoints | 1 | Three distinct 1,024-byte Software Bus bodies matched through three C relays. |
| Last relay | 4 | Both C tag layouts passed with and without a missing custody signal. The C sink recovered all three files and EOF in each run. |
| Source only | 2 | The C sink recovered the 64, 1,024 and 4,096-byte files and EOF with and without signal loss. |
| Sink only | 2 | All four C records matched the input byte for byte in both tag layouts. |

The endpoints and relay cases used native cFE throughout. Single Rust
endpoints used the test-only file application described below. Each of
the three fault runs logged exactly one dropped custody signal at node
50. Each of the three appended-tag runs logged four appended tags. The
two conditions overlap in one relay run. The source-loss case drops
the final hop's response to a C relay.

The driver required delivery and zero outstanding custody before shutdown.
A separate read-only audit after shutdown ran SQLite `quick_check` on all
55 stores (35 C stores and 20 Rust stores). It found no C custodial rows. Rust retained the expected
receipt identities with no live frames, retries, pending acceptances,
handoffs, protected copies or peer offers. The audit also checked the C
signing and verification markers, fault counts, Software Bus completion
and reconstructed files or records. The CSV includes no credentials,
packet contents or private runtime paths.

### Repeat the AlmaLinux checks

Follow **Reproduce** below, including the seven original cases. In the
Rust checkout run the two additional relay combinations serially. These
separate the effects of the alternate tag layout and the dropped signal.

```bash
python3 examples/check_mixed_epp.py "$BPSEC_WORKSPACE" "$NATIVE" --case relay --append-tag
python3 examples/check_mixed_epp.py "$BPSEC_WORKSPACE" "$NATIVE" --case relay --drop-ccs
python3 examples/check_cfs_epp.py "$NATIVE/install/cpu1/core-cpu1" \
  "$NATIVE/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make"
cargo test --locked --no-default-features --features software,epp --lib --example cfs_bpnode_app
```

For the C suite configure the integration test targets explicitly.
On AlmaLinux make the staged QCBOR library available under `lib64`
throughout the build and tests.

```bash
cd "$BPSEC_WORKSPACE"
export LD_LIBRARY_PATH="$PWD/BSL/testroot/usr/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
cmake -S integration -B "$NATIVE/integration" \
  -DBPNODE_ENABLE_EPP=ON -DBPNODE_ENABLE_LTP=ON \
  -DBSL_BUILD="$PWD/BSL/build/default" -DCFS_BUILD="$NATIVE/cfs" \
  -DPython3_EXECUTABLE="$(command -v python3)"
cmake --build "$NATIVE/integration" -j4
ctest --test-dir "$NATIVE/integration" --no-tests=error --output-on-failure --timeout 180
```

All 48 configured CTest cases passed, including the three Python custody
security checks. The optional HDTN tests were outside this run. Rust
passed 32 library and 16 example tests. Cargo marks `mixed_file_node`
ignored for standalone execution. The mixed driver launched it directly.
The independent three-core Rust Software Bus test delivered three messages
and drained six stores. The builds emitted warnings for an unused BPLib
parameter, a signedness comparison in a C regression and two deprecated
Rust atomic calls. No source fixes were needed.

## Reproduce

Use matching C integration, BPNode and Rust sources containing the mixed
profile. Start with the C integration bootstrap completed, including BSL,
the Python virtual environment, native cFS build tools, Rust/Cargo and
GNU coreutils. Use a local Linux filesystem. Run one mission at a time.
Reserve loopback ports base + 2 through + 5 and + 12 through + 15
(default base 28600). Substitute absolute checkout paths below.

```bash
export BPSEC_WORKSPACE=/absolute/path/to/bpsec-bplib-integration
export RUST_WORKSPACE=/absolute/path/to/bpsec-bplib-rust
export NATIVE="$(mktemp -d)/native"
cd "$BPSEC_WORKSPACE"
source .venv/bin/activate
python demo/five_node.py build --epp --ltp --build-dir "$NATIVE"
python demo/test_epp_custody.py "$NATIVE/integration/libbplib_bsl_security.so"
cd "$RUST_WORKSPACE"
python examples/check_mixed_epp.py "$BPSEC_WORKSPACE" "$NATIVE" --case all
python examples/check_mixed_epp.py "$BPSEC_WORKSPACE" "$NATIVE" --case sink --append-tag
python examples/check_mixed_epp.py "$BPSEC_WORKSPACE" "$NATIVE" --case relay --append-tag --drop-ccs
python examples/check_mixed_epp.py "$BPSEC_WORKSPACE" "$NATIVE" --case source --drop-ccs
```

The build also enables LTP for compatibility checks. These cases select
direct EPP only. The driver creates fresh session files, keys, SQLite
databases and mission directories. Use `--base` to move the port range
and `--timeout` to extend the 70-second delivery and drain deadline.
Use `--evidence /new/private/directory` only for local diagnostics.
It preserves keys and plaintext alongside logs. Never publish this tree.

## Ubuntu test record, December 15, 2026

Ubuntu 26.04 on WSL2, local IPv4 loopback, no simulated light time,
scheduled outage, competing workload or imposed rate limit. The fault
runs drop one BP custody response at node 50. The driver checks the drop
and appended-tag log markers when requested. These are functional results,
not throughput estimates.

| Case | Path in node order | Observed delivery |
| --- | --- | --- |
| endpoints | Rust → C → C → C → Rust | Three distinct 1,024-byte Software Bus bodies matched at the native destination. |
| relay | C → C → C → Rust → C | Three files of 64, 1,024 and 4,096 bytes and the completion record passed verification. |
| source | Rust → C → C → C → C | C decrypted the Rust payloads and reconstructed all three files byte for byte. |
| sink | C → C → C → C → Rust | Rust decrypted and matched all four encoded records including the end marker. |
| sink, appended tag | C → C → C → C → Rust | All four records matched with the alternate C tag placement. |
| relay, appended tag and lost CCS | C → C → C → Rust → C | The Rust relay recovered and the C destination matched all three files and completion. |
| source, lost CCS | Rust → C → C → C → C | C recovered the missing downstream acceptance. Exact file comparison passed. |

All seven runs reached zero outstanding custody on every node before
shutdown and again on disk afterward. C checks retained custodial rows
in `bundle_data` and requires signing or verification logs on each
applicable hop. Both Rust stores must contain the expected receipts and
zero live frames, retries, authorized peers, protected copies, pending
acceptances and report handoffs. Receipt history is retained.

The first two cases use native cFE processes throughout. C uses its file
application in the relay case. In the source and sink cases a test-only
Rust application calls the native BPNode admission or delivery entry
points directly for C's BPD1/BPE1 records. These records are not cFE
Software Bus messages. The other four nodes run native C cFE. No
production Software Bus validation is bypassed for a deployed module.

The C regression independently recomputes the BIB tag with Python,
checks recovery of the protected record, and rejects unsigned, truncated,
duplicate, altered, wrong-key and wrong-neighbor inputs. It also checks
invalid key roles, unrelated administrative records and output limits.
Rust admission tests cover report-to restrictions, missing age, expired
offers, wrong peer, damaged ciphertext and rollback on relay size failure.

### Companion regressions

* CTest with EPP and LTP enabled passed all 58 tests, including the
  three-case custody security regression and ten interoperability tests.
  The default native build exported neither EPP security entry point.
  Its five-node run delivered three segments and EOF with zero custody.
* Rust release tests with all features and targets passed 205 tests.
  Five entries were ignored in that invocation. The EPP-only BPNode
  example passed 16 with one ignored. The mixed driver explicitly runs
  the ignored file application. The separate native Rust three-core
  Software Bus replay delivered three messages and drained all six stores.
* The C documentation checker verified links and all 964 unique DIG
  identifiers. These checks establish traceability, not full compliance.
