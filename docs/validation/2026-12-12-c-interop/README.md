# C and Rust interoperability on 12 December 2026

See the [14 December persistent TCPCL follow-up](rolling.md) for the new C pins, rolling session settings and lost-signal recovery.

See the [follow-up contact trace and operating settings](contact.md) for the cause of the 30-second stalls and the combined-profile comparison.

**Historical baseline before the custody fixes.** Read the [rerun](recovery.md) for current results and deployment guidance. The original measurements below remain unchanged.

**Partial interoperability.** Every completed source workload in the relay comparison produced the expected bytes. A successful file transfer did not always release custody. Do not qualify the mixed path from the destination files or TCPCL ACKs alone.

## Findings and recommended order

1. **Keyless Rust relay rejects an age-only retry.** In [lost_reply.py](lost_reply.py) a disposable copy of the native worker suppressed its first acceptance to C3 after durable staging. C3 reoffered twice. The original and both retries were byte-identical outside the complete type 7 block. Their ages were 13, 30,320 and 61,271 ms. Rust logged two identity conflicts. C5 delivered one exact file and the expected receipt, but C3 still held one record at 75 s. The same conflict message appeared four times in a 128-file run without injection. Only the injected run captured raw frames, so the cause of the original missed response in the larger run remains open.

   [Transit admission](../../../examples/cfs_bpnode_app.rs) reconstructs an identity from the upstream custody context. The keyless path through [stage_transit_custody and record_frame](../../../src/host_custody.rs) compares a digest that includes mutable bytes. Changing Bundle Age on forwarding is insufficient evidence of a C defect. Design a durable duplicate check bound to the authorized neighbor, original custody identity and immutable protected bytes. Permit only validated mutable changes under the applicable security profile. Reissue the saved acceptance without forwarding twice. Test restart, expired retries, altered payload, changed security blocks, swapped peers and same-ID conflicts. Do not bypass integrity checks or accept based on ID alone.

2. **C cannot consume the default Rust compressed custody signal (CCS) in this exchange.** On four files plus EOF the C3 log showed five admin-record errors (−149) from node 40. After 45 s the five records remained on C3 alone. The C decoder in `bplib/ci/cbor/src/bplib_cbor_decode_types.c`, function `BPLib_QCBOR_BundleSeqCollectionParserImpl`, enters one array and reads a numeric sequence ID. The [Rust encoder](../../../src/custody.rs) in `ccsds` mode wraps the entry in a collection and can use an EID for BSID zero. The [native application](../../../examples/cfs_bpnode_app.rs) defaults to `ccsds`. The benchmark defaults to `legacy`, which otherwise hides the difference. Set **`RUST_BPNODE_CCS_FORMAT=legacy`** on a Rust custodian replying to this C implementation. The matched control drained in 3.064 s. This setting does not correct lost-reply recovery. Add bounded C collection parsing with legacy fixtures and negative tests for ambiguous, oversized and wrong-peer dispositions before changing policy.

3. **C integration TCPCLv4 behavior.** The [socket fixture](cla_probe.c) links the tested `integration/bplib_tcp_cla.c` object. [Observed replies](cla.txt) isolate the adapter from BPNode, BSL and SQLite. These findings apply to the integration adapter. They are not findings about every NASA implementation.
   * In `dispatch`, a nonempty transfer extension list immediately returns −2 and closes the socket. Neither unknown elective nor critical type 0xfffe received a reply. [RFC 9174 §5.2.5](https://www.rfc-editor.org/rfc/rfc9174.html#section-5.2.5) specifies ignoring unknown noncritical items and refusing the transfer for an unrecognized critical item. Rust skipped the elective item and returned refusal reason 5 on the critical case.
   * Given ID 1 and cumulative length 3, C accepted ACK flags 00, 01 and 02 for a single segment with flags 03. Both implementations rejected an incorrect length. Rust also rejected the three flag mismatches. [§5.2.3](https://www.rfc-editor.org/rfc/rfc9174.html#section-5.2.3) requires the ACK originator to copy the segment flags. C's permissive check is a validation weakness. This test does not establish a false custody release.
   * Setting reserved bit 0x80 on a segment or ACK closed C with −12. Reserved bits should be ignored on receipt under [§5.2.2](https://www.rfc-editor.org/rfc/rfc9174.html#section-5.2.2) and §5.2.3. Rust masks them, including when replying to a segment. Review its 03 reply to 83 against the requirement to echo even undecoded flags. Also review C `receive_init` discarding the peer ID and rejecting session extensions. Those last two are source observations, outside the socket fixture.
4. **Diagnostics.** One C3 error logged a negative sequence number. `bplib/bpa/bi/src/bplib_bi.c` formats unsigned creation time and sequence fields with `%ld`. Use `PRIu64` for both. No stored-data corruption was established.
5. **Test tooling.** Repeated `cbor2.load` on a single stream discarded buffered CBOR bytes with cbor2 5.8.0. Two C integration reference comparisons failed on valid ASBs. The local Python reader now keeps a single decoder and checks for trailing bytes through that decoder. Added complete, truncated, extra and partial seventh field cases in `demo/test_security.py`. Production C and Rust code and defaults are unchanged.

## Performance

C1 → C2 → C3 → **C4 or native Rust4** → C5. Only the fourth process changes. These are end-to-end elapsed times and fourth-process resource measurements. [Per-run data](relay.csv) includes the failed trials. [Trace totals](traces.json) count operations, including unsuccessful attempts.

| Files + one EOF | C drain, s | Mixed drain, s | Observation |
|---|---:|---:|---|
| 4 | 3.330 | 3.064 | Legacy control, Rust tracing enabled |
| 16, C first | 3.309 | 6.494 | Matched, no trace |
| 16, Rust first | 3.312 | 6.506 | Matched, no trace |
| 16, one Rust offer/session | 3.227 | 61.524 | Native Rust session default, no trace |
| 32 | 5.938 | 6.548 | Traced Rust, 33 distinct offers |
| 4, drop first C5 CCS | 33.180 | 36.481 | Both drained, Rust reoffered three after 30.638–33.536 s |
| 128, C first | 14.721 | >150 | C3 held one, no injected loss |
| 128, Rust first | 13.074 | 48.353 | Both drained, no injected loss |

At 16 files (21,508 application bytes), means of the two untraced paired runs were 3.310 vs 6.500 s to drain, 1.577 vs 4.478 s to p95 publication and 24.89 vs 12.44 MiB sampled peak RSS. Mixed drain took 96% longer and Rust used roughly half the RSS. Fourth-process CPU was 0.075 vs 0.065 s, too close to tick resolution for a CPU advantage claim. One offer per session took about 9.5 times the batched Rust mean. Test `RUST_BPNODE_TCPCL_SESSION_BUNDLES=32` for compatible contacts before considering timer changes.

At 128 files (172,064 bytes), both untraced C runs drained. Only one of two mixed runs drained within 150 s. In the successful reverse-order pair p95 publication was 10.572 vs 15.504 s, relay CPU 0.34 vs 0.54 s and sampled peak RSS 24.89 vs 12.68 MiB. Effective application throughput through drain was 12.85 vs 3.48 KiB/s. Do not average the successful mixed run with a censored timeout. The Rust relay reached 86 pending frames in the failed run. The window setting is a feeder control, not a global retention cap.

The 33-offer trace accumulated 0.566 s across 33 successful TCPCL ACK operations and 3.989 s in two successful CCS waits. There was one failed negotiation and no repeat offer. The downstream loss control recovered, while losing the acceptance in the opposite direction stranded C custody. A transport ACK alone cannot substitute for a custody signal.

An additional traced Rust-first 128-file run published p95 at 15.259 s, but timed out at 100 s with two live C3 records and five Rust identity conflicts. Rust4 offered 129 distinct bundles to C5 and repeated one after 30.647 s. The 130 ACK waits totaled 2.058 s. Seven successful custody waits totaled 13.402 s plus a failed wait of 3.030 s. Four dials and four negotiations failed. These are operation totals on the downstream contact, not a breakdown of the upstream failure or additive wall-clock fractions. No C control followed this timeout because the launcher stops on the first failed arm.

## Test conditions and acceptance

* Local Ubuntu 22.04.5 x86-64 WSL2, kernel 6.18.58.1-microsoft-standard-WSL2, Intel i5-1235U, 12 logical CPUs, 3,842,840 KiB guest memory, Linux filesystem on a host virtual disk. Shared host and limited Windows disk headroom. GCC 11.4.0 with CFLAGS=-O2, Rust 1.98.0 release, Python 3.10.12. Fresh C mission and integration build with previously staged BSL dependencies. An older local installation failed the feeder-setting preflight and was excluded. No cloud VM or flight hardware.
* Rust `a420169a1c639a9435179fa4a07e64f140a48ae7`, integration `700058b86b3fe64fd00392194539318991da2183`, BPLib `7287b7dc3dcd24a53865da1a5b37a3ea75a84c59`, BPNode `67303306e0b696c60b82c81c7d545a54c5aba40a`, BSL `556f588b37841faa1b9d90ac224d4518dc8ecd34`, cFS bundle `64df8fe6ffce897d37d01de8c816a72032ba2346`. Local test changes described here.
* Five independent cFE processes, TCPCLv4 on IPv4 loopback, fresh SQLite databases, direct neighboring contacts and synthetic BIB+BCB traffic. Separate endpoint key material per trial. No emulated propagation, rate limiting, outages or loss unless specified. No HDTN, Pause Bundle exchange, mixed TLS qualification, fragmentation, scheduled space contacts or saturation claims. Tests do not establish parity for all commands, policies, algorithms, reports or unsupported services.
* Repeat 1, 256, 1024 and 4096 byte files, 4096-byte chunks, one data bundle per file plus EOF. Source window 32 and feeder batch 8. Rust timeout 5000 ms, retry 30000 ms, 32 offers per contact except the single control. C session behavior stays native. Transfer and custody signals share the upstream connection. Each arm starts from an empty queue. CPU and RSS include cFE in the relay process.
* Time from source gate opening through completion marker, expected files, zero custody at all nodes and drained Rust queues, excluding startup and post-checks. Poll every 50 ms plus inventory overhead. p95 uses nearest rank across file publication times from that gate, not individual injection latency. At 16 files it is the last publication. Linux process CPU uses user plus system ticks at 100 Hz. Sampled RSS may miss peaks. Peaks are per node at different times. No per-node CPU attribution beyond relay 4. Blank CSV measurements were unavailable or inapplicable.
* Check length and SHA-256 against source manifest, exact receipt and destination sets, SQLite quick checks and absence of residual Rust retries, offers, handoffs, protected images and pending acceptances. Both Rust queues retain delivery history. [Timeout audit](audit_timeout.py) separately confirmed file contents, receipts and outstanding inventories after shutdown in all four failures. A timeout remains a failed acceptance test.

## Other checks

| Fixture | Result |
|---|---|
| C integration CTest | 37/37 passed after the Python reader correction |
| Selected Rust library, protocol, persistence, security and native worker tests | 161 passed, two ignored harness entries. Inner subprocesses excluded from total |
| Native BPNode endpoint and transit checks | C to Rust Software Bus and Rust to C exact protected payloads. Distinct encryption IVs across processes. Transit replay and restart did not requeue delivered data |
| Plain delivery and combined BIB/BCB examples | Packed and explicit IPN, both directions. 28 combined cases across allocators 0 and 7 including wrong keys and wrong destination allocator. Valid data arrived and negative cases withheld delivery |
| C video and restart fixtures | Exact video bytes after C or Rust relay restart. All six retained bundles released by C or accepted downstream for Rust. Sink restart and reverse custody restoration also passed |
| Unknown BP extension block | 24 observations across two implementations, three CRC choices and four flag combinations. Matching retention, block discard and no-egress decisions. C ACKed deletion cases where the Rust example withheld ACK. Transport acknowledgment and BP disposition are separate |
| Supplemental cFE examples | Plain, STCP loopback and protected source checks passed. STCP needed its feature enabled. The separate Rust lab application used in supplemental tests does not establish native BPNode parity |

## Reproduction

Use the Linux Rust checkout as working directory. Set `c` to the absolute C integration checkout and `b` to a new absolute build directory. Set `BSL_BUILD` to the prepared BSL build as described in the C integration project. Use fresh private lab folders. Raw logs, databases and frame snapshots may contain sensitive information. Keep them out of version control.

```bash
set -eu
umask 077
p=docs/validation/2026-12-12-c-interop
lab=$(mktemp -d)
export CFLAGS=-O2 BPNODE_PAUSE=0 BPNODE_STCP=0 BPNODE_TCPCL=1 BPNODE_PROFILE=release
export LD_LIBRARY_PATH="$b/integration:$BSL_BUILD/src:$c/BSL/testroot/usr/lib/x86_64-linux-gnu"
(
  cd "$c"
  cmake -S integration -B "$b/integration" -DBSL_BUILD:PATH="$BSL_BUILD"
  python3 demo/five_node.py build --build-dir "$b"
  cmake --build "$b/integration" -j3
  ctest --test-dir "$b/integration" --output-on-failure --timeout 90
)
cargo test --locked --release --no-default-features --features tcpcl,stcp --lib \
  --test tcpcl --test tcpcl_tls --test connection --test custody --test host_custody \
  --test bpsec_profile --test bpv7_receive_vectors --test bundle --test relay_store \
  --test report_auth --test retention --example cfs_bpnode_app
bash "$p/cla_probe.sh" "$c" "$b"
# Use an isolated IPC namespace for the cFE message queue limit.
native() {
  unshare -Urimpf --mount-proc sh -c 'sysctl -qw fs.mqueue.msg_max=2048 && exec "$@"' sh "$@"
}
pair() {
  local label=$1
  shift
  native python3 -B examples/compare_native_relay.py "$c" "$b" \
    --session-bundles 32 --timeout 150 --run-dir "$lab/$label" "$@"
}
pair ab --no-trace
pair ba --no-trace --rust-first --port-base 39400
pair single --no-trace --rust-first --session-bundles 1
pair boundary --segments 32 --port-base 39410
pair loss --segments 4 --drop-first-ccs --port-base 39420
pair profile-legacy --segments 4 --rust-first --ccs-format legacy --timeout 45
```

Run each diagnostic independently. A failed drain exits nonzero. If a timeout file exists, run the audit for that arm. The disposable lost-reply fixture needs a separate Rust build and a new destination directory.

```bash
pair profile-ccsds --segments 4 --rust-first --ccs-format ccsds --timeout 45
pair larger --segments 128 --no-trace --port-base 40600
pair larger-ba --segments 128 --no-trace --rust-first --port-base 40610
pair larger-trace --segments 128 --rust-first --port-base 40620 --timeout 100
native python3 -B "$p/lost_reply.py" "$c" "$b" "$lab/upstream"
python3 -B "$p/audit_timeout.py" "$c" "$lab/profile-ccsds/rust"
python3 -B "$p/audit_timeout.py" "$c" "$lab/upstream/experiment/rust" --lost-reply
```
