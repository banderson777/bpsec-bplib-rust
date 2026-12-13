# Why a busy mixed TCPCL relay waited 30 seconds

[Measurements by relay](contact-results.csv) · [Joined events](contact-traces.json) · [Trace checker](contact_trace.py) · [Database and file audit](audit_drain.py) · [Previous recovery tests](recovery.md)

## Finding

The 30 s interval was the normal custody reoffer period. The first failure occurred upstream of the Rust sender. Passive Rust4 contacts inherited the outgoing burst target and the same absolute time limit. C3 keeps its TCPCL session open and can send another bundle while acknowledging Rust4's duplex custody reply. Closing a busy connection leaves C3 with offered bundles for which no custody acceptance was processed. C3 can also mark work for retry before it knows the send succeeded. See [BPNode egress](https://github.com/banderson777/bp/blob/67303306e0b696c60b82c81c7d545a54c5aba40a/fsw/src/bpnode_cla_out.c#L212).

In the original 128-file trace, the C3 send poll failed. C3 recorded assignment for source sequence 23 just 0.19 ms later. On the next close C3 reported peer EOF, then recorded assignment for sequence 58 about 7.27 ms later. C3 waited over 30 s for acceptance of 22, 23, 58 and 59. They represent two cases.

* C5 had queued acceptance of 22 before C3 received its reply. The data had traversed Rust4. The upstream acceptance still needed recovery.
* C5 persisted 23, 58 and 59 after file 127. Rust4 had already accepted the end-of-file marker from C3. The marker occupied downstream custody sequence 125, ahead of the last three transfers. The C5 contact acknowledged 28 TCPCL transfers but queued only 27 custody dispositions. The [demo sink](https://github.com/banderson777/bp/blob/67303306e0b696c60b82c81c7d545a54c5aba40a/fsw/src/bpnode_demo.c#L810) requires every receipt for completion. It did not grant custody of this early marker. Rust received the other replies, waited another 2.586 s, then reoffered the marker 30.009 s after its first offer. C5 queued its acceptance after the missing files arrived.

The shared-limits replay measured both causes of closure directly. The first inbound contact hit its deadline after 19 admissions in 5.010 s. Two subsequent contacts reached their burst targets with 43 and 32 admissions. Transfers completed while servicing duplex replies can take the count past the target. Signal loss, an untransmitted offer and an unaccepted marker can all leave an outstanding custody row. A transport ACK alone cannot distinguish them.

## Operator settings

For the long-lived C upstream in this test, configure **Rust4** as follows. The two ingress overrides are optional. The final three lines show the unchanged comparison controls.

```sh
export RUST_BPNODE_TCPCL_INGRESS_BUNDLES=256
export RUST_BPNODE_TCPCL_INGRESS_TIMEOUT_MS=30000
export RUST_BPNODE_TCPCL_SESSION_BUNDLES=32
export RUST_BPNODE_TCPCL_TIMEOUT_MS=5000
export RUST_BPNODE_CUSTODY_RETRY_MS=30000
```

* The incoming target accepts 1 through 4096. The passive lifetime accepts 1 through 4294967295 ms. Omit either to inherit the original session setting independently. An invalid override fails native ingress startup. The outgoing offer limit remains 1 through 32. Custody retry, release rules, memory reservations and wire formats are unchanged.
* The absolute passive lifetime includes negotiation. Where it exceeds the ordinary timeout, the shorter timeout bounds initial progress and is renewed after each successfully admitted complete transfer. Partial segments, keepalives and rejected data cannot earn more time. Neither a fresh admission nor TLS can extend the outer deadline. Socket timeouts bound I/O. Scheduling, storage operations and teardown can add elapsed time. Shutdown stops renewal and ends the receive loop between exchanges, after pending duplex replies.
* Set the target above a normal upstream burst including administrative traffic, and size the lifetime for startup skew plus that burst. Leave enough ingress workers for other contacts. Long occupied contacts reduce fairness. Larger or continuous workloads can still cross these boundaries. The C pre-send retry behavior remains. This experiment does not guarantee lossless rollover at arbitrary limits.
* Enable `RUST_BPNODE_TCPCL_TRACE=1` for diagnostics. `TCPCL_INGRESS` reports exit reason, successful admission count and elapsed microseconds. A deadline after completing all 129 transfers can simply mean the upstream stayed idle. Compare actual retention and repeated offers before attributing it to loss.

## Native comparisons on 12 December 2026

All **1,800 files in 16 arms** matched source bytes and receipts. Each arm finished with zero live custody at all five nodes. The stopped databases also passed integrity, identity, payload, pending-acceptance, handoff, protected-wire, authorized-offer and retry checks. The additional EOF per arm is excluded from the file total.

| Case | Passive target / maximum s | C chain s | Mixed chain s | Longest C3 acceptance wait s | Rust repeat offers |
|---|---:|---:|---:|---:|---:|
| Original Rust | 32 / 5 | 13.064 | 45.906 | 30.910 | 1 |
| Shared limits replay | 32 / 5 | 12.914 | 47.633 | 31.114 | 1 |
| Only count changed | 256 / 5 | 11.859 | 47.588 | 30.920 | 1 |
| Only lifetime changed | 32 / 30 | 12.290 | 47.995 | 30.499 | 1 |
| Both, first trial | 256 / 30 | 10.852 | 17.065 | 0.979 | 0 |
| Both, legacy repeat | 256 / 30 | 11.862 | 17.332 | 0.772 | 0 |
| Both, CCSDS | 256 / 30 | 12.844 | 17.462 | 1.167 | 0 |
| Four files, one dropped C5 signal per arm | 256 / 30 | 33.148 | 33.936 | 0.204 | 2 |

Comparing the shared replay to the final legacy run, mixed drain fell 63.6% and effective throughput rose from 2.69 to 7.39 files/s. Relay CPU fell from 0.64 to 0.32 s and sampled peak RSS changed from 12.53 to 12.39 MiB. The all-C control remained faster. The change primarily removed a long tail. The original run's p95 file publication was 13.81 s versus 15.47 s on the final legacy run. These are individual observations on a shared host. With actual signal loss, two Rust offers repeated after about 31 s and all custody still cleared.

## Environment, controls and replay

Use the [Linux build, namespace functions, workload and host description](README.md#reproduction) with [C integration 537544a](https://github.com/banderson777/bpsec-bplib-integration/commit/537544a4c6d487b8ea2a96aaf9852890594af9d9) and its pinned BPLib 1ea0294b. Add `--orbit-trace` to the C build command. Rust started at 019049e. The initial extended, count-only and lifetime-only tests used the development build before the shutdown guard. Run the shared and override cases with this revision. The original build lacks the ingress trace, which explains the empty contact list in its row.

Each pair runs mixed first, then C, sequentially on local Ubuntu WSL2 with native cFE, new stores and protected synthetic payloads. C1 → C2 → C3 → Rust4 or C4 → C5 uses loopback TCPCLv4 without TLS, link shaping, artificial propagation delay or scheduled outages. Window 32, feeder 8, 128 files of 1, 256, 1024 and 4096 bytes in rotation, 172064 bytes total. The four-file fault case uses one rotation. Only the CCSDS and loss cases select the Rust default CCSDS upstream encoding. The rest select legacy. Pause is excluded.

The CSV session limit describes outgoing offers. Its trace column identifies Rust instrumentation. The C probes were enabled throughout. Drain runs from gate opening until complete delivery and live custody clearance. The C3 interval measures local acceptance to first corresponding signal. The trace checker pairs C3 and C5 events by bundle ID on the same monotonic host clock, checks source sequences and release order, and reports waits above 25 s to isolate retry-scale delays. Rust operation durations and repeat gaps use Rust's own clock. The checker omits empty contacts. Raw logs and keys must remain private.

```bash
# After the baseline build with --orbit-trace, use its native and pair functions.
export BPLIB_ORBIT_PROBE=1 BPLIB_TRACE_EGRESS_CONTACT=0 BPLIB_TRACE_GROUND_CONTACT=0
args=(--rust-first --segments 128 --timeout 165)
both=(--ingress-bundles 256 --ingress-timeout-ms 30000)
# Run before on 019049e in a separate checkout if reproducing the original.
pair before "${args[@]}" --port-base 27610
# Use this revision for the remaining runs.
pair extended "${args[@]}" "${both[@]}" --port-base 27620
pair count-only "${args[@]}" --ingress-bundles 256 --port-base 27630
pair lifetime-only "${args[@]}" --ingress-timeout-ms 30000 --port-base 27640
pair shared "${args[@]}" --port-base 27650
pair legacy "${args[@]}" "${both[@]}" --port-base 27660
pair ccsds "${args[@]}" "${both[@]}" --ccs-format ccsds --port-base 27670
pair loss --rust-first --segments 4 --timeout 165 "${both[@]}" --ccs-format ccsds --drop-first-ccs --port-base 27680
cases=("$lab"/{before,shared,count-only,lifetime-only,extended,legacy,ccsds,loss})
python3 -B "$p/audit_drain.py" "$c" "$lab/contact-results.csv" "${cases[@]}"
python3 -B "$p/contact_trace.py" "${cases[@]}" > "$lab/contact-traces.json"
python3 -B "$p/contact_trace.py" --check "$lab"/{extended,legacy,ccsds,loss}
```

Require both a clean drain audit and the trace gate. For normal combined runs the gate rejects any repeated offer, failed custody wait or C3 wait over 25 s. For intentional loss it requires a retry gap of at least 29 s. The [release test selection](README.md#reproduction) passed 166 Rust tests including limit validation, segmented transfers across a renewed deadline, shutdown and the fixed outer deadline. Two external harness entries, the constellation process and old WAL writer, were ignored in this selection. All 37 C integration tests passed.
