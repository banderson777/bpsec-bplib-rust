# Mixed C and Rust custody recovery, 12 December 2026

See the [follow-up contact trace and operating settings](contact.md) for the cause of the 30-second stalls and the combined-profile comparison.

[Initial failures and test environment](README.md) · [Rerun measurements](recovery.csv) · [Timing evidence](recovery-traces.json) · [Independent database audit](audit_drain.py)

## What changed

* The C BPLib decoder now validates the complete compressed custody signal (CCS) before returning a count. It accepts a direct numeric triple and a collection of such triples, including a single run or an odd-length list of alternating runs and gaps. Bounds apply to the flattened count (5), run lengths, span and sequence arithmetic. Malformed tails, overlap and duplicate disposition keys fail. The C sender flushes before changing its answer for an included sequence. Empty maps remain harmless on recovery. C still allocates nonzero numeric streams and sends direct triples. It rejects a destination EID as a stream identifier because that identity is absent from the C index.
* [Native Rust keyless admission](../../../examples/cfs_bpnode_app.rs) checks the configured upstream and custody identity. The [protected block reader](../../../src/bpsec.rs) validates the supported payload-only BCB or combined BIB/BCB layout and block CRCs. [The store](../../../src/host_custody.rs) saves the initial and highest accepted age as two big-endian unsigned values in the same transaction as the custody assignment. A candidate may have the same or higher age, within lifetime. Rust restores the first age and CRC in a temporary copy for comparison with the original frame digest. A changed security block or ciphertext still fails. No second data handoff is created. A failed comparison rolls back the age update.
* For clockless sources, use the stored receipt time and original age to enforce the local deadline. Adding all local residence to an already advanced retry age would count elapsed time twice. The relay still rejects expired incoming ages. Endpoint BPSec verification remains necessary. This exception relies on a trusted transit contact and does not authenticate a peer.
* Existing queues gain a table and cleanup trigger. The replay row owns the age history. Old digest-only entries require an exact replay before accepting a changed age. Drain before upgrading if possible and leave space under any database page cap. No timer, session size, custody window or wire format default changed.

## Acceptance and results

Across the 13 completed pairs, **1,212 of 1,212 files** matched and all 26 arms drained to **zero outstanding custody**. These totals cover 11 performance pairs and two fault-injection pairs. They exclude incomplete setup attempts and preliminary implementation checks.

The paired runs used one Linux WSL2 host, the same cFE mission, C1 → C2 → C3 → **C4 or Rust4** → C5, encrypted and integrity-protected data, local TCPCLv4, fresh databases and no injected link delay. See the [baseline](README.md#test-conditions-and-acceptance) for exact hardware, software revisions, flags, source sizes and controls. The C mission and integration tests were rebuilt with the local BPLib changes. The Rust relay used the corresponding local release build with TCPCL enabled. The four-file default trial explicitly selects the same format as the production default because the comparison launcher retains its legacy default for reproducibility. No Pause Bundle tests were run.

The timer starts at the source gate and ends at live custody drain. Each data file is one bundle plus a separate EOF bundle per run. An independent audit then reopens all stopped stores read-only. It checks SQLite integrity, source and output bytes, exact receipt inventory, zero C custodial rows, one Rust replay identity per data bundle and EOF in each queue, zero live frames, and empty retry, protected-wire, offer, handoff and acceptance tables. Release history remains by design. `advanced_ages` counts inbound identities that advanced at least once. Blank cells mean inapplicable. The CSV records application bytes, seconds, sampled relay RSS in MiB and the total outstanding count.

| Case | C chain, s | Mixed chain, s | Mixed observation |
|---|---:|---:|---|
| Four files, CCSDS | 3.210 | 3.016 | Formerly five records at C3 after 45 s |
| Four files, legacy | 3.222 | 3.045 | Backward compatibility control |
| 16 files, C first | 3.452 | 6.726 | 32 offers per Rust contact |
| 16 files, Rust first | 3.554 | 6.684 | Reverse order |
| 16 files, single | 3.226 | 73.934 | One Rust offer per contact |
| 32 files plus EOF | 5.264 | 38.211 | One repeated offer after 31.381 s |
| Drop first C5 CCS | 33.057 | 33.755 | Five downstream offers repeated |
| 128 files, C first | 14.985 | 48.425 | Formerly one C3 record at 150 s |
| 128 files, Rust first | 11.903 | 63.090 | One upstream age advanced |
| 128 files, Rust traced | 16.578 | 79.191 | Formerly two C3 records at 100 s |
| 128 files, CCSDS | 15.653 | 45.568 | Default Rust format under load |

The 11 performance pairs delivered **1,208 of 1,208 files** across 22 arms with **zero outstanding custody**. At 128 files in the two untraced legacy pairs, mean drain was 13.44 s for C and 55.76 s for mixed, mean p95 publication 10.49 and 14.92 s, mean relay CPU 0.405 and 0.730 s, and mean peak relay RSS 25.02 and 12.70 MiB. The two runs are insufficient to estimate a deployment SLA. The comparison changes only relay 4 and does not measure a fully Rust network.

On the traced 128-file mixed run, 129 distinct offers generated 131 successful ACK waits totaling 2.846 s. Ten successful downstream CCS waits totaled 20.275 s and two failed waits totaled 7.809 s. Two repeat offers followed gaps of 30.657 and 30.685 s. The Rust inbox also recorded one age advance upstream. These intervals can overlap. They support investigating contact recovery, batching and signal turnaround before changing the retry timer. They do not isolate the first missed response.

## Dropped upstream reply and regressions

In two additional loss pairs, a privately built copy of the worker suppresses only its first duplex reply after staging. All normal custody decisions still use the production code. The C control has no injected fault in these two pairs. Both mixed cases required a real retry, one recorded suppression and no identity conflict. Raw captures showed the original wire and the reoffer matched outside the entire validated age block.

| Upstream CCS | Original → retry age (ms) | Mixed drain (s) | Outstanding |
|---|---:|---:|---:|
| Legacy | 14 → 30,335 | 31.698 | 0 |
| CCSDS | 15 → 30,375 | 31.699 | 0 |

* All 37 integration CTests passed. During implementation, four existing tests exposed the need to preserve empty stored maps and avoid constructing one map with opposite dispositions for the same sequence. The updated parser and sender now cover both cases.
* 163 selected Rust tests passed. [Native clockless retry](../../../examples/cfs_bpnode_app.rs#L4192) exercises restart after forwarding, ciphertext conflict and transaction rollback, wrong upstream, remote and local expiration, repeated and decreasing age and single handoff. [SQLite migration](../../../tests/retention.rs#L119) covers an old digest with no age table, exact baseline establishment and cleanup. The separate SQLite upgrade harness recovered uncheckpointed databases from `6660fa6` and passed the current native TCPCL reader. The constellation process fixture is outside this five-node test.
* Supplemental tests cover protected C and Rust sources, reverse CCS restoration, native transit replay, sink and relay restart, STCP, packed and explicit IPN, nonzero allocator routing, 28 combined security outcomes and 24 unknown-block observations. The separate lab applications are narrower than native BPNode. TCPCL socket probe results match [the baseline](cla.txt). Those adapter findings remain open.
* Running two supplemental groups concurrently exposed two C5 reset-area shared-memory errors, C Software Bus pipe creation failures during video startup and one CCSDS all-C control startup, and a C restart fixture that missed its custody checkpoint. These were failed attempts. All five affected cases passed in separate serial reruns. The host had an 819,200-byte message queue limit per user. Contention is plausible, but the precise cause of each startup failure is unresolved. All performance pairs were run sequentially before these groups. For supplemental checks only, some launchers reused Cargo build artifacts to conserve disk space. Node state and test keys were fresh.

## Reproduce

Use the [baseline build and namespace setup](README.md#reproduction), including its `native` and `pair` functions. Run in a new private lab directory from the Rust checkout. Rebuild the native mission with the modified BPLib sources. Run one network at a time. Keep the same endpoints, 30 s custody retry, 5 s TCPCL timeout, window of 32, feeder batch of 8 and Rust limit of 32 offers per session unless overridden below.

```bash
pair larger --no-trace --segments 128 --port-base 40600
pair larger-ba --no-trace --segments 128 --rust-first --port-base 40610
pair larger-trace --segments 128 --rust-first --port-base 40620 --timeout 100
pair larger-ccsds --segments 128 --rust-first --port-base 40630 --ccs-format ccsds --no-trace
pair ab --no-trace
pair ba --no-trace --rust-first --port-base 39400
pair boundary --segments 32 --port-base 39410
pair loss --drop-first-ccs --segments 4 --port-base 39420
pair profile-legacy --ccs-format legacy --segments 4 --rust-first --port-base 40520 --timeout 45
pair profile-default --ccs-format ccsds --segments 4 --rust-first --port-base 40530 --timeout 45
pair single --no-trace --rust-first --session-bundles 1 --port-base 40540
for mode in legacy ccsds; do
    native python3 -B "$p/lost_reply.py" "$c" "$b" "$lab/drop-$mode" --ccs-format "$mode"
done
python3 -B "$p/audit_drain.py" "$c" "$lab/results.csv" \
    "$lab"/{ab,ba,boundary,single,profile-legacy,profile-default,loss} \
    "$lab"/{larger,larger-ba,larger-trace,larger-ccsds} "$lab"/drop-{legacy,ccsds}/experiment
```

Use only synthetic traffic. Each loss fixture builds a disposable worker copy. Its directory contains secret keys and frame captures. Publish only sanitized aggregates.
