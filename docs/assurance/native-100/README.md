<!-- SPDX-License-Identifier: Apache-2.0 -->
# LTP startup and TCPCL storage contention on AlmaLinux

**Result.** All 240 LTP repeats completed, and all 30 current TCPCL retries
with 685 ms of added delay received an ACK in the scheduled tests. The
three exploratory overruns below show why the write schedule matters.

The January 2, 2027 qualification used AlmaLinux 10.3, four virtual CPUs,
FIPS enabled and enforcing SELinux. The [toolchain receipt](toolchain.txt)
records the host state. These observations do not establish FIPS validation,
a flight certification or a worst-case storage bound.

## What changed

The changes are confined to the qualification programs. No application
timeout, retransmission interval, SQLite synchronization mode, custody rule
or cryptographic check changed. The measured Rust source revision is
[d972e8c](https://github.com/banderson777/bpsec-bplib-rust/commit/d972e8cbd6200d718a8da78a8a2c22b51544d157).
The subsequent publication at 6203ce5 changed documentation and evidence.
The [AlmaLinux](alma.txt) and [WSL](wsl.txt) receipts agree on 3,486 inputs.
The new drivers have [separate digests](drivers.sha256). The archived
native-99 pressure script had one additional terminal newline at acquisition.

### LTP completion

The [earlier release failures](../native-99/partial.csv) were a missing
retirement after a connection refusal and a sink still initializing at
five seconds. Neither record contains enough detail to attribute a specific
OS stall retrospectively. We reproduced two ways the supervisor can disrupt
a transfer.

* **Serial startup consumed the receiver's delivery window.** Each child
  started a six-second deadline as soon as it was ready. The supervisor
  waited separately for all later launches. With 3.1 seconds of controlled
  cold-start delay on each of the relay and source, the old sink expired.
  The [coordinated driver](cohort.py) starts children concurrently, holds
  source admission until all required processes are live and ready, and
  counts startup against a common six seconds. The same image and delays
  completed in 3.917 seconds. A 5.2-second sink delay still triggered failure
  at 5.006 seconds without source admission. See the [controls](cold.json.gz).
* **Two test drivers allocated overlapping loopback ports.** While rechecking
  release builds, simultaneous launches at the start of batch one produced
  an LTP source bind failure (errno 98) and an EPP egress startup failure.
  The restart and older two-node transfer drivers both began at 20000.
  [lanes.py](lanes.py) assigns the latter six blocks of 1,100 ports starting
  at 4000. Burst starts at 11000, restart at 20000 and routing at 27000.
  Occupied ports still fail. Both affected series were restarted in full.

All **240/240** [same-image trials](reports/ltp.csv) completed with competing
archive writes and other qualification work. The one-minute load average
ranged from 8.80 to 11.61. Every trial witnessed a competing write. The source
ran two process-isolated SQLite checks, rejected partial admission and sent
three records. The destination had to defer once, publish each exact digest
once, and have no extra publication. All three stores had to retire custody
before and after shutdown. The relay had no payload key. LTP report,
checkpoint and custody retry timers remained 1,000 ms.

Times below are milliseconds from the start of the joint launch to
admission release or confirmed durable retirement. They include process
startup and two hops. They are not per-hop packet delays.

| Original image and wrapper | Trials | Ready min / mean / max | Retired min / mean / max |
|---|---:|---:|---:|
| Compact pause, delivery | 80 | 205.5 / 384.5 / 1,084.0 | 296.3 / 528.1 / 1,269.0 |
| Release pause, default | 80 | 200.5 / 516.7 / 2,082.5 | 286.3 / 686.0 / 2,301.7 |
| Compact with TCPCL, default | 80 | 381.7 / 644.9 / 1,155.6 | 528.4 / 901.3 / 2,543.4 |

### TCPCL storage delays

The [two earlier missed ACKs](../native-99/competing.csv) followed measured
sync calls of 789.486 and 1,457.484 ms. The retry could not be acknowledged
durably inside the 750 ms limit. The requested 685 ms strace delay is
**additive**. It leaves at most 65 ms for the real sync, scheduling and all
other processing. Delayed syscall duration includes tracer and scheduling
time. It does not measure the device alone.

An initial writer capped at 4 MiB/s passed one complete series. In the next
series an 83.24 ms staging flush overlapped a 756.558 ms delayed sync.
Deferring just that writer still allowed a 794.562 ms sync while other
jobs ran. A first coordinated run also recorded a 757.084 ms sync during
host-side package preparation. Simultaneous activity alone does not prove
which device or process contributed each millisecond. These series remain
in [competition](competition) with every attempt, including late EOFs.

The [campaign scheduler](campaign.py) coordinates bulk jobs using a shared
campaign directory and an advisory file lock. Timing begins only after bulk
writers have finished. We also kept package copies and builds off the host
during the final series. A CPU-intensive reader continuously verified a real
archive while the [staging worker](reserved.py) read and hashed blocks.
Up to 32 blocks of 256 KiB each were queued per exchange, an 8 MiB data
limit before Python overhead. After each child exited, every queued block
was written, synchronized with fdatasync and read back before the next child
could start. This trades background write latency for predictable access
during the measured interval. No measured process restarted or received
extra time.

All 105 exchanges in three complete series met the expected outcomes.
The competing reader verified the 105,416,898-byte archive 1,899 times
and the staging worker drained 453.35 MiB between exchanges. The reads
may have been served from cache. Times below are milliseconds. Admission time
starts when the receiver enters the TCPCL worker and
includes its initial refusal. Connect-to-ACK time starts at the client's
connect call.

| Current binary | Outcome | Sync min / mean / max | Admission min / mean / max | Connect to ACK min / mean / max |
|---|---|---:|---:|---:|
| Nominal | 18/18 ACK | 1.132 / 1.503 / 2.926 | 12.110 / 13.171 / 14.709 | 15.609 / 16.884 / 18.734 |
| +685 ms | 30/30 ACK | 686.239 / 689.503 / 700.745 | 697.524 / 701.439 / 713.443 | 700.922 / 705.218 / 717.471 |
| +800 ms | 9/9 EOF | 801.375 / 810.023 / 857.023 | 813.191 / 822.016 / 868.167 | No ACK |

The historical control acknowledged all 18 nominal transfers and closed
all 30 delayed transfers without an ACK. The [original timing summary](reports/timing-summary.csv)
covers only the first concurrent-write acquisition. Filter the full ledger
to series `1`, `2` and `3` for the scheduled results above.

The [wire and timing ledger](reports/storage.csv) retains the historical
binary alongside the current one. Each series contains six nominal and ten
delayed attempts per binary, plus three 800 ms late controls on the current
binary. The checker uses the original [T462 scoring code](../tcpcl-retry/sync_trials.py)
to verify exact transfer/refusal/retry ordering, ACK identity, elapsed time,
child status and custody state. An external writer that ignores the lock,
a paused VM or storage taking longer than the remaining budget can still
cause a refusal. The production behavior on a late commit remains fail-closed.
Deployments sharing a physical device should independently bound background
I/O or provide a separate storage resource and remeasure under their own load.

## Qualification results and exceptions

| Evidence | Result |
|---|---|
| [Workspace](run/runs.csv) | Two PQ-enabled runs with 658 pass events and five ignored each, three documentation tests, 44 minimal tests and no Clippy warnings |
| [External drivers](run/missions.json) | HDTN custody, SQLite upgrade, mixed EPP and the constellation covered all five ignored procedures |
| [MC/DC](reports/audit.csv) | Four independent streams each showed 2,267/2,324 (97.55%), including 1,602 complete-input and 665 short-circuit witnesses. [57 conditions](reports/remaining.csv) remain open. |
| [Egress](reports/egress.csv) | Both retry effects on 100 AlmaLinux and 100 WSL repetitions, plus 265 isolated procedures and five detected mutations |
| [Native starts](reports/concurrent.csv) | Ordinary and instrumented groups each had 588 ready outcomes and 408 required refusals. 415 ordinary starts overlapped another launch. |
| [Additional startup cases](reports/paired.csv) | 50 LTP repetitions, 50 held-writer cases, 80 synchronized pairs, 48 delayed observations and six fault cases |
| [Rust transfers](reports/burst.csv) | 1,680 two-node transfers, 720 routed, 720 restart and 336 multi-record on AlmaLinux. WSL replayed the last three groups on identical modules. |
| [Stress](stress.csv) | 250 stress, 75 quieter trials, 112 pacing checks, 390 signal trials and 50 writer retries |
| [C cross-checks](c-regression/tests.txt) | 52 native CTest, 16 BSL Valgrind, 778 baseline, 383 portable caller comparisons and 31 additional BSL controls with zero Valgrind errors |
| [WSL Rust workspace](wsl-tests.csv) | 636 pass events and five ignored in the supplemental build without PQ |

The native MC/DC range was 8.407–20.378% across 276 linked modules. The
workspace figure cannot be applied to a flight image. The [C input receipt](c-regression/alma.txt)
pins 7,842 files and 31 submodules at revision `44ae031`.

Two ordinary cFE starts took 6.343 and 6.769 seconds to report ready.
Their core times were 67 and 60 ms. All 996 ordinary decisions had zero
synchronization warnings. These are cFE observer measurements, separate
from the six-second native multi-record transfer test. The records do
not establish a cause for the two long starts.

* The binary check found that the initial package set had different
  ordinary and probed archives for 46 release configurations. We reran
  **all** ordinary starts and link checks from the final packages and
  reacquired every affected instrumented configuration, both wrappers and
  all its transfer suites. [publish.py](publish.py) replaces entire records.
  The [input ledger](relinked-inputs.csv) identifies the unchanged and
  replaced archives. The verifier compares each final module to its own
  published hash before scoring it. The supplementary boot controls used
  unchanged compact and development modules.
* In a separate paired-startup run, three listener addresses were split
  by console output (TCPCL trials 2 and 5, STCP trial 4). Both stores and
  the readiness markers were present. The [old transcript](interleaved.json.gz)
  receives no credit. [paired_streams.py](paired_streams.py) separates worker
  diagnostics and ES output with the same staging barrier and checks.
  All 160 launches were repeated. The [first delay series](short-delay.json.gz)
  contained a 38.353 ms call below the 39 ms floor for a requested 40 ms.
  All 48 observations were reacquired with the unchanged gate.
* During orchestration, a launcher filename collision briefly spawned many
  shells on the VM. The recursive launcher was stopped and corrected
  before the final timed repeats.
  The affected ordinary startup acquisition was later replaced in full.
  A missing output directory, an unset driver path, an already reclaimed
  cache and a previously created C build directory also interrupted orchestration.
  The affected work was completed from checked stage boundaries.
  [Log identities](interrupted.sha256) retain these exceptions. No success
  rate for unrestricted operation is inferred from the scored series.

## Reproduce and audit

Use a full Linux clone with the recorded revisions, Python 3.10 or later
with SQLite, Git and GNU coreutils. From the repository root run the 14
supervisor tests in separate interpreters and reconstruct the scored
tables from the published records. This does not require a live VM.

```bash
set -eu
D=docs/assurance/native-100
(cd "$D" && sha256sum --quiet -c SHA256SUMS)
for test in test_cohort test_reserved test_lanes
do
  python3 -B "$D/$test.py" -v
done
python3 -B "$D/review100.py"
```

### Collect new data

1. Follow the [previous staging procedure](../native-99/README.md#acquire-new-observations)
   for the pinned builds, runtime, interface proofs, cFE environment and
   workspace procedures. Use a new private directory `OUT` per host. Set
   `IMAGES` and `ORIGINAL` as in that procedure. Place the proof JSONs
   under `$OUT/interfaces`. Use absolute paths. Reserve the loopback ranges
   listed above with the first ephemeral port at 32000 or higher. Use
   [paired_streams.py](paired_streams.py) for the paired cFE reproductions
   with the core executable, ordinary module directory and output path.
2. Use [lanes.py](lanes.py) in place of the two-node supervisor on
   AlmaLinux and [cohort.py](cohort.py) in place of the multi-record
   driver on both systems. Keep the routed and restart procedures.
   Set `RUNTIME` only for the WSL replay. Run from the source root.

```bash
D="$PWD/docs/assurance/native-100"
export PYTHONPATH="$PWD/docs/assurance/boot-sync:$PWD/docs/assurance/flight-57:$PWD/docs/assurance/flight-mcdc-94"
for k in {1..6}
do
  if [ -z "${RUNTIME:-}" ]; then
    python3 -B "$D/lanes.py" "$OUT/series" "$IMAGES/elf99$k.tgz"
  fi
  python3 -B "$D/cohort.py" "$IMAGES/elf99$k.tgz" "$OUT/interfaces" "$OUT/multi" ${RUNTIME:+"$RUNTIME"}
done
```

3. On AlmaLinux install strace with syscall injection support. Set
   `BEFORE` to the retained pre-fix T462 executable pinned by
   [sync_trials.py](../tcpcl-retry/sync_trials.py) and `AFTER` to the
   measured workspace test executable identified in [timing.csv](timing.csv).
   Keep the archive checksum in standard SHA-256 format with the basename.
   Execute the cold-start control, 240 repeats and three TCPCL series
   sequentially. Keep any external VM snapshots, backups or package
   transfers outside the timed series.

```bash
ARCHIVE="$IMAGES/elf991.tgz"
(cd "$IMAGES" && sha256sum elf991.tgz) > "$OUT/archive.sha"
python3 -B "$D/cold.py" "$ORIGINAL" "$OUT/cold.jsonl"
python3 -B "$D/contention.py" ltp "$OUT" "$ARCHIVE" "$ORIGINAL"
python3 -B "$D/campaign.py" "$OUT" "$ARCHIVE" "$OUT/archive.sha" "$BEFORE" "$AFTER"
```

Wrap concurrent bulk jobs in `python3 -B "$D/contention.py" bulk "$OUT" command args...`.
The lock only coordinates jobs sharing that directory. To reproduce the
uncoordinated writer control separately, use
`python3 -B "$D/contention.py" tcpcl "$OUT" "$ARCHIVE" "$BEFORE" "$AFTER"`.
For one series with smaller staging limits, use
`python3 -B "$D/reserved.py" "$OUT/small" "$ARCHIVE" "$BEFORE" "$AFTER" 4`
for four slots (1 MiB). The supported range is 1 to 32 slots.

Retain all unsuccessful observations. Investigate any failure and rerun the
whole affected series in a fresh directory. [collect.py](collect.py) and
[publish.py](publish.py) assembled this specific campaign. The review
checks recorded identities and exceptions. New runs need their own receipt
and assessment.

Original contributions are available under [Apache 2.0](../../../LICENSE).
Third-party components retain their own licenses.
