<!-- SPDX-License-Identifier: Apache-2.0 -->
# LTP completion and TCPCL egress qualification

The 2027-01-02 AlmaLinux 10.3 run used the Rust revision
[`d972e8c`](https://github.com/banderson777/bpsec-bplib-rust/commit/d972e8cbd6200d718a8da78a8a2c22b51544d157).
FIPS was enabled and SELinux enforcing. This describes the host configuration.
It does not establish a FIPS validation or a flight certification.

* Three affected LTP modules completed 80 fresh trials apiece. Two interrupted
  series remain separately recorded below. No source `SIGBUS` was observed with
  the new reader.
* All four independent CPU workspace streams demonstrated **2,267 of 2,324**
  candidate conditions (97.55%). Both egress effects appeared in every stream.
  The [57 prior open conditions](remaining.csv) remain open on this configuration.
* All 276 current linked modules were measured separately. The two changes
  concern test coordination and database observation. They do not change
  production routing, authentication, WAL durability, pacing or timeout settings.

## What failed in LTP

The [three earlier missing completions](../native-98/incomplete.csv) were
reported at the same parent check. That check could fail either when a child
exited or when time ran out. Those original logs cannot establish the reason
for each exit retrospectively.

On the original compact pause delivery image, the old driver reproduced the
symptom **3 times in 80 attempts**. The [supervisor observations](legacy.json)
show that on attempts 39, 74 and 78 the source exited with signal 7 after
becoming ready, before completing admission. Relay and sink were still alive.
An independent syscall trace reproduced the failure on attempt 7. These are
the relevant events relative to the successful mapping, with identifiers
and addresses omitted.

| Elapsed | Observation in the source process |
|---:|---|
| 0 ms | The native store mapped 32,768 bytes of `rust-bpnode.db-shm` shared and writable. |
| 42.139 ms | The Python counts probe opened the database read-only. |
| 46.133 ms | The observer opened the same WAL index on another writable file descriptor. |
| 46.396 ms | It obtained an exclusive lock at offset 128. |
| 46.448 ms | The observer truncated that file to three bytes. |
| 47.713 ms | Another thread received `SIGBUS` with `BUS_ADRERR` 12,288 bytes into the mapping. |

Rust uses bundled SQLite. Python's SQLite extension uses the operating
system library. Their independent bookkeeping could not coordinate process
locks on the same file. A read-only connection still accesses WAL shared
memory. SQLite documents the [risk of multiple library copies in one process](https://www.sqlite.org/howtocorrupt.html#multiple_copies_of_sqlite_linked_into_the_same_application).

[The current driver](burst.py) retains the earlier transfer logic and refuses
Python SQLite connections in native workers. A fresh [observer process](reader.py)
checks a consistent snapshot in read-only, query-only mode. Its parent checks
the exit code, process identity and both counts. Before admission and after
the rejection, both the total record count and the number of non-null frames
must be zero. An accidentally retired partial write would still be detected.
The original one-second observer busy limit, five-second startup check and
six-second completion window are unchanged.

The [same-image repetitions](ltp-repeat.csv) check the **old** ELF hashes
against the published record. The current build is scored separately.
Elapsed time includes setup, three worker launches, delivery, retirement
and teardown. It is not a link latency measurement.

| Affected module and wrapper | UDP base | Complete trials | Median elapsed | Maximum |
|---|---:|---:|---:|---:|
| compact-ltp-pause-software, delivery | 11158 | 80/80 | 1.380 s | 3.472 s |
| release-ltp-pause-software, default | 11424 | 80/80 | 0.781 s | 1.475 s |
| compact-ltp-software-tcpcl, default | 11838 | 80/80 | 0.992 s | 1.986 s |

Each trial validates the exact three payload digests, a refused then successful
publication, custody history and absence of outstanding records after worker
shutdown. The relay has no payload decryption key. These trials and the
[additional direct WSL smoke tests](wsl-direct.json.gz) earn no native MC/DC credit.

## Egress decisions and test isolation

The static-contact part of [T608](../../../examples/support/egress.rs#L1522)
polled a wait counter from another thread. A late release could occur after
the real 10 ms pressure wait. A subsequent successful reservation then skipped
the retry-true path. In the first attempted repair another worker could
consume the release. The diagnostic run recorded the true result at report
handoff (615) instead of the primary TCPCL contact.

The test-only fixture now holds both leases through one real failed wait.
On the next failed scan only the primary egress thread can release them.
It first verifies that the listener has no connection. The production
retry predicate runs unmodified and must report readiness. The test
also checks connection establishment, worker shutdown and the identity of
the queued durable bundle. Graph redial retains its independent case.

| Effect | Predicate | Independent witnesses |
|---|---|---|
| [632.1](../../../examples/support/egress.rs#L637) | `!retry` | `0=1`, `1=0` |
| [635.1](../../../examples/support/egress.rs#L650) | `retry \|\| matches!(result, Ok(true))` | `00=0`, `1-=1` |

The dash marks a skipped operand. Decision 635 also recorded `01=1` for
the second operand in the workspace. Each of [200 focused runs](egress.csv)
had both target effects, with 50 serial and 50 four-way launches per host.
The [isolated T608 record](run/isolated.csv) and the [four whole-workspace
scores](audit.csv) were evaluated independently. The site inventory remains
2,038 decisions. Of 2,267 demonstrated conditions, 1,602 had complete inputs
and 665 used short-circuit reasoning. No outcomes were pooled across runs.
The [trace inventory](traces.csv) updates four test locations while retaining
the test names, requirements and hazard links.

## Qualification scope and results

* The [two standard runs](run/runs.csv) each recorded 658 passes and five
  ignored events. The [serial inventory](run/serial.csv) matched. All five
  ignored requirements ran through the [four mission drivers](run/missions.json),
  including the 20-node TCPCL constellation. There were 3 doc tests and 44
  minimal-feature passes. [Clippy](run/clippy.csv) had no warnings with
  warnings denied. The [WSL workspace](wsl-tests.csv) passed 636 tests with
  five ignored in the local configuration without PQ.
* LLVM [mapped production lines](run/coverage.csv) covered 8,780/8,956 in
  libraries, 7,654/9,520 in applications and 250/263 in standalone binaries.
  [265 isolated procedures](run/isolated.csv) ran. The test suite rejected
  all five [deliberate mutations](mutations.json) and the restored controls passed.
* The [ordinary cFE runs](journals.json.gz) and the [instrumented runs](native.json.gz)
  each recorded 588 ready outcomes and 408 required refusals.
  479 ordinary starts overlapped another launch. The ordinary runs recorded
  zero startup sync warnings. The extra LTP launches, writer holds, 80 paired
  reproductions, 48 delay observations and six sync fault cases passed.
  The 450 ms delay produced ten expected warnings in the historical control
  and none in the current shim. The native ABI tests intentionally replace the
  inbox file with a directory to require the housekeeping error path.
* All 250 stress, 75 reduced-load, 112 pacing and 390 signal trials passed.
  The [isolated storage series](sync/trials.csv) passed all 35 checks including
  10 current acknowledgments at 685 ms and three required late outcomes at 800 ms.
* For each of 138 configurations, the default and delivery wrappers retained
  their own coverage records. AlmaLinux completed 1,680 original native
  transfers plus 720 [routed](transfers.csv), 720 [restart](restart-inventory.csv)
  and 336 [multi-record](burst-inventory.csv) transfers. The latter consist
  of 144 LTP and 192 EPP cases. WSL replayed the same ELF bytes for the last
  three sets, **1,776 transfers**, with an independent [ABI check](wsl.csv).
  Workspace percentages do not describe native flight builds. See the
  [per-module scores](burst.csv), which range from 8.407% to 20.378%, and
  [individual operands](burst-effects.csv.gz).
* The C reference used the [same pinned inputs](c-regression/alma.txt) as
  [campaign 98](https://github.com/banderson777/bpsec-bplib-integration/tree/main/docs/assurance/flight-mcdc-98),
  plus its security, mission and variant callers. All [778 baseline cases](c-regression/tests.csv),
  [383 supplements](c-regression/alma.csv) and [31 additional groups](c-regression/controls.csv)
  completed. The portable caller output matched on WSL and the 31 Valgrind
  runs reported zero errors. Native CTest passed 52/52 and BSL memory
  validation passed 16/16. [Digests](c-regression/inputs.sha256) bind the
  underlying logs. C production sources were unchanged.

## Exceptions and evidence limits

The completed series include reruns. They do not establish a zero failure
rate under contention. Work on this shared four-vCPU VM overlapped other
builds, disk transfers and qualifications.

* Two [partial LTP series](partial.csv) on the release image had 59 successes
  before their respective stops. Trial 22 of the first series reported
  connection refusal and incomplete delivery. Trial 39 of the next series
  found the sink alive but not ready after five seconds, before source launch.
  Neither log identifies a source bus error. A fresh series ran all 80 trials
  with the same release ELF. No failed sample was replaced within a series.
* During competing work the [first two TCPCL series](competing.csv) each had
  one late acknowledgment case. The injected 685 ms sync on attempts 6 and
  10 actually lasted 789.486 ms and 1,457.484 ms. Both exceeded the unchanged
  750 ms limit. The receiver withheld success. The traces remain in
  [series one](initial-sync.json.gz) and [series two](second-sync.json.gz).
  The complete isolated series ran after the AlmaLinux transfer jobs exited.
* A separate [initial cFE delay series](initial-delays.json.gz) contained a
  448.018 ms injection requested at 450 ms, below the existing 449 ms minimum.
  The entire 48-observation series was repeated. The C EPP mission command
  test also emitted one startup sync warning. A fresh two-start EPP mission
  run passed unchanged. These observations are excluded from the clean counts.
* Early transfer runs stopped on a listener check, SPP relay startup and an
  SPP drain on AlmaLinux. WSL recorded two EPP sink startups during burst
  tests, an EPP source startup on restart and SPP, EPP and STCP startup
  misses in routed tests. The drivers retained only completed, digest-checked
  wrappers when resuming. Three earlier WSL invocations lacked an input
  package and ran no cases. [Interrupted log digests](interruptions.sha256)
  identify these runs. Their exact scheduling causes were not established.
* A full VM home volume stopped the preliminary isolated build. Tagged build
  caches were reclaimed and the corrected workspace was built fresh. The
  first corrected serial output joined a partial receive diagnostic to the
  last standalone test's success marker. The strict parser rejected the
  transcript and a full serial rerun passed. Supplemental WSL collection with
  no PQ features could not run the PQ endpoint controls or produce a complete
  whole-workspace coverage ledger. All four scored streams came from the
  AlmaLinux PQ-enabled workspace.

## Reproduce and audit

Use a full Git clone with the recorded revisions available and Linux Python
3.10 or later with SQLite. From the repository root, replay the evidence
without relaunching workers.

```bash
D=docs/assurance/native-99
(cd "$D" && sha256sum -c SHA256SUMS)
python3 -B "$D/test_isolation.py" -v
python3 -B "$D/qualify.py"
```

The missing-store negative test deliberately causes an observer to exit
unsuccessfully. The verifier recomputes the decisions, checks source and ELF
identities, and reconstructs the per-image tables. It validates recorded
evidence, including the exceptions, without writing replacement results.
Two drivers had one trailing blank line removed for publication. The checker
reconstructs their [exact acquisition bytes](acquired.sha256) for comparison.

### Acquire new observations

1. Use the [build and staging process](../native-95/README.md#verify-and-reproduce)
   with `D=docs/assurance/native-99`, [source manifest](source.json.gz),
   [overlay](overlay.sha256) and the pinned revision above. The WSL and AlmaLinux
   [receipts](alma.txt) agree on all 3,486 inputs. Use the [build host](build-host.txt)
   and [link host](link-host.txt) toolchains. Preserve the six batches of 23
   archive pairs, the interface JSON for every configuration, and the private
   runtime for WSL. The [workspace procedure](../../npr7150/qualify.sh) uses
   `epp,ltp,spp,pq` on AlmaLinux. The [startup procedure](../boot-sync/README.md)
   describes the ordinary images and paired controls. For the paired
   reproductions use [the staging barrier](../native-98/paired.py).
2. Run the [routed](../native-96/paths.py) and [restart](../native-97/recovery.py)
   suites in fresh directories. Use **[burst.py](burst.py)** for multi-record
   tests on both systems. The old native-98 source observer is archived for
   evidence verification only. Avoid launching it in a worker that also loads
   Rust SQLite. Reserve separate loopback ports for each phase and run
   storage-delay tests on an otherwise idle VM. Keep every aborted log and
   run the whole affected series again after the interfering job finishes.
3. Set `IMAGES` to the absolute directory containing the linked packages,
   `PROOF` to the interface JSON directory and `OUT` to an empty private
   directory. Leave `RUNTIME` unset on AlmaLinux. For the WSL replay set it
   to the matching private AlmaLinux runtime. Use independent host outputs.

```bash
set -eu
D=docs/assurance/native-99
for k in {1..6}
do
  python3 -B "$D/burst.py" "$IMAGES/elf99$k.tgz" "$PROOF" "$OUT/multi" ${RUNTIME:+"$RUNTIME"}
done
python3 -B docs/assurance/flight-mcdc-94/combine.py "$OUT/multi" "$OUT/burst.json.gz"
```

For controlled repeats, set `ORIGINAL` to a directory with the original
three native-98 images under `configuration/wrapper.so`. The driver rejects
any other digest before starting. Set `TEST_EXE` to the absolute probed
`cfs_bpnode_app` test executable in the Cargo test log. Run the following
from the source root with those paths set.

```bash
for i in 0 1 2
do
  python3 -B "$D/fast.py" "$ORIGINAL" "$i" 80 "$OUT/attempts-$i.jsonl"
done
python3 -B "$D/pressure.py" "$TEST_EXE" "$OUT/pressure.jsonl.gz"
```

The [auxiliary WSL smoke driver](direct.py) takes a directory of directly
linked `configuration.so` libraries followed by the runtime directory.
Its three archives predate the final test-only worker restriction. They
do not substitute for the final linked-image replay. Reacquisitions have
different timestamps and hashes. Keep the published campaign immutable.

Original contributions are available under [Apache 2.0](../../../LICENSE).
Third-party components retain their original licenses.
