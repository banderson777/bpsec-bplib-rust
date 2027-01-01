<!-- SPDX-License-Identifier: Apache-2.0 -->
# Native Rust MC/DC and AlmaLinux qualification

On 2027-01-01 all **276 native flight modules** demonstrated **40 to 46 additional
conditions each**. The new tests exercise time conversion, routing, egress and
durable admission through exported interfaces. These changes are confined to
tests, evidence and documentation. The flight logic, security checks, durability
settings and time limits are unchanged.

The complete qualification repeat passed. Earlier runs exposed timing sensitivity
on the shared VM. In particular, three of ten TCPCL retries missed a 750 ms
deadline during simultaneous transfers with a 685 ms injected storage delay.
See [timing and incomplete runs](#timing-and-incomplete-runs) before using these
results to set mission margins.

## What improved

The [per-module results](gains.csv) compare the same instrumented executable
before and after adding direct interface calls. Each of 138 combinations of
build profile and features has a default and a delivery wrapper. Percentages
depend on the compiled features. Each row below stands on its own.

| Configuration and wrapper | Before | After | Added | Coverage | Open |
|---|---:|---:|---:|---:|---:|
| Release, EPP/LTP/pause/software/SPP/STCP/TCPCL, default | 141/1,882 | 186/1,882 | 45 | 9.88% | 1,696 |
| Same release configuration, delivery | 141/1,882 | 186/1,882 | 45 | 9.88% | 1,696 |
| Compact, pause/software/TCPCL, default | 53/1,249 | 93/1,249 | 40 | 7.45% | 1,156 |
| Compact, EPP/LTP/software/SPP/STCP, default | 126/1,536 | 172/1,536 | 46 | 11.20% | 1,364 |

The added witnesses cover [46 distinct source conditions](new-pairs.csv).
Of those, 21 are in routing, 12 in the cFS application, 10 in egress and 3
in bundle handling. They account for 12,084 new pairs counted across module
instances. This last count repeats source conditions across builds.

[The new caller](interfaces.py) performs 80 checks per module, or 22,080 per
host. The expected results are checked independently of the coverage score.

| Interface | Checks per module | Observations |
|---|---:|---|
| Clock | 18 | Calendar boundaries and rollovers compared with Gregorian dates |
| Routing | 40 | Contact start and end, identity, capacity, conflicts and reset |
| Egress | 13 | Configuration rejection and real worker startup and shutdown |
| Durable admission | 9 | Unavailable storage, length boundaries, identity ownership and persisted rows |

[Baseline](flight.csv) includes instrumented startup, ABI probes, both plain
transfer series, protected transfers and preflight. [The operand ledger](interface-effects.csv.gz)
adds the interface callers. Filter on configuration and wrapper, then select
`baseline=0` and `pair=1` to see a new witness or `pair=0` for a remaining gap.
Credit requires a compiled site and two observed vectors in that same module.
The scorer accounts for short-circuit evaluation. Its `fully_observed_pair`
column distinguishes a pair with no skipped inputs. The full-feature release
example has 142 such pairs among the 186 demonstrated. A direct API case
establishes behavior at that interface, without claiming an end-to-end cFE
execution of the same path.

**Workspace coverage uses a different population.** The [primary and two
confirmations](audit.csv) each demonstrated 2,267 of 2,324 conditions (97.55%),
including 1,602 with all inputs observed and 665 using short-circuit reasoning.
The first repeat reached 2,264. It lacked paths at [sites 632, 635 and 1182](changes.csv)
in egress and the custody application. Each stream is scored independently.
The historical build comparator reads the first confirmation as its matching
workspace reference. No workspace event supplies a missing native witness.
[57 primary gaps](remaining.csv) retain their earlier classifications and pending
review. The compiler marker comparison uses the prior inventory after checking
source and build selections. No denominator has been reduced for a waiver.
This evidence does not establish 100% MC/DC, independent tool qualification or
flight approval. The largest remaining opportunity is exercising each module's
unpaired receive, custody and forwarding paths under its own feature selection.

## Qualification on AlmaLinux 10.3

The [target](run/toolchain.txt) reported FIPS enabled and SELinux enforcing.
These are host properties. They do not certify each algorithm or establish the
SELinux domain of every process.

| Activity | Outcome |
|---|---|
| [Workspace](run/tests.csv) and [serial](run/serial.csv) | Two ordinary runs and one serial run each passed all 653 active tests. Each logged 658 successes including nested invocations. [Minimal and documentation tests](run/runs.csv) passed 44 and 3 respectively. |
| [External drivers](run/missions.json) | All five ignored cases passed via their drivers. HDTN signed custody T264, SQLite upgrades T074 and T328, mixed C/Rust EPP T030 and the TCPCL constellation T003. |
| [Static analysis](run/clippy.csv) and [standalone applications](run/cli-repeats.sha256) | Clippy reported no findings with warnings denied. Ten CLI repeat logs were collected. |
| [Ordinary cFE starts](concurrent.csv) | 996 decisions matched, including 588 ready at first era and 408 expected refusals. No sync warnings. 437 observations overlapped another process. |
| [Additional starts](paired.csv) and [delayed syncs](delay-trials.csv) | 80 synchronized pairs, 50 more LTP starts, 50 writer-hold starts, 48 observations at 0/40/450 ms per sync and six [fault and recovery checks](faults.json.gz). The historical shim is only a paired control. |
| [Instrumented cFE](native.json.gz) | A separate 996 starts gave the same 588/408 split. All 276 modules also ran ABI and preflight checks. |
| [Plain](traffic.json.gz) and [repeated plain](final-traffic.json.gz) | Each series passed 144 STCP, 144 TCPCL, 144 LTP and 192 EPP transfers. |
| [Protected](protected.json.gz) | 144 LTP, 192 EPP and 96 SPP transfers passed. The three series total 1,680 transfers. |
| [Stress](stress.csv) and [reduced load](quiet.csv) | 250 stress trials and 75 reduced-load trials passed. Two reduced-load trials reported backpressure, each twice. No busy errors in that series. |
| [Pacing](pacing.csv), [signals](signal-outcomes.csv) and [mutations](mutations.json) | 112 pacing trials, three sets of 130 signal challenges, five intentionally incorrect variants detected and controls passed before and after. |
| [TCPCL timing](timing.csv) and [deadlines](deadline.csv) | 30 timed exchanges and two sets of 20 deadline controls, including the [early series](early/deadline.csv). See below for the additional delayed-sync tests. |

### Timing and incomplete runs

* **Durable retry.** In the [first 35 controls](loaded.csv) alongside network
  tests, attempts 2, 4 and 8 at 685 ms reached durable admission after 788.024,
  926.796 and 934.101 ms. The receiver timed out without acknowledging them.
  [Raw traces](first-sync.json.gz) remain available. With transfers finished,
  the [full isolated repeat](sync/trials.csv) passed the original strict check.
  Both binaries acknowledged 6/6 with no delay. At 685 ms the current binary
  acknowledged 10/10 and the old control 0/10. The current binary correctly
  withheld all three late acknowledgments at 800 ms. The isolated 685 ms
  [connect-to-ACK times](timing-summary.csv) were 701.989 ms minimum, 706.425 ms
  mean and 714.241 ms maximum. The successful repeat does not guarantee the same
  margin under contention.
* **Startup.** The [interrupted ordinary run](first-boots.json.gz) stopped after
  928 observations. Two processes were alive without a decision at 12 seconds.
  Their observed workers were both in `__flush_workqueue`. The full repeat ran
  separately from heavy build writes. An early instrumented batch also lacked a
  live operational core and was repeated. These observations alone cannot
  establish the cause of the delays.
* **Network harness.** Preliminary runs saw listener startup misses, including
  a live process beyond the five-second check, and one plain EPP transfer did
  not publish within six seconds. One bind failed with `EADDRINUSE`. Closing
  a temporary port-zero socket before launching a child left the port eligible
  for reuse. [The transfer runner](transfers.py) assigns distinct loopback
  ports from 20000–26599 below the host's ephemeral range and fails on a conflict.
  It still checks actual binds, image hashes and the original deadlines. The
  bind error does not explain every early miss. The reported three full series
  use this runner.

## Source and binary identity

The tested production inputs were public [Rust abb9d9a](https://github.com/banderson777/bpsec-bplib-rust/commit/abb9d9ae26aafbe3eb9a86a049c6610cb90b1c95)
and [C 44ae031](https://github.com/banderson777/bpsec-bplib-integration/commit/44ae0313648390e6865106eac9da8221a117ac06).
The follow-up commits publish test tooling and records. The tested tree excludes
the later reports. [Rust](source.json.gz) and [C](https://github.com/banderson777/bpsec-bplib-integration/tree/a42997421679cd8a9d1dbdd0aeeae87fe75f814d/docs/assurance/flight-mcdc-95)
manifests cover 2,790 and 7,842 tracked entries respectively, including the
contents of 31 recursive C submodules. Staging reads committed objects directly.
One local cFS header, `sbn_types.h`, differed in checkout, so both builds used
its Git bytes. The [AlmaLinux](alma.txt) and [WSL](wsl.txt) receipts agree.
[Harness hashes](overlay.sha256) identify the additional Rust measurement files.

* The [builder](build-host.txt) used Rust 1.96.0 on WSL with an AlmaLinux SDK.
  [Linking](link-host.txt) used GCC 14.4.1 on AlmaLinux. All [276 module
  digests, event counts and ordered event stream hashes](wsl.csv) matched the
  [AlmaLinux interface run](interfaces.json.gz) on WSL. This replay used the
  same instrumented modules and a private AlmaLinux runtime. The paired controls
  and deliberately mutated test variants stay outside production coverage.
* The separate [native WSL workspace smoke test](wsl-tests.csv) used
  [OpenSSL 3.0.2](wsl-host.txt) without the PQ feature. It recorded 636 passed
  executions and five ignored. The full PQ suite ran on AlmaLinux with Rust
  1.100.1 and OpenSSL 3.5.10. This distinction matters when comparing test
  counts or binary hashes.
* The [C report](https://github.com/banderson777/bpsec-bplib-integration/tree/a42997421679cd8a9d1dbdd0aeeae87fe75f814d/docs/assurance/flight-mcdc-95)
  records 778 original checks, 383 additional invocations on both hosts,
  native integration and Valgrind results.

## Verify and reproduce

Use a full Git clone, Bash and Python 3.10 or later on Linux. From the Rust
repository root, replay the committed records without a VM or toolchain.

```bash
D=$PWD/docs/assurance/native-95
sha256sum -c "$D/overlay.sha256"
(cd "$D" && sha256sum -c --quiet SHA256SUMS)
python3 -OB "$D/test_interfaces.py"
python3 -B "$D/qualify_interfaces.py"
```

The verifier checks pinned inputs, recorded build selections, primary, repeat
and confirmation streams, startup results, the two timing series, module
witnesses and report hashes. It reconstructs the tables in a temporary folder.
Keep the original traces when investigating a difference.

For a new acquisition use an isolated checkout at the tested revision for
`PIN` and retain the current evidence tools at `D`. Use an offline Cargo cache,
the [native prerequisites](../flight-mcdc-94/README.md), a built C mission and
HDTN. Place temporary builds on a volume with tens of GiB free.

```bash
LAB=$(mktemp -d)
P=$(realpath "$D/../flight-mcdc-94")
python3 -B "$D/stage.py" "$PIN" "$LAB/rust" "$D/source.json.gz"
gzip -dc "$D/source.json.gz" > "$LAB/rust.json"
python3 -B "$D/check_source.py" "$LAB/rust" "$LAB/rust.json"
cut -d' ' -f3 "$D/overlay.sha256" | tar cf - -T - | tar xf - -C "$LAB/rust"
(cd "$LAB/rust" && sha256sum -c "$D/overlay.sha256")
(cd "$LAB/rust" && cargo test --offline --locked --workspace \
  --features epp,ltp,spp --all-targets --no-fail-fast)
```

Transfer the resulting source, manifest and overlay list to the target.
Repeat the last two hash checks there before and after testing. For full
qualification use the [workspace procedures](../../npr7150/qualify.sh) and
[durability campaign](../boot-sync/README.md). Older acquisition scripts pin
their own historical revisions. Use the staged tree for current builds and
retain historical binaries only for comparison. Use the measured cFE core and
BPNode flags digests in [bind.py](bind.py). A new build with different inputs
requires a fresh, separately reviewed baseline.

For the instrumented modules, set `OPENSSL_DIR` to the matching AlmaLinux SDK
on the WSL builder. Generate the six 23-archive batches using the packing step
in [probes.sh](../flight-mcdc-94/probes.sh) after these commands.

```bash
export RUSTUP_TOOLCHAIN=1.96.0 CARGO_INCREMENTAL=0
mkdir "$LAB/build"
(cd "$LAB/rust" && bash docs/npr7150/probe.sh "$LAB/build" --prepare-only)
python3 -B "$P/compile_probes.py" "$LAB/rust" "$LAB/build" 2
```

On AlmaLinux set `P` and `D` to the corresponding procedure directories.
Set `PACKAGES` to the transferred batch directory, `CORE` to the built
`core-cpu1` and `FLAGS` to the matching BPNode `flags.make`. Use an idle host
with free loopback ports and run the following from a private scratch location.

```bash
OUT=$(mktemp -d)
for k in {0..5}; do
  pkg="$PACKAGES/part-$k.tgz"
  python3 -B "$D/bind.py" boot "$CORE" "$FLAGS" "$OUT/native" "$pkg"
  python3 -B "$P/preflight.py" "$CORE" "$FLAGS" "$OUT/preflight" "$pkg"
  python3 -B "$D/interfaces.py" "$CORE" "$FLAGS" "$OUT/interfaces" "$pkg"
  python3 -B "$D/image_replay.py" pack "$CORE" "$FLAGS" "$OUT/interfaces" \
    "$pkg" "$OUT/elf95$((k+1)).tgz"
done
for k in {1..6}; do
  python3 -B "$D/transfers.py" "$OUT/series" "$OUT/elf95$k.tgz" \
    traffic final-traffic protected
done
for stage in native preflight interfaces; do
  python3 -B "$P/combine.py" "$OUT/$stage" "$OUT/$stage.json.gz"
done
for stage in traffic final-traffic protected; do
  python3 -B "$P/combine.py" "$OUT/series/$stage" "$OUT/$stage.json.gz"
done
```

Transfer only trusted image archives to WSL. Extract each to its own new
directory. Run `python3 -B "$D/image_replay.py" replay "$DIR" "$RUNTIME" "$LEDGER"`
per batch, using a separate new ledger and the private AlmaLinux Python 3.12,
loader, standard library and dependencies under `RUNTIME`. Compare all 46 rows
per batch by configuration and wrapper. The [replay scorer](gains.py) checks
the resulting 276 rows against target hashes. Keep each new campaign separate
from the recorded source revisions and prior evidence.

Original contributions are available under [Apache 2.0](../../../LICENSE).
Third-party components retain their own notices and licenses.
