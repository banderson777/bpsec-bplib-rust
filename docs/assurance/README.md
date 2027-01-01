# NPR 7150.2D verification and validation

Choose the assigned class to inspect the project requirements. Each view retains every row, including entries without an X in the selected class. An X is the marking from [NASA Appendix C](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=AppendixC). It does not record approval or completion.

| Class | Marked | Rust supporting evidence | Marked without Rust evidence | Unmarked |
|---|---:|---:|---:|---:|
| [Class A](class-A.md) | 100 | 50 | 50 | 0 |
| [Class B](class-B.md) | 100 | 50 | 50 | 0 |
| [Class C](class-C.md) | 92 | 50 | 42 | 8 |
| [Class D](class-D.md) | 64 | 35 | 29 | 36 |

## Rust flight build review

[Native build coverage and the latest AlmaLinux qualification](flight-mcdc-94/README.md) cover 276 Rust modules, the variable reduced-build decisions and the remaining gaps. The [per-configuration table](flight-mcdc-94/flight.csv) keeps direct interface checks separate from cFE startup.

[cFE startup and durable readiness on d92a1d2](boot-sync/README.md)
passed [all 996 starts](boot-sync/concurrent.csv). At 450 ms per filesystem
sync, [the reference emitted 20 warnings and the revised build emitted none](boot-sync/delay-trials.csv).
Wait for `RUST_BPNODE: command pipe ready` before sending traffic. ES can reach
`OPERATIONAL` while the database is still committing. See the [MC/DC scope and remaining work](boot-sync/README.md#can-both-implementations-reach-100-mcdc).

[Concurrent cFE startup on 0f792f7](concurrent-startup/README.md) reduced
fresh default startup from 30 filesystem syncs to 10. All [996 first starts](concurrent-startup/concurrent.csv)
and [80 synchronized pairs](concurrent-startup/paired.csv) returned the expected decisions
without startup-sync warnings. The [storage-delay tests](concurrent-startup/delay-trials.csv)
also document the internal synchronization limit under severe storage delays.
Both [MC/DC acquisitions](concurrent-startup/audit.csv) demonstrated 2,267 of 2,324 conditions.

[TCPCL custody retry on d85a3a5](tcpcl-retry/README.md) documents
the trial 82 reproduction, bounded writes and [matched sync delays](tcpcl-retry/timing-summary.csv).
All 300 ordinary busy-writer retries passed with the original 750 ms exchange deadline.
Both [MC/DC measurements](tcpcl-retry/audit.csv) demonstrated 2,267 of
2,324 conditions. See the [native startup results](tcpcl-retry/README.md#native-cfe-starts)
for the interrupted attempts and the full sequential rerun.

[Egress pacing on 29974c0](egress-pacing/README.md) closes the intermittent
602.1 gap. Both [full acquisitions](egress-pacing/audit.csv) demonstrated
2,267 of 2,324 conditions. [T648](egress-pacing/run/isolated.csv) now
exercises both pacing outcomes independently of the concurrent signed chain.
Review the [100 isolated trials](egress-pacing/pacing.csv), the [TCP13
test race](egress-pacing/README.md#separate-tcp13-test-race) and the
[remaining 57 dispositions](remaining-59/dispositions.csv).
One supplemental [TCPCL retry](egress-pacing/README.md#open-tcpcl-finding-from-the-extended-run)
ended early in that campaign. The [follow-up](tcpcl-retry/README.md)
reproduces that symptom under a measured storage delay.

[TCPCL admission on f573d0a](tcpcl-admission/README.md) covers the
[matched storage challenge](tcpcl-admission/deadline.csv), same-session
retry and [996 native starts](tcpcl-admission/boots.csv). The first
[MC/DC acquisition](tcpcl-admission/audit.csv) demonstrated 2,266 of
2,324 candidate conditions. The repeat demonstrated 2,267. The observed
difference was egress handoff pacing, decision 602.1.

[AlmaLinux requalification on e9a0a4e](startup-recovery/README.md) covers
the WAL startup race, direct EPP writer coordination and custody expiry
tests. All [996 native startup cases](startup-recovery/boots.csv) matched
expectations. Both [independent MC/DC acquisitions](startup-recovery/audit.csv)
demonstrated 2,267 of 2,324 conditions. The [TCPCL early close](startup-recovery/README.md#tcpcl-timing)
was reproduced and corrected in the subsequent campaign. Engineering evidence does not confer Class A/B approval.

[Native module assessment on c0ff28a](flight-57/README.md) checks the 57
remaining conditions across [186 switch selections](flight-57/register.csv)
and two cFE wrappers. The [boot records](flight-57/boots.csv) include one
unexpected exit. Review the [release findings](flight-57/README.md#release-findings)
before using the evidence. Approval remains pending.

[CPU review on 075aa05](remaining-59/README.md) demonstrates two
additional shared-limit effects in cFS BPNode. The primary result is
**2,267 of 2,324 (97.55%)**. For the 59 conditions reviewed, use the
[updated dispositions](remaining-59/dispositions.csv), [per-selection summary](remaining-59/by-build.csv)
and [target actions](remaining-59/flight.csv). The remaining 57 are
configuration-specific. Independent acceptance is pending.

[Probe output isolation and requalification](probe-output/README.md) covers the
recorder change in `b3497f6`. The [snapshot comparison](probe-output/run/snapshot.csv)
and [per-run hashes](probe-output/run/redirection.csv) distinguish primary evidence
from later diagnostics. The [audit](probe-output/audit.csv) retains all prior effects.

[Listener regression evidence on b512ee6](contact-tests/README.md) reconciles
two default runs and one single-threaded run. See [per-test paths](contact-tests/contacts.csv)
and the [decision audit](contact-tests/audit.csv). All previously paired operands were retained.

[Primary gap assessment for 1637ce8](primary-gaps/README.md) records seven new primary effects and [59 remaining conditions](primary-gaps/dispositions.csv). The [per-selection register](primary-gaps/flight.csv) covers all 186 native cFE selections. The engineering dispositions leave target acceptance pending.

The [same-tick custody repair](custody-expiry/README.md) requalifies the affected Rust CPU decisions on source 1ba5ee5. Use the [crosswalk](custody-expiry/crosswalk.csv) when comparing decision numbers. The fixed executable has its own [gap list](custody-expiry/gaps.csv).

For Class A or B, use the [instrumentation assessment](flight-mcdc/README.md), [per-build gap counts](flight-mcdc/by-build.csv) and [66-condition register](flight-mcdc/register.csv) for source 8765181. Review the [initial complete-input witnesses](unique-cause/README.md) and the [47-condition follow-up](priority-pairs/README.md), including the reversed-window test. The [14-condition disposition review](flight-dispositions/README.md) records six unpaired priority conditions and the original same-tick expiry finding. See the [94 unpaired conditions](flight-dispositions/remaining.csv) across the full supplement. Issue a separate review sheet for each release. This later engineering evidence leaves the pinned matrix counts and project approval status unchanged.

## Reading the two evidence columns

The counts above refer to the measured Rust revision. The C column records partial engineering artifacts against SWE-052, SWE-062, SWE-066 and SWE-191. It has no separately evaluated C MC/DC, design approval or full lifecycle record. Open means this register lacks evidence for the implementation. Unmarked requirements still need an applicability review. Neither a linked record nor a passing procedure validates the operational mission.

The [numeric role tests](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/rvtm/README.md) postdate the measured Rust baseline. Keep their results separate when reviewing changes. See also the [source documentation audit](comments.md).

## How to assess a release

1. Record software classification, safety criticality and approval authority for each item. Check the [30 organizational responsibilities](organization.md) separately from the 100 project entries. [Matrix](../npr7150/matrix.csv) preserves the marking, tailoring and authority fields.
2. For verification, locate the required work product in the [record index](../npr7150/records.csv). Read its scope and limitations. When a procedure is linked, filter [traces](../npr7150/traces.csv) by the exact SWE ID. Match the package, target and test name to the [execution ledger](../npr7150/tests.csv) and check the [external drivers](../npr7150/missions.json) for ignored tests.
3. For validation, use representative hardware, real mission interfaces and approved operational scenarios. Record expected and observed behavior, authority, acceptance date, anomalies, retest and residual risk. The proposed review in each class table still requires project action.
4. For example, SWE-219 links to source condition evidence. Check the measured decisions, scope exclusions, residual gaps, tool qualification and safety allocation before claiming coverage. A host run cannot establish full flight MC/DC.
5. Use the [Rust evidence package](../npr7150/README.md) for its pinned revision only. Code added later needs a new baseline. The [joint standards RVTM](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/rvtm/README.md) contains implementation-specific C and Rust results. C requires its own classification, design, source, build and test records. No Rust result is credited to C.

All rows remain subject to independent review. No project approval, waiver or flight certification is asserted. Run `python3 docs/assurance/render.py` from the Rust repository to reproduce the four views after verifying the pinned evidence.
