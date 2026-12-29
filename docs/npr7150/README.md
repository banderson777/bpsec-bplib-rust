<!-- SPDX-License-Identifier: Apache-2.0 -->
# Rust evidence for NASA NPR 7150.2D

**Review status on 29 December 2026 — engineering evidence only.** The package covers Rust commit [e9ff774](https://github.com/banderson777/bpsec-bplib-rust/tree/e9ff774c3ee01f8f6074dc06fd36b5d21d9d71cf) on AlmaLinux 10.3. It makes no determination of software class, safety criticality, tailoring, acceptance, flight readiness or NASA approval. A process requirement cannot be closed solely by a passing implementation test.

Start with [the 100-row mapping](matrix.csv). Filter the class columns only after assigning the system and subsystem under review. Follow the space-separated record keys into the [evidence index](records.csv). Inspect [selected trace links](traces.csv) and [test results](tests.csv) by package, target and test name. Records that start with `source/` refer to paths inside the tested source archive. Preserve the frozen evidence. Put project decisions, justifications and signed approval references into a controlled working copy of the mapping.

## Evaluation boundary

The [directive preface](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Preface) and [Chapter 2](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Chapter2) govern applicability and tailoring. The evaluated revision is D, effective 8 March 2022. Confirm the governing revision and contract before relying on the package. The [Appendix C matrix](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=AppendixC) is the basis for the class and authority fields. Short action descriptions are reviewer prompts. Read the entire governing paragraph, its conditions and subitems before signing a row.

We compared the set of 100 distinct Appendix C identifiers with the bracketed SWE identifiers in [Chapter 3](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Chapter3), [Chapter 4](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Chapter4) and [Chapter 5](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Chapter5) and matched all 45, 34 and 21 respectively. The [separate role register](roles.csv) tracks the 30 Chapter 2 SWE identifiers without assigning agency responsibilities to Rust developers. Consult [Chapter 6](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Chapter6) when selecting content for missing lifecycle records.

| Appendix C view | Marked X | Supporting records | Open |
|---|---:|---:|---:|
| A | 100 | 47 | 53 |
| B | 100 | 47 | 53 |
| C | 92 | 47 | 45 |
| D | 64 | 33 | 31 |
| E | 12 | 3 | 9 |
| F | 65 | 35 | 30 |

“Supporting” means some relevant material exists. “Open” means this package supplies no direct record for the action. **Zero requirements are marked approved.** The counts are neither percentages of conformance nor an assessment of project practices outside these repositories. Class columns overlap. Blank authority or class cells follow the published table, including the blank F authority on SWE-015. Seek clarification from the responsible project authorities when needed.

## What was measured

* [Baseline](baseline.json), [environment](toolchain.txt), [20 recent changes](changes.csv) and [84 resolved Cargo packages](dependencies.csv). The lockfile fixes dependency resolution. This list includes three local packages. It does not cover every system dependency or constitute a supply-chain approval. The environment records SELinux status and the kernel FIPS flag on consecutive lines. The account ran in `unconfined_t`. Host FIPS mode does not validate every crypto implementation.
* Two sequential Cargo test passes used a fresh source archive and a shared target cache. Each produced **327 distinct passes** and five ignored tests. The [run ledger](runs.csv) counts 338 pass events per run because nested tests repeated 11 observations. The [test ledger](tests.csv) preserves the counts for each target. Three documentation tests and 34 minimal library tests also passed. Five ignored tests require HDTN, SQLite migration, constellation and mixed EPP drivers. See the [separate prior driver evidence](https://github.com/banderson777/bpsec-bplib-integration/blob/252da1840aa160edae7e3086ee9cd2a11ebf9c61/docs/alma-packet-qualification.md). They are not credited to these two runs.
* The [analysis ledger](clippy.csv) contains eight warning events at six unique rule and location combinations. Review the two large enum variants for stack and queue footprint, the LTP range initialization for intended semantics, and the redundant borrow, chunking and literal unwrap findings. All remain open. Clippy alone does not satisfy SWE-135. No structural coverage, complexity, hardware token, GPU or target flight configuration qualification is claimed.
* [41 Rust routes](routes.csv) were selected from the [114-case interoperability run](https://github.com/banderson777/bpsec-bplib-integration/blob/b8137bb016b171442178a053588df37739d9ba41/docs/alma-tcpcl-latency.md). Each includes 48 timed payload CRCs and one warm-up. The [HDTN/Rust mutual TLS record](mtls.txt) includes three successful trials and nine expected rejections. Cleartext delivery and CRC checks cannot establish authentication. The integration and unit builds are separate configurations.
* [28 trace examples](traces.csv) pair a bounded engineering behavior with its implementation and a passing test. The identifiers are local review aids. Filter by either side for reverse lookup. For example, SEC06 leads to the TLS identity rejection test and LTP01 to the test that separates link acknowledgment from custody release. The SWE columns identify related engineering obligations. The tests do not independently verify those obligations. Parent requirements, design allocation, hazard links and defect decisions still need the project baseline.

## Decisions needed for project use

1. **Project manager and assurance team.** Define the intended use, mission phase, version, hardware, fault containment and component boundaries. Classify each under [Appendix D](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=AppendixD), retain independent assessment records and determine safety criticality with SMA. A rover relay, ground test tool and crew command endpoint can have different allocations. No class is inferred from the programming language or simulation.
2. **Engineering and responsible authorities.** Complete SWE-125, including supplier obligations. For each invoked row enter an owner, evidence revision, status and independent reviewer. Record proposed tailoring, rationale, risk and approval references under Chapter 2. Do not treat an empty record as an exemption. Confirm assurance, safety and IV&V obligations, including the relevant NASA-STD-8739.8 activities.
3. **Systems and safety teams.** Extend the selective traces to the full class-dependent Table 1 in §3.12.1. Connect allocated requirements to verification and nonconformances, then add applicable parent, design, code and hazard relationships. Include negative and off-nominal tests for each hazard control. For applicable safety-critical components, §3.7 requires 100% MC/DC and complexity at or below 15 with documented review and waiver of complexity exceedances. No such measurements are in this package.
4. **Verification and security teams.** Set acceptance budgets, resolve analysis warnings, assess reused software and security controls, qualify tools and test on the required target or justified surrogate. Review the secure coding baseline, access authorization, key management and security event handling. Preserve rejected cases and defects through closure.
5. **Configuration and project management.** Supply approved plans, estimates, schedules, training, risk, peer review, audit, version, acceptance, maintenance and retirement records. Retain original logs with access controls. Hashes provide change detection against a trusted copy and do not replace review signatures.

## Verify, package and rerun

Use Python 3.10 or newer. From this directory in a full checkout, run the following. The optional second command checks the section, SWE identifier, authority and class cells against NASA's HTML. A class view does not select applicability.

```bash
python3 verify.py --software-class B
curl -fsSL 'https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=AppendixC' -o /tmp/npr7150-appendix-c.html
python3 verify.py --appendix-c /tmp/npr7150-appendix-c.html
python3 verify.py --output /tmp/rust-npr7150-evidence.zip
```

The ZIP includes the evaluated Git archive, evidence files and SHA-256 inventory. Extract it and run `python3 verify.py` at its root, without a Git checkout or network. Treat the package as unsigned. The pinned archive digest can depend on Git archive formatting. Use the packaged archive if the local Git version produces different bytes.

For a fresh comparison use a new directory on AlmaLinux 10.3 with the recorded Rust toolchain, Clippy, OpenSSL development files, SQLite build dependencies, a C compiler, Python and cached locked crates. Run `bash rerun.sh /var/tmp/rust-evidence-new`. The [driver](rerun.sh) verifies the source, executes the two CPU workspace runs with default features plus EPP, LTP, SPP and PQ, runs Clippy, documentation and minimal tests, then compares normalized records. The [collector](collect.py) checks repeatability and records original log digests. Toolchain, timing or path changes can alter raw log hashes. Retain and review any differences. Test records do not automatically transfer to another revision or feature set.
