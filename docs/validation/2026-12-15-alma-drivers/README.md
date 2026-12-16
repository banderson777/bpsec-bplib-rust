# AlmaLinux results for the five supervised Rust tests

On December 15, 2026, all five tests marked `#[ignore]` in the Rust
all-feature regression passed under their four drivers. The drivers supply
peers, contact plans, native binaries or a historical writer. The ignore
annotations remain in place. No test or implementation changes were needed.

| Rust test | Driver | Observed result |
| --- | --- | --- |
| [hdtn_through_native_custody](../../../tests/hdtn_native_custody.rs) | [HDTN custody](../../../examples/check_hdtn_custody.py) | Two protected payloads delivered. Both relay queues drained. |
| [existing_custody_database](../../../tests/sqlite_upgrade.rs) | [SQLite upgrade](../../../examples/check_sqlite_upgrade.sh) | SQLite 3.54.1 recovered both queues written by 3.46.0. |
| [tests::old_wal_tcpcl](../../../examples/cfs_bpnode_app.rs) | [SQLite upgrade](../../../examples/check_sqlite_upgrade.sh) | The old offer survived an unrelated signal and was released on matching custody acceptance. |
| [constellation_host::run_node](../../../examples/support/constellation_host.rs) | [Constellation](../../../examples/constellation/scenario.py) | 20 workers passed. All 48 payloads arrived exactly, with zero rejected transfers and no outstanding custody. |
| [secure_epp::tests::mixed_file_node](../../../examples/support/secure_epp_tests.rs) | [Mixed EPP](../../../examples/check_mixed_epp.py) | Four file endpoint runs passed within nine successful five-node scenarios. |

The [driver results](results.json) contain the HDTN queue audit, SQLite
output and database checks, mixed EPP cases, and SHA-256 hashes of the
drivers and key inputs. The [constellation manifest](constellation.json)
contains all 20 node summaries, delivery hashes and observations.
Workers and scenario variants are repetitions of the five named tests.
Count them separately from the earlier 211 top-level Cargo passes.

## What the drivers verified

**HDTN.** C BSL protected two 240-byte payloads. Native HDTN forwarded
them over loopback UDP. Its type-13 priority block conflicts with the
custody extension. The driver tested rejection of the intact extension
and installed custody at the adapter boundary for the positive cases.
The keyless Rust cFS relay received two refusals for the first subject.
The destination accepted the second subject during the retry delay,
then accepted the first. After shutdown each relay database retained two
identities and zero frames, retries, protected copies, offers, pending
acceptances or handoffs. This run does not establish native HDTN custody
across that type-13 boundary.

**SQLite.** The pinned writer exited with committed work in two
uncheckpointed write-ahead logs. The driver saved a second outbound copy
before either reader opened it. The logical reader checked sequence
continuity, retry eligibility at 99 and 100 ms, peer matching, replay
suppression and handoff. The TCPCL reader sent the original bundle bytes
to the configured peer and checked the effect of both custody signals.
Independent read-only checks of the two logical queues and the live
outbound copy returned `ok` for `PRAGMA integrity_check` and zero frames,
retries, offers or handoffs in each database.

**Constellation.** Four sources each sent 12 payloads of 8,192 bytes
through the Rust coverage topology. The run used the default feature
set, up to four bundles per TCPCL session, a 30-hour contact plan and
a 1,500× simulated clock. All 20 workers logged success. The observed
run took 12.829 seconds. All 48 manifest hashes matched independently
regenerated payloads, totaling 393,216 application bytes. This is a
separate Rust topology from the mixed 20-node CLA test.

**Mixed EPP.** Each run used a five-node route with signed custody
signals, three data segments and an end record. The driver checked exact
delivery, the requested tag placement or dropped signal where selected,
and custody drain after shutdown. The Rust file test ran twice as source
(normal and dropped signal) and twice as sink (normal and appended tag).
The other five cases used native Rust cFS at both endpoints or as a
relay. The relay ran all four combinations of tag placement and signal
loss. See the [mixed EPP guide](../../epp-interop.md) for the topology.

## Reproduce

The VM ran AlmaLinux 10.3 with FIPS enabled, SELinux enforcing and the
login in `unconfined_t`. These tests do not qualify the dedicated
`bpnode_t` domain. Rust and Cargo were 1.100.1 and Python was 3.12.16.
The Rust and C staged sources were based on `f2dee9b` and `b6b6841`
with the ION and mixed CLA updates. The Rust source and driver files
matched the Ubuntu working checkout with HEAD `052493d` and local edits.
The native C mission had EPP and LTP enabled. HDTN was the unmodified
build at `f92cec5`. The native Rust builds emitted two deprecation
warnings for `AtomicU32::fetch_update` in the cFS example.

Use the Rust checkout with the matching C integration checkout alongside
it. Follow the [EPP build instructions](../../epp-interop.md) and make
the HDTN dependencies and C BSL libraries available on the loader path.
Activate the Python environment containing `cbor2`. Reserve UDP ports
4556 and 4558, HDTN management ports and the EPP ports starting at
28600. Use a private scratch directory since the constellation stores
test keys. Run the drivers serially when sharing the native build.

The SQLite driver needs the Git object for the historical writer.
The VM had a source export without Git history. For this run a private
copy of the current source received only the pinned commit and its tree
from Ubuntu. The driver itself ran unchanged with the two original
lockfiles. On a checkout with history, no staging is needed. Offline
builds require cached dependencies for both lockfiles.

```bash
set -euo pipefail
umask 077
export BPSEC_WORKSPACE="$(cd ../bpsec-bplib-integration && pwd)"
export NATIVE="$BPSEC_WORKSPACE/build/native"
: "${HDTN_SOURCE_ROOT:?Set this to the absolute HDTN build checkout}"
work=$(mktemp -d)
echo "Private evidence directory $work"
git cat-file -e '6660fa6ae274ddd0d39721c9a63a6214520962a7^{commit}'
python3 examples/check_hdtn_custody.py "$BPSEC_WORKSPACE" "$NATIVE" "$HDTN_SOURCE_ROOT"
TMPDIR="$work" bash examples/check_sqlite_upgrade.sh
python3 examples/constellation/scenario.py "$work/network" \
  --count 12 --bytes 8192 --session-bundles 4
epp=(python3 examples/check_mixed_epp.py "$BPSEC_WORKSPACE" "$NATIVE")
"${epp[@]}" --case all
"${epp[@]}" --case sink --append-tag
"${epp[@]}" --case relay --append-tag --drop-ccs
"${epp[@]}" --case source --drop-ccs
"${epp[@]}" --case relay --append-tag
"${epp[@]}" --case relay --drop-ccs
```

Require all commands to exit successfully, both SQLite test names to
report success, nine EPP role passes and zero remaining custody in the
HDTN and constellation reports. Timings and resource samples will vary.
Keep raw mission directories and database snapshots private.
