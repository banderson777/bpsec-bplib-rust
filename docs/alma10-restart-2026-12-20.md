# Mixed custody restart and driver regressions · 2026-12-20

## Why a second upstream restart mattered

The C source generated a clockless BPv7 bundle. When C node 2 and the Rust relay both restarted, node 2 recovered its durable copies and repeated offers over TCPCL. One such offer arrived after the downstream node had already accepted it. Comparing the two wires **after the same custody rewrite** showed identical primary, security, custody and payload blocks. Only the Bundle Age value (3,226 to 4,706 ms) and its CRC differed. The relay had required byte equality for every clockless retry. It stopped with a conflicting custody retransmission, leaving the sink incomplete. Keeping node 2 alive did not reproduce the conflict.

## Acceptance rule

The file relay still checks the upstream identity, rewrites with the original downstream assignment and validates the protected wire. For a completed record it can replay the existing acceptance after an age advance. The code validates both ages against the lifetime, rebuilds just the candidate's age block and CRC with the stored value, then requires full byte equality. The original record remains unchanged. The comparison is against the durable original, with no rolling age state. This operation does not grant fresh custody, forward again or change the expiration time. Pending clockless records still require exact matches. The peer remains a trusted lab contact. A keyless relay cannot establish cryptographic authenticity independently.

The unit test in src/bpsec.rs covers a retry across a CBOR width change and store reopen, pending rejection, age regression, an expired age, changed payload, the original custody assignment and absence of new pending work. Timestamped retry coverage remains in place.

## Driver repairs

* The reception probe targets the private extension's CRC-16. The encrypted payload carries no CRC in the RFC 9173 profile.
* The combined fixture explicitly selects the experimental C security profile with the four-argument initializer. This also repairs the sink restart driver that shares the fixture. Key and destination rejection checks remain enabled.
* The storage failure driver verifies that the first retry lookup fails with NotADirectory after the queue is replaced by a file. It still checks the empty offline directory, absence of sink publication and retention by the upstream node.

## Reproduction

Use the matching C integration checkout with BSL 6dd7aea and BPNode b77e5c9. Set C to that checkout, build its native mission with LTP and EPP enabled, and run the following from this checkout. Use the smoke test directory printed by the first script as STAGE. On the AlmaLinux host, isolate cFE's System V memory per invocation with `unshare --user --map-current-user --ipc --fork` where permitted.

```bash
B="$C/build/native"
core="$B/install/cpu1/core-cpu1"
flags="$B/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make"
bash examples/check_cfs_stcp.sh "$core" "$flags"
cargo test --locked --lib --all-features relay_custody_retry_preserves
cargo build --locked --release --all-features --example lab_bpsec
python3 examples/check_c_source_combined.py "$STAGE" "$C" "$B" 21700 --rust-relay --restart-relay
python3 examples/check_c_source_combined.py "$STAGE" "$C" "$B" 22000 --rust-relay --restart-relay --keep-upstream-running
bash examples/check_bpnode_endpoints.sh "$C" "$B" 22120 --null-report-to
bash examples/check_bpnode_relay.sh "$C" "$B" 22800 "$core" "$flags" reception-report
bash examples/check_bpnode_relay.sh "$C" "$B" 22800 "$core" "$flags" combined
bash examples/check_bpsec_five_node.sh "$C" "$B" 22450 "$core" "$flags" rust-relay-storage-fail
python3 examples/check_combined_delivery.py "$STAGE" "$C" "$B" target/release/examples/lab_bpsec
python3 examples/check_video_sink_restart.py "$STAGE" "$B/integration/libbplib_bsl_security.so"
```

The AlmaLinux 10.3 run passed five coordinated upstream/relay restart scenarios and the upstream-running control. Each recorded downstream acceptance of all six bundles and exact output. The native null endpoint and combined relay passed. The corrected reception and storage fault checks passed. Repeating combined delivery with the default representation, --explicit-ipn and --allocator 5 passed 20 checks in total, including wrong integrity key, wrong encryption key and wrong allocator. The sink recovered its acknowledged part and accepted the final-record replay. The [integration qualification record](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/alma10-2026-12-20-retest.md) lists the platform, complete regression set and remaining scope.
