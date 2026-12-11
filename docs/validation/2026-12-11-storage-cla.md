# Bounded storage and selectable CLAs — December 11, 2026

Linux Ubuntu WSL2 validation following the [efficiency baseline](2026-12-11-efficiency/README.md). See [policy and reproduction commands](../storage-and-transports.md). Tests use separate scratch queues, not operational storage.

## Final Cargo matrix

`bash examples/check_build_features.sh` verified compiler inputs and ran all eligible test targets. Counts exclude nested child processes. No failures.

| Transports | Pause | Passed | Ignored |
| --- | --- | ---: | ---: |
| Both (default) | yes | 150 | 4 |
| Both | no | 147 | 4 |
| STCP | yes | 96 | 1 |
| STCP | no | 93 | 1 |
| TCPCL | yes | 134 | 4 |
| TCPCL | no | 131 | 4 |
| Neither | yes | 75 | 1 |
| Neither | no | 72 | 1 |

Unavailable application targets are skipped at build time. The four special entries in TCPCL builds are legacy WAL migration, the old-WAL live TCPCL reader, the constellation child and live HDTN. The non-TCPCL configurations retain the database migration fixture. Both WAL checks ran separately with pre-upgrade writer `6660fa6`. Live HDTN was not run.

## Storage and interoperability checks

- At a 128-page ceiling the queue refused a 1 MiB admission, recovered an earlier 64 KiB frame through restart and rejected an undersized two-page policy. The extended test cycled 2,048 additional 8 KiB payloads with accelerated aging every 32 deliveries and finished with at most 32 records. The normal regression uses 160 iterations. Aging is simulated by modifying release dates, not the host clock.
- With a compacted 512-identity fixture and zero spare pages, a 4 KiB payload was refused while history was protected. With expired dates the identical admission succeeded, leaving 448 released rows. A separate test checks migration grace, conflicting duplicates, and pending frames. Paired-queue tests check staged and downstream custody, authentication fingerprints, restart and BSN continuity. Refusal cleanup keeps the exact deadline and leaves queued signals intact.
- The single-writer filesystem test refused a second decision at the one-record limit, accepted an exact retry, and still enforced the limit after expiration and reopen.
- With 8,192 pages per queue and 604,800 seconds of replay protection, the native STCP-only cFE smoke passed scheduled gating, exact Software Bus delivery, durable release and restart telemetry. A separate C BPNode sent protected traffic into a TCPCL-only Rust cFE build. The exact packet was delivered and its identity retained. Neither native test enabled Pause.

## Twenty-node check

```sh
python3 examples/constellation/test_geometry.py
python3 examples/constellation/scenario.py "$HOME/dtn-limits-run" --count 16 --hours 48 \
    --tcpcl-only --db-max-pages 8192 --replay-seconds 604800
```

Three geometry checks passed. The optimized TCPCL-only workers delivered 64/64 (16 per MOC, 8,192 bytes each) in 16.870 s with no rejected transfers and zero outstanding custody. The supervisor verified every byte. All 40 queues were below or at the configured ceiling with one retained release row per retired identity. This short run tests integration, not seven days of aging or a throughput improvement. Contact windows use accelerated time; retention uses real wall time.

[Run, per-node measurements and payload hashes](storage-cla/result.json) · [Final database inventories](storage-cla/queues.csv)
