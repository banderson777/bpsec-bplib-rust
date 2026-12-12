# Event-driven BPNode scheduling — 20-node comparison

The median sum of node CPU time dropped **71.6%** across matched 64-bundle runs. Every payload arrived, with zero outstanding custody at drain. End-to-end time was almost unchanged: Alaska's first scheduled downlink still determined the finish.

## Results

| Median of three trials each | Polling (c8e934d) | Event-driven |
| --- | ---: | ---: |
| Sum of 20 node CPU seconds | 19.11 | 5.43 |
| CPU seconds per elapsed second | 1.545 | 0.440 |
| Queue selection passes in full worker logs | 57,384 | 4,048 |
| Successful TCPCL transfer ACK p95, ms | 13.078 | 9.128 |
| Injection to observed drain, s | 12.500 | 12.355 |
| Delivered bundles/s | 5.120 | 5.180 |
| Highest sampled RSS of one process, MiB | 12.44 | 12.50 |
| LEO-0 peak queued bundles | 32 | 32 |

CPU fell at every role. For example, median CPU seconds for Wallops fell from 0.92 to 0.23, LEO-0 from 0.95 to 0.33 and MOC4 from 1.02 to 0.30. Queue selection ran about 93% less often. Tracing was on in both builds; eliminating redundant scans also eliminates their logging cost. ACK p95 improved in this sample, but includes peer processing on the same host. It is not a custody acknowledgment or an RF delay measurement. The 145 ms difference in median drain is smaller than the roughly 200 ms sampling interval. Do not infer a throughput increase or memory reduction from these trials.

All six trials delivered 16 distinct 8,192-byte ADUs to each of the four intended MOCs (384 total). Verification compared exact filenames, destination, bytes and SHA-256, required successful node exits and no rejected ingress, then checked all 240 final queue inventories for zero pending frames, custody retries, report handoffs and offered peers. Retained replay history is not outstanding custody. MOC4 finished last on the path through Alaska in all six trials. MOC1 needed a second Wallops pass in baseline trial 2.

[Performance](performance.csv) · [Run and MOC timings](runs.csv) · [Per-node measurements](nodes.csv) · [Dispatch counts](dispatch.csv) · [Custody checks](custody.csv) · [Contact passes](passes.csv) · [Paths](lanes.csv)

## What changed

- On Unix a nonblocking listener now waits in `poll` on network readiness and a private shutdown socket. Closing the other endpoint wakes idle receivers, including during partial startup. Existing in-flight transfer deadlines still apply. Other platforms retain the paced accept loop.
- Committed source admissions and completed inbox-to-outbox transfers wake senders. Staged custody dispositions, reports and transit items wake the handoff worker. A generation counter per event lets multiple workers observe a change and closes the race between checking SQLite and sleeping. The durable queue, not the notification, determines what can be sent.
- In graph mode, senders block on their individual batch channels. A free sender wakes the dispatcher. Channel closure releases blocked senders when the dispatcher stops. A failed dial observes its own redial interval. Selection still checks first-hop availability and exact encoded sizes; workers revalidate the contact and pending frame before transmission.
- A sorted set of schedule edges covers local and downstream contacts. The next edge, updated cFE schedule/contact mask, accepted plan reload and future SQLite retry deadline can trigger another selection pass. The additive `retry_timer` index supports deadline lookup. The configured `BPNODE_WORKER_SLEEP_MS` is still the minimum pacing interval, including when a notification arrives early. Zero skips the pacing floor, not idle blocking.
- Idle checks have a 100 ms resynchronization interval for external database writers, clock changes and route eligibility changes between known boundaries. Pacing, processing and OS scheduling can extend this interval. Expiry maintenance, replay cleanup and plan-file checks remain timed. The constellation's application loop still checks for local delivery every 5 ms. The comparison does not change cFE task scheduling or standalone host tools.

## Method and replay

Ubuntu WSL2, Linux loopback, optimized Rust BPNode worker processes, TCPCL only (no Pause or STCP). Both builds used 5 ms pacing, a 48-hour coverage plan accelerated 1,500 times, a single bundle per session, 8,192 pages per database, 604,800 seconds of replay history and identical deterministic lab keys. Run order: baseline, event, event, baseline, baseline, event. Injection starts one second before the first contact. CPU uses the supervisor's process measurements from submission through drain, excluding compilation and Python. Queue selections and successful ACK durations come from whole worker logs, including startup. CPU rate is computed per trial before taking the median. This is a controlled local comparison, not a saturation test or a flight hardware estimate.

From the repository root, run `bash docs/validation/2026-12-11-worker-events/replay.sh`. It builds the original tracked tree from Git and the current checkout, then runs both with the same [fixed-phase driver and verifier](../2026-12-11-session-batching/replay). Use a quiet host. The scratch directory contains private fixture material; only the summary CSV files are needed for comparison.

## Regression checks

Default all-target tests: 155 passed, four separate fixture entries ignored. TCPCL-only BPNode: 52 passed, two ignored. STCP-only BPNode: 13 passed. Added tests cover commit-before-wait, coalescing, shared sender notifications, timeout, idle socket shutdown, contact-plan edges and retry release. The native STCP-only cFE smoke verified delivery and restart telemetry; the TCPCL-only cFE smoke verified protected delivery from a C peer. Both cross-version WAL tests ran separately and passed, including a live TCPCL transfer. Live HDTN was not part of this comparison.
