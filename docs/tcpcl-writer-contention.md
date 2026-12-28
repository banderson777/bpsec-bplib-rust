# Rolling TCPCL custody during SQLite writer contention

A transit relay with a rolling TCPCLv4 custody window can have durable offers awaiting acceptance while another local thread holds the SQLite writer. Previously a busy admission ended the batch. The sender waited for earlier custody signals and reopened the contact even when the next subject had never been armed. This serialized progress behind downstream acknowledgments.

## Evidence from the lunar lab

At the simulated Canberra ground station, the 44 s baseline trace saw 1,341 offers and no admission errors. A separate 120 s trace saw 3,526 offers and five failed arm attempts. Each was followed by a new connection. The surrounding inter-offer gaps ranged from 242.892 to 391.321 ms. Inside the longest gap, 25.9 ms went to the unsuccessful arm attempt and 353.5 ms to waiting for custody signals. A 60 s run of the revised relay saw 1,769 offers. Five busy attempts had surrounding gaps of 29.369 to 108.776 ms, with no intervening dial. These are event timings under variable VM load. The traces differ in length and cannot establish relative contention frequencies.

The [13-node experiment](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/lunar13-stalls.md) also measures end-to-end playback. Its final build enables the existing optional `handoff-batching` feature to move a bounded prefix of ready items without waiting to fill a batch. The traces above used single-item handoffs.

## Safety and bounds

* Limit retries to an unarmed transit subject on a static rolling session with an outstanding offer. On writer contention allow up to two more admission attempts, each bounded by the existing busy budget of at most 25 ms. Check for duplex traffic between them. A ready reverse transfer can take longer than the readiness probe.
* Stop retrying on refusal, a queued reply, an empty outstanding set or a retired subject. Re-evaluate contact state, shutdown, the oldest pending deadline, the transit image and custody identity on the next turn. The session lifetime and custody timers do not change.
* Keep the durable binding before transmission and the normal validation of every incoming signal. A busy transaction never authorizes transmission. Fixed batches, local sources, scheduled routing claims and exhausted retries keep the previous drain behavior. No changes to cryptography, journal durability, TLS or peer configuration are required.

## Regression

```bash
cargo test --offline --locked --no-default-features --features software,tcpcl --example cfs_bpnode_app
```

`tests::rolling_relay_survives_a_busy_writer` holds an actual SQLite writer while confirming transfer 1, checks that only its custody binding exists, releases the writer and requires transfer 2 on the original connection before returning custody acceptance. Both durable offers must exist before acceptance. The test also checks that a busy arm was observed and the queue drains. The original code at `aa7f850` with this test timed out waiting for transfer 2. The revised test passed five repeated runs and the example suite passed 74 tests with two driver-only tests ignored.

## Fair TCPCL inbox admission

`RUST_BPNODE_TCPCL_FAIR_INBOX=1` enables an ordered local writer queue for keyless TCPCL transit and the inbound half of native handoff retirement. Omit it or set it to `0` for the previous behavior. A TCPCL build rejects other values at ingress startup. This can help when several connected senders contend with the handoff worker for the same SQLite inbox. It is independent of the outgoing custody window and the optional `handoff-batching` build feature.

### What is ordered

* After receipt on the negotiated connection, a transit candidate enters the FIFO, then reads the validation time, verifies the transfer and performs the existing durable admission. The turn ends before a TCPCL acknowledgment or custody reply can be sent. Local endpoint decryption and incoming custody signal handling remain outside this turn.
* The handoff worker first commits the outbox copy using the existing durable handoff logic. Only inbox retirement takes the same turn. A failed retirement leaves replayable work. Empty polls do not queue for a turn. The batching feature still determines the prefix size.
* Each waiting writer occupies one thread identifier, without placing another copy of any frame in the queue. One thread cannot enter recursively. A timed-out waiter withdraws from the queue. The turn wait is bounded to ten seconds and is separate from SQLite's own busy timeout. It does not extend contact deadlines or custody timers. This only orders cooperating in-process callers. External SQLite writers, maintenance and slow storage can still cause delays. Keep the number of ingress workers within the deployment's memory and scheduling budget.

The implementation factors the existing protected EPP/LTP writer arbitration into `examples/support/writer_queue.rs`. TCPCL has its own static queue. The EPP/LTP stores keep separate queues. The regression `tcpcl_transit_and_retirement_share_fifo` holds a turn, observes both kinds of worker waiting in succession, releases each turn and checks the durable outbox and drained inbox. `source_writes_stay_ordered_after_timeout` checks timeout removal, recursive refusal and FIFO order.

```bash
cargo test --offline --locked --no-default-features --features software,tcpcl,epp,ltp,handoff-batching --example cfs_bpnode_app
RUST_BPNODE_TCPCL_FAIR_INBOX=1 cargo test --offline --locked --release --no-default-features --features software,pq,tcpcl,handoff-batching --example cfs_bpnode_app
```

### Lunar test case

The camera 2 maximum suit-to-rover TCPCL confirmation time in a three-camera 30 fps UHD run without BP custody was 1,331 ms. It fell to 430 ms with the FIFO enabled. The maximum interval between camera 2 publications fell from 349.4 to 91.3 ms in those two runs. Traffic, queue conditions and host contention vary on the shared VM. No acknowledgment was simulated or accepted early. The [full experiment](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/lunar13-fps.md) records both native builds and the complete 20 and 30 fps matrix.

SPDX-License-Identifier: Apache-2.0
