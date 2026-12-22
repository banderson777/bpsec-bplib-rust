# Overlapping authenticated receive and durable delivery after a contact gap

21 December 2026 UTC · [Original sink timings](gpu-recovery-stages.csv) · [Matched GPU controls and full comparison](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-gpu-recovery.md)

See the [follow-up on host CPU and recovery](gpu-host-cost.md) for the current pipeline.

After a ten-second outage the last hop had a backlog, but the old
[host pipeline](gpu-pipeline.md) still waited for an entire window of
ACKs before issuing more records. The sink opened its next group only
after syncing and publishing the previous group. Fast loopback senders
also reached the listener one connection at a time, often splitting a
16-frame window into groups of one and fifteen.

In alternating GPU runs with 32 MiB of application data and cap 16,
the updated pipeline recovered 39.3% sooner at 16 KiB, 36.4% at 64 KiB,
29.3% at 256 KiB and 14.7% at 1 MiB. It won all 16 matched pairs.
Host CPU seconds per padded MiB increased at every size. These controls
measure the combined changes, including the extra publication workers.
Both Rust CPU and GPU use the updated pipeline.

## Locating the stalls

Six instrumented transfers used a temporary copy of
[the previous revision](https://github.com/banderson777/bpsec-bplib-rust/tree/c7e31a5a51ffbbebf70e3365bc35b3f60a47359f).
Each carried 16 checksummed 2 MiB bundles over five local nodes. The
controller stopped relay 4 after first publication and restarted
relay 3 with pending custody before restoring relay 4. The recovery
clock runs from the request to restart relay 4 through verified EOF.

| Segment | Build | Recovery ms | First group ms | Open ms | Admission ms | Publication ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 16 KiB | CPU | 3679 | 52 | 76 | 476 | 2804 |
| 16 KiB | GPU cap 16 | 4099 | 40 | 488 | 479 | 2810 |
| 16 KiB | GPU cap 1 | 4349 | 59 | 880 | 466 | 2665 |
| 256 KiB | GPU cap 16 | 695 | 3 | 155 | 153 | 233 |
| 1 MiB | CPU | 663 | 281 | 67 | 131 | 88 |
| 1 MiB | GPU cap 16 | 811 | 273 | 187 | 148 | 101 |

At 16 KiB the GPU sink saw the first resumed group 12 ms earlier than
CPU. It then spent 412 ms longer opening the groups, close to the
420 ms recovery difference. With 1 MiB segments the open difference
was 119 ms over six groups. The measurements include host work and
CUDA completion within the authenticated open call. They do not
identify GPU clock state, PCIe latency or a single kernel as the cause.
The common publication cost was especially large at 16 KiB. Keeping
it on the same serial path made nearly every extra open costly.

To collect the same probes, use the previous pipeline build and the
[application procedure](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-gpu-application.md#reproduce-on-ubuntu-wsl).
Take a wall-clock timestamp alongside the monotonic restart mark in
`compare_secure.trial`. In the disposable `full_endpoint` sink log
microseconds since the Unix epoch at acceptance of each group's first
connection, after draining the queued group, after opening, after
`accept_batch` and after `publish_group`. Filter by the first stamp
at or after restart. Difference adjacent stamps and sum by stage.
`first_group_us` ends at the first such accept. `admit_us` includes
layout and ID validation. `tail_us` covers the interval from the
last data publication call to the controller's EOF observation.
The stages omit gaps between groups. Log each relay's failed forward
and start and end of each window to check the one-second backoff.
These single observations are diagnostic. The qualification builds
contain no timing probes.

## Bounded pipeline

1. The pre-provisioned STCP pipeline snapshots at most 64 **sequence
   numbers** per dispatch. It opens connections in ready bursts of at
   most eight, copies one leased body at a time and retains at most
   16 unconfirmed links. It can refill eight slots before the tail of
   the preceding window is acknowledged. It never waits for input to
   fill a burst. A short final group can use fewer slots.
2. The sender checks ACK1 against the expected ID in send order and
   retires only the matching digest-bound prefix, in commits of at
   most 16. If a send fails, earlier links can still confirm. The first
   failed confirmation stops retirement of the suffix. Socket waits
   stay outside the SQLite writer lock. The source and relays still
   sleep one second after a failed forward. The socket deadline remains
   ten seconds.
3. A single sink reader owns reception and opening. It passes the
   original frames, links and opened bytes over a zero-capacity channel
   to the sole writer. While the writer works, the reader can open
   one additional group of at most 16 frames. This costs extra live
   buffers compared with the serial sink. The writer still checks the
   entire group, including route, sequence, ID binding, layout and EOF
   position, before database admission. Bad GPU subgroups discard the
   group. A short CPU result also fails the group length check.
4. Only the writer admits a group, publishes names, checks receipts
   at EOF and sends ACKs. Up to eight workers stage and sync independent
   temporary files, up from four. WAL `synchronous=FULL`, file and
   directory syncs, replay conflict checks and final EOF publication
   remain in place. No ACK can precede its required durable work.

Use `BPNODE_STCP_WINDOW=16 BPNODE_STCP_PIPELINE=1` on all five
pre-provisioned Rust nodes as in the [pipeline configuration](gpu-pipeline.md#opt-in-behavior-and-bounds).
The original final-hop mode keeps its bounded fill delay. The
non-pipeline path, PQ setup and the lost-ACK harness's first controlled
reset use synchronous receipt. CUDA remains optional and requires the
trusted software-key lab settings. ACK1 is unauthenticated and assumes
a trusted peer. No change was made to AES-GCM, the authentication
checks or the CUDA kernel.

## Verification

The mixed GPU workspace passed 177 tests with seven ignored, and the
default workspace passed 170 with two ignored. All five ignored CUDA
cases passed in explicit hardware runs. The two other cases require
the separate HDTN and historical SQLite writer drivers. Both Clippy
checks and the PQ-enabled endpoint compile passed.

The new 40-frame regression withholds the tail of the first window,
requires a refill after eight ACKs, acknowledges a later record out
of order and returns a mismatched ID. Exactly 15 rows must remain
pending and replay successfully. The endpoint driver holds a SQLite
writer lock, checks that the reader can discard a short next contact
and requires silence on the valid link until the lock is released.
It also exercises invalid-group rejection, replay after a lost ACK,
byte-exact output and durable drain. These passed on CPU, GPU and
GPU cap 1. The ordinary CPU driver passed without the pipeline.

Use the [CUDA prerequisites](gpu-gcm.md#build-and-select) and the
integration build's `OUT` containing the two minimal lab releases.
Run the following from this repository.

```bash
cargo test --release --locked --workspace
cargo test --release --locked --workspace --features gpu,gpu-gcm
cargo test --release --locked --no-default-features --features software,stcp,gpu,gpu-gcm --test host_custody --example full_endpoint
cargo test --release --locked -p bpsec-crypto --features gpu-gcm --test cuda_gcm -- --ignored
cargo test --release --locked --no-default-features --features gpu-gcm --test gpu_gcm -- --ignored
cargo check --release --locked --features pq,gpu,gpu-gcm --example full_endpoint
cargo clippy --locked --no-default-features --features gpu-gcm,stcp --bin custody_node --example full_endpoint -- -D warnings
cargo clippy --locked --workspace --features gpu,gpu-gcm --all-targets -- -D warnings
python3 examples/check_endpoint_ack.py "$OUT/cpu/full_endpoint" --port 30786
(
  export BPNODE_STCP_PIPELINE=1 BPNODE_STCP_WINDOW=16
  python3 examples/check_endpoint_ack.py "$OUT/cpu/full_endpoint" --port 30771
  export BPNODE_GCM_STREAMS=2 BPNODE_CUDA_GCM=1 BPNODE_GCM_BATCH=1
  python3 examples/check_endpoint_ack.py "$OUT/gpu/full_endpoint" --port 30776
  BPNODE_GCM_BATCH_SIZE=1 python3 examples/check_endpoint_ack.py "$OUT/gpu/full_endpoint" --port 30781
)
```
