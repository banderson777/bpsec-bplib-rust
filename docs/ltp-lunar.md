# Lunar-delay LTP operations and test record

This profile is optional in both builds. See [LTP setup](ltp.md) and
[EPP framing](epp.md). It uses all-red service 1, one BP block per LTP
session, and a trusted IPv4 packet simulator. Queue ownership, payload
security and BP custody are separate from link reliability.

## Choosing a timer

The previous one-second native interval could send a checkpoint three
times on a lossless 2.6-second round trip, then exhaust all attempts on
a 3.4-second path before the first report arrived. Configure each end
using the expected maximum one-way light time and an allowance for
serialization, processing, queuing, scheduling jitter and reverse traffic.

An automatic timer in milliseconds is `2 × ONE_WAY_LIGHT_TIME_MS +
PROCESSING_MARGIN_MS`. Both checkpoint and report clocks need a round
trip. An explicit nonzero timer replaces only its own calculation.
For asymmetric paths budget the actual combined delay and margin with
the overrides. The software does not estimate delay from ephemerides
or learn a path RTT from incoming traffic.

Use the prefix `BPNODE_LTP_` in C and `RUST_BPNODE_LTP_` in Rust.
C checks an optional suffix `_<contact index>` before the node default.
Rust's native packet worker has one primary contact. Library users may
supply a different policy to each induct and transfer. Restart the
corresponding workers after changing their environment.

| Setting suffix | Default | Meaning and limits |
| --- | ---: | --- |
| ONE_WAY_LIGHT_TIME_MS | 0 | Expected one-way delay, unsigned decimal milliseconds |
| PROCESSING_MARGIN_MS | 1000 | Added once per round trip |
| CHECKPOINT_TIMEOUT_MS | 0 | Automatic or 1–86,400,000 ms from checkpoint to report |
| REPORT_TIMEOUT_MS | 0 | Automatic or 1–86,400,000 ms from report to acknowledgment |
| MAX_RETRIES | 2 | 0–32 additional attempts per checkpoint, report or cancellation. Also bounds selective repair cycles |
| MAX_SEGMENT_BYTES | 1024 | 64–17,000 data bytes per outgoing segment. Excludes headers |
| MAX_ACTIVE_SESSIONS | 2 | 1–16 receive slots per induct, including cached receipts |
| SUSPEND_ON_CONTACT_LOSS | 1 | 1 freezes a live session on a known gap. 0 aborts the data sender and charges the receiver elapsed time on resume |

Both timers must resolve to a positive value and the automatic calculation
cannot exceed one day. Invalid settings fail startup. Defaults preserve
short-link timing. At 1,300 ms one way and a 500 ms margin the two timers
are 3,100 ms. In C the following applies only to contact zero. Repeat for
the reverse engine and every other link with comparable propagation.

```bash
export BPNODE_LTP_ONE_WAY_LIGHT_TIME_MS_0=1300
export BPNODE_LTP_PROCESSING_MARGIN_MS_0=500
export BPNODE_LTP_MAX_SEGMENT_BYTES_0=1024
export RUST_BPNODE_LTP_ONE_WAY_LIGHT_TIME_MS=1300
export RUST_BPNODE_LTP_PROCESSING_MARGIN_MS=500
export RUST_BPNODE_LTP_MAX_SEGMENT_BYTES=1024
```

For a 1,500-byte IPv4 MTU reserve 20 IP, 8 UDP, up to 96 LTP and 4 EPP
header bytes. A 1,372-byte data budget is conservative before tunnel
overhead. A response can carry up to 136 claims across two reports of
68 claims each. Allow 508 bytes including EPP for each generated report
and 916 for a supported incoming report with 136 claims.
On smaller managed links qualify the worst report before deployment.
Per receive slot, allow roughly 35 KiB for block bytes, coverage, report
and metadata plus an induct's shared datagram buffer. C preallocates slots.
Rust allocates on first use. Each native egress worker still sends one
block at a time. More receive slots do not parallelize its sender.

## Disruptions and ownership

A schedule manager must signal a known link gap. Call
`BPNode_LtpSetAvailable(id, false)` and then `true` on C BPNode,
or supply a gate to `BP_LtpTransfer` and call `BP_LtpAvailable`
on its induct. Rust BPNode observes its primary contact gate and window.
Library users supply `Availability` and call `Receiver::set_available`.
Keep both endpoints informed. No automatic outage inference runs on a
silent socket. The C cue is a callable adapter hook, not a new cFE command.
A paused sender keeps its link session and caller's block until resumed
or stopped. Poll the receiving induct regularly.

Retry and inactivity timers use monotonic clocks. An unfinished receive
slot expires after `(checkpoint + report) × (MAX_RETRIES + 2)` active
milliseconds since the last data activity. Short wait slices allow a
stop to interrupt the worker. A C hard contact stop invalidates the
generation. Rust worker shutdown cancels the active send. A new session
must start from the BP queue after restart. No automatic recovery of
in-flight LTP state across power loss is claimed. Replayed blocks may
arrive after eviction of the last receipt. Never equate a transport
timeout with proof the receiver did not accept the bytes.

## Reproduce the mixed transport matrix

Use sibling Linux checkouts with the normal native dependencies. Start
from the C integration root. Use free local UDP ports. The mixed driver
binds ephemeral ports and does not require elevated network permissions.

```bash
set -e
work=$(mktemp -d)
rust=$(cd ../bpsec-bplib-rust && pwd)
cmake -S integration -B "$work/cla" -DBPNODE_ENABLE_LTP=ON -DBPNODE_ENABLE_EPP=ON
cmake --build "$work/cla" --target ltp_test_peer -j2
ctest --test-dir "$work/cla" -R '^ltp_regression$' --output-on-failure
(cd "$rust" && cargo test --locked --no-default-features --features ltp,epp --lib ltp::)
(cd "$rust" && cargo build --locked --release --no-default-features --features ltp,epp --example lunar_ltp_peer)
python3 demo/test_lunar_ltp.py "$work/cla/libbplib_ltp_cla.so" \
  "$rust/target/release/examples/lunar_ltp_peer" --lunar
```

Omitting `--lunar` runs 20 short cases. The full run adds eight EPI 1
cases. Each direction uses the compiled C library and Rust peer. The
driver delays each datagram independently in both directions, validates
headers and offsets, and checks exact admission of a deterministic
17,000-byte block once. The 1,024-byte payload limit gives 16 full
segments and one 616-byte checkpoint. No bandwidth shaping, competing
traffic, varying light time, RF noise or AOS/USLP frames were simulated.

## Results on December 16, 2026

Ubuntu 26.04 under WSL2, IPv4 loopback, 28/28 transport cases passed.
Times are single observations in milliseconds through sender completion,
including local process and scheduling overhead. They are not percentiles
or a guaranteed service level.

| EPI 1 scenario | C → Rust | Rust → C | Data segments sent in each direction tested |
| --- | ---: | ---: | --- |
| 2.6 s round trip, no loss | 2625 | 2621 | 17, one report |
| 3.4 s round trip, no loss | 3427 | 3417 | 17, one report |
| 2.6 s, missing offsets 2048 and 5120 | 5227 | 5233 | 19, only the two gaps repaired |
| 2.6 s, 4.2 s blackout starting at 50 ms | 12531 | 12522 | 34, entire first flight lost, repeated checkpoint then 16 repairs |

The remaining tests run each case in both directions on raw LTP and EPI 1.
With 40 ms RTT they cover two missing segments, a lost final checkpoint,
a lost first reception report, and exhaustion with every report and the
first cancel acknowledgment dropped. The exhaustion case requires sender
failure, two CS/CAS exchanges and exactly one admission at the receiver.
The 200 ms RTT case imposes a 900 ms gap longer than the 420 ms timer.
It verifies retained timer state, one admission and successful repair.
The unit tests cover overflow, malformed claims, inconsistent overlap,
bounded sessions, cancellation, admission refusal and shutdown.

## Native BP custody test

Build the mission and put the first duplex contact behind the simulator.
Reserve base offsets 2–5, 12–15, 102 and 112. Node 1 uses base + 100.
The proxy drops one non-final data segment, checks a repair checkpoint
and delays all traffic on that contact including the reverse custody path.

```bash
python3 demo/five_node.py build --ltp --epp --build-dir "$work/native"
BPNODE_DEMO_LTP=1 BPNODE_DEMO_EPP=1 BPNODE_LTP_MAX_SEGMENT_BYTES=512 \
  BPNODE_LTP_ONE_WAY_LIGHT_TIME_MS_0=1300 BPNODE_LTP_PROCESSING_MARGIN_MS=650 \
  python3 demo/test_five_node.py --build-dir "$work/native" \
  --run-dir "$work/delayed" --port-base 29400 --bundles 3 \
  --ltp-delay-ms 1300 --timeout 100
```

The five native C cFE nodes delivered three exact 4,096-byte files and
the end record with four forward and four reverse checkpoint transfers,
one dropped data segment, one repair and zero outstanding custody. Separate
eight-file runs with one dropped BP custody signal passed for raw LTP
and EPI 1. Native Rust cFE passed the C echo, Software Bus and restart
checks in both modes with 256-byte segments and the 3,100 ms policy.
Those Rust tests used loopback without artificial delay. The mixed delayed
tests exercise the transport. See the separate [native protected custody tests](ltp-custody.md) for delayed Rust BPSec and CCS verification.
A delayed raw LTP run also dropped one custody signal at node 2. To repeat,
omit `BPNODE_DEMO_EPP` and add `--drop-ccs-node 2` with a fresh run
directory. Five forward and four reverse checkpoints were observed. All
three files matched, the single dropped segment was repaired and every
node drained. This case distinguishes the BP retry from an LTP repair.

The integration suite passed 58/58 including ten HDTN checks. The five
C LTP tests also passed in a raw-only build and under ASan/UBSan with
leak detection disabled for the Python process. Rust passed 215
top-level all-feature release tests, excluding nested filtered replays,
with five driver-specific entries ignored. These host checks do not
qualify an external engine, provider bearer or flight environment.
