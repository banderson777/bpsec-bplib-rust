# Rolling custody validation with native C peers

14 December 2026. This implementation was reconstructed after the original
WSL distribution became unavailable with unpublished edits. The current
[measurements](rolling-results.csv) and [session checks](rolling-windows.json)
come from new runs on Ubuntu 26.04.1. The original edits cannot be checked
byte for byte. The earlier observations below are retained for comparison.

## Configuration and criteria

* Rust base `bc55baa`, [C integration](https://github.com/banderson777/bpsec-bplib-integration/commit/6b37ddb6bf6f47025eeed4482e4504eb30b17557),
  BPLib `853b0b71`, BPNode `1e5b8e2`. Ubuntu 26.04.1 x86-64 on WSL2,
  Rust 1.100.1 release, OpenSSL 3.5.5. Each process uses a private
  runtime directory on executable tmpfs and SQLite. All five nodes share
  one host clock and loopback. No artificial propagation delay, rate limit,
  background load generator or packet loss. The final recovery test drops
  a signal deliberately. Results characterize this lab only.
* C1, C2, C3, keyless Rust4, C5. Repeat each case with C4 using the same
  inputs and fresh databases. Endpoint BIB and BCB with pre-shared keys,
  plaintext TCPCLv4 and orbital tracing. The signal format is the Rust
  response to C3. Pause, fragmentation, experimental signed transfer keys
  and TLS are outside the paired test. A separate mutual TLS test checks
  the buffered-input path.
* Source window 32, eight files per feeder tick, 512 files cycling through
  1, 256, 1024 and 4096 bytes (688256 bytes total) plus EOF. Rust passive
  target 256 transfers, lifetime 30 s. Exchange timeout 5 s, redial 1 s,
  durable retry 30 s. Fixed egress limit 32 offers per session. Rolling
  mode replaces that limit with 32 or 64 concurrent offers, lifetime 120 s.
* Require matching receipt and output inventories, byte-for-byte delivery,
  zero live custody and no pending custody or handoffs in stopped databases.
  Check SQLite integrity, including the Rust retry and protected-wire tables.
  For each normal rolling case require a single dial and negotiation, all
  513 distinct offers acknowledged and accepted, no repeated offers and
  occupancy within the configured window. Test out-of-order acceptance,
  unrelated signals, refusal, lost connection, lifetime and shutdown with
  the Rust loopback cases.
* Drain includes the final inventory scan. Publication p95 uses nearest
  rank from the source gate, including feeder wait. C3 to C5 p95 includes
  EOF and measures acceptance at C3 through queueing the positive response
  at C5. It overlaps publication time. CPU and RSS are for relay 4 only.
  The CSV session_limit gives the fixed setting, superseded on egress
  when rolling_window is populated. One observation per configuration
  cannot establish an optimal deployment window.

## New Ubuntu 26.04 results

All 5128 files across twelve arms matched byte for byte. Live and stopped
custody inventories were empty. The 45 C integration tests passed. Rust
passed 139 targeted TCPCL build tests and 34 STCP build tests with possible
overlap. Two TCPCL fixture cases were ignored (external constellation
worker and pre-upgrade WAL). Pause was disabled throughout.

| Rust response | Egress | Sessions | Mixed drain s | C drain s | Mixed publication p95 s |
|---|---|---:|---:|---:|---:|
| CCSDS | Fixed 32 | 17 | 36.117 | 19.552 | 32.920 |
| CCSDS | Rolling 32 | 1 | 19.420 | 19.422 | 17.206 |
| Legacy | Fixed 32 | 17 | 35.996 | 19.598 | 32.796 |
| Legacy | Rolling 32 | 1 | 19.446 | 19.406 | 17.226 |
| CCSDS | Rolling 64 | 1 | 19.263 | 19.438 | 17.078 |

Both 32-slot runs reached 32 outstanding offers. CCSDS throughput increased
from 14.18 to 26.36 files/s. Use 32 as a starting point for this lab. The
64-slot run peaked at 34 with the source window unchanged. Its first
attempt delivered the files but a cFE message interrupted a Rust trace
line. The published repeat separated console output from Rust stderr.
An STCP test build overlapped part of the fault-control interval, so
the loss pair is a recovery check only.

Suppressing one C5 signal per arm caused Rust to repeat two offers after
30.001 and 30.000 s. The mixed path drained in 31.245 s and the C path in
31.323 s. All eight files matched and no custody remained.

## Previous installation

Before reconstruction the Ubuntu 22.04 comparison on the same source
revisions recorded the following mixed drain times in seconds.

| Signal | Fixed 32 | Rolling 32 | Rolling 64 |
|---|---:|---:|---:|
| CCSDS | 36.496 | 19.461 | 19.706 |
| Legacy | 36.486 | 19.498 | Unmeasured |

That audit passed 5128 file deliveries including the lost-signal pair.
Two exploratory trials on older C pins were excluded. A C2 send deadline
preceded 16 extra identities in one case. A 64-slot trial with reconnects
was interrupted before its final audit. The later clean runs do not
establish why those events occurred.

## Ubuntu 26.04 replay

Start in the Rust repository. Set `c` to the absolute path of the recursive
C clone above. Use its documented build prerequisites. The native simulator
build uses -O2. Reconfigure the integration targets with -O0 because the
optimized demo_delivery_regression target failed to link cFS symbols on
this host. The integration library also uses this override, so differences
between installations cannot be attributed to the OS alone.

```bash
set -eu
umask 077
export CFLAGS=-O2 CMAKE_POLICY_VERSION_MINIMUM=3.5
export BPNODE_PAUSE=0 BPNODE_STCP=0 BPNODE_PROFILE=release
export BPLIB_ORBIT_PROBE=1 BPLIB_TRACE_EGRESS_CONTACT=0 BPLIB_TRACE_GROUND_CONTACT=0
b="$c/build/native"
py="$c/.venv/bin/python"
p=docs/validation/2026-12-12-c-interop
export LD_LIBRARY_PATH="$b/integration:$c/BSL/build/default/src:$c/BSL/testroot/usr/lib/x86_64-linux-gnu"
cmake -S "$c/integration" -B "$b/integration" -DCMAKE_C_FLAGS=-O0
bash "$c/scripts/bootstrap.sh" --build-only
GIT_DIR=/dev/null "$py" "$c/demo/five_node.py" build --build-dir "$b" --orbit-trace
cmake -S "$c/integration" -B "$b/integration" -DCMAKE_C_FLAGS=-O0
cmake --build "$b/integration" -j4
ctest --test-dir "$b/integration" --output-on-failure --timeout 90
cargo test --locked --release --no-default-features --features tcpcl --lib \
  --test tcpcl --test tcpcl_tls --test host_custody --test memory --test custody \
  --example cfs_bpnode_app
lab=$(mktemp -d /dev/shm/roll-retest.XXXXXXXX)
pair() {
  label=$1
  fmt=$2
  port=$3
  shift 3
  unshare -Urimpf --mount-proc sh -c 'sysctl -qw fs.mqueue.msg_max=2048 && exec "$@"' sh \
    "$py" -B examples/compare_native_relay.py "$c" "$b" --rust-first \
    --session-bundles 32 --segments 512 --ingress-bundles 256 \
    --ingress-timeout-ms 30000 --ccs-format "$fmt" --port-base "$port" \
    --run-dir "$lab/$label" --timeout 145 "$@"
}
pair rolling32 ccsds 28310 --rolling-window 32
pair fixed32 ccsds 28330
pair legacyfixed legacy 28350
pair legacyrolling legacy 28370 --rolling-window 32
pair lost ccsds 28390 --rolling-window 2 --segments 4 --drop-first-ccs
pair rolling64 ccsds 28410 --rolling-window 64
normal=("$lab"/{rolling32,fixed32,legacyfixed,legacyrolling,rolling64})
"$py" -B "$p/audit_drain.py" "$c" "$lab/drain.csv" "${normal[@]}" "$lab/lost"
"$py" -B "$p/contact_trace.py" --check "${normal[@]}" "$lab/lost"
"$py" -B "$p/audit_rolling.py" "$lab"/{rolling32,legacyrolling,rolling64}
"$py" -B "$c/docs/validation-custody-send/contacts.py" "${normal[@]}"
```

Keep raw logs, keys and run directories private. For the loss test, use
the recovery audit instead of the one-contact assertion. C5 suppresses
one signal per arm. Require at least one Rust repeat after 29 s or more.
