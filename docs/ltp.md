# Optional LTP convergence layer

For one LTP segment per CCSDS packet, see [EPP configuration and tests](epp.md).

The Linux C and Rust builds leave Licklider Transmission Protocol (LTP)
out by default. Compiling it in adds a transport choice. Existing TCPCL,
STCP and contact selections stay in effect until LTP is selected explicitly.
No HDTN, ION or external LTP engine is required.

## Wire profile and deployment limits

Both implementations implement the same subset of
[RFC 5326 sections 3 and 6](https://www.rfc-editor.org/rfc/rfc5326)
using [BP client service 1](https://www.iana.org/assignments/ltp-parameters/).
Use one sending engine per receiving port on an isolated IPv4 UDP network.
Use assigned engine numbers on operational networks. The examples use
private engine numbers. A sender uses a fresh UDP source port for each
block. Permit replies to that port.

* One encoded BP bundle of 1–17,000 bytes occupies a single all-red data
  segment (type 3, checkpoint, end of red part and end of block). The
  offset and triggering report number are zero. No extension fields are used.
  The host's local queue identifier is never sent.
* The induct checks the configured engine and source IP, then hands the
  block to its local admission function. Only a successful admission
  generates a reception report (type 8). The report contains one claim
  covering the whole block. The sender checks the peer socket, session,
  checkpoint, serial and exact range, then sends a report ACK (type 9).
* The native workers allow one second per attempt and up to two checkpoint
  retries. They reuse the same session and bytes. The receiver keeps the
  last accepted checkpoint in volatile memory and repeats its report on
  identical retries. It retries an unacknowledged report twice at one-second
  intervals while polled. Poll regularly and keep worker pacing well below
  the timeout. The sender may take about three seconds to finish a failed
  exchange. A later queue retry can start a new session.
* An LTP report records link reception. BP custody release still requires
  its own valid custody signal or expiration. The in-memory duplicate
  check covers the most recent session only. BP replay handling remains
  necessary after restart, delayed duplicates or lost acknowledgments.
* This profile has **no LTP segmentation or reassembly**, partial reception
  reports, green segments, cancellation exchange, timer suspension across
  loss of contact, aggregation or LTP authentication extensions. A full-size
  lab bundle needs a large MTU or IP fragmentation. For a 1,500-byte IPv4
  path use at most 1,376 encoded bytes as a conservative starting limit
  (20 IP, 8 UDP and 96 reserved LTP header bytes). Account for tunnels too.
  The one-second native timers target short lab links. Do not assume a
  lunar propagation delay or a lossy long-haul link will work with them.
* Engine IDs and address checks do not authenticate a peer. Use an isolated
  network and a separately validated security policy. The C five-node lab
  retains its existing BSL transforms. The Rust native LTP endpoint handles
  ordinary plaintext BP data only. This is a transport interoperability
  check, with no flight qualification or general LTP conformance claim.

## C integration and native BPNode

Start from the C integration root with the normal Linux prerequisites,
BSL and cFS dependencies prepared. Use separate output directories to
avoid stale modules. The standalone CMake option builds the library and
test peer. The mission build has its own switch.

```bash
work=$(mktemp -d)
cmake -S integration -B "$work/cla" -DBPNODE_ENABLE_LTP=ON
cmake --build "$work/cla" --target ltp_test_peer -j2
ctest --test-dir "$work/cla" -R '^ltp_regression$' --output-on-failure
python3 demo/five_node.py build --ltp --build-dir "$work/native"
BPNODE_DEMO_LTP=1 python3 demo/test_five_node.py \
  --build-dir "$work/native" --run-dir "$work/run" \
  --port-base 25630 --bundles 12 --timeout 80
```

The linear five-node mission uses UDP ports base + 2 through + 5
for outbound data and base + 12 through + 15 for reverse BP traffic.
Reserve those ports and use a base no larger than 65520. Each node uses
engine 2097152 plus its node number. Look for `DEMO LTP/UDP enabled`
in **every** node log. The lunar and four-MOC demo generators do not
select LTP. Omit `BPNODE_DEMO_LTP` for the existing TCP lab, and omit
`--ltp` to compile the mission without LTP.

For a custom cFS mission set `BPNODE_ENABLE_LTP` ON in the BPNode target's
CMake configuration. Configure each duplex contact as `BPLib_LTP_CLA`
with the local IPv4 address and port in `ClaInAddr` and `ClaInPort`, and
the neighbor's IPv4 address and listening port in `ClaOutAddr` and
`ClaOutPort`. Set `BPNODE_LTP_ENGINE_ID` to a positive local engine number
and `BPNODE_LTP_PEER_0`, `BPNODE_LTP_PEER_1`, etc. to the remote engine
number for each zero-based LTP contact. Peers must agree on both directions.
The native C headers are `integration/bplib_ltp_cla.h` and
`bpnode/fsw/src/bpnode_ltp.h`. The disabled build rejects LTP contact
startup and fails any attempted egress ticket.

## Rust library and native BPNode

From the Rust checkout choose the required features. The Make variables
are independent of the C mission option. Point `CFE_FLAGS` at the generated
BPNode `flags.make` for the native cFE core.

```bash
# Add LTP alongside the default features
cargo build --locked --features ltp --example cfs_bpnode_app
# LTP only
cargo test --locked --no-default-features --features ltp --lib --example cfs_bpnode_app
make -f examples/Makefile.cfs cfs_bpnode_app CFE_FLAGS="$CFE_FLAGS" \
  BPNODE_LTP=1 BPNODE_STCP=0 BPNODE_TCPCL=0 BPNODE_PAUSE=0
```

The library exposes `ltp::send` and `ltp::Receiver`. The native endpoint
uses one static destination, honors the primary contact schedule and
stores accepted bundles in SQLite. Set the following variables before
launching the native processes. The example shows one direction.

```bash
# Sending process
export RUST_BPNODE_PEER=127.0.0.1:21113
export RUST_BPNODE_LTP_ENGINE_ID=2097153

# Receiving process, in a separate environment and working directory
export RUST_BPNODE_LISTEN=127.0.0.1:21113
export RUST_BPNODE_LTP_PEER_ID=2097153
export RUST_BPNODE_LTP_PEER_IP=127.0.0.1
```

For duplex deployments configure both directions with distinct local and
remote engines. Omit the LTP settings to select the existing transports.
Do not mix the native LTP endpoint with TCPCL identities, TLS, BCB keys,
transit, contact graph routing or BP custody offers. Drain prior queues
before switching. Outstanding custody records must be serviced using
their original transport. The LTP sender refuses to transmit or retire
them. The native app rejects oversized locally generated bundles before
queueing. An unsupported record already at the queue head can block later
work. Use TCPCL for the existing Rust custodial and protected profiles.

## Interoperability regression

Run this from the Rust checkout after the C builds above, using the same
absolute `work` path. The optional test peer is a loopback wire echo and
does not claim BP custody. Omit `BP_TEST_LTP_RELAY` for Rust loopback.

```bash
core="$work/native/install/cpu1/core-cpu1"
flags="$work/native/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make"
BP_TEST_LTP=1 BP_TEST_LTP_RELAY="$work/cla/ltp_test_peer" \
  BPNODE_LTP=1 BPNODE_STCP=0 BPNODE_TCPCL=0 BPNODE_PAUSE=0 \
  bash examples/check_cfs_bpnode.sh "$core" "$flags"
```

The test starts native Rust BPNode, sends three encoded bundles through
the C CLA, checks exact Software Bus delivery, reopens the databases
after restart and requires three receipts and zero pending frames in each.
The separate five-node C test requires byte-for-byte delivery **and** a
zero BP custody count on every node. The two checks exercise different
retention policies.

## Local verification on December 15, 2026

Ubuntu 26.04 under WSL2, IPv4 loopback, native Linux cFE processes and
SQLite files. No injected propagation delay or external network. The
C and Rust modules were built from their respective Linux checkouts.
These cases measure functional behavior rather than link performance.

| Case | Observed |
| --- | --- |
| Default C mission | No LTP symbols in BPNode. Eight exact segments and EOF, all five nodes drained using the existing TCP path. |
| LTP C mission | Eight and then twelve exact segments plus EOF. All five logs confirmed LTP. Zero outstanding BP custody after each run. |
| C packet fixtures | Three tests passed normally and under ASan/UBSan. Leak detection was disabled for the Python host. |
| C regression | 56/56 integration tests passed. The ten existing HDTN interoperability tests use their original transports. The separate BPNode ingress, egress and maintenance runners passed. |
| Rust LTP only | Four LTP unit tests and the native Software Bus loopback passed. Rejection followed by retry delivered a 17,000-byte block. |
| Native Rust via C echo peer | Three 1,165-byte BP blocks crossed both implementations. Software Bus delivery and restart checks passed with zero pending frames. |
| Rust all-feature release | 200 tests passed, excluding nested replays. Four driver-only cases were excluded from this command. |

The original ten-build Rust feature matrix (now [13 with EPP](epp.md)) checks the compiler's source list
and runs all eligible targets. The first disk-backed run encountered
TCPCL socket timeouts in the combined build. The same two TCPCL tests
also failed in a build without LTP. Serializing the cases still missed
a scheduled handover gap once. Three isolated repetitions of the
concurrency group passed, and the complete BPNode example suites for
all three affected selections passed again on disk with the original
deadlines. The entire ten-build matrix passed in one run using a private
RAM-backed temporary directory for test databases. These results suggest
timing sensitivity but do not isolate the cause. RAM-backed tests do
not establish disk durability.

```bash
# From the Rust repository, use the default filesystem first
bash examples/check_build_features.sh
# Linux timing comparison, using temporary databases on tmpfs
scratch=$(mktemp -d /dev/shm/bpnode-tests.XXXXXXXX)
TMPDIR="$scratch" bash examples/check_build_features.sh
```
