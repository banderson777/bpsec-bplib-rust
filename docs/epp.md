# BPNode Encapsulation Packet Protocol

Use direct EPP when the adjacent link provides a packet service and the
mission accepts unconfirmed submission. Select LTP inside EPP when the
neighbor must report successful reception at the link. Neither operation
authorizes BP custody release. See the [LunaNet service matrix](lunanet-v5.md)
and [LTP limitations](ltp.md) before choosing either.

Use the [mixed C and Rust guide](epp-interop.md) for encrypted traffic, signed custody responses, relay setup and test results.

## Wire contract

* [CCSDS 133.1-B-3 with errata](https://ccsds.org/Pubs/133x1b3e1.pdf)
  `3–5 defines the packet service and format. Version bits are 111.
  Agree on a space data link channel out of band. The packet contains
  no IP address, channel identifier, queue number or extra length prefix.
* [CCSDS 734.20-O-1 B2.1.6](https://ccsds.org/wp-content/uploads/gravity_forms/5-448e85c647331d9cbaf66c096458bdd5/2025/06/734x20o1.pdf#page=51)
  maps one serialized BPv7 bundle to EPI 4. Preserve the complete CBOR
  representation. A received bundle still has to pass normal BP processing.
* [CCSDS 734.1-B-1 B2](https://ccsds.org/Pubs/734x1b1.pdf#page=56)
  maps one LTP segment to EPI 1. Wrap data segments, reports and report
  acknowledgments individually. [Segmented LTP](ltp-lunar.md) carries a
  bundle in one or more red data segments. Never send a bare LTP segment to an EPP peer.
* Encode the **total** length in network byte order using the shortest
  valid header. Payloads of 1–253, 254–65,531 and 65,532–4,294,967,287
  octets use 2, 4 and 8 header octets respectively. The upper boundary
  is a codec test only. Native channels accept **1–17,000 encoded BP
  bytes**, including all BP headers and security blocks. Allow additional
  space for LTP and EPP. On 1,500-byte IPv4 paths without options or
  tunnels, direct EPP leaves 1,468 BP bytes. Reduce the conservative
  [LTP budget](ltp.md) by another four bytes for encapsulated LTP.
* Accept fixed wider headers and ignore mission user bits. Transmit zeros
  in optional fields, require zero EPI extension for these IDs and use a
  zero CCSDS-defined field by agreement. Idle packets cause no delivery.
  Discard truncated, overlong, misdirected, empty or unsupported input.
  Never infer another transport from a malformed packet.

The C wire functions are `BP_EppHeader` and `BP_EppOffset` in
`integration/bplib_epp_cla.h`. The Rust equivalents are `epp::header`,
`epp::encapsulate` and `epp::decapsulate` in `src/epp.rs`.
A flight interface must submit and receive whole packets on the managed
channel, including reconstruction across frames. The Linux implementation
models this boundary with one packet per IPv4 UDP datagram. It implements
neither AOS/USLP framing nor a raw BP UDP convergence layer. A connected
socket filters direct EPP traffic by address and port. Addresses and LTP
engine IDs provide no cryptographic authentication. Use isolated lab links.

## Event-driven packet reception

On Unix, direct EPP uses one connected UDP datagram per packet.
`Channel::send` submits the header and borrowed payload with a single
native `writev`. LTP/EPP data uses separate EPP header, LTP header and
payload slices including repairs and repeated checkpoints. The EPP
framing and payload remain byte-compatible with the contiguous encoder.
The caller retains ownership until synchronous submission returns. Errors
and short writes fail the handoff. The non-Unix path assembles one packet
before calling send. Neither path confers delivery or custody.

`Channel::wait_readable` and `wait_readable_pair` support one owner of
one or two sockets on Unix. A timeout or interruption returns false.
Check timers and stop requests after waking. `Channel::drain` takes a
reusable buffer and a limit of 1–32 datagrams, including idle packets.
Each non-idle packet goes through size and protocol checks before the
callback. Empty input ends the turn. The first error, including a
rejected admission, stops the drain. Earlier callbacks remain committed.
Set the budget no higher than the admission credits you can honor.

For the cFS host packet worker set `RUST_BPNODE_RX_BUDGET` at startup.
Invalid or out-of-range values fail startup. The default direct EPP
budget is four packets. Explicit `BPNODE_WORKER_SLEEP_MS` keeps the
paced single-packet direct receive policy. Protected direct contacts
and the mixed peer also allow only one admission per induct per turn
so a backlog cannot starve the return path. LTP defaults to 32
datagrams and stops at the first completed admission. The mixed peer
retains its separate `BPLTP_RX_BUDGET` for LTP. For smaller targets
start with one and measure CPU, storage latency and ingress loss.

Automatic Unix worker waits are capped at 10 ms to revisit stop and
contact state. LTP also wakes for earlier protocol deadlines. Shared
protected workers check the reverse path first. Errors and closed
contacts retain pacing. No busy-wait loop, new receiver thread or
unbounded application queue is required.

Run `cargo test --locked --release --features epp,ltp --lib` for packet
boundaries, vectored wire equivalence, idle frames, paired readiness,
admission failure, receive limits and checkpoint replay, then
`cargo test --locked --release --features epp,ltp --example cfs_bpnode_app`
for the host worker tests. See the [AlmaLinux uncapped comparison](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/alma-readiness.md)
for throughput and resource measurements. New work is available under
Apache-2.0.

## Configure contacts

Both compile switches default off. Build with the desired capabilities
and then select the profile at run time. Omit inactive environment
variables. Restart after changing the channel or peer.

| Profile | Native C mission | Native Rust cFE |
| --- | --- | --- |
| Direct BP | `--epp`, select `BPLib_EPP_CLA` | Cargo `epp` or Make `BPNODE_EPP=1`, set `RUST_BPNODE_EPP=1` |
| LTP in EPP | `--epp --ltp`, select `BPLib_LTP_CLA` and set `BPNODE_LTP_EPP_0=1` for contact 0 | Cargo `epp,ltp` or enable both Make switches. Set `RUST_BPNODE_EPP=1` and the LTP engine variables. |
| LTP over UDP | `--ltp`, select `BPLib_LTP_CLA` without an EPP setting | Enable `ltp`, configure LTP engines and omit `RUST_BPNODE_EPP` |

In custom C missions enable `BPNODE_ENABLE_EPP` and, if needed,
`BPNODE_ENABLE_LTP` in the BPNode CMake target. Set `ClaInAddr` and
`ClaInPort` to the local binding, `ClaOutAddr` and `ClaOutPort` to the
neighbor. For LTP set `BPNODE_LTP_ENGINE_ID` and `BPNODE_LTP_PEER_0`.
Use the actual zero-based contact index in both per-contact names.
The linear demo assigns these endpoints automatically. Its port base
must be at most 65520. Reserve base + 2 through + 5 and + 12 through + 15.
The lunar demo does not configure these channels.

On Rust, direct EPP shares a socket between ingress and egress. Set
`RUST_BPNODE_LISTEN=127.0.0.1:25831` and `RUST_BPNODE_PEER=127.0.0.1:25832`
on the first endpoint and reverse them on the other. For a duplex LTP
channel also set `RUST_BPNODE_LTP_ENGINE_ID` for outgoing traffic,
`RUST_BPNODE_LTP_PEER_ID` and `RUST_BPNODE_LTP_PEER_IP` for incoming
traffic as in [the LTP guide](ltp.md). LTP uses temporary sender ports.
An EPP request with an absent feature fails startup.

For direct EPP, [protected custody and transit](epp-custody.md) are available
through explicit Rust role, neighbor and key settings. For EPI 1 use the
[protected LTP role](ltp-custody.md). The following restrictions apply
when neither role is configured.

With no protected role, use static plaintext, noncustodial endpoints only.
Do not combine that profile with TCPCL security, routing tables or transit.
Drain the previous queue before switching. A successful direct write
retires an ordinary Rust queue entry even if a later link failure loses
the packet. LTP waits for a matching reception report. Existing custodial
or protected records cannot be sent and retired by this path and can
block subsequent work. The C five-node mission keeps its BP custody and
BSL processing enabled.

## Reproduce the tests

Start with Linux, a prepared C integration checkout, BSL dependencies and
the native cFS toolchain. Use the same shell and absolute `work` path for
the Rust tests. Use fresh output directories and free loopback ports.

```bash
work=$(mktemp -d)
cmake -S integration -B "$work/cla" -DBPNODE_ENABLE_EPP=ON -DBPNODE_ENABLE_LTP=ON
cmake --build "$work/cla" --target epp_test_peer ltp_test_peer -j2
ctest --test-dir "$work/cla" -R '^(epp|ltp)_regression$' --no-tests=error --output-on-failure
python3 demo/five_node.py build --epp --ltp --build-dir "$work/native"
BPNODE_DEMO_EPP=1 python3 demo/test_five_node.py \
  --build-dir "$work/native" --run-dir "$work/direct" --port-base 25830 --bundles 12 --timeout 90
BPNODE_DEMO_EPP=1 BPNODE_DEMO_LTP=1 python3 demo/test_five_node.py \
  --build-dir "$work/native" --run-dir "$work/wrapped" --port-base 25830 --bundles 12 --timeout 90
```

Require `DEMO EPP enabled for BP bundles` or `DEMO EPP enabled for LTP segments`
in every corresponding node log, exact segment comparison and zero custody
on all five nodes. To test a lost custody signal, repeat each command
with a fresh run directory, `--bundles 8 --drop-ccs-node 3 --timeout 105`
in place of the previous count and deadline. The harness also requires
the drop to appear in the relay log. Run the following from the Rust project root.

```bash
cargo test --locked --no-default-features --features epp --lib --example cfs_bpnode_app
core="$work/native/install/cpu1/core-cpu1"
flags="$work/native/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make"
BP_TEST_EPP=1 BP_TEST_EPP_RELAY="$work/cla/epp_test_peer" \
  BPNODE_EPP=1 BPNODE_LTP=0 BPNODE_STCP=0 BPNODE_TCPCL=0 BPNODE_PAUSE=0 \
  bash examples/check_cfs_bpnode.sh "$core" "$flags"
BP_TEST_EPP=1 BP_TEST_LTP=1 BP_TEST_LTP_RELAY="$work/cla/ltp_test_peer" \
  BPNODE_EPP=1 BPNODE_LTP=1 BPNODE_STCP=0 BPNODE_TCPCL=0 BPNODE_PAUSE=0 \
  bash examples/check_cfs_bpnode.sh "$core" "$flags"
```

For the independent header comparison, return to the C integration root.
Point `HDTN_SOURCE_ROOT` at [NASA HDTN](https://github.com/nasa/HDTN/tree/f92cec5)
and install its C++ header prerequisites, including Boost. No HDTN code
is linked into BPNode.

```bash
g++ -std=c++17 integration/epp_hdtn_compare.cpp -Iintegration \
  -I"$HDTN_SOURCE_ROOT/common/util/include" -L"$work/cla" \
  -Wl,-rpath,"$work/cla" -lbplib_epp_cla -o "$work/compare"
"$work/compare"
```

## Local results, December 15, 2026

Ubuntu 26.04 under WSL2, IPv4 loopback, native cFE processes and SQLite
files. No added one-way delay, RF channel or throughput target.

| Case | Observed |
| --- | --- |
| Wire and channel tests | C header, malformed input and channel suites passed normally and with ASan/UBSan. Leak detection disabled in the Python host. Rust header and protocol fixtures passed. |
| Independent header comparison | All 131,080 C headers matched HDTN for EPI 1 and 4, sizes 1–65,540 inclusive. This comparison does not exercise an HDTN endpoint. |
| Native C build options | Both disabled CLA unit runners passed. EPP alone delivered eight segments plus EOF with no LTP exports. Both compiled in delivered 12 plus EOF per mode on raw LTP, direct EPP and LTP inside EPP. Every run drained all five nodes. |
| One lost custody signal at node 3 | Direct EPP and LTP inside EPP each delivered eight exact segments plus EOF and released all custody on all five nodes. Only the BP signal was dropped. |
| C integration | 57/57 passed. Ten existing HDTN interoperability cases exercise their own transports. |
| Native Rust through the C echo peer | Three 1,165-byte bundles returned in each mode. Exact Software Bus delivery and restart checks passed with zero pending frames. No BP custody exchange was requested. |
| Rust regression | 13 feature selections passed using a private tmpfs directory for temporary test data. Disk-backed release command `cargo test --locked --release --all-features --all-targets --no-fail-fast` passed 202 tests excluding nested replays. Four cases require separate drivers. Formatting and library documentation checks passed. |
