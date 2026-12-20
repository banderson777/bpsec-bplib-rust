# Fixed-frame AOS packet-service lab

## Decision and boundary

The next step in the [LunaNet v5 assessment](lunanet-v5.md) is to test the
packet-service boundary below the EPP convergence layer. No provider ICD
or allocated link was available. This lab pairs an independent C codec
with a Rust codec on one mixed hop of the [protected five-node mission](ltp-interop.md).
It exercises a restricted profile of [CCSDS 732.0-B-4 §§4.1.2 and 4.1.4.2](https://ccsds.org/Pubs/732x0b4.pdf)
and [CCSDS 133.1-B-3 with errata §4.1](https://ccsds.org/Pubs/133x1b3e1.pdf).
It does not establish provider compatibility, real-time forwarding or
flight qualification.

The adapters are separate from the BPNode binaries. Selecting one at build
time leaves existing runtime contacts unchanged. The test moves the Rust
UDP listener and inserts a local two-way adapter on that contact. Native
BPNode processes exchange ordinary EPP datagrams with the adapter on
their side. The sending implementation creates fixed-length AOS frames.
The receiving implementation consumes each frame and must restore the exact
original EPP packet before the driver forwards it. Local pipe lengths and
test commands are outside the AOS frame. The other three links remain
ordinary loopback packet channels.

## Managed profile

| Setting | Lab choice |
| --- | --- |
| Traffic | One contiguous EPI 4 BP packet or EPI 1 LTP segment per run of frames. Each real packet starts at offset zero. |
| Channel | Version 1, spacecraft 42, virtual channel 3. Configure `--scid` 0–255 and `--vcid` 0–62. Channel 63 is reserved. |
| Frame | `--frame-bytes` 16–2,054 inclusive, default 96. Six primary header octets plus a two-octet M_PDU header leave 88 packet-zone octets at the default. |
| Counter | Independent 24-bit transmit and receive state per channel. The lab initializes transmission at 16,777,214 to force a wrap. Replay, cycle flag, cycle count and spare bits are zero. |
| Fill | A short packet ends in one-octet EPP idle packets (0xe0). A short continuation points to the first such idle packet. Full continuations use 0x7ff. An all-idle frame uses 0x7fe and a zero zone on transmit. |
| Bounds | At most 17,104 encoded EPP octets for the native LTP and EPP overhead allowance. The underlying BP limit remains 17,000. There is one partial packet per channel. |
| Trust | Ordered managed bearer. No optional FHEC, insert zone, OCF, FECF, SDLS or channel coding. The adapter cannot detect arbitrary payload corruption. Channel selection and sequence checks do not authenticate a sender. |

The half-range sequence rule discards stale or repeated frames. A gap
discards the unfinished packet. An unrelated channel leaves it untouched.
The receiver resumes at a new data header with pointer zero. Reset both
channel contexts if mission management resets a counter outside that
window. The profile excludes general multi-packet packing and split EPP
headers. Spare fields, malformed lengths, inconsistent pointers and
invalid partial tails cannot produce a packet. LTP repairs gaps by
retransmitting data. Direct EPP has no link-level repair.

In C, open one `BP_AosOpen` handle per channel, serialize access, use
`BP_AosEncode` and `BP_AosReceive` and release it with `BP_AosClose`.
Supply output space for frame size times the packet length rounded up
in packet zones. Rust uses `aos::Channel::{new,encode,idle,receive}`.
No wire length can allocate an unbounded packet.

## Reproduce on Linux

Use the [C adapter at c6d5f38](https://github.com/banderson777/bpsec-bplib-integration/commit/c6d5f3860ba5f413b7f503ee11f6c6ba83fe04e6)
or a checkout containing that change. The Rust adapter requires only the
optional `aos` feature, which enables `epp`. The protected mission uses
the software provider at the endpoints. The frame adapters receive no keys.

Start with the prerequisites and absolute checkout paths from
[the mixed LTP runbook](ltp-interop.md). Use a clean build directory.
Keep the mission serial. The driver uses temporary credentials.

```bash
set -eu
cd "$BPSEC_WORKSPACE"
. .venv/bin/activate
work=$(mktemp -d)
python demo/five_node.py build --ltp --epp --build-dir "$work/native"
cmake -S integration -B "$work/adapter" -DBPNODE_ENABLE_EPP=ON \
  -DBPNODE_ENABLE_LTP=ON -DBPNODE_ENABLE_AOS=ON -DCFS_BUILD="$work/native/cfs"
cmake --build "$work/adapter" -j4
ctest --test-dir "$work/adapter" --output-on-failure
lib="$work/adapter/libbplib_aos.so"

cd "$RUST_WORKSPACE"
cargo test --locked --no-default-features --features aos --lib aos::tests
cargo build --locked --no-default-features --features aos --example aos_peer
peer="$PWD/target/debug/examples/aos_peer"
python examples/aos_link.py "$lib" "$peer"
for role in source sink; do
  check() {
    python examples/check_mixed_epp.py "$BPSEC_WORKSPACE" "$work/native" \
      --case "$role" --aos-library "$lib" --aos-peer "$peer" --frame-bytes 96 "$@"
  }
  check
  check --ltp epp
  check --ltp epp --disrupt --restart
done
```

## Observed results

On Ubuntu 26.04 under WSL2, the companion C build passed 49 tests.
The C adapter vector also passed address, leak and undefined-behavior
sanitizer checks. The Rust workspace on top of `dd339ff` passed 259 tests
with `cargo test --locked --workspace --all-features --all-targets --no-fail-fast`,
excluding nested replays. Five cases require separate drivers, including
the mixed endpoint exercised below. Both implementations matched the hand-computed
16-byte frame vector. The paired test passed both directions for EPI 1
and EPI 4 at 16, 96, 1,024 and 2,054 bytes. It checked zone boundaries,
header width transitions, the 17,104-byte maximum, idle traffic, wrong protocol, unrelated VC,
oversize, malformed tails, frame loss and resynchronization.

Each live case sent 64-, 1,024- and 4,096-byte segment files plus an
end record. Rust was the file source at IPN 10 or the file sink at
IPN 50. The interface under test was 10–20 or 40–50 respectively.
The other four nodes ran C BPNode. All six runs verified exact application
data and zero outstanding custody on every node before and after shutdown.

| Rust endpoint | Carriage | Generated frames forward / return | Lost frames |
| --- | --- | ---: | ---: |
| Source | Direct EPI 4 | 136 / 2 | 0 |
| Sink | Direct EPI 4 | 69 / 8 | 0 |
| Source | LTP EPI 1 | 98 / 8 | 0 |
| Sink | LTP EPI 1 | 102 / 20 | 0 |
| Source | Disrupted LTP EPI 1 | 136 / 38 | 1 |
| Sink | Disrupted LTP EPI 1 | 212 / 37 | 1 |

Frame counts include retries and control traffic. Retry timing can change them between runs. For disruption, use a 16–128 byte frame.
The adapter suppresses the second frame of a multi-frame LTP data segment
and checks that no partial packet escapes. The test delays the mixed hop
by 1,300 ms each way, verifies selective repair, damages return CCS HMACs,
requires all four offers retained after delivery and restarts the Rust
file endpoint before restoring valid custody responses. The adapters stay
running during the endpoint restart.

The local service has no enforced bit rate or provider clock. These tests
do not measure contracted timing, goodput or RF performance. Remaining
work includes provider-approved channel assignments and error control,
recorded independent frames, sustained asymmetric rates, actual contact
schedules, frame-processor restart, fixed-length USLP and physical links.
