#!/usr/bin/env bash
# Run one legacy BPNode relay between two Rust TCPCLv4 contacts.
set -euo pipefail
if [[ $# != 3 && $# != 5 && ( $# != 6 || ( $6 != expiration-report && $6 != ingress-expiration-report && $6 != hop-limit-report && $6 != reception-report && $6 != combined ) ) ]]; then
    printf 'Usage: %s LEGACY_CHECKOUT LEGACY_NATIVE_BUILD PORT_BASE [CORE CFE_FLAGS [expiration-report|ingress-expiration-report|hop-limit-report|reception-report|combined]]\n' "$0" >&2
    exit 2
fi
legacy=$(realpath -e -- "$1")
build=$(realpath -e -- "$2")
port=$3
if [[ $# -ge 5 ]]; then
    core=$(realpath -e -- "$4")
    flags=$(realpath -e -- "$5")
fi
cd -- "$(dirname -- "$0")/.."
stage=$(mktemp -d "${TMPDIR:-/tmp}/bpnode-relay-check.XXXXXX")
printf 'Evidence directory: %s\n' "$stage"

if [[ $# -ge 5 ]]; then
    make -f examples/Makefile.cfs CFE_FLAGS="$flags" RUST_TARGET_DIR="$stage/target"
    mkdir -p "$stage/rust-cfe/cf"
    cp -- "$core" "$stage/rust-cfe/core-cpu1"
    cp -- "$stage/target/rust_stcp_app.so" "$stage/rust-cfe/cf/"
    cp -- examples/cfs_stcp_app.scr "$stage/rust-cfe/cf/cfe_es_startup.scr"
else
    cargo build --locked --example tcpcl_relay --target-dir "$stage/target"
fi
python3 "$legacy/demo/five_node.py" prepare-stream --build-dir "$build" --run-dir "$stage/run"
if [[ $# == 6 && $6 != combined ]]; then
    cargo build --locked --example native_expiration_report --target-dir "$stage/target"
    probe="$stage/target/debug/examples/native_expiration_report"
    terminal_log='Rust relay expired sequence 0'
    relay_count=1
    if [[ $6 == ingress-expiration-report || $6 == hop-limit-report || $6 == reception-report ]]; then
        probe_mode=verify-ingress
        if [[ $6 == hop-limit-report ]]; then
            probe_mode=verify-hop-limit
            terminal_log='Rust relay deleted sequence 0: hop limit exceeded'
        elif [[ $6 == reception-report ]]; then
            probe_mode=verify-reception
            terminal_log='Rust relay deleted sequence 0: unsupported block requests bundle deletion'
            relay_count=5
        fi
        legacy_node=4
        allowlist=50
        route=50=40
    else
        probe_mode=verify
        legacy_node=2
        allowlist=10
        route=10=20
        "$probe" seed "$stage/relay-store"
    fi
    pids=()
    # Stop only the isolated processes belonging to this scenario.
    cleanup() {
        for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
        for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
    }
    trap cleanup EXIT
    timeout --kill-after=2s 35s "$probe" "$probe_mode" "$port" >"$stage/probe.log" 2>&1 &
    pids+=("$!")
    (cd "$stage/rust-cfe" && exec env RUST_BPSEC_PORT_BASE="$port" RUST_BPSEC_RELAY_COUNT="$relay_count" \
        RUST_BPSEC_RELAY_STORE="$stage/relay-store" RUST_BPSEC_DELETION_REPORTS=1 \
        RUST_BPSEC_REPORT_TO_ALLOWLIST="$allowlist" RUST_BPSEC_REPORT_SOURCE_ALLOWLIST=ipn:10.1 \
        RUST_BPSEC_REPORT_ROUTES="$route" \
        timeout --kill-after=2s 35s ./core-cpu1) >"$stage/rust-relay.log" 2>&1 &
    pids+=("$!")
    timeout --kill-after=2s 35s python3 "$legacy/demo/five_node.py" node \
        --run-dir "$stage/run" --node "$legacy_node" --port-base "$port" >"$stage/node$legacy_node.log" 2>&1 &
    pids+=("$!")
    if ! wait "${pids[0]}"; then
        cat "$stage/probe.log" >&2
        exit 1
    fi
    cat "$stage/probe.log"
    for ((attempt = 0; attempt < 100; attempt++)); do
        grep -Fq ': Exit Application RUST_STCP_APP Success.' "$stage/rust-relay.log" && break
        sleep 0.05
    done
    grep -F "$terminal_log" "$stage/rust-relay.log"
    if [[ $6 == reception-report ]]; then
        grep -F 'Rust relay discarded malformed reception: invalid block CRC-16' "$stage/rust-relay.log"
        # Both plain controls must reach the custody check, irrespective of payload CRC.
        test "$(grep -Fc 'Rust relay discarded malformed reception: missing custody block' "$stage/rust-relay.log")" -eq 2
        grep -F 'Rust relay closed custody for sequence 1' "$stage/rust-relay.log"
    fi
    grep -F ': Exit Application RUST_STCP_APP Success.' "$stage/rust-relay.log"
    test "$(wc -c < "$stage/relay-store/20-0-1-0.expired")" -eq 68
    test ! -e "$stage/relay-store/20-0-1-0.pending"
    exit
fi
legacy_window=20
if [[ ${6:-} == combined ]]; then legacy_window=35; fi
timeout --kill-after=2s "${legacy_window}s" python3 "$legacy/demo/five_node.py" node \
    --run-dir "$stage/run" --node 2 --port-base "$port" >"$stage/node2.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
if [[ $# -ge 5 ]]; then
    status=0
    combined_env=()
    probe_window=12
    if [[ ${6:-} == combined ]]; then
        combined_env=(RUST_TCPCL_COMBINED_FIXTURE_DIR="$stage")
        probe_window=24
    fi
    (cd "$stage/rust-cfe" && env "${combined_env[@]}" RUST_TCPCL_RELAY_PORT_BASE="$port" \
        timeout --kill-after=2s "${probe_window}s" ./core-cpu1) >"$stage/probe.log" 2>&1 || status=$?
    [[ "$status" == 0 || "$status" == 124 ]]
    if [[ ${6:-} == combined ]]; then
        python3 - "$build/integration/libbplib_bsl_security.so" "$stage" <<'PY_ENDPOINT'
"""Compare the shipped legacy endpoint's combined and single-BCB decisions."""
import ctypes
import cbor2
from pathlib import Path
import sys

bridge = ctypes.CDLL(sys.argv[1])
root = Path(sys.argv[2])
bridge.BPLib_BSL_SecurityInit.argtypes = [ctypes.c_void_p]
bridge.BPLib_BSL_SecurityTransform.argtypes = [
    ctypes.c_bool, ctypes.c_void_p, ctypes.c_size_t,
    ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
]

if bridge.BPLib_BSL_SecurityInit(bytes([6]) * 32) != 0:
    raise RuntimeError("could not initialize the verified legacy endpoint bridge")
try:
    for name, accept in [("single-bcb", True), ("combined", False)]:
        wire = (root / (name + ".cbor")).read_bytes()
        output = ctypes.create_string_buffer(17000)
        length = ctypes.c_size_t()
        result = bridge.BPLib_BSL_SecurityTransform(
            False, wire, len(wire), output, len(output), ctypes.byref(length)
        )
        if accept and (result != 0 or length.value == 0):
            raise RuntimeError("legacy endpoint failed the single-BCB positive control")
        if not accept and (result == 0 or length.value != 0):
            raise RuntimeError("legacy endpoint did not reject combined protection")
        print(f"Legacy endpoint {'accepted' if accept else 'rejected without output'} {name}")
finally:
    bridge.BPLib_BSL_SecurityClose()

bridge.BPLib_BSL_SecurityInitWithIntegrity.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
wire = (root / "combined.cbor").read_bytes()
for label, enc, integ, accept in [
    ("correct keys", 6, 5, True),
    ("wrong integrity key", 6, 4, False),
    ("wrong encryption key", 7, 5, False),
]:
    if bridge.BPLib_BSL_SecurityInitWithIntegrity(bytes([enc]) * 32, bytes([integ]) * 64) != 0:
        raise RuntimeError("could not initialize combined legacy endpoint policy")
    try:
        output = ctypes.create_string_buffer(17000)
        length = ctypes.c_size_t()
        result = bridge.BPLib_BSL_SecurityTransform(
            False, wire, len(wire), output, len(output), ctypes.byref(length)
        )
        if accept:
            if result != 0 or length.value == 0:
                raise RuntimeError("legacy endpoint failed Rust combined bundle with correct keys")
            decoded = cbor2.loads(output.raw[:length.value])
            original = cbor2.loads((root / "combined-plaintext.cbor").read_bytes())
            if decoded[0][:8] != original[0][:8] or decoded[-1][4] != original[-1][4] or len(decoded) != 2:
                raise RuntimeError("legacy combined endpoint changed the subject or payload")
        elif result == 0 or length.value != 0:
            raise RuntimeError(f"legacy endpoint released plaintext with {label}")
        print(f"Legacy combined endpoint {'accepted' if accept else 'rejected without output'} with {label}")
    finally:
        bridge.BPLib_BSL_SecurityClose()

if bridge.BPLib_BSL_SecurityInitWithIntegrity(bytes([6]) * 32, bytes([5]) * 64) != 0:
    raise RuntimeError("could not initialize legacy combined sender")
try:
    plain = (root / "combined-plaintext.cbor").read_bytes()
    output = ctypes.create_string_buffer(17000)
    length = ctypes.c_size_t()
    if bridge.BPLib_BSL_SecurityTransform(True, plain, len(plain), output, len(output), ctypes.byref(length)) != 0:
        raise RuntimeError("legacy combined sender could not seal the fixture")
    (root / "c-combined.cbor").write_bytes(output.raw[:length.value])
    for name, byte, size in [("enc", 6, 32), ("int", 5, 64), ("bad-enc", 7, 32), ("bad-int", 4, 64)]:
        (root / name).write_bytes(bytes([byte]) * size)
finally:
    bridge.BPLib_BSL_SecurityClose()
PY_ENDPOINT
        cargo build --locked --example lab_bpsec --target-dir "$stage/target"
        verifier="$stage/target/debug/examples/lab_bpsec"
        "$verifier" open-combined "$stage/enc" "$stage/int" "$stage/c-combined.cbor" "$stage/rust-opened.cbor"
        python3 - "$stage" <<'PY_PLAINTEXT'
"""Compare the primary and payload after independently removing C protection."""
import cbor2
from pathlib import Path
import sys

root = Path(sys.argv[1])
original = cbor2.loads((root / "combined-plaintext.cbor").read_bytes())
opened = cbor2.loads((root / "rust-opened.cbor").read_bytes())
if len(opened) != 2 or opened[0][:8] != original[0][:8] or opened[1][4] != original[1][4]:
    raise RuntimeError("Rust combined endpoint changed the subject or payload")
PY_PLAINTEXT
        for pair in 'bad-enc int' 'enc bad-int'; do
            read -r encryption integrity <<< "$pair"
            if "$verifier" open-combined "$stage/$encryption" "$stage/$integrity" "$stage/c-combined.cbor" "$stage/rejected.cbor"; then
                printf 'Rust unexpectedly accepted the C bundle with a wrong key\n' >&2
                exit 1
            fi
            test ! -e "$stage/rejected.cbor"
        done
        printf 'Rust recovered the C combined bundle payload and rejected both wrong keys\n'
        grep -F 'Legacy BPNode forwarded the combined BPSec bundle byte for byte' "$stage/probe.log"
    fi
    grep -F 'TCPCLv4 relay check passed on cFE application task' "$stage/probe.log"
    grep -F ': Exit Application RUST_STCP_APP Success.' "$stage/probe.log"
else
    "$stage/target/debug/examples/tcpcl_relay" "$port" | tee "$stage/probe.log"
fi
