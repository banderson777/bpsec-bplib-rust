#!/usr/bin/env bash
# Run a Rust cFE source and four legacy BPNode processes on loopback.
set -euo pipefail
if [[ $# != 5 && $# != 6 ]]; then
    printf 'Usage: %s LEGACY_CHECKOUT LEGACY_NATIVE_BUILD PORT_BASE CORE CFE_FLAGS [wrong-key|restart-sink|restart-source|observe-custody|reclaim-custody|withhold-custody|rust-relay|rust-relay-storage-fail|restart-rust-relay]\n' "$0" >&2
    exit 2
fi
legacy=$(realpath -e -- "$1")
build=$(realpath -e -- "$2")
base=$3
core=$(realpath -e -- "$4")
flags=$(realpath -e -- "$5")
mode=${6:-baseline}
if [[ "$mode" != baseline && "$mode" != wrong-key && "$mode" != restart-sink && "$mode" != restart-source && "$mode" != observe-custody && "$mode" != reclaim-custody && "$mode" != withhold-custody && "$mode" != rust-relay && "$mode" != rust-relay-storage-fail && "$mode" != restart-rust-relay ]]; then
    printf 'Expected baseline, wrong-key, restart-sink, restart-source, observe-custody, reclaim-custody, withhold-custody, rust-relay, rust-relay-storage-fail, or restart-rust-relay\n' >&2
    exit 2
fi
if [[ ! "$base" =~ ^[1-9][0-9]{3,4}$ ]] || (( base < 1024 || base > 65530 )); then
    exit 2
fi
chunk=${RUST_BPSEC_CHUNK_BYTES:-4096}
if [[ ! "$chunk" =~ ^[1-9][0-9]{0,3}$ ]] || (( chunk > 4096 )); then
    echo 'RUST_BPSEC_CHUNK_BYTES must be 1..4096' >&2
    exit 2
fi
cd -- "$(dirname -- "$0")/.."
stage=$(mktemp -d "${TMPDIR:-/tmp}/bpsec-five-node.XXXXXX")
printf 'Evidence directory: %s\n' "$stage"
make -f examples/Makefile.cfs CFE_FLAGS="$flags" RUST_TARGET_DIR="$stage/target"
mkdir -p "$stage/segments" "$stage/source/cf"
printf 'Rust BPSec five-node fixture %s\n' "$(basename "$stage")" >"$stage/segments/segment-000000.ts"
python3 "$legacy/demo/five_node.py" prepare --build-dir "$build" --run-dir "$stage/run" --segment-dir "$stage/segments" --chunk-bytes "$chunk"
record_count=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["records"])' "$stage/run/manifest.json")
combined=${BPSEC_TEST_COMBINED:-0}
if [[ "$combined" == 1 ]]; then
    case "$mode" in
        baseline|wrong-key|restart-sink|restart-source) ;;
        *) printf 'Combined source supports baseline, wrong-key, restart-sink and restart-source only\n' >&2; exit 2 ;;
    esac
    (umask 077; head -c 64 /dev/urandom >"$stage/integrity.key")
fi
if [[ "$mode" == wrong-key ]]; then
    # Flip the sink key for combined runs and retain the historical BCB-only fixture.
    key_node=node1
    if [[ "$combined" == 1 ]]; then key_node=node5; fi
    python3 - "$stage/run/$key_node/video.key" <<'PY_WRONG_KEY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
key = bytearray(path.read_bytes())
key[0] ^= 1
path.write_bytes(key)
PY_WRONG_KEY
fi
cp -- "$core" "$stage/source/core-cpu1"
cp -- "$stage/target/rust_stcp_app.so" "$stage/source/cf/"
cp -- examples/cfs_stcp_app.scr "$stage/source/cf/cfe_es_startup.scr"

pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT
legacy_window=55
source_window=34
if [[ "$mode" == withhold-custody ]]; then
    legacy_window=75
    source_window=18
fi
nodes=(5 4 3 2)
if [[ "$mode" == rust-relay || "$mode" == rust-relay-storage-fail || "$mode" == restart-rust-relay ]]; then
    nodes=(5 4 2)
    legacy_window=80
    source_window=50
    mkdir "$stage/relay"
    cp -- "$stage/source/core-cpu1" "$stage/relay/"
    cp -r -- "$stage/source/cf" "$stage/relay/"
    relay_env=(RUST_BPSEC_RELAY_STORE="$stage/relay-store" RUST_BPSEC_PORT_BASE="$base" RUST_BPSEC_RELAY_COUNT="$record_count")
    if [[ "$mode" == restart-rust-relay ]]; then
        legacy_window=130
        source_window=70
        relay_env+=(RUST_BPSEC_RELAY_GATE="$stage/release-first-relay")
    fi
    (cd "$stage/relay" && exec env "${relay_env[@]}" timeout --kill-after=2s 90s ./core-cpu1) \
        >"$stage/rust-relay.log" 2>&1 &
    relay_pid=$!
    pids+=("$relay_pid")
fi
for node in "${nodes[@]}"; do
    fault=()
    if [[ "$combined" == 1 && "$node" == 5 ]]; then
        fault+=(BPNODE_DEMO_SECURITY_PROFILE=experimental-combined BPNODE_DEMO_BIB_KEY_FILE="$stage/integrity.key")
    fi
    if [[ "$mode" == withhold-custody && "$node" == 2 ]]; then
        fault=(BPNODE_DEMO_HOLD_CCS_UNTIL="$stage/release-custody-signal")
    fi
    env "${fault[@]}" timeout --kill-after=2s "${legacy_window}s" python3 "$legacy/demo/five_node.py" node --run-dir "$stage/run" \
        --node "$node" --port-base "$base" >"$stage/node$node.log" 2>&1 &
    pids+=("$!")
done

# Wait for the downstream route before injecting a non-custodial source fixture.
ready_nodes=(4 3 2)
if [[ "$mode" == rust-relay || "$mode" == rust-relay-storage-fail || "$mode" == restart-rust-relay ]]; then ready_nodes=(4 2); fi
for node in "${ready_nodes[@]}"; do
    for ((attempt = 0; attempt < 100; attempt++)); do
        grep -Fq "DEMO node=$node contact=1 started" "$stage/node$node.log" && break
        sleep 0.05
    done
    grep -F "DEMO node=$node contact=1 started" "$stage/node$node.log"
done

if [[ "$mode" == rust-relay-storage-fail ]]; then
    # Fail real filesystem operations after node 3 has opened the queue.
    mv -- "$stage/relay-store" "$stage/relay-store-offline"
    printf 'simulated unavailable relay queue\n' >"$stage/relay-store"
fi

source_env=(RUST_BPSEC_SOURCE_DIR="$stage/run/node1" RUST_BPSEC_RELAY_PORT="$((base + 2))")
if [[ "$combined" == 1 ]]; then
    source_env+=(RUST_BPSEC_EXPERIMENTAL_COMBINED=1 RUST_BPSEC_BIB_KEY_FILE="$stage/integrity.key")
fi
if [[ "$mode" == observe-custody ]]; then
    source_env+=(RUST_BPSEC_OBSERVE_CUSTODY=1)
elif [[ "$mode" == reclaim-custody || "$mode" == withhold-custody || "$mode" == rust-relay || "$mode" == rust-relay-storage-fail || "$mode" == restart-rust-relay ]]; then
    source_env+=(RUST_BPSEC_RECLAIM_CUSTODY=1)
fi
if [[ "$mode" == restart-sink || "$mode" == restart-source || "$mode" == restart-rust-relay ]]; then
    source_env+=(RUST_BPSEC_SOURCE_GATE="$stage/release-source")
fi
(cd "$stage/source" && exec env "${source_env[@]}" timeout --kill-after=2s "${source_window}s" ./core-cpu1) \
    >"$stage/source.log" 2>&1 &
source_pid=$!
sink_pid=${pids[0]}
pids+=("$source_pid")

if [[ "$mode" == restart-sink || "$mode" == restart-source ]]; then
    receipt_dir="$stage/run/node5/receipts"
    for ((attempt = 0; attempt < 160; attempt++)); do
        compgen -G "$receipt_dir/*.adu" >/dev/null && break
        sleep 0.05
    done
    receipts=("$receipt_dir/"*.adu)
    [[ ${#receipts[@]} == 1 && -f "${receipts[0]}" && ! -e "$stage/run/node5/output/complete" ]]
    sha256sum -- "${receipts[0]}" >"$stage/restart-checkpoint.sha256"
fi
if [[ "$mode" == restart-source ]]; then
    sha256sum -- "$stage/run/node1/protected-outbox/00000000.cbor" >"$stage/outbox-checkpoint.sha256"
    kill "$source_pid"
    wait "$source_pid" || true
    [[ ! -e "$stage/run/node5/output/complete" ]]
    mv -- "$stage/source.log" "$stage/source-before-restart.log"
    touch "$stage/release-source"
    # Use an independent cFE runtime directory for the new process instance.
    mkdir "$stage/restarted-source"
    cp -- "$stage/source/core-cpu1" "$stage/restarted-source/"
    cp -r -- "$stage/source/cf" "$stage/restarted-source/"
    (cd "$stage/restarted-source" && exec env "${source_env[@]}" timeout --kill-after=2s 20s ./core-cpu1) \
        >"$stage/source.log" 2>&1 &
    source_pid=$!
    pids[-1]=$source_pid
elif [[ "$mode" == restart-sink ]]; then
    sink_restart_env=()
    if [[ "$combined" == 1 ]]; then
        sink_restart_env+=(BPNODE_DEMO_SECURITY_PROFILE=experimental-combined BPNODE_DEMO_BIB_KEY_FILE="$stage/integrity.key")
    fi
    kill "$sink_pid"
    wait "$sink_pid" || true
    timeout --kill-after=2s 55s env "${sink_restart_env[@]}" python3 "$legacy/demo/five_node.py" node --run-dir "$stage/run" \
        --node 5 --port-base "$base" >"$stage/node5-restart.log" 2>&1 &
    pids[0]=$!
    for ((attempt = 0; attempt < 120; attempt++)); do
        grep -Fq 'DEMO node=5 contact=0 started' "$stage/node5-restart.log" && break
        sleep 0.05
    done
    grep -F 'DEMO node=5 contact=0 started' "$stage/node5-restart.log"
    # The sink can finish its handshake before the upstream relay publishes
    # its own contact state. Keep EOF gated until both sides are ready.
    for ((attempt = 0; attempt < 120; attempt++)); do
        count=$(grep -Fc 'DEMO node=4 contact=1 started' "$stage/node4.log" || true)
        (( count >= 2 )) && break
        sleep 0.05
    done
    (( count >= 2 ))
    sha256sum --check "$stage/restart-checkpoint.sha256"
    [[ ! -e "$stage/run/node5/output/complete" ]]
    touch "$stage/release-source"
fi

if [[ "$mode" == restart-rust-relay ]]; then
    source_marker="$stage/run/node1/protected-outbox/00000000.accepted"
    for ((attempt = 0; attempt < 400; attempt++)); do
        if grep -Fq 'Rust relay persisted sequence 0 and sent upstream acceptance' "$stage/rust-relay.log" &&
            test -s "$source_marker"; then
            break
        fi
        if grep -Fq 'RUST_STCP_APP: Rust work step failed' "$stage/source.log"; then
            break
        fi
        sleep 0.05
    done
    if ! grep -F 'Rust relay persisted sequence 0 and sent upstream acceptance' "$stage/rust-relay.log" ||
        ! test -s "$source_marker"; then
        printf 'Relay restart checkpoint failed before any process was restarted. Evidence is in %s\n' "$stage" >&2
        tail -n 15 "$stage/source.log" "$stage/rust-relay.log" >&2
        exit 1
    fi
    records=("$stage/relay-store/"*.pending)
    [[ ${#records[@]} == 1 && -s "${records[0]}" ]]
    test ! -e "$stage/run/node5/output/ground-000000.ts"
    accepted_record=${records[0]%.pending}.accepted
    pending_hash=$(sha256sum "${records[0]}")
    pending_hash=${pending_hash%% *}
    kill "$source_pid" "$relay_pid"
    wait "$source_pid" || true
    wait "$relay_pid" || true
    mv -- "$stage/rust-relay.log" "$stage/rust-relay-before-restart.log"
    mv -- "$stage/source.log" "$stage/source-before-relay-restart.log"
    mkdir "$stage/restarted-relay"
    cp -- "$stage/relay/core-cpu1" "$stage/restarted-relay/"
    cp -r -- "$stage/relay/cf" "$stage/restarted-relay/"
    (cd "$stage/restarted-relay" && exec env RUST_BPSEC_RELAY_STORE="$stage/relay-store" \
        RUST_BPSEC_PORT_BASE="$base" RUST_BPSEC_RELAY_COUNT="$record_count" timeout --kill-after=2s 85s ./core-cpu1) \
        >"$stage/rust-relay.log" 2>&1 &
    pids[0]=$!
    for ((attempt = 0; attempt < 480; attempt++)); do
        grep -Fq 'Rust relay closed custody for sequence 0' "$stage/rust-relay.log" && break
        sleep 0.05
    done
    grep -F 'Rust relay recovered pending sequence 0' "$stage/rust-relay.log"
    grep -F 'Rust relay closed custody for sequence 0' "$stage/rust-relay.log"
    printf '%s  %s\n' "$pending_hash" "$accepted_record" | sha256sum --check
    touch "$stage/release-source"
    mkdir "$stage/restarted-source"
    cp -- "$stage/source/core-cpu1" "$stage/restarted-source/"
    cp -r -- "$stage/source/cf" "$stage/restarted-source/"
    (cd "$stage/restarted-source" && exec env "${source_env[@]}" timeout --kill-after=2s 34s ./core-cpu1) \
        >"$stage/source.log" 2>&1 &
    source_pid=$!
    pids[-1]=$source_pid
fi

if [[ "$mode" == rust-relay-storage-fail ]]; then
    for ((attempt = 0; attempt < 300; attempt++)); do
        grep -Fq 'relay store could not check retry sequence 0 (NotADirectory)' "$stage/rust-relay.log" && break
        sleep 0.05
    done
    grep -F 'relay store could not check retry sequence 0 (NotADirectory)' "$stage/rust-relay.log"
    test -z "$(find "$stage/relay-store-offline" -type f -print -quit)"
    test ! -e "$stage/run/node5/output/complete"
    if compgen -G "$stage/run/node5/output/ground-*.ts" >/dev/null; then
        printf 'Sink published despite Rust relay storage failure\n' >&2
        exit 1
    fi
    python3 - "$stage/run/node2/bplib-storage.db" <<'PY_CHECK_UPSTREAM'
from pathlib import Path
import sqlite3
import sys

with sqlite3.connect(Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True, timeout=2) as database:
    count = database.execute(
        "SELECT count(*) FROM bundle_data WHERE is_custodial=1"
    ).fetchone()[0]
if count < 1:
    raise SystemExit("legacy node 2 lost its custodial copy")
print(f"Legacy node 2 retained {count} custodial bundle(s)")
PY_CHECK_UPSTREAM
    printf 'Rust relay storage failure withheld custody and blocked sink publication\n'
    exit 0
fi

status=0
wait "$source_pid" || status=$?
[[ "$status" == 0 || "$status" == 124 ]]
if [[ "$mode" == withhold-custody ]]; then
    grep -F 'DEMO fault injection: held CCS at node=2' "$stage/node2.log"
    grep -F 'custody signal deadline expired' "$stage/source.log"
    grep -F 'RUST_STCP_APP: Rust work step failed' "$stage/source.log"
    outbox="$stage/run/node1/protected-outbox"
    test -s "$outbox/00000000.cbor"
    test ! -e "$outbox/00000000.accepted"
    test ! -e "$outbox/00000001.cbor"
    test ! -e "$stage/run/node5/output/complete"
    printf 'Source retained the protected bundle without a custody acceptance\n'
    retained_hash=$(sha256sum "$outbox/00000000.cbor")
    retained_hash=${retained_hash%% *}
    mv -- "$stage/source.log" "$stage/source-withheld.log"
    touch "$stage/release-custody-signal"
    mkdir "$stage/custody-retry"
    cp -- "$stage/source/core-cpu1" "$stage/custody-retry/"
    cp -r -- "$stage/source/cf" "$stage/custody-retry/"
    status=0
    (cd "$stage/custody-retry" && exec env "${source_env[@]}" timeout --kill-after=2s 34s ./core-cpu1) \
        >"$stage/source.log" 2>&1 || status=$?
    [[ "$status" == 0 || "$status" == 124 ]]
    grep -F 'Legacy relay accepted custody sequence 0' "$stage/source.log"
    grep -F 'Legacy relay accepted custody sequence 1' "$stage/source.log"
    marker_hash=$(tail -c 32 "$outbox/00000000.accepted" | od -An -v -tx1 | tr -d ' \n')
    [[ "$marker_hash" == "$retained_hash" ]]
    test ! -e "$outbox/00000000.cbor"
    test ! -e "$outbox/00000001.cbor"
    printf 'Restarted source recovered custody and reclaimed the original protected bytes\n'

fi
grep -F 'protected source completed on cFE application task' "$stage/source.log"
grep -F ': Exit Application RUST_STCP_APP Success.' "$stage/source.log"
if [[ "$mode" == wrong-key ]]; then
    for ((attempt = 0; attempt < 100; attempt++)); do
        grep -Fq 'DEMO security rejected bundle at node=5' "$stage/node5.log" && break
        sleep 0.05
    done
    grep -F 'DEMO security rejected bundle at node=5' "$stage/node5.log"
    if [[ -e "$stage/run/node5/output/complete" ]] ||
        compgen -G "$stage/run/node5/receipts/*.adu" >/dev/null ||
        compgen -G "$stage/run/node5/output/ground-*.ts" >/dev/null; then
        printf 'Legacy sink published output with a wrong source key
' >&2
        exit 1
    fi
    printf 'Legacy sink rejected the wrong-key transfer without publishing output
'
    exit 0
fi
python3 "$legacy/demo/five_node.py" verify --run-dir "$stage/run" --timeout 8
cmp "$stage/segments/segment-000000.ts" "$stage/run/node5/output/ground-000000.ts"
if [[ "$mode" == restart-sink ]]; then
    grep -F 'DEMO complete:' "$stage/node5-restart.log"
    printf 'Legacy sink completed after restarting with a persisted receipt\n'
fi
if [[ "$mode" == restart-source ]]; then
    sha256sum --check "$stage/restart-checkpoint.sha256"
    sha256sum --check "$stage/outbox-checkpoint.sha256"
    printf 'Restarted Rust source replayed the staged ADUs and completed delivery\n'
fi
if [[ "$mode" == observe-custody || "$mode" == reclaim-custody ]]; then
    grep -F 'Legacy relay accepted custody sequence 0' "$stage/source.log"
    grep -F 'Legacy relay accepted custody sequence 1' "$stage/source.log"
    for ((index=0; index<record_count; index++)); do
        printf -v sequence "%08d" "$index"
        test -s "$stage/run/node1/protected-outbox/$sequence.accepted"
        if [[ "$mode" == reclaim-custody ]]; then
            test ! -e "$stage/run/node1/protected-outbox/$sequence.cbor"
        else
            test -f "$stage/run/node1/protected-outbox/$sequence.cbor"
        fi
    done
    # Restart only the source. A fully accepted outbox requires no TCP contact.
    mkdir "$stage/custody-recovery"
    cp -- "$stage/source/core-cpu1" "$stage/custody-recovery/"
    cp -r -- "$stage/source/cf" "$stage/custody-recovery/"
    status=0
    (cd "$stage/custody-recovery" && exec env "${source_env[@]}" timeout --kill-after=2s 6s ./core-cpu1) \
        >"$stage/custody-recovery.log" 2>&1 || status=$?
    [[ "$status" == 0 || "$status" == 124 ]]
    grep -F 'Restored custody acceptance for sequence 0' "$stage/custody-recovery.log"
    grep -F 'Restored custody acceptance for sequence 1' "$stage/custody-recovery.log"
    grep -F 'Rust cFE source sent 0 protected ADUs' "$stage/custody-recovery.log"
    grep -F ': Exit Application RUST_STCP_APP Success.' "$stage/custody-recovery.log"
    if [[ "$mode" == reclaim-custody ]]; then
        test ! -e "$stage/run/node1/protected-outbox/00000000.cbor"
        test ! -e "$stage/run/node1/protected-outbox/00000001.cbor"
    fi

fi


if [[ "$mode" == rust-relay || "$mode" == restart-rust-relay ]]; then
    grep -F 'Rust relay closed custody for sequence 0' "$stage/rust-relay.log"
    grep -F 'Rust relay closed custody for sequence 1' "$stage/rust-relay.log"
    grep -F ': Exit Application RUST_STCP_APP Success.' "$stage/rust-relay.log"
    test "$(find "$stage/relay-store" -name '*.accepted' -type f | wc -l)" = "$record_count"
    test "$(find "$stage/relay-store" -name '*.pending' -type f | wc -l)" = 0
fi
if [[ "$mode" == restart-rust-relay ]]; then
    grep -F 'Restored custody acceptance for sequence 0' "$stage/source.log"
    grep -F "Rust cFE source sent $((record_count - 1)) protected ADUs" "$stage/source.log"
fi
