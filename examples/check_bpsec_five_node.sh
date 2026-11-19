#!/usr/bin/env bash
# Run a Rust cFE source and four legacy BPNode processes on loopback.
set -euo pipefail
if [[ $# != 5 && $# != 6 ]]; then
    printf 'Usage: %s LEGACY_CHECKOUT LEGACY_NATIVE_BUILD PORT_BASE CORE CFE_FLAGS [wrong-key]\n' "$0" >&2
    exit 2
fi
legacy=$(realpath -e -- "$1")
build=$(realpath -e -- "$2")
base=$3
core=$(realpath -e -- "$4")
flags=$(realpath -e -- "$5")
mode=${6:-baseline}
if [[ "$mode" != baseline && "$mode" != wrong-key ]]; then
    printf 'Expected baseline or wrong-key
' >&2
    exit 2
fi
if [[ ! "$base" =~ ^[1-9][0-9]{3,4}$ ]] || (( base < 1024 || base > 65530 )); then
    exit 2
fi
cd -- "$(dirname -- "$0")/.."
stage=$(mktemp -d "${TMPDIR:-/tmp}/bpsec-five-node.XXXXXX")
printf 'Evidence directory: %s\n' "$stage"
make -f examples/Makefile.cfs CFE_FLAGS="$flags" RUST_TARGET_DIR="$stage/target"
mkdir -p "$stage/segments" "$stage/source/cf"
printf 'Rust BPSec five-node fixture %s\n' "$(basename "$stage")" >"$stage/segments/segment-000000.ts"
python3 "$legacy/demo/five_node.py" prepare --build-dir "$build" --run-dir "$stage/run" --segment-dir "$stage/segments"
if [[ "$mode" == wrong-key ]]; then
    # Change only the isolated Rust source's key; the legacy sink retains its run key.
    python3 - "$stage/run/node1/video.key" <<'PY_WRONG_KEY'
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
for node in 5 4 3 2; do
    timeout --kill-after=2s 35s python3 "$legacy/demo/five_node.py" node --run-dir "$stage/run" \
        --node "$node" --port-base "$base" >"$stage/node$node.log" 2>&1 &
    pids+=("$!")
done

status=0
(cd "$stage/source" && RUST_BPSEC_SOURCE_DIR="$stage/run/node1" RUST_BPSEC_RELAY_PORT="$((base + 2))" \
    timeout --kill-after=2s 18s ./core-cpu1) >"$stage/source.log" 2>&1 || status=$?
[[ "$status" == 0 || "$status" == 124 ]]
grep -F 'protected source completed on cFE application task' "$stage/source.log"
grep -F ': Exit Application RUST_STCP_APP Success.' "$stage/source.log"
if [[ "$mode" == wrong-key ]]; then
    grep -F 'DEMO security rejected bundle at node=5' "$stage/node5.log"
    if [[ -e "$stage/run/node5/output/complete" ]] ||
        compgen -G "$stage/run/node5/output/ground-*.ts" >/dev/null; then
        printf 'Legacy sink published output with a wrong source key
' >&2
        exit 1
    fi
    printf 'Legacy sink rejected the Rust wrong-key transfer without publishing output
'
    exit 0
fi
python3 "$legacy/demo/five_node.py" verify --run-dir "$stage/run" --timeout 8
cmp "$stage/segments/segment-000000.ts" "$stage/run/node5/output/ground-000000.ts"
