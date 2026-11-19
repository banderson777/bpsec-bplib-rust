#!/usr/bin/env bash
# Verify legacy application ingress and sink publication across Rust TCPCLv4.
set -euo pipefail
if [[ $# != 3 ]]; then
    printf 'Usage: %s LEGACY_CHECKOUT LEGACY_NATIVE_BUILD PORT_BASE\n' "$0" >&2
    exit 2
fi
legacy=$(realpath -e -- "$1")
build=$(realpath -e -- "$2")
base=$3
if [[ ! "$base" =~ ^[1-9][0-9]{3,4}$ ]] || (( base < 1024 || base > 65530 )); then
    printf 'Expected a port base in 1024..65530\n' >&2
    exit 2
fi
cd -- "$(dirname -- "$0")/.."
repo=$PWD
stage=$(mktemp -d "${TMPDIR:-/tmp}/bpnode-endpoints.XXXXXX")
printf 'Evidence directory: %s\n' "$stage"
run="$stage/run"
cargo build --locked --example tcpcl_legacy_source --example tcpcl_probe --example legacy_sink_bundle --target-dir "$stage/target"
mkdir "$stage/segments"
printf 'Legacy application payload %s\n' "$(basename "$stage")" >"$stage/segments/segment-000000.ts"
python3 "$legacy/demo/five_node.py" prepare --build-dir "$build" --run-dir "$run" --segment-dir "$stage/segments"

# Source plaintext mode is confined to this isolated fixture run.
BPNODE_DEMO_OMIT_BCB=1 timeout --kill-after=2s 20s python3 "$legacy/demo/five_node.py" node \
    --run-dir "$run" --node 1 --port-base "$base" >"$stage/node1.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
"$stage/target/debug/examples/tcpcl_legacy_source" "$((base + 2))" \
    "$run/node1/input/00000000.adu" "$stage/plain.cbor" | tee "$stage/source.log"
kill "$pid" 2>/dev/null || true
wait "$pid" 2>/dev/null || true

printf 'Rust application payload %s\n' "$(basename "$stage")" >"$stage/rust-payload.ts"
"$stage/target/debug/examples/legacy_sink_bundle" "$run/node5/session" \
    "$stage/rust-payload.ts" "$stage/rust-plain.cbor"

export LD_LIBRARY_PATH="$build/integration:$legacy/BSL/build/default/src:$legacy/BSL/testroot/usr/lib/x86_64-linux-gnu:${LD_LIBRARY_PATH:-}"
(cd "$stage" && python3 "$repo/examples/protect_legacy_bundle.py" \
    "$build/integration/libbplib_bsl_security.so" "$run/node5/video.key" rust-plain.cbor protected.cbor) >"$stage/protection.log" 2>&1
timeout --kill-after=2s 20s python3 "$legacy/demo/five_node.py" node \
    --run-dir "$run" --node 5 --port-base "$base" >"$stage/node5.log" 2>&1 &
pid=$!
for ((attempt = 0; attempt < 40; attempt++)); do
    if "$stage/target/debug/examples/tcpcl_probe" "127.0.0.1:$((base + 5))" ipn:50.0 \
        "$stage/protected.cbor" >"$stage/sink.log" 2>&1; then
        break
    fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
done
grep -F 'transfer 1 acknowledged' "$stage/sink.log"
for ((attempt = 0; attempt < 50; attempt++)); do
    [[ -f "$run/node5/output/ground-000000.ts" ]] && break
    sleep 0.1
done
cmp "$stage/rust-payload.ts" "$run/node5/output/ground-000000.ts"
printf 'Legacy BPNode sink published the exact Rust-generated application payload\n'
