#!/usr/bin/env bash
# Verify a Rust STCP exchange between native cFE and a separate TCP peer.
set -euo pipefail

if [[ $# < 2 || $# > 3 ]]; then
    printf 'Usage: %s /path/to/core-cpu1 /path/to/sample_app.dir/flags.make [legacy-checkout]\n' "$0" >&2
    exit 2
fi
core=$(realpath -e -- "$1")
flags=$(realpath -e -- "$2")
legacy=
if [[ $# == 3 ]]; then
    legacy=$(realpath -e -- "$3")
fi
cd -- "$(dirname -- "$0")/.."

# Keep each run's evidence and build outputs independent of other runs.
stage=$(mktemp -d "${TMPDIR:-/tmp}/cfs-stcp-check.XXXXXX")
printf 'Smoke test directory: %s\n' "$stage"
target="$stage/target"
make -f examples/Makefile.cfs CFE_FLAGS="$flags" RUST_TARGET_DIR="$target"
if [[ -n "$legacy" ]]; then
    bplib="$legacy/bplib"
    qcbor="$legacy/BSL/deps/QCBOR"
    includes=(-I"$legacy/integration" -I"$qcbor/inc")
    for path in inc cla/inc ci/{eid,qm,mem,crc,time,rbt,em,cbor,pl}/inc \
        ci/{cbor,crc}/src version/inc aa/{arp,nc,as,fwp}/inc bpa/{ct,pi,ebp,pdb,bi,stor}/inc; do
        includes+=(-I"$bplib/$path")
    done
    "${CC:-cc}" -std=gnu99 -Wall -Wextra -pthread -ffunction-sections -fdata-sections \
        "${includes[@]}" examples/legacy_stcp_peer.c "$legacy/integration/bplib_tcp_cla.c" \
        "$bplib"/ci/cbor/src/bplib_cbor_{decode_bundle,decode_primary,decode_canonical,decode_types,crc,encode_bundle,encode_primary,encode_payload,encode_extension,encode_types}.c \
        "$bplib"/ci/{crc/src/bplib_crc,eid/src/bplib_eid,mem/src/bplib_mem}.c \
        "$qcbor"/src/{qcbor_decode,qcbor_encode,UsefulBuf,ieee754}.c -Wl,--gc-sections -Wl,--wrap=BPLib_MEM_BlockAlloc -lm -o "$target/legacy_stcp_peer"
    peer=("$target/legacy_stcp_peer" tests/fixtures/bpv7-primary-crc16.cbor)
else
    cargo build --locked --example cfs_stcp_peer --target-dir "$target"
    peer=("$target/debug/examples/cfs_stcp_peer")
fi
mkdir "$stage/cf"
cp -- "$core" "$stage/core-cpu1"
cp -- "$target/rust_stcp_app.so" "$stage/cf/"
cp -- examples/cfs_stcp_app.scr "$stage/cf/cfe_es_startup.scr"

: >"$stage/peer.log"
"${peer[@]}" >"$stage/peer.log" 2>&1 &
peer_pid=$!
# Reap the peer on an early failure as well as on success.
trap 'kill "$peer_pid" 2>/dev/null || true; wait "$peer_pid" 2>/dev/null || true' EXIT
address=
for ((attempt = 0; attempt < 100; attempt++)); do
    if IFS= read -r address <"$stage/peer.log" && [[ -n "$address" ]]; then
        break
    fi
    kill -0 "$peer_pid" 2>/dev/null || break
    sleep 0.02
done
if [[ ! "$address" =~ ^127\.0\.0\.1:[0-9]+$ ]]; then
    printf 'Peer did not report a loopback address. See %s/peer.log\n' "$stage" >&2
    exit 1
fi

status=0
(cd "$stage" && RUST_STCP_PEER="$address" timeout --kill-after=2s 6s ./core-cpu1) \
    >"$stage/core.log" 2>&1 || status=$?
if [[ "$status" != 0 && "$status" != 124 ]]; then
    printf 'cFE exited with status %s. See %s/core.log\n' "$status" "$stage" >&2
    exit 1
fi
wait "$peer_pid"
trap - EXIT

# A core timeout is expected because cFE stays up after the smoke app exits.
grep -F 'STCP peer verified request and sent response' "$stage/peer.log"
grep -F 'STCP loopback exchange passed' "$stage/core.log"
grep -F 'Exit Application RUST_STCP_APP Success' "$stage/core.log"
grep -F 'entering OPERATIONAL state' "$stage/core.log"
