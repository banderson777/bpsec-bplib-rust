#!/usr/bin/env bash
# Boot the native cFE core and exercise Rust BPNode through the Software Bus.
set -euo pipefail
if [[ $# != 2 && $# != 3 ]]; then
    echo "Usage: bash $0 CORE_CPU1 BPNODE_FLAGS_MAKE [ELF2CFETBL]" >&2
    exit 2
fi
core=$(realpath -e "$1")
flags=$(realpath -e "$2")
tool=
if [[ $# == 3 ]]; then tool=$(realpath -e "$3"); fi
cd -- "$(dirname -- "$0")/.."
stage=$(mktemp -d)
echo "Smoke test directory: $stage"
make -f examples/Makefile.cfs cfs_bpnode_app CFE_FLAGS="$flags" BPNODE_FLAGS="-DRUST_BPNODE_SMOKE -DRUST_BPNODE_CONTACT_SMOKE -DRUST_BPNODE_ADU_MID=0x19F0 -DRUST_BPNODE_SOURCE=42 -DRUST_BPNODE_DEST=43 -DRUST_BPNODE_DELIVERY_MID=0x19F1 -DRUST_BPNODE_ALT_ADU_MID=0x19F2 -DRUST_BPNODE_ALT_DEST=44"
mkdir "$stage/cf"
route_env=()
primary=43
alternate=44
if [[ -n "$tool" ]]; then
    make -f examples/Makefile.cfs cfs_bpnode_route CFE_FLAGS="$flags" ELF2CFETBL="$tool" \
        RUST_TARGET_DIR="$stage" BPNODE_FLAGS="-DRUST_BPNODE_SOURCE=51 -DRUST_BPNODE_DEST=52 -DRUST_BPNODE_ALT_DEST=53"
    cp "$stage/rust_bp_route.tbl" "$stage/cf/"
    make -f examples/Makefile.cfs cfs_bpnode_route CFE_FLAGS="$flags" ELF2CFETBL="$tool" \
        RUST_TARGET_DIR="$stage" BPNODE_FLAGS="-DRUST_BPNODE_SOURCE=61 -DRUST_BPNODE_DEST=62 -DRUST_BPNODE_ALT_DEST=30064771135ULL"
    cp "$stage/rust_bp_route.tbl" "$stage/cf/bp_update.tbl"
    primary=52
    alternate=53
    route_env=(RUST_BPNODE_ROUTE_FILE=/cf/rust_bp_route.tbl)
fi
cp "$core" "$stage/core-cpu1"
cp target/rust_bpnode_app.so "$stage/cf/"
cp target/rust_bpnode_app.so "$stage/cf/bp_smoke.so"
cp examples/cfs_bpnode_app.scr "$stage/cf/cfe_es_startup.scr"
echo 'CFE_APP, bp_smoke, RustBp_SmokeMain, BP_SMOKE, 60, 65536, 0x0, 0;' >> "$stage/cf/cfe_es_startup.scr"
address=$(python3 - <<'PYCODE'
import socket

import os
with socket.socket(type=socket.SOCK_DGRAM if os.getenv("BP_TEST_LTP") or os.getenv("BP_TEST_EPP") else socket.SOCK_STREAM) as sock:
    sock.bind(("127.0.0.1", 0))
    print("127.0.0.1:" + str(sock.getsockname()[1]))
PYCODE
)
# A direct EPP channel binds both endpoints. LTP instead uses ephemeral
# source ports and the configured engine IDs, including over EPP.
link_env=()
peer=$address
relay=${BP_TEST_EPP_RELAY:-}
if [[ ${BP_TEST_EPP:-} == 1 ]]; then
    link_env+=(RUST_BPNODE_EPP=1)
elif [[ -n $relay ]]; then
    echo 'Set BP_TEST_EPP=1 for the EPP relay' >&2
    exit 2
fi
if [[ ${BP_TEST_LTP:-} == 1 ]]; then
    relay=${BP_TEST_LTP_RELAY:-}
    link_env+=(RUST_BPNODE_LTP_ENGINE_ID=2097153 RUST_BPNODE_LTP_PEER_IP=127.0.0.1)
    if [[ -n $relay ]]; then
        link_env+=(RUST_BPNODE_LTP_PEER_ID=2097154)
    else
        link_env+=(RUST_BPNODE_LTP_PEER_ID=2097153)
    fi
fi
if [[ -n $relay ]]; then
    "$relay" "${address##*:}" > "$stage/relay.log" &
    relay_pid=$!
    for _ in {1..100}; do
        if grep -q '^port ' "$stage/relay.log"; then break; fi
        sleep 0.02
    done
    peer=127.0.0.1:$(awk '/^port /{print $2}' "$stage/relay.log")
fi
(cd "$stage" && env "${route_env[@]}" "${link_env[@]}" RUST_BPNODE_LISTEN="$address" RUST_BPNODE_PEER="$peer" \
    timeout --kill-after=2s 10s ./core-cpu1 >core.log 2>&1) || test "$?" = 124
if [[ -n ${relay_pid:-} ]]; then wait "$relay_pid"; cat "$stage/relay.log"; fi
grep -F 'RUST_BPNODE: command pipe ready' "$stage/core.log"
grep -F 'RUST_BPNODE: Software Bus housekeeping smoke passed' "$stage/core.log"
grep -F 'RUST_BPNODE: Software Bus delivery smoke passed' "$stage/core.log"
grep -F 'RUST_BPNODE: opened previously closed contacts' "$stage/core.log"
grep -F 'RUST_BPNODE: held traffic before scheduled start' "$stage/core.log"
grep -F 'RUST_BPNODE: route table smoke passed' "$stage/core.log"
if [[ -n "$tool" ]]; then
    grep -F 'RUST_BPNODE: activated route contact telemetry passed' "$stage/core.log"
fi
grep -F "RUST_BPNODE: ADU queued for IPN node $primary" "$stage/core.log"
grep -F "RUST_BPNODE: ADU queued for IPN node $alternate" "$stage/core.log"
# Reuse both databases and verify the increment through the native telemetry packet.
(cd "$stage" && env "${route_env[@]}" RUST_BPNODE_SMOKE_RESTART=1 RUST_BPNODE_ADU_LIFETIME_MS=0 \
    timeout --kill-after=2s 5s ./core-cpu1 >restart.log 2>&1) || test "$?" = 124
grep -F 'RUST_BPNODE: restart counter telemetry passed' "$stage/restart.log"
python3 - "$stage" <<'PYCODE'
from pathlib import Path
import sqlite3
import sys

stage = Path(sys.argv[1])
with sqlite3.connect(stage / "rust-bpnode.db") as db:
    if db.execute("SELECT value FROM node_boot_era WHERE id = 1").fetchone() != (2,):
        raise SystemExit("Expected the second boot era to be durable")
    if db.execute("SELECT COUNT(*), COUNT(frame) FROM records").fetchone() != (3, 0):
        raise SystemExit("Expected three acknowledged outbound records")
with sqlite3.connect(stage / "rust-bpnode-in.db") as db:
    if db.execute("SELECT COUNT(*), COUNT(frame) FROM records").fetchone() != (3, 0):
        raise SystemExit("Expected three retained inbound identities with no pending payloads")
print("Verified durable transport, exact Software Bus delivery, and queue release")
PYCODE
