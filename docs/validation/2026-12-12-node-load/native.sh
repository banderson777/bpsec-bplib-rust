#!/usr/bin/env bash
# Run sequentially after the timed load tests. Use freshly staged queues and
# an existing development checkout with the native C stack built.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
legacy=$(realpath -e "${1:?C integration checkout}")
native=$(realpath -e "${2:?native build directory}")
out=${3:?private directory for logs}
mkdir -m 700 "$out"
flags="$native/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make"
core="$native/install/cpu1/core-cpu1"
tool="$native/install/host/elf2cfetbl"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
export CARGO_TARGET_DIR="$PWD/target"
# Include the initial build and launch in these elapsed times.
echo 'case,status,wall_ms' > "$out/native.csv"
measure() {
    local id=$1 start status=pass
    shift
    start=$(date +%s%3N)
    timeout -k 8 240 "$@" > "$out/$id.log" 2>&1 || status=fail
    echo "$id,$status,$(( $(date +%s%3N) - start ))" | tee -a "$out/native.csv"
}
measure upgrade bash examples/check_sqlite_upgrade.sh
measure watchdog python3 docs/validation/2026-12-11-source-ack/watchdog.py
export RUST_BPNODE_MEMORY_BYTES=393216 BPNODE_PAUSE=0
measure stcp env BPNODE_TCPCL=0 bash examples/check_cfs_bpnode.sh "$core" "$flags" "$tool"
export BPNODE_STCP=0
measure age bash examples/check_cfs_bpnode_age.sh "$core" "$flags"
measure expiry-out bash examples/check_cfs_bpnode_expiration.sh "$core" "$flags"
measure expiry-in bash examples/check_cfs_bpnode_expiration.sh "$core" "$flags" inbound
measure legacy-source bash examples/check_cfs_bpnode_legacy_source.sh "$legacy" "$native" 45430 "$flags"
measure legacy-sink bash examples/check_cfs_bpnode_legacy.sh "$legacy" "$native" 45450 "$flags"
measure transit bash examples/check_cfs_bpnode_transit.sh "$legacy" "$native" 45470 "$flags"
if grep -q ',fail,' "$out/native.csv"; then exit 1; fi
