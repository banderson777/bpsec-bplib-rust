#!/usr/bin/env bash
# Verify full-scope BIB delivery and rejection between native cFE tasks.
set -euo pipefail
if [[ $# != 2 && ( $# != 3 || $3 != combined ) ]]; then
    printf 'Usage: %s /path/to/core-cpu1 /path/to/sample_app.dir/flags.make [combined]\n' "$0" >&2
    exit 2
fi
core=$(realpath -e -- "$1")
flags=$(realpath -e -- "$2")
cd -- "$(dirname -- "$0")/.."

stage=$(mktemp -d "${TMPDIR:-/tmp}/cfs-bib-check.XXXXXX")
printf 'Evidence directory: %s\n' "$stage"
make -f examples/Makefile.cfs CFE_FLAGS="$flags" RUST_TARGET_DIR="$stage/target"
(umask 077
 head -c 64 /dev/urandom >"$stage/shared.key"
 head -c 64 /dev/urandom >"$stage/wrong.key")

encryption_env=()
if [[ $# == 3 ]]; then
    (umask 077; head -c 32 /dev/urandom >"$stage/encryption.key")
    encryption_env=(RUST_BPSEC_BCB_KEY_FILE="$stage/encryption.key")
fi

pids=()
# Reap the isolated cores once the checks finish or an assertion fails.
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT

for mode in accepted rejected; do
    for role in source destination; do
        runtime="$stage/$mode/$role"
        mkdir -p "$runtime/cf"
        cp -- "$core" "$runtime/core-cpu1"
        cp -- "$stage/target/rust_stcp_app.so" "$runtime/cf/"
        cp -- examples/cfs_stcp_app.scr "$runtime/cf/cfe_es_startup.scr"
    done
    destination_log="$stage/$mode/destination.log"
    source_log="$stage/$mode/source.log"
    (cd "$stage/$mode/destination" && exec env "${encryption_env[@]}" RUST_BPSEC_BIB_ROLE=destination \
        RUST_BPSEC_BIB_KEY_FILE="$stage/shared.key" \
        timeout --kill-after=2s 24s ./core-cpu1) >"$destination_log" 2>&1 &
    pids+=("$!")
    address=
    for ((attempt = 0; attempt < 200; attempt++)); do
        address=$(sed -n 's/^BIB destination listening on \(127\.0\.0\.1:[0-9]*\)$/\1/p' "$destination_log")
        [[ -n "$address" ]] && break
        sleep 0.05
    done
    [[ -n "$address" ]]

    source_role=source
    key="$stage/shared.key"
    if [[ "$mode" == rejected ]]; then
        source_role=source-expect-rejection
        key="$stage/wrong.key"
    fi
    (cd "$stage/$mode/source" && exec env "${encryption_env[@]}" RUST_BPSEC_BIB_ROLE="$source_role" \
        RUST_BPSEC_BIB_KEY_FILE="$key" RUST_BPSEC_BIB_PEER="$address" \
        timeout --kill-after=2s 24s ./core-cpu1) >"$source_log" 2>&1 &
    pids+=("$!")
    for ((attempt = 0; attempt < 240; attempt++)); do
        if grep -Fq 'Exit Application RUST_STCP_APP' "$source_log" &&
            grep -Fq 'Exit Application RUST_STCP_APP' "$destination_log"; then
            break
        fi
        sleep 0.05
    done
    grep -F ': Exit Application RUST_STCP_APP Success.' "$source_log"
    if [[ "$mode" == accepted ]]; then
        grep -F 'BIB destination delivered the verified payload' "$destination_log"
        grep -F 'BIB source received the verified payload' "$source_log"
        grep -F ': Exit Application RUST_STCP_APP Success.' "$destination_log"
    else
        grep -F 'BIB payload authentication failed' "$destination_log"
        grep -F 'BIB source received no payload after rejection' "$source_log"
        grep -F ': ErrExit Application RUST_STCP_APP' "$destination_log"
        if grep -Fq 'BIB destination delivered the verified payload' "$destination_log" ||
            grep -Fq ': Exit Application RUST_STCP_APP Success.' "$destination_log"; then
            exit 1
        fi
    fi
    cleanup
    pids=()
done
