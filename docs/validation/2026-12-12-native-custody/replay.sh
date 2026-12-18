#!/usr/bin/env bash
# Repeat two oppositely ordered disk pairs in private directories.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
umask 077
audit_only=false
build_only=false
writers=false
if [[ ${1:-} == --writers ]]; then
    shift
    [[ ${1:-} == --build-only ]] || { echo 'Use --writers --build-only then writer_study.py'; exit 1; }
    writers=true
fi
if [[ ${1:-} == --build-only ]]; then shift; build_only=true; fi
if [[ ${1:-} == --audit-only ]]; then
    shift
    [[ $# == 1 ]] || { echo 'Pass the existing run directory'; exit 1; }
    audit_only=true
fi
d=${1:-$(mktemp -d "$HOME/bpnode-native.XXXXXXXX")}
[[ $d == /* ]] || { echo "Use an absolute directory"; exit 1; }
base=docs/validation/2026-12-12-node-load
wall=docs/validation/2026-12-12-wallops
labels=(before_4096_1 after_4096_1 after_4096_2 before_4096_2)
study=docs/validation/2026-12-12-native-custody
# Allow a complete independent re-audit without rebuilding or restarting nodes.
audit() {
    python3 docs/validation/2026-12-12-sqlite/analyze.py "$d" "$d/audit" "${labels[@]}"
    python3 "$wall/analyze.py" "$d"
    python3 "$study/costs.py" "$d"
    if ! $audit_only || grep -qx 'admission_probe=1' "$d/environment.txt"; then
        python3 "$study/admissions.py" "$d"
        python3 "$study/verify.py" --require-admissions "$d/audit"
    else
        python3 "$study/verify.py" "$d/audit"
    fi
}
if $audit_only; then
    for trial in "${labels[@]}"; do test -s "$d/$trial/result.json"; done
    audit
    exit 0
fi
# Reuse the previous fixed-phase supervisor, matched sources and release flags.
mkdir -p "$d"
test -z "$(ls -A "$d")" || { echo 'Use an empty private directory'; exit 1; }
echo "Private run directory $d"
baseline=30d2de1001f73e6049d78aca64f575a98fdf145e
# Reuse the same supervisor, compiler flags and probe definitions for both arms.
sed -n '/^rep=docs/,/^for label in before after; do/{ /^for label in before after; do/!p; }' "$base/replay.sh" > "$d/setup-pair.sh"
source "$d/setup-pair.sh"
cat "$wall/link_probe.py" >> "$d/trace.py"
python3 "$study/probe.py" "$d"
if $writers; then python3 "$study/owner_probe.py" "$d"; fi
{
    echo "baseline=$baseline"
    echo "candidate=$(git rev-parse HEAD)"
    echo "admission_probe=1"
    if $writers; then echo "writer_probe=1"; fi
    if [[ -n ${EXTREME_SIZE:-} ]]; then
        echo "payload_bytes=$EXTREME_SIZE"
        echo "memory_bytes=8388608"
        echo "db_max_pages=262144"
    fi
    echo "runner_image=${ImageVersion:-local}"
    echo "online_cpus=$(nproc)"
    df -T -k "$d" | tail -1 | awk '{print "trial_fs=" $2, "available_KiB=" $5}'
} >> "$d/environment.txt"
sed -n '/^python3 .*trace.py.*label/,/^    trial=/ { /^    trial=/!p; }' "$new/replay.sh" > "$d/build.sh"
# Separate Cargo fingerprints. Archive timestamps can predate a shared
# target, causing the second example to link against the first arm's library.
sed -i 's@"$PWD/target"@"$d/$label/target"@g' "$d/build.sh"
grep -Fq -- '--target-dir "$d/$label/target"' "$d/build.sh"
if [[ ${EXTREME_SIZE:-} == 262144 ]]; then
    grep -Fq 'lifetime_ms: 600000,' "$d/build.sh"
    sed -i 's/lifetime_ms: 600000,/lifetime_ms: 1200000,/' "$d/build.sh"
    printf 'horizon_hours=144\nlifetime_ms=1200000\n' >> "$d/environment.txt"
fi
for label in before after; do
    mkdir "$d/$label"
    ref=$baseline
    # The baseline predates the software provider feature. Both hosts use TCPCL only.
    features=tcpcl
    if [[ $label == after ]]; then
        ref=HEAD
        features=software,tcpcl
    fi
    # Include each revision's workspace members and transitive path dependencies.
    git archive "$ref" | tar -x -C "$d/$label"
    if [[ $label == after && ${EXTREME_SIZE:-} == 1 ]]; then
        python3 -B "$study/one_byte.py" "$d/$label"
    fi
    source "$d/build.sh"
    test -x "$d/$label-host"
    # Exercise both a busy writer and a FULL commit in the exact host archive.
    mapfile -t libs < <(find "$d/$label/target/release/build" -name libsqlite3.a)
    test "${#libs[@]}" = 1
    cc -Wall -Wextra -Werror -I"$d/sql/sqlite3" "$study/test_probe.c" "${libs[0]}" \
        -lm -ldl -pthread -o "$d/test-probe"
    "$d/test-probe" "$d/$label-probe.db"
    sha256sum "$d/$label-host" | cut -d' ' -f1 > "$d/$label.sha256"
done
! cmp -s "$d/before.sha256" "$d/after.sha256" || exit 1
if [[ $build_only == true ]]; then exit 0; fi
for trial in "${labels[@]}"; do
    echo "Starting $trial"
    date -u +%FT%TZ > "$d/$trial.env"
    cut -d' ' -f1-3 /proc/loadavg >> "$d/$trial.env"
    grep MemAvailable /proc/meminfo >> "$d/$trial.env"
    df --output=avail -k "$d" >> "$d/$trial.env"
    timeout 540 python3 "$d/session.py" "$trial:32" > "$d/$trial.log" 2>&1 || { tail -10 "$d/$trial.log"; exit 1; }
    tail -1 "$d/$trial.log"
    python3 "$new/analyze.py" "$d" "$d/$trial-audit" "$trial"
done
audit
