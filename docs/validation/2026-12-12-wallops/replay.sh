#!/usr/bin/env bash
# Repeat two oppositely ordered disk pairs in private directories.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
umask 077
audit_only=false
if [[ ${1:-} == --audit-only ]]; then
    shift
    [[ $# == 1 ]] || { echo 'Pass the existing run directory'; exit 1; }
    audit_only=true
fi
d=${1:-$(mktemp -d "$HOME/bpnode-wallops.XXXXXXXX")}
[[ $d == /* ]] || { echo "Use an absolute directory"; exit 1; }
base=docs/validation/2026-12-12-node-load
wall=docs/validation/2026-12-12-wallops
labels=(before_4096_1 after_4096_1 after_4096_2 before_4096_2)
# Allow a complete independent re-audit without rebuilding or restarting nodes.
audit() {
    python3 docs/validation/2026-12-12-sqlite/analyze.py "$d" "$d/audit" "${labels[@]}"
    python3 "$wall/analyze.py" "$d"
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
sed -n '/^rep=docs/,/^# A local disk pair/{ /^# A local disk pair/!p; }' "$base/replay.sh" |
    sed '/^source "\$d\/setup-load.sh"/a cat "$wall/link_probe.py" >> "$d/trace.py"' > "$d/build-pair.sh"
source "$d/build-pair.sh"
test -x "$d/after-host"
test -x "$d/before-host"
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
