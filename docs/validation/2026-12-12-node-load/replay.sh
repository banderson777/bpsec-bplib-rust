#!/usr/bin/env bash
# Compare only the single-copy transit change, keeping normal one-row handoffs.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
umask 077
d=${1:-$(mktemp -d "$HOME/bpnode-load.XXXXXXXX")}
mkdir -p "$d"
test -z "$(ls -A "$d")" || { echo "Use an empty absolute directory"; exit 1; }
echo "Private run directory $d"
rep=docs/validation/2026-12-12-node-load
new=docs/validation/2026-12-12-sqlite
report=docs/validation/2026-12-11-source-ack
{
    uname -srmo
    grep PRETTY_NAME /etc/os-release
    lscpu | grep -E '^(Architecture|CPU\(s\)|Model name|Thread\(s\)|Core\(s\)|Socket\(s\)|Hypervisor vendor|Virtualization type):'
    grep -E 'MemTotal|SwapTotal' /proc/meminfo
    cat /sys/fs/cgroup/{cpu.max,memory.max} 2>/dev/null || true
    df -T -k . /dev/shm
    rustc -Vv
    cargo -V
    python3 -V
    python3 -c 'import sqlite3; print("Verifier SQLite",sqlite3.sqlite_version)'
    openssl version
    cc --version | head -1
    sha256sum Cargo.lock
} > "$d/environment.txt"
# Share exactly the same fixed-phase supervisor and SQLite probes as the WAL study.
sed -n '/^# Use the preceding release phase/,/^# Recreate the two experimental/{ /^# Recreate the two experimental/!p; }' "$new/replay.sh" > "$d/setup-load.sh"
grep -q 'peak_skew' "$d/setup-load.sh"
source "$d/setup-load.sh"
for label in before after; do
    mkdir "$d/$label"
    cp -r Cargo.toml Cargo.lock src examples tests "$d/$label/"
    if [[ $label == before ]]; then
        patch --batch -F0 -p1 -d "$d/$label" < docs/validation/2026-12-12-node/before.patch
    fi
    features=tcpcl
    sed -n '/^python3 .*trace.py.*label/,/^    trial=/ { /^    trial=/!p; }' "$new/replay.sh" > "$d/build.sh"
    source "$d/build.sh"
    test -x "$d/$label-host"
    sha256sum "$d/$label-host" | cut -d' ' -f1 > "$d/$label.sha256"
done
# A local disk pair followed by a memory-backed pair in reverse order.
for trial in before_4096_1 after_4096_1 after_4096_r1 before_4096_r1; do
    echo "Starting $trial"
    date -u +%FT%TZ > "$d/$trial.env"
    cat /proc/loadavg | cut -d' ' -f1-3 >> "$d/$trial.env"
    grep MemAvailable /proc/meminfo >> "$d/$trial.env"
    df --output=avail -k "$d" >> "$d/$trial.env"
    if [[ $trial == *_r1 ]]; then
        test "$(df --output=avail -k /dev/shm | tail -1)" -gt 450000
        ram=$(mktemp -d /dev/shm/bpnode-load.XXXXXXXX)
        echo "$ram" > "$d/$trial.ram"
        export ACK_TMPFS="$ram"
        sed 's@    directory=d/label@    directory=Path(os.environ["ACK_TMPFS"])/label@' "$d/session.py" > "$d/ram.py"
        driver="$d/ram.py"
    else
        driver="$d/session.py"
    fi
    timeout 540 python3 "$driver" "$trial:32" > "$d/$trial.log" 2>&1 || { tail -10 "$d/$trial.log"; exit 1; }
    tail -1 "$d/$trial.log"
    if [[ $trial == *_r1 ]]; then
        test ! -e "$d/$trial"
        mv -- "$ram/$trial" "$d/$trial"
        sync -f "$d"
    fi
    python3 "$new/analyze.py" "$d" "$d/$trial-audit" "$trial"
done
python3 "$new/analyze.py" "$d" "$d/audit" before_4096_1 after_4096_1 after_4096_r1 before_4096_r1
python3 "$rep/summarize.py" "$d"
