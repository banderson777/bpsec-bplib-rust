#!/usr/bin/env bash
# Execute only against the disposable instrumented copies created by replay.sh.
set -euo pipefail
d=${1:?private directory from replay.sh}
report=docs/validation/2026-12-12-sqlite
for label in published batch; do
    src="$d/$label/tests/queue_latency.rs"
    if [[ "$label" == published ]]; then
        sed 's/input.flush_ready_handoffs(\&output).unwrap()/usize::from(input.try_flush_report_handoff(\&output).unwrap())/' "$report/handoff.rs" > "$src"
    else
        cp "$report/handoff.rs" "$src"
    fi
    cargo test --manifest-path "$d/$label/Cargo.toml" --target-dir "$PWD/target" --locked --offline --release --no-default-features --features tcpcl --test queue_latency --no-run --message-format=json > "$d/$label-control.json"
    python3 - "$d" "$label" <<'PY'
import json, pathlib, shutil, sys
d, label = pathlib.Path(sys.argv[1]), sys.argv[2]
entries = map(json.loads, (d / (label + "-control.json")).read_text().splitlines())
exe, = [r["executable"] for r in entries if r.get("executable") and r["target"]["name"] == "queue_latency"]
shutil.copy2(exe, d / (label + "-control"))
PY
done
export RUST_BPNODE_DB_MAX_PAGES=32768 RUST_BPNODE_REPLAY_SECONDS=604800 RUST_BPNODE_MEMORY_BYTES=393216
echo 'build,subjects,batches,drain_us,p95_copy_us' > "$d/handoff.csv"
for label in published batch batch published; do
    export HANDOFF_WORK=$(mktemp -d "$d/handoff.XXXXXX")
    timeout 120 "$d/$label-control" --nocapture > "$HANDOFF_WORK/log" 2>&1 || { tail "$HANDOFF_WORK/log"; exit 1; }
    grep -q '1 passed' "$HANDOFF_WORK/log"
    grep '^HANDOFF ' "$HANDOFF_WORK/log" | sed "s/^HANDOFF /$label,/" >> "$d/handoff.csv"
done
cat "$d/handoff.csv"
