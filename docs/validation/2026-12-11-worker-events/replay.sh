#!/usr/bin/env bash
# Rebuild both release hosts and use the same fixed-phase fixture for every trial.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
report=docs/validation/2026-12-11-worker-events
driver=docs/validation/2026-12-11-session-batching/replay
d=$(mktemp -d)
echo "Worker comparison: $d"
mkdir -p "$d/original" "$d/source/examples"
git archive c8e934d43586f2ba19fb8c24f28cbc8767043acc | tar -x -C "$d/original"
cp -r examples/constellation "$d/source/examples/"
cp "$driver/verify.py" "$d/"
# Only workload size, horizon, storage policy and host selection differ from
# the batching fixture. The selected host is prebuilt with TCPCL only.
sed -e 's/1024,/64,/' -e 's/hours=72/hours=48/' \
    -e "s/rev='node'/rev=label.split('_')[0]/" \
    -e 's/session_bundles=int(limit)/db_max_pages=8192,replay_seconds=604800,session_bundles=int(limit)/' \
    "$driver/session.py" > "$d/session.py"
for label in base event; do
    source_dir=$PWD
    if [[ $label == base ]]; then source_dir="$d/original"; fi
    cargo test --locked --release --no-default-features --features tcpcl \
        --manifest-path "$source_dir/Cargo.toml" --example cfs_bpnode_app \
        --no-run --message-format=json > "$d/$label.json"
    python3 - "$d" "$label" <<'PY'
import json, pathlib, shutil, sys
root, label = pathlib.Path(sys.argv[1]), sys.argv[2]
items = map(json.loads, (root / (label + '.json')).read_text().splitlines())
exe, = [item['executable'] for item in items if item.get('executable')]
shutil.copy2(exe, root / (label + '-host'))
PY
done
python3 "$d/session.py" base_1:1 event_1:1 event_2:1 base_2:1 base_3:1 event_3:1
python3 "$d/verify.py" "$d" "$d/results" base_1:64 event_1:64 event_2:64 base_2:64 base_3:64 event_3:64
python3 "$report/metrics.py" "$d"
