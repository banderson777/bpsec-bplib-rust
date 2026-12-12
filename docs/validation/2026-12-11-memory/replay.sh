#!/usr/bin/env bash
# Paired loads in reverse order. Use a private temporary directory for lab credentials.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
report=docs/validation/2026-12-11-memory
d=$(mktemp -d)
echo "Comparison directory: $d"
mkdir "$d/base" "$d/limited"
git archive 91476caeafa98c63e3be52e7626a1d0c95cf8bdc | tar -x -C "$d/base"
cp -r Cargo.toml Cargo.lock src examples tests "$d/limited/"
driver=docs/validation/2026-12-11-session-batching/replay
mkdir -p "$d/source/examples"
cp -r examples/constellation "$d/source/examples/"
sed -e "s/('1','4')/('32',)/" -e "s/total,mode=1024/total,mode=int(label.split('_')[1])/" -e "s/rev='node'/rev=label.split('_')[0]/" -e "s@scale=1500@scale=600 if total==4096 else 1500@" -e 's/session_bundles=int(limit)/memory_bytes=393216 if rev=="limited" else None,db_max_pages=32768,replay_seconds=604800,session_bundles=int(limit)/' "$driver/session.py" > "$d/session.py"
for label in base limited; do
    # Allow the slowest contact plan to drain without changing production expiry.
    sed -i 's/lifetime_ms: 300000,/lifetime_ms: 600000,/' "$d/$label/examples/support/constellation_host.rs"
    cargo test --manifest-path "$d/$label/Cargo.toml" --target-dir "$PWD/target" --locked --release --no-default-features --features tcpcl --example cfs_bpnode_app --no-run --message-format=json > "$d/$label.json"
python3 - "$d" "$label" <<'PY'
import json, pathlib, shutil, sys
root, label = pathlib.Path(sys.argv[1]), sys.argv[2]
items = map(json.loads, (root / (label + '.json')).read_text().splitlines())
exe, = [item['executable'] for item in items if item.get('executable')]
shutil.copy2(exe, root / (label + '-host'))
PY
done
python3 "$d/session.py" base_256:32 base_1024:32 base_4096:32 limited_4096:32 limited_1024:32 limited_256:32
python3 "$report/verify.py" "$d" "$d/audit" base_256 limited_256 base_1024 limited_1024 base_4096 limited_4096
