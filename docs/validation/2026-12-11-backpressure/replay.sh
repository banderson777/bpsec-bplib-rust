#!/usr/bin/env bash
# Use the same supervisor, phase, fixture lifetime and Cargo features for both builds.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
d=$(mktemp -d)
echo "Private results in $d"
driver=docs/validation/2026-12-11-session-batching/replay
mkdir -p "$d/source/examples"
cp -r examples/constellation "$d/source/examples/"
sed -e "s/('1','4')/('32',)/" -e "s/total,mode=1024/total,mode=int(label.split('_')[1])/" -e "s/rev='node'/rev=label.split('_')[0]/" -e "s@scale=1500@scale=600 if total==4096 else 1500@" -e 's/session_bundles=int(limit)/memory_bytes=131072 if total==128 else 393216,db_max_pages=32768,replay_seconds=604800,session_bundles=int(limit)/' "$driver/session.py" > "$d/session.py"
mkdir "$d/before" "$d/after"
git archive a89d78d32171c4cda01d964339aa3a0d8dcde6ba | tar -x -C "$d/before"
git archive f813b43cab19c50d55a88ed8747e3af0a4b49101 | tar -x -C "$d/after"
# Reconstruct the measured scheduler without the later source fixes.
for delta in batch scheduler; do
    patch -d "$d/after" -p1 --batch -F0 < "docs/validation/2026-12-11-source-ack/$delta.patch"
done
for label in before after; do
    # Allow the 4,096-bundle plan to drain beyond the normal 300 s fixture lifetime.
    sed -i 's/lifetime_ms: 300000,/lifetime_ms: 600000,/' "$d/$label/examples/support/constellation_host.rs"
    cargo test --manifest-path "$d/$label/Cargo.toml" --target-dir "$PWD/target" --locked --release --no-default-features --features tcpcl --example cfs_bpnode_app --no-run --message-format=json > "$d/$label.json"
python3 - "$d" "$label" <<'PY'
import json, pathlib, shutil, sys
root, label = pathlib.Path(sys.argv[1]), sys.argv[2]
items = map(json.loads, (root / (label + '.json')).read_text().splitlines())
exe, = [item['executable'] for item in items if item.get('executable')]
shutil.copy2(exe, root / (label + '-host'))
PY
    python3 "$d/session.py" "${label}_128_1:32" "${label}_256:32" "${label}_128_2:32" \
        "${label}_1024:32" "${label}_128_3:32" "${label}_4096:32"
done
python3 docs/validation/2026-12-11-backpressure/verify.py "$d" "$d/audit"
