#!/usr/bin/env bash
# Rebuild the published baseline, scheduler, batching fix and combined fix.
# Run from this report’s revision. The patches reconstruct intermediate builds.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
report=docs/validation/2026-12-11-source-ack
d=$(mktemp -d)
echo "Keep this directory private: $d"
cp "$report/trace.py" "$d/"
driver=docs/validation/2026-12-11-session-batching/replay
mkdir -p "$d/source/examples"
cp -r examples/constellation "$d/source/examples/"
sed -e "s/('1','4')/('32',)/" -e "s/total,mode=1024/total,mode=int(label.split('_')[1])/" -e "s/rev='node'/rev=label.split('_')[0]/" -e "s@scale=1500@scale=600 if total==4096 else 1500@" -e 's/session_bundles=int(limit)/memory_bytes=131072 if total==128 else 393216,db_max_pages=32768,replay_seconds=604800,session_bundles=int(limit)/' "$driver/session.py" > "$d/session.py"
# Detect host suspend or a wall-clock step that invalidates the timed plan.
python3 - "$d/session.py" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
script = path.read_text()
point = "ns=dict(__file__="
assert script.count(point) == 1
guard = """tick = '                elapsed=time.monotonic()-began'
assert source.count(tick) == 2
source = source.replace(tick, tick + '''
                if abs((time.time()-release)-elapsed)>1:
                    raise RuntimeError("host clock changed during timed trial")''')
"""
path.write_text(script.replace(point,guard+point))
PY
for label in after before fixed final; do
    mkdir "$d/$label"
    if [[ $label == before ]]; then
        git archive a89d78d32171c4cda01d964339aa3a0d8dcde6ba | tar -x -C "$d/$label"
    else
        git archive f813b43cab19c50d55a88ed8747e3af0a4b49101 | tar -x -C "$d/$label"
        if [[ $label == after || $label == fixed ]]; then
            patch -d "$d/$label" -p1 --batch -F0 < "$report/batch.patch"
        fi
        if [[ $label == after ]]; then
            patch -d "$d/$label" -p1 --batch -F0 < "$report/scheduler.patch"
        fi
    fi
    python3 "$d/trace.py" "$d/$label"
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

# The earlier untraced comparison ran before,after. Reverse that order
# on disk, then run the storage controls in ABBA order on tmpfs.
labels=()
if [[ $# == 0 ]]; then set -- after before fixed controls final final-control batch-control; fi
for variant in "$@"; do
    case $variant in
    controls|final-control|batch-control)
        ram=$(mktemp -d /dev/shm/bpnode-ack.XXXXXXXX)
        echo "$ram" > "$d/ram-root"
        sed 's@    directory=d/label@    directory=Path(os.environ["ACK_TMPFS"])/label@' "$d/session.py" > "$d/ram.py"
        export ACK_TMPFS="$ram"
        trials=(before_4096_r1 after_4096_r1 after_4096_r2 before_4096_r2)
        if [[ $variant == final-control ]]; then trials=(final_4096_r1); fi
        if [[ $variant == batch-control ]]; then trials=(fixed_4096_r1); fi
        for trial in "${trials[@]}"; do
            if [[ $(df --output=avail -k /dev/shm | tail -1) -lt 450000 ]]; then echo "Insufficient temporary space"; exit 1; fi
            python3 "$d/ram.py" "$trial:32" >> "$d/ram.log" 2>&1 || { tail -9 "$d/ram.log"; exit 1; }
            labels+=("$trial")
            tail -1 "$d/ram.log"
            # Archive only this completed fixture and reclaim temporary RAM between trials.
            test ! -e "$d/$trial"
            mv -- "$ram/$trial" "$d/$trial"
            sync -f "$d"
        done
        rmdir "$ram" 2>/dev/null || true
        continue ;;
    before|after|fixed|final) ;;
    *) echo "Unknown build" >&2; exit 2 ;;
    esac
    serial=1
    while [[ -d "$d/${variant}_4096_${serial}" ]]; do serial=$((serial+1)); done
    trial="${variant}_4096_${serial}"
    labels+=("$trial")
    if ! python3 "$d/session.py" "$trial:32" > "$d/$trial.log" 2>&1; then
        tail -6 "$d/$trial.log"
        # Collect the full comparison even on timeout, fail the audit below.
        grep -q '^TimeoutError:' "$d/$trial.log" || exit 1
    fi
done
python3 "$report/analyze.py" "$d" "$d/audit" "${labels[@]}"
