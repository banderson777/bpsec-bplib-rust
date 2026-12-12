#!/usr/bin/env bash
# Benchmark four Linux release hosts with identical timing probes and traffic.
# Use Bash and a checkout with the locked Cargo sources already cached.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
d=$(mktemp -d "$HOME/bpnode-sql.XXXXXXXX")
echo "Private trial data in $d"
report=docs/validation/2026-12-11-source-ack
new=docs/validation/2026-12-12-sqlite
# Use the preceding release phase and unchanged supervisor.
sed -n '/^cp .*trace.py/,/^for label in after before fixed final; do/{ /^for label in after before fixed final; do/!p; }' "$report/replay.sh" > "$d/setup.sh"
source "$d/setup.sh"
cp -r "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/libsqlite3-sys-0.39.1 "$d/sql"
python3 "$new/probe.py" "$d/sql"
python3 - "$d/session.py" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1])
s=p.read_text()
assert s.count("if abs((time.time()-release)-elapsed)>1:")==1
s=s.replace("if abs((time.time()-release)-elapsed)>1:", """skew=time.time()-release-elapsed
                if abs(skew)>10:""").replace("        release=time.time()", "        release=time.time()\n        peak_skew=0").replace("                if abs(skew)>10:", """                if abs(skew)>peak_skew:
                    peak_skew=abs(skew)
                    print('max_clock_delta_s',peak_skew,flush=True)
                if abs(skew)>10:""")
p.write_text(s)
PY
# Recreate the two experimental WAL policies only in temporary copies.
build_host() {
local features=tcpcl
mkdir "$d/$label"
if [[ $label == published ]]; then
    git archive f813b43cab19c50d55a88ed8747e3af0a4b49101 | tar -x -C "$d/$label"
else
    features=tcpcl,handoff-batching
    cp -r Cargo.toml Cargo.lock src examples tests "$d/$label/"
    # Restore the measured admission path before applying the checkpoint variants.
    patch -d "$d/$label" -p1 --batch -F0 < "$new/../2026-12-12-node/before.patch"
fi
if [[ $label == optimized || $label == tuned ]]; then
    patch -d "$d/$label" -p1 --batch -F0 < "$new/checkpoint-experiment.patch"
fi
if [[ $label == optimized ]]; then
    sed -i 's/at 512 pages/at 1,000 pages/;s/at 768 pages/at 2,048 pages/;s/from_environment()?, 768)/from_environment()?, 2048)/;s/open_queue(path, policy, 512)/open_queue(path, policy, 1000)/;s/threshold in \[512, 768\]/threshold in [1000, 2048]/' "$d/$label/src/host_custody.rs"
fi
python3 "$d/trace.py" "$d/$label"
sed -i 's/lifetime_ms: 300000,/lifetime_ms: 600000,/' "$d/$label/examples/support/constellation_host.rs"
printf '\n[patch.crates-io]\nlibsqlite3-sys = { path = "../sql" }\n' >> "$d/$label/Cargo.toml"
cargo update --offline --manifest-path "$d/$label/Cargo.toml" -p libsqlite3-sys
cargo test --offline --manifest-path "$d/$label/Cargo.toml" --target-dir "$PWD/target" --locked --release --no-default-features --features "$features" --example cfs_bpnode_app --no-run --message-format=json > "$d/$label.json" || { tail -4 "$d/$label.json" |cut -c1-500; exit 1; }
python3 - "$d" "$label" <<'PY'
import json, pathlib, shutil, sys
root, label = pathlib.Path(sys.argv[1]), sys.argv[2]
items = map(json.loads, (root / (label + '.json')).read_text().splitlines())
exe, = [item['executable'] for item in items if item.get('executable')]
shutil.copy2(exe, root / (label + '-host'))
PY
    trial=${label}_4096_1
    if [[ $label == published ]]; then trial=published_4096_2; fi
    if ! python3 "$d/session.py" "$trial:32" > "$d/$trial.log" 2>&1; then
        tail -8 "$d/$trial.log"
        grep -q '^TimeoutError:' "$d/$trial.log" || exit 1
    fi
    tail -1 "$d/$trial.log"
    if test -s "$d/$trial/result.json"; then
        python3 "$new/analyze.py" "$d" "$d/$trial-audit" "$trial"
    fi
}

run_controls() {
ram=$(mktemp -d /dev/shm/bpnode-sql.XXXXXXXX)
export ACK_TMPFS="$ram"
echo "$ram" > "$d/ram-root"
sed 's@    directory=d/label@    directory=Path(os.environ["ACK_TMPFS"])/label@' "$d/session.py" > "$d/ram.py"
for trial in "$@"; do
    test "$(df --output=avail -k /dev/shm | tail -1)" -gt 450000
    python3 "$d/ram.py" "$trial:32" > "$d/$trial.log" 2>&1 || { tail -8 "$d/$trial.log"; exit 1; }
    tail -1 "$d/$trial.log"
    test ! -e "$d/$trial"
    mv -- "$ram/$trial" "$d/$trial"
    sync -f "$d"
done
}

for label in published optimized; do build_host; done
run_controls optimized_4096_r1 published_4096_r1
label=tuned
build_host
run_controls tuned_4096_r1
label=batch
build_host
run_controls batch_4096_r1
python3 "$new/analyze.py" "$d" "$d/audit" published_4096_2 optimized_4096_1 optimized_4096_r1 published_4096_r1 tuned_4096_1 tuned_4096_r1 batch_4096_1 batch_4096_r1
bash "$new/handoff.sh" "$d"
