#!/usr/bin/env bash
# Rebuild the measured revision in an empty directory and repeat the counterbalanced experiment.
set -euo pipefail
repo=$(realpath "${1:?supply a Rust BPNode checkout}")
mkdir "${2:?supply a new scratch directory}"
scratch=$(realpath "$2")
here=$(dirname "$(realpath "$0")")
cd "$scratch"
git -C "$repo" archive 8f86129a3329b9c366881482106ec5dd5099a13c | tar -x --one-top-level=source
cp "$here"/{session.py,verify.py,assess.py} .
(cd source && cargo test --locked --release --example cfs_bpnode_app --no-run --message-format=json > ../build.json)
python3 -c 'import json,shutil;shutil.copy2(next(o["executable"] for o in map(json.loads,open("build.json")) if o.get("executable")),"node-host")'
python3 -u session.py one1:1 four1:4 four2:4 one2:1 one3:1 four3:4 four4:4 one4:1
python3 assess.py "$scratch" "$scratch/evidence" one1 four1 four2 one2 one3 four3 four4 one4
python3 "$here/report.py" "$scratch/evidence" "$scratch"
