#!/usr/bin/env bash
# Repeat the load ladder on a Linux host with the Rust project's build prerequisites.
set -euo pipefail
repo=$(realpath "${1:?supply a local Rust BPNode repository}")
mkdir "${2:?supply a new scratch directory}"
base=$(realpath "$2")
here=$(dirname "$(realpath "$0")")
cd "$base"
git -C "$repo" archive 5b790c96d9e2c175545f101147a1ba01ef923469 | tar -x --one-top-level=source
cp "$here"/{load.py,verify.py} .
(cd source && cargo test --locked --release --example cfs_bpnode_app --no-run --message-format=json > ../build.json)
python3 -c 'import json,shutil;shutil.copy2(next(o["executable"] for o in map(json.loads,open("build.json")) if o.get("executable")),"node-host")'
python3 -u load.py baseline:256:timed double:512:timed quadruple:1024:timed one-link-open:1024:open-30-41 repeat:1024:timed
python3 verify.py "$base" "$base/evidence" baseline:256 double:512 quadruple:1024 one-link-open:1024 repeat:1024
