#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# From the evidence checkout, rebuild the original T462 child in a fresh directory.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(realpath "$here/../../..")
after=$(realpath "${1:?new qualification directory}/measured-app")
work=$(realpath -m "${2:?new output directory}")
mkdir "$work"
cd "$work"
git -C "$repo" archive --format=tar 29974c00be3ab69b11eaeb61db8ff09bdaaf23fa >source.tar
echo 'd489bb5d995e3b2735c5233c1ec64c0b43ad98e58e20547da290c6a7f109777f  source.tar' | sha256sum -c -
mkdir old
tar xf source.tar -C old
cd old
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$work/cargo" CARGO_BUILD_JOBS=2
cargo test --offline --locked --workspace --features epp,ltp,spp,pq --all-targets \
    --no-run --message-format=json >"$work/targets.jsonl"
cd "$work"
python3 -B - "$here" "$after" <<'PY'
from pathlib import Path
import json,sys
sys.path.insert(0,sys.argv[1])
import sync_trials
work=Path.cwd()
targets=map(json.loads,(work/'targets.jsonl').read_text().splitlines())
before, = [Path(r['executable']).resolve() for r in targets
           if r.get('executable') and r['target']['name']=='cfs_bpnode_app' and r['profile']['test']]
if not before.is_relative_to(work/'cargo'):
    raise ValueError(before)
# A rebuild may have different debug paths. The published verifier always
# requires the original measured hash, independent of this local rerun.
identity=sync_trials.digest(before.read_bytes())
print('Local baseline SHA-256',identity,flush=True)
sync_trials.acquire(before,Path(sys.argv[2]),work/'comparison',identity)
PY
