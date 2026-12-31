#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run from a full Git clone with the local C mission and HDTN already built.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(realpath "$here/../../..")
out=$(realpath -m "${1:?fresh external results directory}")
HDTN_SOURCE_ROOT=$(realpath "${HDTN_SOURCE_ROOT:?built HDTN tree}")
export HDTN_SOURCE_ROOT
c=$(realpath "${C_ROOT:?C mission source directory}")
build=$(realpath "${C_BUILD:?C native build directory}")
git -C "$repo" cat-file -e 6660fa6ae274ddd0d39721c9a63a6214520962a7^{commit}
mkdir "$out"
cd "$out"
git -C "$repo" archive --format=tar c0ff28a5b00ed68881ac862dee86612c4f46ef2a >source.tar
echo 'eafa528345253a54dc1844876706dea7571039ff37140290f71e3f070c9fd40b  source.tar' | sha256sum -c -
mkdir rust
tar xf source.tar -C rust
cd rust
tools=$PWD/docs/npr7150
# Acquire the two default runs first. The serial challenge sets its own environment.
unset RUST_TEST_THREADS DECISION_FILE
contacts=$PWD/docs/assurance/contact-tests
python3 -B "$tools/test_probe_output.py" -v >"$out/output-tests.log" 2>&1
bash "$tools/qualify.sh" "$out"
python3 -B "$tools/../assurance/remaining-59/exclusions.py" "$out"
bash "$tools/repeat_cli.sh" "$out"
if ! bash "$contacts/serial.sh" "$out"; then
    # Preserve the failure. Never let a successful repeat replace it.
    mv -n "$out/serial.log" "$out/serial-first.log"
    bash "$contacts/serial.sh" "$out"
fi
bash "$here/stress.sh" "$out"
bash "$tools/../assurance/probe-output/synthetic.sh" "$out"
python3 -B "$contacts/challenge.py" "$out"
python3 -B "$tools/../assurance/probe-output/redirect.py" "$out"
bash "$tools/../assurance/remaining-59/supplement.sh" "$out"
bash "$tools/../assurance/probe-output/child.sh" "$out"

# A second copy isolates the old database writer from the primary run.
mkdir "$out/mission" "$out/drivers"
cd "$out/mission"
tar xf "$out/source.tar"
git init -q
git -C "$repo" rev-parse --path-format=absolute --git-path objects >.git/objects/info/alternates
export TMPDIR=$out/drivers RUST_REPO=$PWD CARGO_BUILD_JOBS=1
unset CARGO_TARGET_DIR RUST_BPNODE_SMOKE_REJECTION
# Require a successful exit before recording each driver.
run_driver() {
    local name=$1
    shift
    "$@" >"$TMPDIR/$name.log" 2>&1
    echo "$name PASS" >>"$TMPDIR/results"
}
run_driver hdtn unshare --user --map-current-user --ipc python3 examples/check_hdtn_custody.py \
    "$c" "$build" "$HDTN_SOURCE_ROOT"
run_driver upgrade bash examples/check_sqlite_upgrade.sh
run_driver direct unshare --user --map-current-user --ipc python3 examples/check_mixed_epp.py \
    "$c" "$build" --base 32000 --evidence "$TMPDIR/direct"
run_driver constellation python3 examples/constellation/scenario.py "$TMPDIR/network" \
    --tcpcl-only --session-bundles 4
python3 "$tools/mission_drivers.py" "$TMPDIR" >"$out/missions.json"
bash "$out/rust/docs/assurance/custody-expiry/collect.sh" "$out" "$out/missions.json" "$out/run"
cp -r "$out/fixture/public" "$out/run/fixture"
cp "$out/output-tests.log" "$out/run/runtime-tests.txt"
cd "$out/rust"
mkdir -p "$out/repeat/summary"
cp "$out/test1.log" "$out/repeat/"
cp "$out/summary/endpoint.csv" "$out/repeat/summary/"
bash "$tools/probe.sh" "$out/repeat" >"$out/repeat/decisions.log" 2>&1
(cd "$out/repeat"; cmp sites.csv ../sites.csv
 sha256sum probe.log sites.csv observations.log probe/chain.csv >summary/decision.sha256)
bash "$here/handoff.sh" "$out" "$out/handoff"
python3 -B - "$out" <<'PY'
from pathlib import Path
import csv,json,sys
out=Path(sys.argv[1])
for folder in (out,out/'repeat'):
    with (folder/'summary/decisions.csv').open() as f:
        rows=[r for r in csv.DictReader(f) if r['scope']=='candidate']
    print(folder.name,sum(int(r['demonstrated']) for r in rows),'of',
          sum(int(r['conditions']) for r in rows))
failed=[r['case'] for r in json.loads((out/'attempts.json').read_bytes()) if r['failed']]
if failed:
    raise SystemExit('Investigate failed attempts '+str(failed))
PY
