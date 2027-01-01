#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run from a full Git clone with the local C mission and HDTN already built.
set -euo pipefail
umask 077
export CARGO_INCREMENTAL=0
here=$(cd "$(dirname "$0")" && pwd)
admission=$here/../tcpcl-admission
repo=$(realpath "$here/../../..")
out=$(realpath -m "${1:?fresh external results directory}")
HDTN_SOURCE_ROOT=$(realpath "${HDTN_SOURCE_ROOT:?built HDTN tree}")
export HDTN_SOURCE_ROOT
c=$(realpath "${C_ROOT:?C mission source directory}")
build=$(realpath "${C_BUILD:?C native build directory}")
git -C "$repo" cat-file -e 6660fa6ae274ddd0d39721c9a63a6214520962a7^{commit}
mkdir "$out"
cd "$out"
git -C "$repo" archive --format=tar d92a1d2c1dd8ff11158a19dec96c900b05ca4a97 >source.tar
echo '95947d37b90cf77cea71d58e11b356cf348491367e74d0e0e2627d61e94a9ad4  source.tar' | sha256sum -c -
mkdir rust
tar xf source.tar -C rust
cd rust
tools=$PWD/docs/npr7150
# Acquire the two default runs first. The serial challenge sets its own environment.
unset RUST_TEST_THREADS DECISION_FILE
contacts=$PWD/docs/assurance/contact-tests
python3 -B "$tools/test_probe_output.py" -v >"$out/output-tests.log" 2>&1
# The shared CLI path is replaced when switching features. Complete the
# primary run, including the reduced profile, before starting another reader.
bash "$tools/qualify.sh" "$out"
echo '1a806dbad2d743b7d8a244200b241cbebada86f816367c21732945fa181e6c9b  sites.csv' | (cd "$out" && sha256sum -c -)
# Replay both series from the exact workspace example executable, in separate directories.
mkdir "$out/early"
python3 -B - "$out" <<'PY'
from pathlib import Path
import sys,re
out=Path(sys.argv[1])
binary, = re.findall(r'Running unittests examples/cfs_bpnode_app\.rs \(([^\n]+)\)',
                     (out/'test1.log').read_text())
exe=Path(binary).resolve()
if not exe.is_relative_to(out/'cargo') or not exe.name.startswith('cfs_bpnode_app-'):
    raise ValueError('review executable path')
(out/'early/measured-app').symlink_to(exe)
PY
python3 -B "$admission/deadline.py" "$out/early"
python3 -B "$admission/challenge.py" "$out/early"
mkdir "$out/timed"
ln -s "$out/early/measured-app" "$out/timed/measured-app"
python3 -B "$here/../tcpcl-retry/timing.py" "$out/timed"
python3 -B "$tools/../assurance/remaining-59/exclusions.py" "$out"
bash "$tools/repeat_cli.sh" "$out"
bash "$contacts/serial.sh" "$out"
# Confirm the standalone tests with the full CLI selected. Keep its digest.
CARGO_TARGET_DIR="$out/cargo" RUST_TEST_THREADS=1 cargo test --locked --offline --workspace \
    --features epp,ltp,spp,pq --test standalone >"$out/full-cli.log" 2>&1
grep -q 'test result: ok. 6 passed; 0 failed;' "$out/full-cli.log"
(cd "$out";sha256sum cargo/debug/lunar_node full-cli.log >full-cli.sha256)
bash "$admission/faults.sh" "$out"
python3 -B "$here/../egress-pacing/busy.py" "$out"
python3 -B "$here/../startup-recovery/stress.py" "$out"
python3 -B "$here/../startup-recovery/pressure.py" "$out"
python3 -B "$admission/deadline.py" "$out"
python3 -B "$admission/challenge.py" "$out"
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
bash "$here/../startup-recovery/repeat.sh" "$out"
bash "$here/../egress-pacing/handoff.sh" "$out"
python3 -B "$here/../egress-pacing/pacing.py" "$out"
python3 -B "$here/../startup-recovery/quiet.py" "$out"
mkdir "$out/recovery"
ln -s "$out/measured-app" "$out/recovery/measured-app"
python3 -B "$admission/challenge.py" "$out/recovery"
python3 -B "$here/../tcpcl-retry/collect_controls.py" "$out" "$out/controls"
# Verify both complete runs and the single isolated procedure independently.
python3 -B - "$out" "$here" <<'PY'
from pathlib import Path
import csv,gzip,sys
sys.path.insert(0,str(Path(sys.argv[2]).parent/'egress-pacing'))
import pacing
out=Path(sys.argv[1])
for path,count in [('early/signals.csv',130),('signals.csv',130),('recovery/signals.csv',130),('quiet.csv',75),
                   ('early/deadline/deadline.csv',20),('deadline/deadline.csv',20)]:
    with (out/path).open() as f:
        cases=list(csv.DictReader(f))
    failed=[(r['attempt'],r.get('scenario',r.get('test'))) for r in cases if r['exit']!='0']
    if len(cases)!=count or failed:
        raise ValueError((path,len(cases),failed))
for folder in (out,out/'repeat'):
    with (folder/'summary/decisions.csv').open() as f:
        rows=[r for r in csv.DictReader(f) if r['scope']=='candidate']
    row, = [r for r in rows if r['id']=='602']
    if (row['file'],row['expression_sha256'],row['paths'],row['witnesses']) != (
            'examples/support/egress.rs',
            '7b508dace774f8adc1b121c1812b740904be6dfd37e3b5e3579bc81fbf6f5553',
            '0=0 1=1','1:0/1'):
        raise ValueError(('pacing witness',folder))
    print(folder.name,sum(int(r['demonstrated']) for r in rows),'of',
          sum(int(r['conditions']) for r in rows))
with gzip.open(out/'isolated/isolated.gz','rt') as f:
    pacing.check_boundary([line.strip().split(',',1)[1] for line in f if line.startswith('T648,')])
PY
