#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run the CPU variants only after the primary acquisition and all CLI repeats.
set -euo pipefail
umask 077
unset DECISION_FILE
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath "${1:?qualification directory}")
cd "$out/rust"
tools=$PWD/docs/npr7150
base=$PWD/docs/qualification-3
prior=$PWD/docs/assurance/custody-expiry
export PYTHONDONTWRITEBYTECODE=1
python3 - "$here" "$out" <<'PY'
from pathlib import Path
import sys
here, out = map(Path, sys.argv[1:])
sys.path.insert(0, str(here.parents[1] / 'qualification-91'))
import replay
replay.run(out, trace_path=here / 'traces.csv')
PY
python3 "$prior/record.py" "$out"
python3 "$prior/controls.py" "$out"
python3 "$tools/variant.py" "$out"
python3 "$tools/plain_dispatch.py" "$out"
python3 "$here/../../qualification-91/injection.py" "$out"
bash "$base/modes.sh" "$out"
bash "$base/capabilities.sh" "$out"
cmp "$base/capabilities.csv" "$out/capabilities/capabilities.csv"
cd "$out"
sha256sum -c summary/decision.sha256
sha256sum -c cli-repeats.sha256
