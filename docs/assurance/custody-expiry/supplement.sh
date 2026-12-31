#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run the CPU variants only after the primary acquisition and all CLI repeats.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath "${1:?qualification directory}")
cd "$out/rust"
tools=$PWD/docs/npr7150
base=$PWD/docs/qualification-3
export PYTHONDONTWRITEBYTECODE=1
python3 "$here/replay_custody.py" "$out"
python3 "$here/record.py" "$out"
python3 "$here/controls.py" "$out"
python3 "$tools/variant.py" "$out"
python3 "$tools/plain_dispatch.py" "$out"
python3 "$base/../qualification-91/injection.py" "$out"
bash "$base/modes.sh" "$out"
bash "$base/capabilities.sh" "$out"
cmp "$base/capabilities.csv" "$out/capabilities/capabilities.csv"
cd "$out"
sha256sum -c summary/decision.sha256
sha256sum -c cli-repeats.sha256
