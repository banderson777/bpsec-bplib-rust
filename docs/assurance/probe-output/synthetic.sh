#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Replay every measured expression form using both a clean tool build and the campaign binary.
set -euo pipefail
umask 077
out=$(realpath "${1:?qualification directory}")
driver=$out/rust/docs/assurance/flight-mcdc
lab=$out/fixture
unset DECISION_FILE
python3 -B "$driver/challenge.py" "$out" "$lab"
bash "$driver/exact.sh" "$out" "$lab"
mkdir "$lab/public"
cp "$lab"/{fixture.rs,fixture-sites.csv,original.gz,probed.gz,fixture-events.gz,rewritten.gz,exact.sha256} "$lab/public/"
grep -v '^$' "$lab/tool-tests.txt" >"$lab/public/tool-tests.txt"
