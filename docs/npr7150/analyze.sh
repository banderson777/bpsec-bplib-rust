#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# From the project root, run after the two uninstrumented test runs.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath "${1:?provide the results directory}")
test -f "$out/summary/tests.csv"
bash "$here/coverage.sh" "$out/instrumented"
bash "$here/screen.sh" "$out"
