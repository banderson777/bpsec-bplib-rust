#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run from the extracted measured checkout. Supply two disjoint archive lists per wave.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
core=$(realpath "${CORE_CPU1:?}")
flags=$(realpath "${CFE_FLAGS:?}")
out=$(realpath "${1:?native output directory}")
shift
test "$#" = 2
mkdir -p "$out/data"
ids=()
for pkg in "$@";do
   label=$(basename "$pkg" .tgz)
   python3 -B "$here/observe_boot.py" "$core" "$flags" "$out/data" "$pkg" \
       "$out/$label.jsonl" >"$out/$label.log" 2>&1 &
   ids+=("$!")
done
status=0
for pid in "${ids[@]}";do wait "$pid" || status=1;done
exit "$status"
