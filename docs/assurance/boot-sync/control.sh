#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Compile the new C sections verbatim in isolation. Never alter the mission module.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
src=$PWD/examples/cfs_bpnode_app.c
out=$(realpath -m "${1:?new scratch directory}")
mkdir "$out" "$out/public"
cd "$out"
(gcc --version | sed -n '1p'; gcov --version | sed -n '1p') >public/version.txt
for role in default delivery; do
    mkdir "$role" "public/$role"
    (
    cd "$role"
    cp "$here/control.c" .
    sed -n '/^\/\* The main task owns/,/^\/\*\* Subscribe to BPNode/{ /^\/\*\* Subscribe to BPNode/!p; }' "$src" >worker.inc
    sed -n '/^    \/\* All tables and subscriptions/,/^    OS_time_t initialized;/{ /^    OS_time_t initialized;/!p; }' "$src" >gate.inc
    opts=()
    if test "$role" = delivery; then opts=(-DRUST_BPNODE_DELIVERY_MID=1);fi
    gcc -std=c99 -O0 -Wall -Werror --coverage -fcondition-coverage -fprofile-update=atomic \
        -pthread "${opts[@]}" control.c -o control
    ./control >"../public/$role/vectors.txt"
    gcov -g control.c >report.log
    cp gate.inc.gcov worker.inc.gcov "../public/$role/"
    )
done
