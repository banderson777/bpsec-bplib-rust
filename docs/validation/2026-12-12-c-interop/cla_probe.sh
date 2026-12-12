#!/usr/bin/env bash
# Link the same adapter object that CTest uses in the C integration checkout.
set -euo pipefail
src=$(realpath -e "$1")
build=$(realpath -e "$2")
here=$(dirname "$(realpath -e "$0")")
obj=$build/integration/CMakeFiles/tcp_cla_regression.dir
cmake --build "$build/integration" --target tcp_cla_regression >&2
tmp=$(mktemp -d)
trap 'rm -f "$tmp/probe"; rmdir "$tmp"' EXIT
read -ra includes <<< "$(sed -n 's/^C_INCLUDES = //p' "$obj/flags.make")"
cc -O2 -Wall -Wextra -Werror -pthread -I"$src/integration" "${includes[@]}" \
    "$here/cla_probe.c" "$obj/bplib_tcp_cla.c.o" -o "$tmp/probe"
timeout 10 "$tmp/probe"
