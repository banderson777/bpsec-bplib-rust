#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copy only the public ledgers and probe streams. Keep raw logs and databases private.
set -euo pipefail
umask 077
missions=$(realpath "${2:?external driver summary}")
dest=$(realpath -m "${3:?new destination}")
cd "${1:?qualification directory}"
sha256sum -c summary/decision.sha256
sha256sum -c summary/extra.sha256
sha256sum -c cli-repeats.sha256
mkdir "$dest"
cp summary/* sites.csv cli-repeats.sha256 isolated/isolated.{csv,gz} reduced/reduced.{csv,gz} \
    boundary/boundary.{csv,gz} plain/plain.{txt,gz} modes/mode-{stcp,tcpcl}.gz \
    modes/modes.{sha256,txt} capabilities/capabilities.csv custody/{trials.csv,custody.gz,controls.gz} "$dest/"
cp "$missions" "$dest/missions.json"
gzip -nc observations.log >"$dest/observations.gz"
