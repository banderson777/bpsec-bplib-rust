#!/usr/bin/env bash
# Build the published pre-upgrade writer with its lockfile, then replay its
# uncheckpointed databases using the current reader. Keep evidence for inspection.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
stage=$(mktemp -d)
mkdir "$stage/old" "$stage/queues"
git archive 6660fa6ae274ddd0d39721c9a63a6214520962a7 | tar -x -C "$stage/old"
cp tests/sqlite_upgrade.rs "$stage/old/tests/"
export BP_TEST_UPGRADE_DIR="$stage/queues"
(cd "$stage/old" && BP_TEST_UPGRADE_MODE=write cargo test --locked --test sqlite_upgrade -- --ignored --nocapture)
test -s "$stage/queues/in.db-wal"
test -s "$stage/queues/out.db-wal"
# The writer has exited. Snapshot its database and WAL before either reader opens them.
mkdir "$stage/live"
cp "$stage/queues/out.db" "$stage/queues/out.db-wal" "$stage/live/"
BP_TEST_UPGRADE_MODE=read cargo test --locked --test sqlite_upgrade -- --ignored --nocapture
BP_TEST_UPGRADE_DIR="$stage/live" cargo test --locked --example cfs_bpnode_app old_wal_tcpcl -- --ignored --nocapture
echo "Recovered databases: $stage/queues"
