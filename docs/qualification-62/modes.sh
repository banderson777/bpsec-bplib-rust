#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise the actual cFE static library entry point, once per configuration.
set -euo pipefail
umask 077
out=$(realpath "${1:?qualification run directory}")
work=$out/modes
mkdir "$work"
cd "$out/probe"
export CARGO_TARGET_DIR=$work/target CARGO_BUILD_JOBS=1 RUSTFLAGS="-A unused-parens"
cat >"$work/caller.c" <<'C'
// SPDX-License-Identifier: Apache-2.0
#include <stdint.h>
extern int32_t RustStcp_AppStep(void);
// Propagate the native task result without starting Executive Services.
int main(void) { return RustStcp_AppStep() == 0 ? 0 : 1; }
C
cat >"$work/egress.c" <<'C'
// SPDX-License-Identifier: Apache-2.0
#include <stdbool.h>
extern bool RustBpNode_StartEgress(void);
extern void RustBpNode_StopEgress(void);
// Start and join the empty durable handoff queue without sending a frame.
int main(void) {
    if (!RustBpNode_StartEgress()) return 1;
    RustBpNode_StopEgress();
    return 0;
}
C
for mode in stcp tcpcl; do
    flags=software,stcp
    if [[ $mode == tcpcl ]]; then flags+=,tcpcl; fi
    export DECISION_FILE="$work/$mode.log"
    cargo build --locked --offline --no-default-features --features "$flags" --example cfs_stcp_app
    cc "$work/caller.c" "$CARGO_TARGET_DIR/debug/examples/libcfs_stcp_app.a" \
        -lssl -lcrypto -lpthread -ldl -lm -o "$work/$mode"
    if [[ $mode == stcp ]]; then
        cargo build --locked --offline --no-default-features --features "$flags" --example cfs_bpnode_app --bin custody_node
        cc "$work/egress.c" "$CARGO_TARGET_DIR/debug/examples/libcfs_bpnode_app.a" \
            -lssl -lcrypto -lpthread -ldl -lm -o "$work/egress"
    fi
    (
        cd "$work"
        # No inherited routing, contact or queue settings.
        if [[ $mode == stcp ]]; then
            env -i DECISION_FILE="$DECISION_FILE" "./$mode"
            # Unsupported protected settings must fail before creating the queue.
            if env -i DECISION_FILE="$DECISION_FILE" RUST_BPNODE_PEER=127.0.0.1:1 RUST_BPNODE_LTP_ROLE=relay timeout 15 ./egress; then
                exit 1
            else
                test "$?" = 1
            fi
            test ! -e rust-bpnode.db
            env -i DECISION_FILE="$DECISION_FILE" RUST_BPNODE_PEER=127.0.0.1:1 timeout 15 ./egress
            test -s rust-bpnode.db
            if env -i DECISION_FILE="$DECISION_FILE" "$CARGO_TARGET_DIR/debug/custody_node" 2>usage.err; then exit 1; fi
            grep -q 'usage: custody_node' usage.err
            if grep -q PAUSE_CONFIG usage.err; then exit 1; fi
            if env -i DECISION_FILE="$DECISION_FILE" RUST_BPSEC_RELAY_STORE=unused "./$mode" 2>disabled.err; then exit 1; fi
            grep -Fq 'requested lab task requires the tcpcl feature' disabled.err
        else
            # Invalid count prevents opening a real contact on either path.
            params=(RUST_BPSEC_RELAY_STORE=unused RUST_BPSEC_PORT_BASE=32000 RUST_BPSEC_RELAY_COUNT=0)
            if env -i DECISION_FILE="$DECISION_FILE" "${params[@]}" "./$mode" 2>base.err; then exit 1; fi
            grep -Fq 'invalid relay test configuration' base.err
            if env -i DECISION_FILE="$DECISION_FILE" "${params[@]}" RUST_BPSEC_RELAY_PAUSE_CONFIG=disabled "./$mode" 2>pause.err; then exit 1; fi
            grep -Fq 'RUST_BPSEC_RELAY_PAUSE_CONFIG requires' pause.err
        fi
        test ! -e unused
        gzip -nc "$mode.log" >"mode-$mode.gz"
    )
done
cd "$work"
sha256sum ../sites.csv mode-{stcp,tcpcl}.gz >modes.sha256
cat usage.err disabled.err base.err pause.err >modes.txt
cat modes.txt
