# SPDX-License-Identifier: Apache-2.0
# Run only from a prepared qualification tree with the matching debug examples.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bin=$(realpath "$1")
out=$(realpath "$2")
python3 "$here/endpoint.py" "$bin/full_endpoint" "$out/endpoint.csv"
python3 "$here/window.py" "$bin/full_endpoint"
"$bin/stcp_chain" 8 4096 trace >"$out/chain.csv"
python3 - "$out/chain.csv" <<'PY'
import csv,sys
with open(sys.argv[1]) as f:
    rows=list(csv.DictReader(f))
for node in range(1,6):
    events=['send_started'] if node==1 else ['accepted_by_sink'] if node==5 else ['received','socket_write_complete']
    for event in events:
        frames=[(int(r['frame_id']),int(r['frame_bytes'])) for r in rows
                if int(r['node'])==node and r['event']==event]
        if frames != [(i,4096) for i in range(8)]:
            raise ValueError((node,event,frames))
if len(rows)!=64:
    raise ValueError('unexpected event count')
PY
for invalid in '0 4096' '1 7' '1 8 other' '1 8 trace extra'; do
    read -ra args <<<"$invalid"
    if "$bin/stcp_chain" "${args[@]}" >"$out/rejected.log" 2>&1; then exit 1; fi
    grep -q 'usage: stcp_chain' "$out/rejected.log"
done
