# Ten-node lunar mission test

From the Rust repository root in Linux or WSL, install FFmpeg and Python with venv support, then run:

```sh
cargo build --bin lunar_node
python3 -m venv ~/.venvs/lunar-dtn
~/.venvs/lunar-dtn/bin/pip install -r examples/lunar/requirements.txt
RUN=$(mktemp -d)/mission
~/.venvs/lunar-dtn/bin/python examples/lunar/scenario.py generate "$RUN" --config examples/lunar/mission.json
~/.venvs/lunar-dtn/bin/python examples/lunar/scenario.py test "$RUN"
ls "$RUN/houston/delivery"
cat "$RUN/result.json"
```

Each run needs a fresh directory. The generator writes per-node adjacency files, Pause Bundle policies and a private shared lab key. The supervisor launches ten Rust host processes, then concurrently streams synthetic MPEG-TS video from FFmpeg and generates two binary test products. Each video chunk or CFDP PDU occupies one CRC-32C-protected BPv7 bundle. The Python application endpoints use spacepackets for CFDP unacknowledged-mode metadata, offset-bearing file data and EOF with a CRC-32 file checksum. Houston reassembles files after transport drains. Video chunks are ordered by source sequence. The test checks byte equality for all three products.

Nodes 1–3 feed surface relay 4. Orbiters 5–6 take opposite halves of the orbit period. White Sands (7) and Australia (8) take opposite halves of the rotation period. Orbiter-to-station dispatch requires both windows to be open. Both stations forward through AWS (9) to Houston (10). Contacts control dispatch starts. Transfers already underway can finish. All links are local TCP, with persistent SQLite custody at each hop. Locations represent logical roles. The model uses accelerated periodic windows and omits RF propagation, geographical geometry and WAN delays.

Copy mission.json to customize orbital and rotation periods (even milliseconds), workload sizes (bytes), synthetic video duration (seconds), surface ingress budget (bytes/second), requested pause (seconds), local TCP port base and test timeout. Keep the workload long enough to cross both phases and heavy enough to trigger congestion. Each run requires twelve available consecutive ports. The generated links files list inbound peer and listen address or outbound peer, destination address and zero or more period/half pairs. All pairs must match to dispatch. Each node's pause.conf can be tuned before test. Sources and forwarders honor encrypted pause replies independently per peer. The supervisor checks the logged dispatch times against contact and pause windows, verifies both orbiters and both stations carried data, then saves per-hop counts and SHA-256 hashes to result.json. Each node retains an events log and store.db for inspection.
