# Timed routing for native Rust BPNode

A relay can serve MOC1 through MOC4 concurrently. It selects a TCPCL neighbor by the bundle's final IPN node and the current contact window. Each distinct neighbor owns a sender and redial timer. Destinations sharing one neighbor share that sender. The existing primary/alternate environment configuration remains available.

## Configure the relay

Start with the [four-MOC example](../examples/four_moc.routes). The sample forwards final nodes 50–53 via neighbors 70–73. Set the paths and socket addresses for the mission. From a shell with the Rust repository as its working directory, set the following before starting native BPNode.

```sh
export RUST_BPNODE_ROUTING_TABLE="$PWD/examples/four_moc.routes"
export RUST_BPNODE_TCPCL_LOCAL_EID=ipn:40.0
export RUST_BPNODE_LISTEN=127.0.0.1:39040
export RUST_BPNODE_TCPCL_IN_PEER_EID=ipn:10.0
export RUST_BPNODE_ACCEPT_TRANSIT_CUSTODY=1
export RUST_BPNODE_TRANSIT_DUPLEX_CCS=1
```

Add other authorized upstream identities with `RUST_BPNODE_TCPCL_EXTRA_IN_PEER_EIDS`. Use the existing mutual TLS settings when the mission requires authenticated peers. Omit the legacy peer, alternate destination and relay-node variables in table mode. Local Software Bus ADU mapping and the TCPCL next-hop table have different roles. The latter routes queued bundles by their existing BP destination.

Each noncomment line has the following whitespace-delimited fields.

```text
next_hop_admin_EID  IP_address:port  transit|send  destination[,destination...]  [start_dtn_ms end_dtn_ms]
```

* Specify a canonical administrative EID such as `ipn:70.0` and a numeric IPv4 or bracketed IPv6 socket address. A peer and address identify one contact. Its first appearance sets its zero-based contact ID. The table supports up to 32 contacts and 64 KiB of configuration.
* Destinations are exact positive packed IPN node numbers. The lookup covers all services at that node. `transit` authorizes ingress forwarding for that destination, including while awaiting a future window. `send` routes locally queued traffic without granting transit admission. Existing bundle-security and custody policy still applies.
* Window times are **milliseconds since 2000-01-01 00:00:00 UTC** on the host wall clock. Start is inclusive and end exclusive. Omitting both selects a continuous window. Synchronize clocks across nodes. One destination can use different neighbors in disjoint windows. Overlapping windows for the same destination are rejected.
* A gap leaves a queued subject in storage until a route opens or the subject expires. The route is checked again before each new transfer. An in-flight transfer can finish after closure. Returning custody acceptance is matched against the durable record of peers actually offered that subject. Merely becoming its new next hop gives a peer no authority over a previous offer.

## Change a schedule in flight

For example, replace the four continuous rows with this plan. The MOC1 route closes at DTN time 860000000000 and reopens on neighbor 71 five seconds later. Supply mission times when deploying this example.

```text
ipn:70.0 127.0.0.1:39070 transit 50 0 860000000000
ipn:71.0 127.0.0.1:39071 transit 51
ipn:72.0 127.0.0.1:39072 transit 52
ipn:73.0 127.0.0.1:39073 transit 53
ipn:71.0 127.0.0.1:39071 transit 50 860000005000 18446744073709551615
```

Write the complete replacement to a sibling file and rename it over the active path. The handoff worker checks for changes approximately once a second at normal worker pacing. A valid snapshot takes effect together. A malformed update logs an error and the current plan stays active. Publish future windows ahead of their start. A replacement may add destinations or revise their windows and next hops. Preserve existing destination admission policies, peer order, identities and addresses. End a destination's last window to withdraw its route. Reprovision the node to change the contact catalog.

The cFE Contacts bit mask and operator lifecycle commands also gate dispatch. The legacy cFE Schedule table can additionally gate IDs 0 and 1. File windows apply to every ID. Channel/Contact Status telemetry can enumerate only as many contacts and destination patterns as the compiled C mission packet holds. A four-contact routing table does not enlarge that packet.

## What was verified

The [concurrent-contact runbook](c-rust-parity.md#concurrent-native-contacts) runs the same wire assertions against the Rust workers or the loadable module in native Linux cFE. Native tests launch each core with util-linux `unshare --user --map-current-user --ipc`. The host must permit unprivileged user and IPC namespaces. This isolates the PSP's System V shared-memory segments across test runs.

The four-MOC regression uses four controlled TCPCL receivers. Each in turn acknowledges transport but withholds custody acceptance. All four transfers must reach their receivers before any custody acceptance is sent. The other three decrypt their payloads, verify the exact source, destination, sequence and bytes, and clear custody first. After 16 deliveries the test also submits two subjects across a live plan replacement and a scheduled gap. It checks the old peer's delayed acceptance, an incorrect acceptance from the new peer, and recovery from an invalid plan update. The pass condition is **18 verified deliveries, zero retained inbox or outbox payloads, zero custody retries, zero handoffs and zero recorded outstanding offers**. These receivers exercise the downstream hop and validate the MOC payloads. This fixture does not launch four separate flight MOC processes or model lunar propagation delay.

## HDTN and contact graph routing

The C integration's HDTN ground-station fixture configures an outduct to node 50 and a single 600-second contact at 10 Mbit/s with one second of one-way light time. That verifies a scheduled hop with one available path. [Integration fixture](https://github.com/banderson777/bpsec-bplib-integration/blob/700058b86b3fe64fd00392194539318991da2183/demo/test_hdtn_ground.py#L29-L42)

HDTN separates convergence-layer settings for an immediate neighbor from a network-wide plan of directed contacts. The example plan includes source, destination, start, end, rate and one-way light time. HDTN interprets contact times in seconds relative to its selected epoch, which can be startup or Unix time. Conversion to Rust's absolute DTN milliseconds requires the epoch as well as the units. [HDTN outduct example](https://github.com/nasa/HDTN/blob/f92cec5cad507cb69a3a05188334ba29ffdbbf5e/config_files/outducts/bpgen_one_stcp_port4556_2NodesTest.json) · [HDTN contact plan](https://github.com/nasa/HDTN/blob/f92cec5cad507cb69a3a05188334ba29ffdbbf5e/module/router/contact_plans/cgrTutorial.json) · [Epoch selection](https://github.com/nasa/HDTN/blob/f92cec5cad507cb69a3a05188334ba29ffdbbf5e/module/router/src/router.cpp#L1247-L1263)

HDTN's router filters its contact graph and computes a next hop for each final destination using its CGR or contact-multigraph implementation. It can publish a changed next hop or indicate that there is no route. The Rust table executes explicit timed decisions. It does not compute downstream paths, predict arrival time, reserve contact capacity or automatically divert when a peer is slow. [HDTN route computation and updates](https://github.com/nasa/HDTN/blob/f92cec5cad507cb69a3a05188334ba29ffdbbf5e/module/router/src/router.cpp#L1604-L1718)

An optional contact graph planner would be useful when two orbiters can reach the same MOC at different times. For example, waiting for a later lunar pass may deliver sooner if that orbiter has an earlier Earth downlink. Start with directed contact windows, rates and propagation times, then evaluate bundle size, remaining capacity and expiry when comparing feasible paths. A useful acceptance test removes the preferred orbiter's downlink while its uplink remains healthy and checks that newly routed bundles reach the correct MOC before expiry. Bundles already offered to the old peer must retain their existing custody history. The CCSDS algorithm is specified in the Schedule-Aware Bundle Routing Blue Book. [CCSDS 734.3-B-1](https://ccsds.org/Pubs/734x3b1.pdf)
