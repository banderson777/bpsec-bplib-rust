# DTN implementation review, December 1, 2026

Use the [controlling CCSDS profile and current regression evidence](CONFORMANCE.md#controlling-profile-and-evidence) when interpreting the historical inventory below.


## Decision and baseline

The native lab supports a bounded interoperability claim. Mission-wide functional completeness and performance acceptance are open. The C baseline is c29da79 and the Rust baseline is a81debf. Local report-viewer sources and a separate Rust cFS review snapshot were inspected. Fragmentation remains deferred. The companion CSV inventories line-leading NASA DIG identifiers by document level and candidate PDF page. Page text extraction includes cross-references and tables. A Matrix entry or an ID reference is not proof of compliance.

## Findings and closure tests

| Priority | Use case and finding | Evidence and acceptance test |
| --- | --- | --- |
| High | The Rust video destination acknowledges incomplete assemblies held in RAM. A sink restart can lose acknowledged parts. A process crash while writing the final path can also leave a partial file that blocks retry. | See examples/cfs_stcp_app.rs receive_delivery and examples/support/video_sink.rs accept. Terminate the sink after an intermediate ACK and during publication, restart with the same session, and verify one complete file without requiring retransmission of previously acknowledged records. DIG DTN.4.00250 and DTN.4.00260 are destination-role obligations where custody is indicated. Test the return custody signal independently of TCPCL ACK. |
| High | C report collection differs between the working copy and the public deployment. The public BPNode submodule at 1554d43 lacks BPNode_DemoCommitReport and the end-node save switch. The Rust collector has its own archive path. | Compare bpnode/fsw/src/bpnode_demo.c at both revisions. From a fresh public deployment, deliver real BSR and CRS records to node 5 and verify both appear in the viewer. Repeat on source and relay with default settings and after restart. Keep this product archive requirement separate from DIG DTN.5.00550 on locally generated BSR storage. |
| High for long-running relays | Accepted custody records retain full bundle bytes. Rust relay startup reads the accumulated accepted records into memory to recover sequence numbers. Space use and recovery work therefore grow with historical traffic. | src/relay_store.rs complete/load and examples/support/live_relay.rs run_contacts. Measure disk bytes, peak RSS and restart-to-ready time at increasing historical counts. Exercise duplicate and conflicting retries after compaction. |
| Medium | Combined protection supports allocator 7 in the lab. The standalone Rust BCB endpoint policy still requires allocator-zero endpoints. | src/bpsec.rs verify_plain, called for protection and opening. State the scope per mode and test a configured nonzero destination plus wrong-allocator rejection independently for confidentiality-only traffic. RFC 9172 leaves endpoint policy configurable by the implementation and deployment. |
| Medium | User-configurable transport latency and QoS are unverified. Loopback delivery and restart tests do not measure sustained goodput, queue growth or tail latency under a contact plan. | DIG DTN.3.00040 and DTN.4.00950. Specify mission traffic classes, deadlines, storage budgets, CPU and link conditions. Measure offered versus delivered load, p95/p99 application latency, recovery time and resident memory with outage, loss, slow storage and a long backlog. |
| Medium | Viewer refresh reads the previous file index and enumerates the archive under its request lock. An unchanged archive incurs work proportional to its file count. | viewer.py ArchiveIndex.refresh/page. Local warm-cache median of seven calls on synthetic unchanged single-byte invalid CRS files was 15.13 ms at 1,000 and 80.58 ms at 10,000. Cached queries were 0.32 and 0.60 ms. This measures directory and error-index overhead. Valid report decoding, ingestion rate and concurrent queries need separate measurements. |
| Medium | Documentation mixes historical and current baselines. The DIG custody row cites relay evidence for recommendations allocated to the destination. The introductory baseline identifies 95c01c1 even though later sections describe newer commits. | CONFORMANCE.md NASA table and introduction. Map each applicable requirement to its role, configuration, implementation, immutable test revision, outcome and outstanding limitation. |

## Protocol and use-case boundaries

RFC 9171 reception, forwarding, delivery and administrative record processing need separate dispositions by endpoint scheme, flags, extensions, role and report policy. The exercised BIB and BCB profiles cover configured security sources and targets. RFC 9172 security policy, target multiplicity and other security roles need an explicit applicability decision. Complete the CCSDS 734.20-O-1 Annex A PICS with receive and transmit evidence for each selected capability. NASA DIG L3–L6 include end-user, network management and provider obligations beyond the two executables. File-level matching cannot resolve those allocations.

## Executed checks

Rust DTN all-target tests passed (60). Published C integration tests passed (39), using the existing native build and staged BSL dependency. Report-viewer unit tests passed (3). Separate Rust cFS snapshot all-target tests passed (12). Earlier five-node BIB/BCB evidence covered exact application bytes across a C relay restart at allocator 7. That run did not restart the destination. No line or branch coverage percentage, mission SLA or full independent protocol certification was established.

## Sources

The supplied NASA Level 3, 4 and 5 Preliminary Release 3 documents are dated December 12, 2025. Level 6 is dated January 28, 2026. Protocol references are [RFC 9171](https://www.rfc-editor.org/rfc/rfc9171.html), [RFC 9172](https://www.rfc-editor.org/rfc/rfc9172.html) and the [CCSDS BPv7 Orange Book](https://ccsds.org/wp-content/uploads/gravity_forms/5-448e85c647331d9cbaf66c096458bdd5/2025/06/734x20o1.pdf).

## Follow-up on video destination recovery

The working Rust implementation journals admitted records before TCPCL acknowledgment and atomically publishes the assembled output. The native crash and replay test closes the process-restart finding for the bounded video profile. Destination BP custody signaling is a separate open requirement.
