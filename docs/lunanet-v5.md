# LunaNet version 5 communications service assessment

Scope is the NASA *LunaNet Interoperability Specification*, V005,
29 January 2025, Sections 3.1, 4–6, especially Tables 2–4, 11 and 12.
This is an engineering assessment of BPNode as a component in a service
provider network. It covers communications, not navigation, timing as
a service, science or public alerts. It records the baseline's reference
to AD6 (LNIS-TBD-AD0006). Resolve the applicable provider profile and
ICD before declaring interoperability. The baseline cites a draft BP
profile. Our [tested packet mapping](epp.md) uses 734.20-O-1 and
133.1-B-3 with errata. Reconcile version differences with each provider.

**Deployment decision.** Use BPv7 for disruption-tolerant deliveries.
A live stream carried in bundles can accumulate delay during an outage.
It does not demonstrate either real-time service. A continuous path and
a separate forwarding function are needed for those services.

## Service coverage and acceptance criteria

| LNIS reference | Current evidence | Required before service acceptance |
| --- | --- | --- |
| §3.1.1.1 real-time link | Outside BPNode. EPP carries packets and does not forward arbitrary frames. | Provision a continuous path on AOS or fixed-length USLP. Test transparent frame relay, multiplexing, demultiplexing and managed virtual channels. Verify frame identity, timing, link security handling, continuity and explicit loss of service when a contact disappears. Agree on GVCID routing with the provider. |
| §3.1.1.2 Table 3 real-time IP | Outside BPNode. Host sockets terminate IP traffic. | Integrate dual-stack IPv4/IPv6 forwarding and CCSDS 702.1 IP encapsulation over the selected link. Test both directions, MTU, routing changes, congestion, jitter, loss and the agreed real-time latency budget on a continuous path. |
| §3.1.2 Table 4 BPv7 | Partial. C and Rust support stored bundles and scheduled contacts. See [security and custody evidence](standards-profiles.md). | Validate both directions with provider-assigned endpoints, the required extension blocks, security policy, restart, replay, expiry, queue limits and missed contacts. Require exact delivery for unexpired traffic and no stranded custody after drain. |
| Table 4 TCPCL | Available for IP links. Existing TCPCL tests are separate from the EPP runs. | Agree on peer identity, version, session limits, authentication and TLS policy. Test disconnect and resume with the actual gateway. |
| Table 4 UDPCL | Open. C has a `DEFAULT_UDP_CLA` PSP path. No equivalent native Rust raw BP UDPCL demonstrated. | Verify one raw BP bundle per datagram and provider MTU, loss and security rules against independent peers. The UDP packet channel used in the EPP lab cannot count toward UDPCL. |
| Table 4 EPPCL | Partial. One BP bundle per EPI 4 packet. C five-node test with custody. The [three-node Rust profile](epp-custody.md) supports end-to-end BCB, signed custody signals and one trusted relay. The Rust/C echo remains plaintext. | Connect to the actual AOS/USLP packet service on proximity and direct-with-Earth links. Validate packet spanning, idle fill, channel isolation and recovery. Verify protected custody with independent peers, authenticated bearers and changing routes. |
| Table 4 LTPCL | Partial. EPI 1 on data and return control segments. [LTP](ltp.md) currently uses a single red segment, one-second attempts and two retries. | Size segments for the link, add segmentation, reassembly, partial reports, cancellation and timers based on propagation and contact availability. Test asymmetric rates, multi-second RTT, lost reports and long gaps. Raw LTP/UDP alone does not exercise this stack. |
| §3.1.3 identifiers | Lab addresses, channel mappings and engines only. | Agree on EIDs, engine numbers, channel assignments, IP addresses, keys and administrative authorities in the ICD. Validate registration through SANA or IANA where applicable. Test unauthorized and duplicate assignments. |
| Sections 4.4, 6.3 Table 11 terrestrial access | External ground-system interfaces. | Validate the selected SLE RAF, RCF and FCLTU services with ISP1 transport or the applicable CSTS forward frame service. Test bind, start, data transfer, interruption, status and release with the provider. |
| Sections 4.5, 6.4 Table 12 alternative network links | BP over IP is a candidate for agreed surface, wired or on-board connections. | Define sub-IP addressing, resolution, routing, security and availability with both parties. Test user and provider forward and return traffic on the chosen Ethernet, Wi-Fi, 3GPP or other bearer. |
| Sections 5.1, 6.1–6.2 provider handoff | Node schedules and route selection are components only. No RF or provider qualification. | Exchange schedules, routes, time reference, asset availability and status. Test handover, missed contacts, recovery and policy boundaries. Qualify crosslink and direct-with-Earth physical and coding interfaces separately. |

## Next integration test

1. Obtain the provider packet-service interface and a channel plan. Record
   the frame format and size, channel IDs, maximum packet size, service
   direction, rates, contact windows, light time and return capacity.
2. Replace the loopback channel with paired frame adapters. Capture packets
   above and frames below each adapter. Compare reassembled bytes at
   the receiving service boundary. Include short, boundary and multi-frame
   packets, idle fill, truncated frames and an unrelated virtual channel.
3. Run direct BP and encapsulated LTP separately. Inject a missed contact,
   a lost report and a restart. Validate delivery by bundle ID and payload
   digest, custody by durable records, and drops by reason. Measure goodput,
   queue depth, storage, CPU, memory and p95 delay against the contracted
   service objectives. Do not infer a performance guarantee from loopback.
4. Run the real-time frame and IP acceptance cases independently of BP.
   Record the provider, ICD revision, selected services, negotiated limits
   and pass criteria with each capture.
