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
| Table 4 EPPCL | Partial. One BP bundle per EPI 4 packet. [Mixed C and Rust tests](epp-interop.md) exercised encrypted delivery, signed custody and transit over four links. [Fixed-frame AOS lab](aos-packet-service.md) checked packet spanning, channel isolation and recovery. | Validate on provider AOS/USLP services for proximity and direct-with-Earth links. Test packet spanning, idle fill, channel isolation, authenticated bearers, route changes and recovery. |
| Table 4 LTPCL | Partial. [Segmented red blocks, partial reports and cancellation](ltp-lunar.md) passed mixed UDP and EPI 1 tests, including 2.6–3.4 s round trips and a 4.2 s outage. [Protected C and Rust custody](ltp-interop.md) drained after signal corruption, segment loss and Rust endpoint restart. | Qualify AOS/USLP packet service, asymmetric rates, provider cues, independent engines, longer outages and mid-session LTP persistence. |
| §3.1.3 identifiers | Lab addresses, channel mappings and engines only. | Agree on EIDs, engine numbers, channel assignments, IP addresses, keys and administrative authorities in the ICD. Validate registration through SANA or IANA where applicable. Test unauthorized and duplicate assignments. |
| Sections 4.4, 6.3 Table 11 terrestrial access | External ground-system interfaces. | Validate the selected SLE RAF, RCF and FCLTU services with ISP1 transport or the applicable CSTS forward frame service. Test bind, start, data transfer, interruption, status and release with the provider. |
| Sections 4.5, 6.4 Table 12 alternative network links | BP over IP is a candidate for agreed surface, wired or on-board connections. | Define sub-IP addressing, resolution, routing, security and availability with both parties. Test user and provider forward and return traffic on the chosen Ethernet, Wi-Fi, 3GPP or other bearer. |
| Sections 5.1, 6.1–6.2 provider handoff | Node schedules and route selection are components only. No RF or provider qualification. | Exchange schedules, routes, time reference, asset availability and status. Test handover, missed contacts, recovery and policy boundaries. Qualify crosslink and direct-with-Earth physical and coding interfaces separately. |

## Space-link integration status

The [optional AOS lab](aos-packet-service.md) exercises a subset of
steps 2 and 3 below on a configured mixed hop. Tests passed in both
directions with direct EPP and encapsulated LTP, including a missing
frame and Rust endpoint restart on LTP. The provider ICD and acceptance
tests remain open. This is packet carriage, separate from transparent
frame relay under §3.1.1.1.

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
