<!-- SPDX-License-Identifier: Apache-2.0 -->
# LTP and SPP operating profile

Use the [qualification report](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/alma-packet-qualification.md) for the AlmaLinux results. This guide applies to the Linux C and Rust builds with the corresponding transports enabled.

## Choose the LTP binding

Set the same environment value on both ends before starting the process. A process uses one binding. Restart it to change the binding.

| BPNODE_LTP_CLIENT_SERVICE | Data in each all-red LTP block | Use |
|---|---|---|
| Unset or `1` | One serialized BP bundle, up to 17,000 bytes | Existing C, Rust, HDTN and ION lab links |
| `4` | A sequence of 1–16 CBOR byte strings, one serialized bundle per string, up to 17,000 bytes including CBOR framing | [CCSDS 734.20-O-1, Annex B2.1.4](https://ccsds.org/wp-content/uploads/gravity_forms/5-448e85c647331d9cbaf66c096458bdd5/2025/06/734x20o1.pdf) experimental BPv7 adapter |

For a service 4 mission, set the following in each node's startup environment, including its reverse-path sender.

```bash
export BPNODE_LTP_CLIENT_SERVICE=4
```

Return to the legacy profile with `unset BPNODE_LTP_CLIENT_SERVICE`. No negotiation or content-based fallback occurs. Other values fail setup or transmission. LTP service 4 and the EPP protocol number 4 are independent. Every LTP segment encapsulated in EPP still uses EPI 1.

Ordinary send calls wrap one bundle automatically. A single bundle can occupy at most 16,997 bytes under service 4. To submit several bundles explicitly, use C `BP_LtpTransferBundles` with an array of `BP_LtpFrame` or Rust `Outduct::transfer_bundles` with borrowed byte slices. These calls send a single block. Window calls still send one block per frame. Reserve the wrapper length in the single-segment window limit. No extra timer or aggregation delay is introduced.

The receiver checks the whole sequence for nonempty, definite-length byte strings with shortest length encoding before presenting the first item. Keep polling until the channel is idle. In C call `BP_LtpFinish` once for each positive poll. In Rust return success only after admission. Earlier accepted items remain recorded during a retry in the same live slot. All items must be admitted before the final positive report. BP parsing, BPSec checks, durable storage and authenticated custody remain the bundle agent's responsibility. An LTP acknowledgment cannot release custody.

## Operating limits

* Use one active source process per engine identity. Select mission-assigned engine IDs. A randomly seeded counter issues nonzero 32-bit sessions across workers. The counter is volatile. Coordinate restart and rollover to prevent reuse while old traffic is live.
* Both directions use fresh random initial checkpoint and report numbers in 1–16,383. Distinct serials advance by one and retries keep their serial. Exceeding 2³² selects system cancellation. The implementation accepts wider incoming peer identifiers for compatibility.
* A type-1 checkpoint with trigger zero can report progress before end of block. A nonzero trigger refers to a report. The receiver caches the latest checkpoint response for the slot. It emits at most two adjacent reports of 68 claims each. The sender combines up to 32 disjoint scopes and 136 gaps per checkpoint. Partial coverage never completes a block. Admission and duplicate suppression are bounded by the slot lifetime.
* Keep UDP on a managed private path. Select `MAX_SEGMENT_BYTES` using the [timer and link guide](ltp-lunar.md). Account for UDP, IP, LTP, EPP, tunneling and control packets. The default data budget is 1,024 bytes. The current provider does not discover the path MTU. A 17,000-byte block normally spans multiple packets.
* Keep retransmission limits finite. The configured transfers and window senders cancel on checkpoint exhaustion. A missing final report acknowledgment can produce a receiver cancel even after successful local delivery. The receiver retries until the matching cancel acknowledgment or its configured bound. It retains an admitted receipt subject to the normal bounded cache. Application retry must preserve BP replay protection.
* Both implementations skip well-formed unknown header and trailer extensions within their datagram bounds. Truncated lengths, invalid SDNVs and unsupported authentication and cookie tags are rejected. Address filtering is not authentication.

## SPP application identity

The native packet channels keep one 14-bit count per sending APID in the process. Successful local sends advance modulo 16,384. A rejected send consumes no count. Reopening a channel for APID 123 after counts 0 and 1 produces 2. Other APIDs advance independently. Use separate processes for independent APID namespaces and avoid sharing one APID across unrelated applications. State is volatile across process restart. Standalone stream tools still accept an explicit starting count.

See [CCSDS 133.0-B-2 §4.1.3.4.3](https://ccsds.org/Pubs/133x0b2e2.pdf). The native limit remains 17,000 bytes. The [standalone SPP codec](spp.md) supports the larger protocol range.

## Protocol Implementation Conformance Statement

**29/12/2026 · LTP-C-01 and LTP-Rust-01 · exceptions declared.** These statements cover the C and Rust changes accompanying this guide. The [test report](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/alma-packet-qualification.md) identifies the builds. Test system was an x86-64 VM with four shared vCPUs, AlmaLinux 10.3, kernel 6.12.0-264.25.1.el10_3. Contact the project maintainers through the [C](https://github.com/banderson777/bpsec-bplib-integration/issues) and [Rust](https://github.com/banderson777/bpsec-bplib-rust/issues) repositories.

The baseline is LTP version 0, [RFC 5326](https://www.rfc-editor.org/rfc/rfc5326.html), [RFC 7122 §3.3](https://www.rfc-editor.org/rfc/rfc7122.html#section-3.3) and [CCSDS 734.1-B-1 with technical corrigendum 1](https://ccsds.org/wp-content/uploads/gravity_forms/5-448e85c647331d9cbaf66c096458bdd5/2026/02/734x1b1c1.pdf). Both builds have the same Annex A dispositions.

| Annex A feature | C | Rust | Basis and exceptions |
|---|---|---|---|
| baseLTP | Partial | Partial | Bounded all-red operation with selective repair and cancellation. Independent session notices, arbitrary concurrent checkpoint histories and every contact transition have not been qualified. |
| sessionNo | Yes | Yes | §3.5.1 range, with restart constraints above |
| initCheckpointSerNo, initReportSerNo | Yes | Yes | §§3.5.2–3 and 3.5.5–6, wire checks |
| checkpointSerNo, reportSerNo | Yes by inspection | Yes by inspection | §§3.5.4, 3.5.7. Exhaustive rollover was not run. |
| ltpUnknownExt, ltpExt | Yes | Yes | §3.8. Receive checks for both placements. No outgoing extensions. |
| LTPSec, ltpAuth, authMIB, ltpCookie | No | No | No optional LTP authentication, no applicable authentication MIB and no prohibited cookie implementation |
| ltpUDP, ltpEncap | Yes | Yes | Managed UDP and EPI 1 on emulated channels |
| ltpSpacePacket, supportsGreen | No | No | Direct BP over SPP is distinct from LTP over SPP. Green data is optional. |
| serviceDataAggregation | No | No | Service 4 implements the experimental BP binding. The generic service 2 SDA client and its per-capsule indications in §7.2 remain separate requirements. |

Annex C management coverage is partial. Contact tables and worker settings supply engine identities, peer addresses, timing, limits and contact state. The host uses a common retry budget for several limits. A complete engine-wide MIB, mission assignment records, independent link transmission cues and a physical bearer acceptance test remain open. This statement does not authorize a claim of full 734.1 conformance.
