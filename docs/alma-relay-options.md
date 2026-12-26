# Rust relay throughput on AlmaLinux

26 December 2026 UTC. Apache-2.0. See the [integration experiment and evidence](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/alma-secure-relays.md).

The Linux `mixed_cla_peer` example has two independent opt-ins. Both preserve the regression defaults.
They do not change production routing, custody, crypto, TLS trust or timers.

* `LAB_TCPCL_SEGMENT` sets the advertised receive segment MRU and the local transmit ceiling in bytes.
  The negotiated peer MRU still constrains sends. The default 512 deliberately exercises segmentation.
  With 4 KiB applications and BP overhead this normally means nine segments and associated acknowledgements.
  Set 8192 at **both** peers for a single segment when their limits allow it. The transfer limit is unchanged.
* `LAB_LTP_REUSE=1` selects a connected LTP outduct per outgoing LTP/UDP or LTP/EPP link.
  The default 0 uses the one-shot sender for every block. Reuse avoids repeated socket setup and teardown,
  keeps separate session identifiers, preserves the one-second checkpoint interval and still waits for
  completion before the next transfer. It does not increase the in-flight window.

## What changed

Median application Mbps on a shared four-vCPU AlmaLinux guest. Each arm used five trials, each with
three bursts of 16 × 4096 bytes over loopback. The drivers alternated arm order. Stock was `8ba1538`.
Only transmit-side LTP uses the new setting. Both TCPCL peers used the new limit.

| Rust to Rust | Stock | Opt-in | Stock → opt-in TX CPU µs/bundle | Useful link bytes |
| --- | ---: | ---: | ---: | ---: |
| TCPCLv4 | 86.91 | 457.31 | 71.30 → 17.44 | 64.38% → 92.87% |
| TCPCLv4 with mutual TLS | 65.88 | 376.51 | 127.32 → 26.37 | 58.88% → 91.50% |
| LTP/UDP | 383.24 | 440.03 | 28.61 → 19.17 | 94.73% → 94.73% |
| LTP/EPP | 382.19 | 336.75 | 31.96 → 27.95 | 94.55% → 94.55% |

TCPCL rates separate even at the trial extremes. LTP/UDP ranges overlap (350–410 and 320–451).
C to Rust LTP fell from 418.95 to 294.00 Mbps despite unchanged receive logic.
Check placement and contention before changing a flight profile. Pinning both loopback relays to
one CPU with reuse reached 866.15 Mbps. That placement result cannot be extrapolated to a radio link.
Rust to C TCPCLv4 stayed at 93.93 Mbps in a compatibility check with the smaller peer limit.

Three further trials per arm sent encrypted data through these relays. TCPCLv4 rose from
57.71 to 104.10 Mbps and mutual TLS from 51.78 to 142.02 Mbps. With synchronous acceptance,
signed release and durable endpoint records, the corresponding medians were 4.85 to 4.11
and 0.87 to 2.78 Mbps. No consistent durable improvement was demonstrated.

## Verification

Run `cargo test --locked --release --features epp,ltp --lib --test tcpcl --test tcpcl_tls --example mixed_cla_peer`.
The AlmaLinux run passed 95 tests. For complete builds and repeatable arm selection use
`scripts/compare_relay_options.sh` and `scripts/compare_secure_options.sh` in the integration repository.
Keep lab credentials private. See [Apache License 2.0](../LICENSE) for redistribution.
