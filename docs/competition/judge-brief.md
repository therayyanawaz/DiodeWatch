# DiodeWatch: Finding Threats on a One-Way Link

**Smart India Hackathon 2026** | Problem Statement: *AI-Based Detection of Cyber Threats in Unidirectional IP Traffic* | Sponsor: **NTRO**

---

## The problem

A classified network sends monitoring data across a hardware **data diode**. Data can leave. Nothing can return. DiodeWatch reads that one-way stream, finds hostile activity, and writes alerts with the evidence attached. It never sends anything back to the monitored side.

## Why we detect instead of block

The diode makes return traffic physically impossible. The problem statement also rules out inline blocking, active probing, and live queries to the source.

Detection is the control we can prove. We also prove the boundary held. That is why the project spends as much time on the outbound counter as on the detectors.

## How it works

```
PROTECTED NETWORK → DATA DIODE → [ INGEST → FEATURES → DETECTORS → ALERTS ] ENCLAVE → dashboards
```

- **Ingest (read-only):** replay a pcap or read a mirrored port, then turn it into standard two-way flow records. No probes and no decryption. A separate pass reads plaintext TLS handshakes and QUIC headers; QUIC Initial payloads stay encrypted.
- **Features:** 73 active features, computed in bulk: flow rates, entropy, byte balance, port-count context, and per-packet timing and size. DNS and TLS/JA3 fields come only from the optional Zeek sidecar. Active/idle fields are declared for later. The TLS detector can also use JA4/JA4S context from raw handshakes, outside that list.
- **Detectors:** fast, readable **rules** for DDoS, slow DoS, scan, and data theft. Beside them are gated **LightGBM models** for C2 beaconing (CTU-13 leave-one-scenario-out), DGA and DNS tunnels, TLS/JA3 watchlist hits with JA4 context, and flow plus window context. A channel that fails its quality gate is left out, not given a made-up score.
- **Alerts:** an ATT&CK-tagged record with observed-vs-threshold evidence and the top model features, plus a STIX 2.1 bundle, an OCSF 1.10 Detection Finding, and a one-click HTML incident report.
- **Proof:** kernel-level blocking of outbound traffic where we have the rights. A live **Diode Proof panel** shows outbound bytes, violations, and kernel drop counters. It knows whether it is enforcing or only watching, and it never shows a zero it did not measure.

## What we measured

1. **10,000 flows/s sustained** on 4 cores and 8 GB. That is twice the problem statement's target.
2. **The rule DDoS gates pass on both CIC datasets.** We fixed the gates before the run. CIC-IDS2017: F1 0.989026, benign FPR 0.00242971. CIC-DDoS2019: F1 0.996426, FPR 0.00044804. The full pass covers 50 files and 109,643,423 flows. The CIC-IDS2017 F1 margin is 0.039, so this is a measured pass, not a claim of 1.0 everywhere.
3. **We publish alert precision next to the flow metrics.** On CIC-IDS2017, 96 alerts give exact precision 0.927083 (any-attack 0.947917); 5 are benign-only, and the two other non-exact alerts are slow-DoS claims on DDoS Hulk windows. DDoS incident recall is 41/51, slow-DoS 33/46, and canonical scan 15/222. Of those 222, 195 are Patator and web attacks folded into scan; the port-sweep rule covers 15/27 PortScan units. On CIC-DDoS2019, 1,183 alerts give exact precision 0.993238 and any-attack precision 1.0, with no benign-only alert. DDoS incident recall is 0.1184 (1,175/9,927) even though flow recall is 0.99788; slow-DoS is 0/448. Volume recall hides both effects, so we show both.
4. **DDoS is detected in its first 10-second window.** Batch-amortized per-flow cost is 0.03-0.07 ms at rated load. The paced clock is separate: p95 **flow-ingest-to-alert is 11.81 s at 5,000 flows/s and 12.68 s at 10,000**. The 50,000 target is reported as overload: 23,880 accepted flows/s and 39.92 s p95. The clock starts at the standard flow record, not at the network card.
5. **The enforced Linux path sent 0 outbound bytes** across a 30-minute replay plus idle run. Windows has no kernel enforcement path, so its wall says monitor-only. It never shows a made-up zero.

## What is different

| Compared with a generic Suricata / Zeek / Grafana stack | Compared with the public DiodeWatch baseline |
|---|---|
| Generic stacks watch the network, not their own one-way behavior. They do not publish per-class F1 on these datasets with in-sample cells labelled, or export ATT&CK-tagged STIX and OCSF findings. | The public baseline replays synthetic JSONL events at about 60 events/s with simulated outbound control. DiodeWatch reads real PCAP and flow datasets, sustains about 10,000 flows/s, and blocks outbound traffic at the kernel on Linux. Where that path does not exist, it says watch-only. |

## What this does not prove

We validated on **five public datasets: 50 files and 109,643,423 flows**. That is the whole evidence base.

Rules can be scored only on the two CIC datasets that carry identity columns, CIC-IDS2017 and CIC-DDoS2019. IDS2018 and UNSW-NB15 have none. CTU-13 is NetFlow and has neither flow channel. Those cells are reported as not evaluable, not as zeros.

The shipped ML artifact is the CIC-IDS2017 model. It is in-sample there. On CIC-DDoS2019 it calls 0 of 3.36M attack flows DDoS. On IDS2018 it finds 0.34% of DDoS flows, and on UNSW it finds 0.13% of DoS flows. It fails closed under drift (PSI 1.0-14.4). That is defensible inside its training scope; it is not cross-dataset detection.

After the LOIC label correction, the IDS2018 flow-context FPR is 3.3e-05, not the archived 17%. Slow-DoS and scan rule recall are zero in the full pass. Encrypted malware is classified from metadata only, with no payload decryption. On Windows the kernel outbound path does not exist, so the system shows monitor-only instead of a zero.

The narrow gate margins and the small-incident misses stay in the published record.

## Live demo (4 minutes)

| Time | What the panel sees |
|---|---|
| 0:00-0:30 | The diode constraint, the enforcement-mode badge, the live outbound counter, and why one-way networks exist. Zero is shown only when enforcement is active. |
| 0:30-2:00 | Live replay of six scenarios: volumetric DDoS, C2 beacon, DNS tunnel/DGA, bulk exfil plus scan, slow-rate DoS, and ratio exfil. Alerts fire in real time. |
| 2:00-3:00 | Evidence drill-down: which feature crossed which threshold, the ATT&CK tag, and one-click STIX, OCSF 1.10, or incident report. |
| 3:00-4:00 | Metrics tab (throughput, F1, FPR, alert precision, incident recall, latency) and the Diode Proof panel. Enforced hosts show zero outbound traffic; monitor-only hosts say so. |

---

Every number here comes from [`docs/benchmarks.md`](../benchmarks.md), [`docs/evaluation/runs/`](../evaluation/runs/), or [`docs/diode.md`](../diode.md). `results/` is runtime output and is not a citation target. Full detail: [`README.md`](../../README.md) and [`docs/demo_script.md`](../demo_script.md).
