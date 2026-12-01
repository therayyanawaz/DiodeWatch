<div align="center">

# DiodeWatch · Status

**What works, what does not, and how we checked.**

<sub>Last checked 2026-12-01 · version 1.1.0 · branch <code>main</code> · maintained by <a href="https://github.com/therayyanawaz">Md Rayyan Nawaz</a></sub>

[README](../README.md) · [Evaluation](evaluation/README.md) · [Benchmarks](benchmarks.md) · [Threat model](threat-model.md) · [Diode guard](diode.md)

</div>

---

> [!IMPORTANT]
> **Where it stands:** DiodeWatch is a release candidate: ready to demo, not a finished product. We tested it on the machine listed below. The core is built: reading traffic, measuring flows, rules, alerts, storage, exports, dashboards, and checks.
>
> Four things are not proven yet: the diode check without admin rights, a run on a real network port, a login for the wall, and the two screens showing the same thing after a fresh start. Nothing here claims that DiodeWatch blocks attacks, reads encrypted payloads, or works the same on every dataset.
>
> **Marks:** Green means we tested it here. Yellow means it works only in the case we name. Orange means it is partly built and the proof is missing. Blue means it is planned, not built.

## What the marks mean

| Mark | What it means | How we check |
|---|---|---|
| ✅ **Tested here** | We ran it on this machine and it passed. | The file exists and the command exits 0. |
| 🟡 **Only in this case** | It works only for the dataset, machine, threshold, or permission level named beside it. | The limit is printed next to the number. |
| 🟠 **Proof missing** | Some code exists, but we cannot prove it works yet. | There is no finished result, so we make no claim. |
| 🔵 **Planned** | Not built. | It has a stable `FU-NN` id. |

## What works today

| Area | State | In simple terms |
|---|---|---|
| **Identity** | ✅ | Listens only, works offline, and sits on the receiving side of a one-way link. |
| **Ingest** | ✅ | Turns PCAP files, CIC tables, Argus/nfdump/goflow2 exports, and standard NDJSON into one 47-field flow record. |
| **Features** | ✅ | 79 fixed specs: 64 active number fields in 9 groups, 9 meta fields, and 6 placeholders for later. |
| **Rule layer** | ✅ | DDoS, scan, slow-rate DoS, and data-theft rules, each with gates tied to a named dataset. |
| **ML layer** | 🟡 | Four models ship behind quality gates. They do not work well on other datasets, and the docs say so. |
| **Evidence** | ✅ | Each alert gets a stable ID, is stored in SQLite with a hash chain, and can be exported as STIX 2.1, OCSF 1.10, or an HTML report. |
| **Interfaces** | 🟡 | The Streamlit dashboard and React wall replay the same store. Browser login for the wall is not finished. |
| **Diode guard** | 🟡 | Linux firewall enforcement, with a watch-only fallback. The check without admin rights is still open. |
| **Performance** | ✅ | Rated for 10,000 flows/s, with 4.2× spare room on the recorded machine. |
| **Quality** | ✅ | 672 tests, plus checks for claims, links, calibration, drift, clocks, and the demo. |
| **Readiness** | 🟠 | Ready for a demo with the listed caveats. This is not a claim of production readiness. |

---

## What we measured

### 1. Rule layer on the full corpus register

| Corpus | Files | Scored flows | Macro F1 | DDoS F1 | Benign FPR |
|---|---:|---:|---:|---:|---:|
| CIC‑IDS2017 | 8 | 2,828,741 | **0.948767** | **0.989026** | 5,523 / 2,273,108 = **0.00242971** |
| CIC‑DDoS2019 | 18 | 70,427,637 | **0.534562** | **0.996426** | 51 / 113,828 = **0.00044804** |

The gate is DDoS F1 ≥ 0.95 and benign FPR ≤ 0.02. Both pass on both corpora. The macro figure on CIC-DDoS2019 is low because slow-rate DoS is a different shape from UDPLag, not because the volume rule is weak.

**Incident recall is reported separately.** One scoped alert cannot cover every small victim window in a long capture:

| Corpus | DDoS incidents | Slow-DoS incidents | Scan incidents |
|---|---:|---:|---:|
| CIC‑IDS2017 | 41 / 51 | 33 / 46 | 15 / 222 |
| CIC‑DDoS2019 | 1,175 / 9,927 | 0 / 448 | not evaluated |

The volume pass and the incident counts belong together. Neither tells the whole story alone.

### 2. ML channels

| Channel | State | Operating evidence | What it means |
|---|---|---|---|
| **Flow-context ensemble** (`ml.flowctx`) | 🟡 gated | CIC‑IDS2017 in-sample prefix macro F1 **0.413036**; CIC‑DDoS2019 out-of-corpus prefix macro F1 **0.005954**, with zero recall on DDoS and slow-DoS. Its pinned training artifact records pooled macro **0.9996**, but LOSO threshold transfer misses both held-out DDoS days. | Useful only inside its training distribution; it fails closed elsewhere. The pooled number is not a transfer result. |
| **Beacon** (`ml.beacon`) | 🟡 gated | P **0.3069**, R **0.2131**, F1 **0.2515**, ROC-AUC **0.8121**, macro ROC-AUC **0.9184**. | Ranking is stronger than the paging threshold; precision is the constraint. |
| **DGA / DNS tunnel** (`ml.dga`) | 🟡 gated | P **0.9708**, R **0.5955**, F1 **0.7382**, known-corpus P **0.9941**, ROC-AUC **0.9332**, umbrella FPR **0.01864**. | Recall and the 1.86% umbrella FPR are why this channel stays gated. |
| **TLS / JA3** (`ml.tls`) | 🟡 watchlist-only | Synthetic plant F1 **1.0**; novelty-only F1 **0.0**; `novelty_available: false`; 97-hash watchlist. | No real TLS corpus, no usable novelty baseline. The channel says so. |

Each row is a channel result, not a system-wide F1. None of it predicts how the system will do on a new capture.

### 3. Throughput and latency

| Offered rate | Rows per window | Median | p95 | Headroom over a 10 s window |
|---:|---:|---:|---:|---:|
| 1,000 flows/s | 10,000 | 418 ms | 732 ms | **23.9×** |
| 2,500 | 25,000 | 907 ms | 1,102 ms | **11.0×** |
| 5,000 | 50,000 | 1,280 ms | 1,373 ms | **7.8×** |
| 7,500 | 75,000 | 1,838 ms | 1,926 ms | **5.4×** |
| 10,000 | 100,000 | 2,397 ms | 2,563 ms | **4.2×** |

**Deployment rating: 10,000 flows/s.** Twice the problem statement's 5,000 flows/s target, with a 4.2× rule-layer margin at the rating. Per-flow amortized cost is 0.073 ms at the smallest window and 0.026 ms at the largest — under 0.08 ms across the ladder.

The ingest-to-alert clock is separate and slower: p95 **11.81 s** at 5,000 flows/s and **12.68 s** at 10,000 flows/s, mostly the mandatory 10 s window fill. At 50,000 flows/s the pipeline is in **overload**: the bounded queue saturates, achieved ingress falls to 23,880 flows/s, and p95 rises to 39.92 s. The queue drops nothing; it blocks the producer. See [the stream artifact](evaluation/runs/stream_backpressure.md).

Headroom leaves out queue wait and frame building. The benchmark page says so too.

### 4. Evidence and interfaces

| Capability | State | Proof |
|---|---|---|
| Stable alert identity | ✅ | UUID5 over stable alert facts; idempotent `INSERT OR IGNORE`. |
| Severity and evidence | ✅ | Derived severity; observed value versus threshold in every envelope. |
| SQLite store | ✅ | WAL mode; indexed recent/stats queries. |
| Hash-chained attestation | ✅ | Canonical JSON hash chain; `alerts verify-chain` CLI. |
| STIX 2.1 | ✅ | Bundle export with identity and observed-data objects. |
| OCSF 1.10 | ✅ | Detection Finding JSONL export. |
| HTML report | ✅ | Self-contained incident report. |
| Alert packs and live replay | ✅ | Deterministic demo scenarios; progressive release. |
| Streamlit dashboard | ✅ | Pipeline, alerts, diode, ML, triage, evidence tabs. |
| React Mission Control wall | ✅ | Live WebSocket feed, timeline, evidence drawer, quality panel. |
| Wall API token | 🟡 | `x-diode-token` guard; browser session flow is open. |
| External timestamp | 🔵 | RFC 3161 request and response verification exist; no TSA submission or trusted timestamp is shipped. |

### 5. How much data we scored

| Fact | Value |
|---|---:|
| Public corpora | **5** |
| Corpus files | **50** |
| Flows evaluated | **109,643,423** |
| Capture years represented | **2011–2019** |
| Active numeric features | **64** |
| Active fields (numeric + meta) | **73** |
| Frozen feature specs | **79** |
| Collected tests | **672** |

The five families are CIC-IDS2017, CIC-DDoS2019, CIC-IDS2018, UNSW-NB15, and CTU-13. The largest single corpus is CIC-DDoS2019 at 70,427,637 flows. See [datasets](datasets.md) and [max-scale evaluation](evaluation/runs/max_scale.md).

---

## What ships

| Layer | Shipped capability | Boundary |
|---|---|---|
| **Ingest** | PCAP, CIC CSV tables, Argus/nfdump/goflow2 exports, NDJSON; canonical 47-field records; TLS metadata sidecar. | No live capture daemon yet; file and replay paths are the verified surface. |
| **Features** | Frozen registry: 64 active numeric features in 9 families, 9 meta fields, 6 future placeholders; null-safe numeric matrix. | Feature definitions are frozen per model; changing them requires a retrain. |
| **Rules** | Volumetric/fan-in/SYN DDoS, port sweep and RST sweep, held-connection slow DoS, asymmetric exfiltration; arbitration drops duplicate scan claims when DDoS owns the window. | Rule thresholds are corpus-calibrated where documented; other cells are out-of-sample. |
| **ML** | Flow-context LightGBM, beacon periodicity, DGA lexical model, TLS/JA3 watchlist; precision gates, conformal calibration, PSI drift. | No claim of transfer; TLS novelty is unavailable; channels can disable themselves. |
| **Alerts** | Stable schema, evidence fields, SQLite WAL, live store, packs, stream, triage store, watch mode; backup, vacuum, and backup-family pruning CLI. | Live-row retention, scheduled maintenance, and partitioning are not yet shipped. |
| **Exports** | STIX 2.1, OCSF 1.10, HTML report, JSONL. | No TAXII server or SIEM connector. |
| **Diode** | nftables egress deny for a protected UID, verify/status/remove, monitor with event log; monitor-only fallback. | Windows is monitor-only; rootless proof is open. |
| **UI** | Streamlit analyst dashboard; React wall with timeline, class tiles, evidence drawer, diode proof, capacity, quality panel. | Shared-password dashboard auth exists; wall browser auth is incomplete. |
| **Operations** | Setup scripts, systemd unit, nginx vhost, offline wheelhouse path, deployment profiles, demo rehearsal, check suite, SBOM, lock file, bundle check. | No container image, Helm chart, or OS package yet. |

---

## Open gaps

Open means some code may exist, but the proof does not. These gaps are listed here, not buried in a footnote.

### P0 — blocks a clean external proof

| ID | Gap | State | Why it matters | Next observable |
|---|---|---|---|---|
| **P0‑1** | Rootless diode proof | 🟠 | A monitor-only host cannot demonstrate the egress constraint under evaluation conditions. | A clean container `--network=none` self-test and a Windows elevated apply/rollback proof, with preserved output. |
| **P0‑2** | Live-interface rehearsal | 🟠 | Replay proves the pipeline, not the capture boundary. | A recorded veth-pair or mirror-interface run that reaches alert with capture command and timing. |
| **P0‑3** | Wall browser auth | 🟠 | The API and WebSocket accept a bearer header; the shipped browser does not complete a token flow. | Login/session obtains a token; missing and expired tokens fail closed on API and WS. |
| **P0‑4** | Cold-start dual-UI convergence | 🟠 | The first demo on a host with no existing live store still needs a documented chained-session caveat. | One cold-start run drives both UIs from one store with no manual repair. |

### P1 — detection limitations

| ID | Gap | State | Why it matters |
|---|---|---|---|
| **P1‑1** | Cross-corpus ML collapse | 🟡 | Flow-context features encode corpus-specific aggregates; out-of-corpus recall is zero. |
| **P1‑2** | Incident recall | 🟡 | Flow-level recall hides missed scoped incidents; the numbers are published but not yet improved. |
| **P1‑3** | Beacon operating point | 🟡 | Macro ROC-AUC 0.9184 ranks well; threshold precision 0.3069 is too low for unfiltered paging. |
| **P1‑4** | DGA recall and umbrella FPR | 🟡 | Recall 0.5955 and umbrella FPR 0.01864 are acceptable only behind a gate; the gate must be documented per deployment. |
| **P1‑5** | TLS novelty | 🟡 | The synthetic baseline has zero fit spread; novelty-only F1 is 0.0, so the layer disables itself. |
| **P1‑6** | Slow-DoS transfer | 🟡 | UDPLag is a low-rate flood without the held-connection shape; CIC‑DDoS2019 recall is 0/448. |
| **P1‑7** | Windows enforcement | 🟡 | Monitor-only operation is accurate, but it narrows the supported platform scope. |

### P2 — product depth

Case management, RBAC/SSO, live-row retention, scheduled maintenance, OpenTelemetry, trusted RFC 3161 timestamps, a runtime model registry, at-rest encryption, container or OS packaging, 72-hour soak, a paginated alert query API, active learning, detection-as-code, multi-sensor correlation, and remote read-only review are **not shipped**. They are sequenced below, not implied by the current build.

---

## Future updates

> [!NOTE]
> These are planned updates, not release notes. An item moves to **Verified** only when its done condition is reproduced and linked. The IDs stay stable so issues, pull requests, and this page can point to the same work.

```mermaid
flowchart LR
    subgraph NOW["Now · proof gates"]
        A1["FU-01 Live capture"]
        A2["FU-02 Diode harness"]
        A3["FU-03 Wall auth"]
        A4["FU-04 Doctor"]
        A5["FU-05 Cold-start"]
    end
    subgraph NEXT["Next · operating points"]
        B1["FU-06 Retention"]
        B2["FU-07 Model registry"]
        B3["FU-08 Calibration compiler"]
        B4["FU-09 Drift review"]
        B5["FU-10 Incident recall"]
        B6["FU-11 Beacon policy"]
        B7["FU-12 DGA gate"]
    end
    subgraph LATER["Later · depth and platform"]
        C1["FU-13 Real TLS corpus"]
        C2["FU-14 Slow-flood model"]
        C3["FU-15 Correlation graph"]
        C4["FU-16 Detection-as-code"]
        C5["FU-18 Case management"]
        C6["FU-19 RBAC/SSO"]
        C7["FU-20 OpenTelemetry"]
        C8["FU-21 Trusted TSA"]
    end
    NOW --> NEXT --> LATER
```

The table below is authoritative for all 30 updates; the graph shows the dependency spine, not every node.

### Now — close the proof gaps

| ID | Update | Why now | Done when |
|---|---|---|---|
| **FU‑01** | Live capture service with supervised restart, queue depth, drop counters, and capture-clock preservation. | P0‑2 | A long-running service ingests a live interface, exposes queue/drop metrics, and restarts without losing the session contract. |
| **FU‑02** | Diode proof harness for rootless containers and Windows elevated apply/rollback. | P0‑1 | One command produces a preserved proof bundle on a clean host, including the monitor-only verdict when privileges are absent. |
| **FU‑03** | Browser session auth for the wall; short-lived tokens, expiry, and WebSocket handshake coverage. | P0‑3 | API and WebSocket reject missing/expired credentials; the shipped browser logs in and renews. |
| **FU‑04** | `doctor` command with machine-readable preflight for Python, models, corpora, ports, privileges, disk, and clock. | Operations | `doctor --json` exits non-zero with a specific remediation for every failed prerequisite. |
| **FU‑05** | Cold-start convergence harness that also emits the published evidence counts. | P0‑4 | A clean host drives both UIs from one store without manual repair, and CI regenerates the count block from artifacts. |

### Next — make the operating points trustworthy

| ID | Update | Why next | Done when |
|---|---|---|---|
| **FU‑06** | Alert-store migrations, scheduled maintenance, live-row retention, and time partitioning. | Long-running stores need bounded queries and safe upgrades. | Schema migrates forward; maintenance is scheduled; retention never breaks the chain; recent/stats queries stay bounded. |
| **FU‑07** | Model registry with signed manifests, dataset hashes, metrics, and promotion approval. | A model should not load on trust. | Load refuses a manifest whose hash, metrics, or approval does not match. |
| **FU‑08** | Deployment-specific calibration compiler from a baseline capture. | Thresholds should follow the deployment, not the lab. | A baseline produces a policy with a documented precision target and an audit record. |
| **FU‑09** | Drift-triggered review workflow. | A PSI alarm must open a review, not silently retrain. | An alarm creates a review artifact and blocks promotion until disposition. |
| **FU‑10** | Incident-level recall metrics and a dashboard tile beside flow recall. | The current gap is visible; it should be impossible to miss. | Every corpus report publishes both recalls and the UI shows both. |
| **FU‑11** | Beacon alerting policy with holdout precision/recall targets. | Ranking already works; paging does not. | A stated precision is reached at a stated recall on held-out data. |
| **FU‑12** | DGA gated deployment profile with per-gate FPR. | The 0.01864 umbrella FPR and 0.5955 recall need a scoped gate. | The alert reason names the gate and the measured FPR. |

### Later — detection depth

| ID | Update | Why it matters | Done when |
|---|---|---|---|
| **FU‑13** | Real TLS metadata corpus and a non-degenerate novelty score. | The current baseline cannot support novelty claims. | Fit spread is non-zero; F1 and FPR are measured on real captures. |
| **FU‑14** | Slow-flood model for UDPLag-shaped traffic. | CIC‑DDoS2019 slow-DoS recall is 0/448. | The new model's recall is published on the same corpus. |
| **FU‑15** | Cross-window and cross-host correlation graph. | Incidents are not isolated windows. | Correlated incidents are scored as incidents at a fixed alert budget. |
| **FU‑16** | Detection-as-code DSL with simulation and diff. | Rule changes need a replayable review surface. | A rule change replays against a corpus before activation. |
| **FU‑17** | Analyst feedback and active-learning loop. | Dispositions are evidence, not clicks. | Feedback is stored, exported, and used in a reviewed retrain. |
| **FU‑18** | Case management with assignment, notes, and immutable history. | Alerts turn into investigations. | An alert can be assigned, annotated, and closed with an audit trail. |

### Later — platform and assurance

| ID | Update | Why it matters | Done when |
|---|---|---|---|
| **FU‑19** | RBAC/SSO and tenant isolation. | A shared token is not an authorization model. | Roles gate read/write/export; isolation tests pass. |
| **FU‑20** | OpenTelemetry metrics/traces and SLO panels. | Operators need to see saturation before the queue does. | Ingest, queue, detect, store, and export spans are visible with SLOs. |
| **FU‑21** | Trusted RFC 3161 timestamp over the evidence chain. | A request can be built and checked, but no TSA submission or trusted token is shipped. | A trusted timestamp verifies offline and travels with the pack. |
| **FU‑22** | Evidence encryption at rest and key rotation. | Stored incident data deserves at-rest protection. | Stores are encrypted; rotation is documented and tested. |
| **FU‑23** | Query API with cursor pagination and export filters. | The UI should not be the only query surface. | Large stores are queried without loading the full table. |
| **FU‑24** | 72-hour soak, fault injection, and recovery drill. | Throughput is not endurance. | A published run survives queue saturation, disk pressure, and restart. |
| **FU‑25** | Packaged deployment: container image, Helm chart, and signed offline bundle. | A demo should not depend on one workstation, and the systemd unit is only one host profile. | A clean host installs from the bundle and passes smoke checks. |
| **FU‑26** | Read-only remote review over one-way replication. | Reviewers should not need a return path into the protected side. | An external reviewer receives and verifies evidence without return traffic. |
| **FU‑27** | Red-team corpus and adversarial evasion harness. | Detection needs an adversary, not only a benchmark. | Evasions are scored and regressions block promotion. |
| **FU‑28** | Synthetic labelled traffic generator for every rule and channel. | Reproducibility needs controllable scenarios. | Scenarios cover each rule and ML channel with stable labels. |
| **FU‑29** | Windows enforcement backend, or a permanent monitor-only product tier. | The supported boundary must be explicit in the product. | The installer states and tests the boundary. |
| **FU‑30** | Reproducible hardware-profile benchmark runner. | A number without a host is not reproducible. | Results name CPU, RAM, OS, commit, and run hash. |

---

## Risks

| Risk | Likelihood | Impact | Control |
|---|---|---|---|
| Out-of-corpus ML collapse is read as general capability. | Medium | High | Channel-scoped labels; zero-recall transfer result kept adjacent to every ML number. |
| A demo host lacks models or corpora. | Medium | High | Doctor command; pinned restore; explicit fallback; no silent download. |
| Wall token gap is discovered during judging. | Medium | High | Browser auth is a Now item, not a Later item. |
| Test-count drift returns. | Medium | Medium | Claim-guard reconciliation now; generated counts and CI regeneration land with FU‑05. |
| Diode proof needs privileges the host lacks. | High | High | Rootless harness plus a visible monitor-only verdict. |
| A passing benchmark can obscure incident recall. | Medium | High | Publish flow and incident recall together. |
| Evidence chain is mistaken for external notarization. | Low | Medium | Label it a local hash chain; request verification is not a trusted timestamp. |

## Decisions we made

| Decision | Rationale |
|---|---|
| Lead with the passive contract, not the feature list. | The boundary is the product's identity; features follow from it. |
| Publish flow recall and incident recall side by side. | The gap is real and must not be hidden by a flattering aggregate. |
| Keep ML channels gated and self-disabling. | A channel that cannot meet its precision target should say so. |
| Treat the local hash chain as tamper evidence, not notarization. | External timestamping is a separate trust claim. |
| Keep Windows monitor-only until an enforcement backend is proven. | A documented platform gap is preferable to a false positive status. |
| Keep the research ledger outside Git. | Working notes must not become judge-facing claims. |
| Collapse six OS-specific entry points into one launcher with explicit modes. | Three surfaces had two scripts each, duplicating environment and data preparation; one owner keeps the web and CLI paths on the same prepared state and gives the tests one contract. |

---

## How we check

Run from the repository root with the project environment:

```bash
python -m ruff check src/ tests/
python -m scripts.checks.check_claims
python -m scripts.checks.check_calibration
python -m scripts.checks.check_drift
python -m pytest tests/test_docs_links.py -q
python -m pytest tests/ -q
```

Expected shape:

| Check | Expected |
|---|---|
| Ruff | clean |
| Claim guard | no findings |
| Calibration | policy floors satisfied |
| Drift | no alarm above the recorded threshold |
| Documentation links | every relative link resolves |
| Pytest | 672 collected; skips are limited to corpora not present and platform-specific POSIX checks |

The CI workflow additionally runs lint, the claim guard, calibration, drift, tests, clock checks under `Asia/Kolkata`, demo rehearsal, secret scan, dependency audit, SBOM, lock check, and frontend bundle checks. Corpus integration is a separate workflow because the public corpora are not committed.

## Release rules

- [x] Ingest, features, rules, alerts, exports, and UIs implemented.
- [x] Rule gates pass on CIC-IDS2017 and CIC-DDoS2019.
- [x] Claim, link, calibration, drift, and test gates pass on the recorded host.
- [x] Evidence chain, STIX 2.1, and OCSF 1.10 exports exist.
- [x] Diode guard implements Linux enforcement and monitor-only fallback.
- [ ] Rootless diode proof from a clean host (P0-1).
- [ ] Live-interface rehearsal artifact (P0-2).
- [ ] Wall browser authentication flow (P0-3).
- [ ] Cold-start dual-UI convergence (P0-4).
- [ ] Maintainer verification before merge to `main`.

## Where the proof lives

| Artifact | What it proves |
|---|---|
| [`evaluation/runs/max_scale.json`](evaluation/runs/max_scale.json) | Full-register rule and ML results, gates, file counts. |
| [`evaluation/runs/stream_backpressure.json`](evaluation/runs/stream_backpressure.json) | Queue, backpressure, and ingest-to-alert behavior. |
| [`evaluation/runs/calibration.json`](evaluation/runs/calibration.json) | Conformal policy before/after counts and floors. |
| [`evaluation/runs/drift.json`](evaluation/runs/drift.json) | PSI threshold, null maximum, per-file evaluation. |
| [`evaluation/runs/beacon_metrics.json`](evaluation/runs/beacon_metrics.json) | Beacon precision, recall, F1, ROC-AUC. |
| [`evaluation/runs/dga_metrics.json`](evaluation/runs/dga_metrics.json) | DGA precision, recall, F1, umbrella FPR. |
| [`evaluation/runs/tls_metrics.json`](evaluation/runs/tls_metrics.json) | Synthetic plant F1, novelty F1, availability flag. |
| [`evaluation/runs/window_metrics.json`](evaluation/runs/window_metrics.json) | Window ensemble class results. |
| [`benchmarks.md`](benchmarks.md) | Throughput ladder, deployment rating, methodology caveats. |
| [`evaluation/transfer.md`](evaluation/transfer.md) | Cross-corpus transfer failure, stated directly. |
| [`competition/readiness.md`](competition/readiness.md) | Readiness ledger and environment-blocked items. |

---

<div align="center">

**A positive number without its denominator is not evidence.**

<sub>Status page policy: every claim names its layer, corpus, platform, or privilege level. Open gaps stay visible until a reproduced artifact closes them.</sub>

</div>
