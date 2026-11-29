<div align="center">

<h1>DiodeWatch</h1>

<h3>Observe what leaves. Prove the boundary.</h3>

**Passive, evidence-first threat detection for one-way networks.**

[![CI](https://github.com/therayyanawaz/DiodeWatch/actions/workflows/ci.yml/badge.svg)](https://github.com/therayyanawaz/DiodeWatch/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-proprietary-red)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-671-2ea043)](tests/)
[![STIX](https://img.shields.io/badge/STIX-2.1-blueviolet)](docs/alerts.md)
[![OCSF](https://img.shields.io/badge/OCSF-1.10-blue)](docs/ocsf.md)
[![Offline](https://img.shields.io/badge/network-air--gapped-111111)](#deployment)

<img src="docs/img/dashboard_overview.png" alt="DiodeWatch Mission Control: live alert feed, threat-class tiles, capacity, and evidence panel" width="100%">

<sub>Mission Control reads the same evidence store as the analyst dashboard. No cloud. No telemetry. No return path.</sub>

</div>

---

DiodeWatch is a passive detection system for the traffic that leaves a protected network through a **data diode**. It watches one direction, builds a defensible evidence trail, and never asks for a return channel.

It is not a firewall, not an inline blocker, and not a decryption appliance. It observes the far side of the boundary and records **what left, when, from whom, and why it matters** after bidirectional control has been made impossible.

> [!IMPORTANT]
> **The diode removes the return path. It does not remove the adversary.**
> A worm can cross in a single packet. A misconfigured exporter can report false data. A model can be confident and wrong. DiodeWatch is built around those facts: passive by construction, gated by measured precision, and explicit about what it cannot prove.

## Start here

| Goal | Entry point |
|---|---|
| See it running in five minutes | [Quick start](#quick-start) |
| Understand the architecture | [System map](#system-map) |
| Check the detection claims | [Detection stack](#detection-stack) · [Measured results](#measured-results) |
| Know what is still missing | [Status page](docs/status.md) · [Open gaps](docs/status.md#open-gaps) |
| Operate it offline | [Deployment](#deployment) · [Air-gapped install](#air-gapped-install) |
| Read the evidence model | [Alerts](docs/alerts.md) · [OCSF](docs/ocsf.md) · [Threat model](docs/threat-model.md) |
| Judge the project | [Judge brief](docs/competition/judge-brief.md) · [Evaluation](docs/evaluation/README.md) |

## At a glance

| Problem | DiodeWatch approach | Evidence |
|---|---|---|
| A one-way link provides packets, not sessions, probes, or retries. | Reconstruct canonical flows, then score them with rules and gated ML that never need to call back. | 47-field flow contract · [pipeline](docs/pipeline.md) |
| An analyst cannot act on a score with no provenance. | Every alert carries the observed value, the threshold, the model or rule, and a stable identity. | [Alert schema](docs/alerts.md) |
| A detection result can fail when the corpus changes. | Publish the transfer failure, the incident-recall gap, and the platform boundary alongside the measured results. | [Status](docs/status.md) · [Transfer](docs/evaluation/transfer.md) |
| An offline tool may still request remote models, fonts, or telemetry. | Ship the demo pack, pinned models, wheelhouse path, and offline checks. | [Deployment](docs/deployment.md) |

### Deliberate exclusions

- **No inline blocking.** The protected network is not ours to control, and a false positive must not become an outage.
- **No active probing.** There is no return path to probe; inventing one would break the premise.
- **No payload decryption.** Metadata and flow behavior are enough for the claims made here.
- **No silent model.** A channel that misses its precision gate disables itself and says why.
- **No unqualified positive status.** A number without its corpus, layer, and denominator is not evidence.

## System map

```mermaid
flowchart TB
    subgraph B["One-way boundary"]
        P["Protected network"] --> D["Data diode"]
        D --> R["Receiver / capture"]
    end

    R --> I["Ingest<br/>PCAP · CIC · Argus/nfdump/goflow2 · NDJSON"]
    I --> C["Canonical flow<br/>47 fields"]
    C --> F["Feature plane<br/>79 specs · 73 active"]
    F --> RU["Rule plane<br/>DDoS · scan · slow DoS · exfil"]
    F --> ML["ML plane<br/>flowctx · beacon · DGA · TLS"]
    RU --> A["Alert contract<br/>UUID5 · severity · evidence"]
    ML --> A
    A --> E["Evidence plane<br/>SQLite WAL · hash chain · packs"]
    E --> X["STIX 2.1 · OCSF 1.10 · HTML"]
    E --> U["Streamlit · Mission Control"]
    G["Diode Guard<br/>nftables + monitor"] -. "constrains observer egress" .-> R
```

The guard is deliberately outside the detection path. It does not inspect the protected network; it constrains the monitoring host so the observer cannot become a bridge.

## Detection stack

| Layer | What it looks for | Why it belongs on a one-way link | State |
|---|---|---|---|
| **Volumetric / fan-in DDoS** | Flow rate, byte volume, source fan-in, destination-port shape, SYN pressure, reply asymmetry | The volume is visible even when the return path is not. | ✅ Rules |
| **Reconnaissance** | Port cardinality, RST sweeps, narrow scans, tiny unanswered probes | A sweep is a shape, not a session. | ✅ Rules |
| **Slow-rate DoS** | Many tiny, long-held connections to one destination | Low volume is not the same as benign. | ✅ Rules |
| **Exfiltration** | Byte asymmetry, sustained outbound volume, external share | The direction of the transfer is the signal. | ✅ Rules |
| **Flow-context ML** | Window aggregates, destination/source behavior, temporal context | Catches combinations a threshold misses — inside its training distribution. | 🟡 Gated |
| **C2 beaconing** | Inter-arrival periodicity and low-volume asymmetry | Periodicity survives without payload. | 🟡 Gated |
| **DGA / DNS tunnel** | Lexical randomness, length and entropy mix, TLD and bigram shape | The name is often the only artifact. | 🟡 Gated |
| **TLS / JA3** | Client fingerprint against a pinned watchlist | Metadata is available without decryption. | 🟡 Watchlist-only |

### The rule contract

Rules are deterministic, auditable, and cheap enough to run on every window. They do not train, and they do not hide behind a probability. The engine arbitrates overlapping claims: when a DDoS alert already owns a victim and window, a duplicate scan claim is dropped instead of inflating the feed.

### The ML contract

ML channels are additive, not authoritative. Each has a precision gate, a calibration policy, and a drift check. `ml.flowctx` fails closed when the distribution moves; `ml.tls` reports `novelty_available: false` rather than alerting on a degenerate baseline. The system prefers a documented abstention to an unsupported alert.

## Measured results

| Claim | Measured result | Scope |
|---|---|---|
| **Sustained throughput** | 10,000 flows/s with **4.2×** headroom | 4 cores, 8 GB, recorded host; evaluation headroom excludes queueing and frame construction |
| **Rule DDoS F1** | **0.989026** on CIC-IDS2017 · **0.996426** on CIC-DDoS2019 | Rule layer, full-register scoring; gates at 0.95 |
| **Benign-flow FPR** | **0.00242971** (5,523 / 2,273,108) · **0.00044804** (51 / 113,828) | Rule layer, named denominators; gates at 0.02 |
| **Ingest-to-alert p95** | **11.81 s** at 5,000 flows/s · **12.68 s** at 10,000 flows/s | Includes 10 s window fill, queue wait, and frame assembly |
| **Validated scale** | **5** corpora · **50** files · **109,643,423** flows | CIC-IDS2017, CIC-DDoS2019, CIC-IDS2018, UNSW-NB15, CTU-13 |
| **Cross-corpus ML** | **0.005954** macro F1 on CIC-DDoS2019; zero recall on untrained DDoS and slow-DoS | `ml.flowctx`, out-of-corpus prefix; the transfer failure is reported explicitly |

$$\text{FPR} = \frac{\text{FP}}{\text{FP} + \text{TN}}$$

> [!NOTE]
> The rule layer's full-register FPR is not the system's false-positive rate. The ML channels have their own operating points, and their own failures. Every row above names the layer it measures.

**Principal finding:** the rule layer performs strongly on the corpora against which it was calibrated, the ML layer does not transfer, and incident recall is materially lower than flow recall. The status page publishes all three side by side. See [transfer](docs/evaluation/transfer.md) and [max-scale evaluation](docs/evaluation/runs/max_scale.md).

### Throughput ladder

| Offered rate | Rows / window | Median | p95 | Headroom |
|---:|---:|---:|---:|---:|
| 1,000 flows/s | 10,000 | 418 ms | 732 ms | 23.9× |
| 2,500 | 25,000 | 907 ms | 1,102 ms | 11.0× |
| 5,000 | 50,000 | 1,280 ms | 1,373 ms | 7.8× |
| 7,500 | 75,000 | 1,838 ms | 1,926 ms | 5.4× |
| **10,000** | **100,000** | **2,397 ms** | **2,563 ms** | **4.2×** |

At 50,000 flows/s the pipeline is in **overload**, not in a higher-capacity state: the bounded queue saturates, achieved ingress falls to 23,880 flows/s, and p95 rises to 39.92 s. The queue drops nothing; it applies backpressure. That result is published too.

## Quick start

### Windows

```bat
git clone https://github.com/therayyanawaz/DiodeWatch.git
cd DiodeWatch
setup\setup.bat
python run.py web
```

### Linux, macOS, or WSL

```bash
git clone https://github.com/therayyanawaz/DiodeWatch.git
cd DiodeWatch
bash setup/setup.sh && python3 run.py web
```

One launcher owns every entry point. `python run.py web` checks the virtual environment, generates the deterministic demo pack and capture if missing, restores pinned evaluation artifacts when present, and starts the analyst dashboard on loopback. `python run.py web --ui wall` starts Mission Control instead, and `python run.py cli` runs the same preparation before a headless rehearsal. **No administrator rights and no network are required for the demo.**

<details>
<summary><strong>Useful variants</strong> (click to expand)</summary>

```bash
python run.py web --port 8510         # choose a port
python run.py web --ui wall           # Mission Control on :8530
python run.py web --no-browser        # server only, do not open a browser
python run.py cli                     # headless pre-flight, no browser
setup\setup.bat --offline            # install from setup\wheels\
.venv\Scripts\python.exe -m pytest tests/ -q
```

```bash
python3 run.py web --port 8510
python3 run.py cli
bash setup/setup.sh --offline
.venv/bin/python -m pytest tests/ -q
```

</details>

### First ten minutes

- [ ] Run the launcher and open <kbd>http://localhost:8501</kbd>.
- [ ] Start the **Live** replay; watch the six-scenario pack advance.
- [ ] Open an alert and read the evidence: observed value, threshold, detector, window.
- [ ] Export the incident as STIX and as OCSF; confirm both files are non-empty.
- [ ] Run `python -m scripts.checks.check_claims` and `python -m scripts.checks.rehearse_demo`.
- [ ] Read the [status page](docs/status.md) before quoting a number.

## What the demo shows

| Scenario | Story | Channel |
|---|---|---|
| **01 · DDoS flood** | Benign mix → 900-host SYN flood → calm | Rule |
| **02 · C2 beaconing** | Benign mix → two infected hosts calling one controller | ML |
| **03 · DNS tunnel / DGA** | Benign DNS → 46 base32 tunnel queries + random SLDs | ML |
| **04 · Exfil + port scan** | Benign mix → 60-port sweep → 19 MB upload | Rules |
| **05 · Slow-rate DoS** | 40 held dribbles with no volumetric footprint | Rule |
| **06 · Ratio exfiltration** | 28:1 asymmetric upload below the bulk bar | Rule |

The pack is synthetic, deterministic, and regenerated locally. It is a demo, not a benchmark; the benchmark numbers live in [benchmarks](docs/benchmarks.md).

## Interfaces

| Surface | Command | What it is for |
|---|---|---|
| **Streamlit dashboard** | `python run.py web` | Pipeline health, alerts, diode state, ML metrics, triage, evidence. |
| **Mission Control wall** | `python run.py web --ui wall` | Live WebSocket feed, timeline, class tiles, evidence drawer, capacity, diode proof. |
| **Headless rehearsal** | `python run.py cli` | The CLI path: pack, replay, models, schema, store, STIX, report, diode status, `demo is GO`. |
| **Rules** | `python -m src.detectors.rules --input flows.ndjson --out alerts.jsonl` | Deterministic scoring without a model. |
| **ML engine** | `python -m src.detectors.ml_engine --input flows.ndjson --out alerts.jsonl` | Gated model scoring with calibration and drift controls. |
| **Alert store** | `python -m src.alerts.cli store --alerts alerts.jsonl --db alerts.db` | Durable, queryable evidence. |
| **Exports** | `python -m src.alerts.cli stix …` / `ocsf …` / `report …` | Exchange without a vendor SDK. |
| **Diode guard** | `python -m src.diode.cli status` / `verify` / `monitor --enforce` | Prove the observer's egress constraint — or report monitor-only. |

> [!TIP]
> If the wall is bound beyond loopback, set `DIODE_WALL_TOKEN` and send `x-diode-token` on API and WebSocket requests. The current browser flow is incomplete; read [the open gap](docs/status.md#open-gaps) before exposing it to a network.

## Under the hood

| Stage | Implementation | Design choice |
|---|---|---|
| **Normalize** | `src/ingest/` | One canonical flow contract regardless of PCAP, CIC table, Argus/nfdump/goflow2, or NDJSON. |
| **Featurize** | `src/features/` | Frozen 79-spec registry: 64 active numeric features in 9 families, 9 meta fields, 6 future placeholders. |
| **Detect** | `src/detectors/` | Deterministic rules first; ML channels additive and gated. |
| **Alert** | `src/alerts/` | Stable UUID5, observed-versus-threshold evidence, idempotent store. |
| **Attest** | `src/alerts/attest.py` | Canonical JSON hash chain; tamper evidence without a trust-me file. |
| **Serve** | `apps/`, `frontend/` | Offline-first Streamlit and React surfaces over one evidence store. |
| **Constrain** | `src/diode/` | nftables egress deny for the protected UID; monitor-only fallback that says so. |

### CLI cookbook

```bash
# 1. Normalize any supported input into canonical flows
python -m src.ingest.unify --input data/pcaps/demo_threats.pcap --out data/flows.ndjson

# 2. Score the flows with the rule layer
python -m src.detectors.rules --input data/flows.ndjson --out data/alerts.jsonl

# 3. Persist, inspect, and export
python -m src.alerts.cli store --alerts data/alerts.jsonl --db data/alerts.db
python -m src.alerts.cli recent --db data/alerts.db --limit 20
python -m src.alerts.cli stix --alerts data/alerts.jsonl --out data/alerts.stix.json
python -m src.alerts.cli ocsf --alerts data/alerts.jsonl --out data/alerts.ocsf.jsonl
python -m src.alerts.cli report --db data/alerts.db --out data/incident.html
```

```diff
+ Passive: no return channel, no inline block, no decryption.
+ Auditable: every alert carries its own evidence.
+ Offline: pinned models, local wheelhouse, no telemetry.
- Not a prevention system: the diode is the control; DiodeWatch is the observer.
```

## Quality gates

The repository treats claims as code. A number that cannot be re-derived fails the build.

| Gate | Command | What it catches |
|---|---|---|
| Lint | `python -m ruff check src/ tests/` | Dead imports, style regressions, obvious defects. |
| Claims | `python -m scripts.checks.check_claims` | Banned phrasing, metric drift, unscoped denominators, stale counts, invalid commands, and incorrect repository URLs. |
| Calibration | `python -m scripts.checks.check_calibration` | Threshold-policy floors and before/after consistency. |
| Drift | `python -m scripts.checks.check_drift` | PSI threshold, null maximum, and alarm behavior. |
| Links | `python -m pytest tests/test_docs_links.py -q` | Every relative Markdown link resolves in the committed tree. |
| Tests | `python -m pytest tests/ -q` | Behavior, coverage floor, UI and API contracts. |
| Rehearsal | `python -m scripts.checks.rehearse_demo` | The launcher's own pre-flight, not a hand-written happy path. |

**Current public count: 671 collected tests.** On this Windows development host, 667 pass and four skip: three require corpora that the repository does not commit, and one checks POSIX file modes. CI fetches those corpora and runs the POSIX check. The claim guard reconciles the published count with pytest collection, so a stale number fails the build.

## Deployment

| Profile | Minimum | Notes |
|---|---|---|
| **Demo** | 4 cores, 8 GB RAM, 3 GB disk, Python 3.10+ | Loopback, synthetic pack, no admin rights. |
| **Benchmark** | 4 cores, 8 GB RAM | Reproduces the throughput ladder; results are host-scoped. |
| **Enforced Linux** | Same, plus root for nftables | Egress deny for the protected UID; verify before trusting. |
| **Windows** | Demo and benchmark profiles | **Monitor-only**; the guard reports the fallback instead of pretending. |

### Air-gapped install

Build the wheelhouse once on a networked machine, then carry it across:

```bash
pip download -r requirements.txt -d setup/wheels --python-version 3.11 --only-binary=:all:
```

On the isolated host:

```bat
setup\setup.bat --offline
python run.py cli
python run.py web
```

The repository config sets `[browser] gatherUsageStats = false`, so Streamlit's usage telemetry does not leave the host. The detection pipeline makes no external calls. The demo capture is generated locally; the models are restored from pinned evaluation artifacts.

## Threat model

DiodeWatch assumes the protected side may already be compromised, the capture path may be incomplete, and the exporter may be wrong. It does **not** assume the receiver is trustworthy by default: the diode guard constrains the observer's own egress, and the evidence chain makes local tampering visible.

**Out of scope:** inline prevention, packet payload inspection, decryption, active response, cross-corpus ML generalization, trusted timestamp notarization, Windows enforcement, and multi-tenant authorization. These are named again in the [status page](docs/status.md#open-gaps) so they cannot quietly become assumptions.

## Roadmap

| Horizon | Theme | Representative updates |
|---|---|---|
| **Now** | Close the proof gaps | Live capture service · rootless diode harness · wall browser auth · doctor command · cold-start harness |
| **Next** | Make operating points trustworthy | Scheduled maintenance and migrations · signed model registry · calibration compiler · drift review · incident recall · beacon and DGA gating |
| **Later** | Detection depth and platform | Real TLS corpus · slow-flood model · correlation graph · detection-as-code · case management · RBAC · OpenTelemetry · trusted RFC 3161 · 72-hour soak |

The complete 30-item queue, with stable `FU-NN` ids and observable done conditions, is on the [status page](docs/status.md#future-updates). Planned work is labeled planned; it is never counted as shipped.

## FAQ

<details>
<summary><strong>Is DiodeWatch a firewall or an IPS?</strong></summary>

No. It is a passive observer. The data diode is the control that removes the return path. DiodeWatch detects, explains, and preserves evidence; it does not block, reset, or respond inline.
</details>

<details>
<summary><strong>Does it need internet access?</strong></summary>

No. The demo, checks, models, and dashboard are designed for offline operation. The optional corpus workflow fetches public datasets explicitly; nothing is downloaded silently at runtime.
</details>

<details>
<summary><strong>Does it decrypt TLS?</strong></summary>

No. The TLS channel uses metadata and JA3 fingerprints against a pinned watchlist. The novelty layer is disabled because its synthetic baseline is degenerate; the system says so instead of inventing a result.
</details>

<details>
<summary><strong>Why is the cross-corpus ML number so low?</strong></summary>

Because flow-context features learn corpus-specific aggregates. On CIC-DDoS2019, a corpus the shipped model never trained on, macro F1 is 0.005954 and recall on DDoS and slow-DoS is zero. That is a transfer failure, not a rounding error. The rule layer and the gated channels form the production system; the ML result is published to prevent a stronger claim.
</details>

<details>
<summary><strong>Can I expose the wall on a network?</strong></summary>

Not safely with the current browser flow. The API and WebSocket accept a bearer header, but the shipped browser does not complete a token session. Bind to loopback for the demo; track `FU-03` for the auth work.
</details>

<details>
<summary><strong>What does “verified” mean on the status page?</strong></summary>

It means a committed artifact or a command on the recorded host reproduces the claim. “Scoped” means the claim is true only for a named corpus, platform, threshold, or privilege level. “Open” means the proof is missing. The legend is enforced by the page, not by vibes.
</details>

## Repository map

```text
DiodeWatch/
├── run.py                 One launcher: web dashboard/wall or CLI rehearsal
├── apps/                  Streamlit dashboard, Mission Control server, UI panels
├── docs/                  Pipeline, rules, ML, alerts, status, evaluation, models
├── frontend/              React wall source and built assets
├── scripts/               Benchmarks, checks, generators, fetch and experiment tools
├── setup/                 Windows/Linux setup and offline wheelhouse
├── waf/                   Separate ModSecurity v3 grading harness
├── src/
│   ├── alerts/            Schema, store, chain, calibration, drift, exports, packs
│   ├── detectors/         Rules, windows, ML channels, scoring engine
│   ├── diode/             Enforcer, monitor, CLI
│   ├── features/          Frozen specs, engine, pipeline
│   ├── ingest/            PCAP, table, NetFlow, TLS metadata, unify
│   └── triage/            Laya runtime, questions, worker
├── tests/                 Behavior, contracts, claim guard, UI and deploy checks
├── data/                  Generated captures, replay state and logs (ignored by Git)
├── models/                Runtime model copies, restored from pinned artifacts (ignored)
└── results/               Generated evaluation outputs (ignored by Git)
```

### What ships, and what a run creates

The tracked tree is source and proof, not a snapshot of someone's test run.

| Shipped in Git | Created locally and ignored |
|---|---|
| Application source, launcher, setup, CI, the test suite, and the WAF harness | `data/`: generated pcaps, replay databases, logs, and exports |
| Demo generators and the pinned evaluation artifacts under `docs/evaluation/` | `models/`: runtime copies restored from those pins |
| Documentation, screenshots, and the measured result files the docs cite | `results/`: benchmark and evaluation output |
| Check scripts and their fixtures | `.venv/`, caches, coverage, and test summaries |

The tests, WAF harness, and demo generators are intentional: they are the reproducible verification path and CI uses them. Individual test output, ad-hoc probes, and generated demo artifacts are not tracked. A Git clone or archive therefore contains no replay database, logs, generated capture, copied model, or test summary; `python run.py web` and `python run.py cli` recreate the demo state, and tests write to temporary directories or the ignored `data/` tree.

## Documentation

| Document | What it answers |
|---|---|
| [Pipeline](docs/pipeline.md) | How a packet becomes an alert, stage by stage. |
| [Rules](docs/rules.md) | Thresholds, scope, and the reasoning behind each rule. |
| [Features](docs/features.md) | The 79-spec registry, 64 active numeric features, and 9 meta fields. |
| [ML](docs/ml.md) | Training, gates, calibration, drift, and transfer protocol. |
| [Alerts](docs/alerts.md) | Schema, stable identity, store, chain, and exports. |
| [OCSF](docs/ocsf.md) | OCSF 1.10 Detection Finding mapping. |
| [Diode](docs/diode.md) | Enforcement, monitor-only fallback, and documented limitations. |
| [Threat model](docs/threat-model.md) | Trust assumptions and non-goals. |
| [Benchmarks](docs/benchmarks.md) | Throughput, accuracy, methodology, and caveats. |
| [Evaluation](docs/evaluation/README.md) | Provenance and cross-corpus results. |
| [Models](docs/models/README.md) | Model cards, pins, and feature-order constraints. |
| [Dashboard](docs/dashboard.md) | Both analyst surfaces. |
| [Deployment](docs/deployment.md) | nginx, systemd, state paths, and offline install. |
| [Datasets](docs/datasets.md) | Five corpora, pinned URLs, and SHA-256. |
| [Status](docs/status.md) | Verified, scoped, open, and planned — with the full roadmap. |
| [Judge brief](docs/competition/judge-brief.md) | Five-minute briefing and failure drills. |
| [Readiness](docs/competition/readiness.md) | Internal readiness audit and environment-blocked items. |

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. The short version: keep claims traceable, add a failing test before a fix, run the claim guard, and never commit corpus data or secrets.

For a vulnerability, use the private advisory flow in [SECURITY.md](SECURITY.md), not a public issue. For commercial licensing, open a [licensing inquiry](https://github.com/therayyanawaz/DiodeWatch/issues/new?title=Commercial%20license%20inquiry).

## References

- Datasets are pinned by URL and SHA-256 in [docs/datasets.md](docs/datasets.md).
- CIC-IDS2017: Sharafaldin et al., *Toward Generating a New Intrusion Detection Dataset*, ICISSP 2018, [doi:10.5220/0006639801080116](https://doi.org/10.5220/0006639801080116).
- CIC-DDoS2019: Sharafaldin et al., *Developing Realistic Distributed Denial of Service (DDoS) Attack Dataset and Taxonomy*, ICCST 2019, [doi:10.1109/CCST.2019.8888419](https://doi.org/10.1109/CCST.2019.8888419).
- CSE-CIC-IDS2018: UNB Canadian Institute for Cybersecurity, [dataset page](https://www.unb.ca/cic/datasets/ids-2018.html).
- CTU-13: García et al., *An empirical comparison of botnet detection methods*, Computers & Security 45, 2014, [doi:10.1016/j.cose.2014.05.011](https://doi.org/10.1016/j.cose.2014.05.011).
- UNSW-NB15: Moustafa and Slay, MilCIS 2015, [doi:10.1109/MilCIS.2015.7348942](https://doi.org/10.1109/MilCIS.2015.7348942).
- DGA corpus: Catania et al., CACIC 2018, [doi:10.1007/978-3-030-20787-8_23](https://doi.org/10.1007/978-3-030-20787-8_23); Cisco Umbrella top-1M; abuse.ch JA3 feed.
- Methods: LightGBM (Ke et al., NeurIPS 2017), Isolation Forest (Liu et al., ICDM 2008), scikit-learn (Pedregosa et al., JMLR 2011), NumPy (Harris et al., Nature 2020), pandas (McKinney, 2010).
- Standards: MITRE ATT&CK, STIX 2.1, OCSF 1.10, and JA3.[^1]

---

<div align="center">

**Built for the traffic that can leave — and the proof that has to stay.**

<sub>Smart India Hackathon 2026 · problem statement from NTRO · proprietary source, published for evaluation</sub>

[Status](docs/status.md) · [Security](SECURITY.md) · [License](LICENSE)

</div>

[^1]: TAXII 2.1 is named in the standards literature, but DiodeWatch does not ship a TAXII server. The status page keeps that distinction explicit.
