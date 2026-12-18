<div align="center">

<h1>DiodeWatch</h1>

<h3>Watch what leaves. Prove the boundary.</h3>

**It only listens, it keeps proof you can check, and it is built for one-way networks.**

[![CI](https://github.com/therayyanawaz/DiodeWatch/actions/workflows/ci.yml/badge.svg)](https://github.com/therayyanawaz/DiodeWatch/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-proprietary-red)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-672-2ea043)](tests/)
[![STIX](https://img.shields.io/badge/STIX-2.1-blueviolet)](docs/alerts.md)
[![OCSF](https://img.shields.io/badge/OCSF-1.10-blue)](docs/ocsf.md)
[![Offline](https://img.shields.io/badge/network-air--gapped-111111)](#deployment)

<img src="docs/img/dashboard_overview.png" alt="DiodeWatch Mission Control shows a live alert feed, threat-class tiles, capacity, and an evidence panel" width="100%">

<sub>Mission Control reads the same alert records as the analyst dashboard. No cloud. No usage tracking. No return path.</sub>

</div>

---

DiodeWatch watches network traffic that leaves a protected network through a **data diode**. A data diode is a one-way link: data can go out, but nothing can come back in.

DiodeWatch watches that one-way traffic, keeps a record of what it finds, and never needs a reply. It is not a firewall, not an inline blocker, and not a decryption tool. It sits on the far side of the boundary and records **what left, when, from whom, and why it matters** after two-way control has been made impossible.

> [!IMPORTANT]
> **The diode removes the return path. It does not remove the adversary.**
> A worm can cross in a single packet. A misconfigured exporter can send wrong data. A model can be confident and still be wrong. DiodeWatch is built around those facts: it only observes, it uses a model only after the model passes a measured quality check, and it is clear about what it cannot prove.

### Terms used here

- **Flow**: a summary of one network conversation.
- **Dataset (corpus)**: a set of recorded traffic used to test the detector.
- **F1**: one score that balances finding attacks with not raising false alarms.
- **False-positive rate (FPR)**: the share of benign traffic that was wrongly flagged.
- **p95**: the value that 95 out of 100 cases stay under; a typical worst case.
- **Precision gate**: a quality check that a model must pass before it may raise alerts.
- **Cutoff**: the score at which a detection becomes an alert.
- **CI**: the automated checks that run whenever code changes.
- **Recall**: the share of real incidents that were found.
- **Transfer**: how well a model works on a dataset it did not train on.
- **STIX / OCSF**: standard alert formats that other security tools can read.
- **JA3**: a fingerprint of how an encrypted client starts a connection.

## Start here

| Goal | Where to go |
|---|---|
| See it running in five minutes | [Quick start](#quick-start) |
| Understand how it works | [System map](#system-map) |
| Check the detection claims | [Detection stack](#detection-stack) · [Measured results](#measured-results) |
| Know what is still missing | [Status page](docs/status.md) · [Open gaps](docs/status.md#open-gaps) |
| Run it offline | [Deployment](#deployment) · [Offline install](#offline-install-air-gapped) |
| Read the evidence model | [Alerts](docs/alerts.md) · [OCSF](docs/ocsf.md) · [Threat model](docs/threat-model.md) |
| Judge the project | [Judge brief](docs/competition/judge-brief.md) · [Evaluation](docs/evaluation/README.md) |

## What it does

| Problem | What DiodeWatch does | Evidence |
|---|---|---|
| A one-way link gives you packets, not sessions, probes, or retries. | It rebuilds each network conversation as a flow, then scores the flow with rules and checked machine learning. It never needs to call back. | 47-field flow contract · [pipeline](docs/pipeline.md) |
| A score with no evidence is hard to trust or act on. | Every alert carries the observed value, the threshold, the model or rule, and a stable identity. | [Alert schema](docs/alerts.md) |
| A detector that works on one dataset may fail on another. | It publishes the failure to work on a new dataset, the gap in finding real incidents, and the platform limits next to the measured results. | [Status](docs/status.md) · [Transfer](docs/evaluation/transfer.md) |
| An offline tool can still try to call out for models, fonts, or usage data. | It ships the demo pack, fixed model files, a local folder of install packages, and offline checks. | [Deployment](docs/deployment.md) |

### Deliberate exclusions

- **No inline blocking.** We do not control the protected network, and a false alarm must not become an outage.
- **No active probing.** There is no return path to probe, and inventing one would break the setup.
- **No payload decryption.** Connection details and traffic behavior are enough for the claims made here.
- **No silent model.** If a detection channel misses its quality check, it turns itself off and says why.
- **No unqualified positive status.** A number without its dataset, layer, and bottom number is not evidence.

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

The pipeline takes packets or flow tables, turns each conversation into one standard record, calculates features, applies rules and models, writes alerts, and keeps them in a tamper-evident store. The guard sits outside that path on purpose. It does not inspect the protected network. It limits what the monitoring host can send out, so the observer cannot become a bridge between the two sides.

## Detection stack

| Layer | What it looks for | Why it fits a one-way link | State |
|---|---|---|---|
| **Volumetric / fan-in DDoS** (flood attacks) | Flow rate, byte count, many sources, destination-port shape, SYN packet pressure, reply imbalance | You can see the volume even when replies cannot come back. | ✅ Rules |
| **Reconnaissance** (scanning for openings) | Port count, reset-packet sweeps, narrow scans, tiny unanswered probes | A sweep is a shape, not a session. | ✅ Rules |
| **Slow-rate DoS** (slow denial of service) | Many tiny connections held open to one destination | Low volume does not mean harmless. | ✅ Rules |
| **Exfiltration** (data theft) | More bytes out than in, steady outbound volume, external share | The direction of the transfer is the signal. | ✅ Rules |
| **Flow-context ML** (machine learning on traffic patterns) | Window totals, source and destination behavior, timing context | Catches combinations a fixed cutoff misses, but only inside its training range. | 🟡 Checked first |
| **C2 beaconing** (infected hosts calling home on a schedule) | Regular timing and low-volume imbalance | Regular timing survives without payload. | 🟡 Checked first |
| **DGA / DNS tunnel** (random or hidden domain names) | Random-looking names, length and randomness mix, domain ending and letter-pair patterns | The name is often the only clue. | 🟡 Checked first |
| **TLS / JA3** (encrypted-connection fingerprint) | Client fingerprint against a fixed watchlist | Metadata is available without decryption. | 🟡 Watchlist-only |

### The rule contract

Rules give the same answer every time, are easy to check, and are cheap enough to run on every time window. They do not train, and they do not hide behind a probability. The engine also stops overlaps from inflating the feed: if a DDoS alert already covers a victim and window, a duplicate scan alert is dropped.

### The ML contract

ML channels only add signals; they do not overrule the rules. Each one has a quality check, a rule for setting its alert cutoffs, and a check for changes in the data. `ml.flowctx` turns itself off when the data shifts. `ml.tls` reports `novelty_available: false` instead of alerting on a starting point that is not meaningful. The system prefers to say “no answer” rather than raise an alert it cannot support.

## Measured results

| Claim | Measured result | Scope |
|---|---|---|
| **Throughput** (traffic handled) | 10,000 flows/s with **4.2×** spare capacity | 4 cores, 8 GB, on the recorded host; spare capacity leaves out queue wait and frame building |
| **Rule DDoS F1** (combined accuracy score) | **0.989026** on CIC‑IDS2017 · **0.996426** on CIC‑DDoS2019 | Rule layer, scored against the full record; cutoff at 0.95 |
| **Benign-flow FPR** (false-alarm rate) | **0.00242971** (5,523 / 2,273,108) · **0.00044804** (51 / 113,828) | Rule layer, with the bottom numbers named; cutoff at 0.02 |
| **Alert delay, p95** (typical worst case) | **11.81 s** at 5,000 flows/s · **12.68 s** at 10,000 flows/s | Includes 10 s window fill, queue wait, and frame building |
| **Scale tested** | **5** datasets · **50** files · **109,643,423** flows | CIC‑IDS2017, CIC‑DDoS2019, CIC‑IDS2018, UNSW‑NB15, CTU‑13 |
| **ML on a new dataset** | **0.005954** average F1 on CIC‑DDoS2019; found none of the DDoS and slow-DoS cases it did not train on | `ml.flowctx`, on data outside its training set; the failure to transfer is reported openly |

$$\text{FPR} = \frac{\text{FP}}{\text{FP} + \text{TN}}$$

Here, FP means false alarms and TN means benign traffic correctly left alone.

> [!NOTE]
> The rule layer's false-alarm rate on the full record is not the whole system's false-alarm rate. Each ML channel has its own cutoff and its own failures. Every row above says which layer it measures.

**What the numbers say:** the rule layer does well on the datasets it was tuned on. The ML layer does not work well on new datasets. It also finds a much smaller share of real incidents than of attack flows. The status page shows all three side by side. See [transfer](docs/evaluation/transfer.md) and [max-scale evaluation](docs/evaluation/runs/max_scale.md).

### Speed at different traffic rates

| Traffic offered | Rows per window | Middle time | p95 (worst common) | Spare capacity |
|---:|---:|---:|---:|---:|
| 1,000 flows/s | 10,000 | 418 ms | 732 ms | 23.9× |
| 2,500 | 25,000 | 907 ms | 1,102 ms | 11.0× |
| 5,000 | 50,000 | 1,280 ms | 1,373 ms | 7.8× |
| 7,500 | 75,000 | 1,838 ms | 1,926 ms | 5.4× |
| **10,000** | **100,000** | **2,397 ms** | **2,563 ms** | **4.2×** |

At 50,000 flows/s the pipeline is in **overload**, not in a higher-capacity state. The queue has a fixed size and fills up. The real incoming rate falls to 23,880 flows/s, and p95 rises to 39.92 s. The queue drops nothing; it slows the input down. That result is published too.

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

One launcher starts everything. `python run.py web` checks the local Python setup, creates the demo pack and capture if they are missing, restores the fixed evaluation files when they are present, and starts the analyst dashboard, visible only on this computer. `python run.py web --ui wall` starts Mission Control instead. `python run.py cli` does the same preparation before a command-line practice run. **The demo needs no administrator rights and no network.**

<details>
<summary><strong>Useful variants</strong> (click to expand)</summary>

```bash
python run.py web --port 8510         # choose a port
python run.py web --ui wall           # Mission Control on :8530
python run.py web --no-browser        # server only, do not open a browser
python run.py cli                     # command-line self-check, no browser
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
- [ ] Start the **Live** replay and watch the six-scenario demo pack move forward.
- [ ] Open an alert and read the evidence: observed value, threshold, detector, window.
- [ ] Export the incident as STIX and as OCSF; check that both files are not empty.
- [ ] Run `python -m scripts.checks.check_claims` and `python -m scripts.checks.rehearse_demo`.
- [ ] Read the [status page](docs/status.md) before quoting a number.

## What the demo shows

| Scenario | Story | Channel |
|---|---|---|
| **01 · DDoS flood** (traffic flood) | Benign mix → 900-host SYN flood → calm | Rule |
| **02 · C2 beaconing** (infected hosts call home) | Benign mix → two infected hosts calling one controller | ML |
| **03 · DNS tunnel / DGA** (hidden or random names) | Benign DNS → 46 base32 tunnel queries + random names | ML |
| **04 · Exfil + port scan** (data theft + port scan) | Benign mix → 60-port sweep → 19 MB upload | Rules |
| **05 · Slow-rate DoS** (slow denial of service) | 40 held slow connections with no large volume | Rule |
| **06 · Ratio exfiltration** (data theft by ratio) | 28:1 upload-to-download ratio, below the bulk cutoff | Rule |

The pack is made up, repeatable, and generated locally. It is a demo, not a benchmark; the benchmark numbers live in [benchmarks](docs/benchmarks.md).

## Interfaces

| Surface | Command | What it is for |
|---|---|---|
| **Streamlit dashboard** | `python run.py web` | Pipeline health, alerts, diode state, ML metrics, triage, evidence. |
| **Mission Control wall** | `python run.py web --ui wall` | Live WebSocket feed, timeline, class tiles, evidence drawer, capacity, diode proof. |
| **Command-line practice run** | `python run.py cli` | The command-line path: pack, replay, models, schema, store, STIX, report, diode status, `demo is GO`. |
| **Rules** | `python -m src.detectors.rules --input flows.ndjson --out alerts.jsonl` | The same score every time, with no model. |
| **ML engine** | `python -m src.detectors.ml_engine --input flows.ndjson --out alerts.jsonl` | Model scoring that runs only after quality checks, with cutoff and data-change controls. |
| **Alert store** | `python -m src.alerts.cli store --alerts alerts.jsonl --db alerts.db` | Evidence saved to disk and easy to search. |
| **Exports** | `python -m src.alerts.cli stix …` / `ocsf …` / `report …` | Share alerts without a vendor toolkit. |
| **Diode guard** | `python -m src.diode.cli status` / `verify` / `monitor --enforce` | Prove what the observer can send out — or say it is watch-only. |

> [!IMPORTANT]
> Run both dashboards on localhost. Do not forward their ports or publish them as shared demos. Mission Control can check a shared `DIODE_WALL_TOKEN` on API requests and new WebSocket connections, but it has no browser login or token expiry. See [open gaps](docs/status.md#open-gaps) for the work still needed before a hosted demo.

## How the pieces fit

| Stage | Implementation | Design choice |
|---|---|---|
| **Normalize** | [`src/ingest/`](src/ingest) | One flow format, whatever the input: PCAP, CIC table, Argus/nfdump/goflow2, or NDJSON. |
| **Featurize** (build features) | [`src/features/`](src/features) | Fixed 79-spec list: 64 active numeric features in 9 families, 9 meta fields, and 6 placeholders for future work. |
| **Detect** | [`src/detectors/`](src/detectors) | Rules first. ML channels add to them and must pass a quality check. |
| **Alert** | [`src/alerts/`](src/alerts) | Stable ID (UUID5), observed-value-versus-threshold evidence, a store that does not duplicate alerts. |
| **Attest** (prove records) | [`src/alerts/attest.py`](src/alerts/attest.py) | A linked hash chain over a standard JSON form; tamper evidence you can check, not a trust-me file. |
| **Serve** | [`apps/`](apps), [`frontend/`](frontend) | Streamlit and React screens that work offline, over one evidence store. |
| **Constrain** | [`src/diode/`](src/diode) | Linux firewall rule that blocks outbound traffic for the protected user ID; a watch-only fallback that says so. |

### CLI cookbook

```bash
# 1. Normalize any supported input into standard flows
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
+ It only listens: no return channel, no inline block, no decryption.
+ You can check it: every alert carries its own evidence.
+ It works offline: fixed models, local install packages, no usage data.
- It is not a prevention system: the diode is the control; DiodeWatch is the observer.
```

## Quality gates

The repository checks its claims like code. If a number cannot be reproduced, the build fails.

| Gate | Command | What it catches |
|---|---|---|
| Lint | `python -m ruff check src/ tests/` | Unused imports, style regressions, obvious defects. |
| Claims | `python -m scripts.checks.check_claims` | Banned wording, metric changes, bottom numbers without context, stale counts, invalid commands, and wrong repository URLs. |
| Calibration | `python -m scripts.checks.check_calibration` | Minimum cutoff rules and before/after consistency. |
| Drift | `python -m scripts.checks.check_drift` | Data-shift score, empty-value limit, and alarm behavior. |
| Links | `python -m pytest tests/test_docs_links.py -q` | Every relative Markdown link resolves in the committed tree. |
| Tests | `python -m pytest tests/ -q` | Behavior, minimum test coverage, UI and API contracts. |
| Rehearsal | `python -m scripts.checks.rehearse_demo` | The launcher's own self-check, not a hand-written lucky path. |

**Current public count: 672 collected tests.** On this Windows development host, 668 pass and four skip: three need datasets the repository does not commit, and one checks Unix file permissions. CI fetches those datasets and runs the permissions check. The claim guard compares the published count with what pytest collects, so a stale number fails the build.

## Deployment

| Profile | Minimum | Notes |
|---|---|---|
| **Demo** | 4 cores, 8 GB RAM, 3 GB disk, Python 3.10+ | This computer only, made-up demo pack, no admin rights. |
| **Benchmark** | 4 cores, 8 GB RAM | Repeats the speed test; results depend on the host. |
| **Linux with enforcement** | Same, plus root for the Linux firewall | Block outbound traffic for the protected user ID; verify before trusting. |
| **Windows** | Demo and benchmark profiles | **Watch-only**; the guard reports the fallback instead of pretending. |

### Offline install (air-gapped)

Build the folder of offline install packages once on a networked machine, then carry it across:

```bash
pip download -r requirements.txt -d setup/wheels --python-version 3.11 --only-binary=:all:
```

On the isolated host:

```bat
setup\setup.bat --offline
python run.py cli
python run.py web
```

The repository config sets `[browser] gatherUsageStats = false`, so Streamlit usage data does not leave the host. The detection pipeline makes no outside calls. The demo capture is made locally; the models come from fixed evaluation files.

## Threat model

DiodeWatch assumes the protected side may already be hacked, the capture path may miss traffic, and the tool that exports flow records may send wrong data. It does **not** assume the receiver can be trusted by default: the guard limits the observer's own outbound traffic, and the evidence chain makes local tampering visible.

**Out of scope:** inline prevention, packet payload inspection, decryption, active response, ML that works on any new dataset, trusted timestamp proof, Windows enforcement, and separate access for different customers. These are listed again on the [status page](docs/status.md#open-gaps) so they cannot quietly become assumptions.

## Roadmap

| When | Focus | Representative updates |
|---|---|---|
| **Now** | Close the proof gaps | Live capture service · rootless diode harness · wall browser auth · doctor command · cold-start harness |
| **Next** | Make alert cutoffs trustworthy | Scheduled maintenance and migrations · signed model registry · calibration compiler · data-shift review · incident recall · beacon and DGA checks |
| **Later** | Detection depth and platform | Real TLS dataset · slow-flood model · correlation graph · detection-as-code · case management · role-based access control (RBAC) · OpenTelemetry · trusted RFC 3161 · 72-hour endurance run |

The full 30-item list, with stable `FU-NN` ids and clear done conditions, is on the [status page](docs/status.md#future-updates). Planned work is labeled planned; it is never counted as finished.

## FAQ

<details>
<summary><strong>Is DiodeWatch a firewall or an intrusion prevention system (IPS)?</strong></summary>

No. It is a passive observer. The data diode is the control that removes the return path. DiodeWatch detects, explains, and preserves evidence; it does not block, reset, or respond inline.
</details>

<details>
<summary><strong>Does it need internet access?</strong></summary>

No. The demo, checks, models, and dashboard are designed to work offline. The optional dataset workflow fetches public datasets on purpose; nothing is downloaded silently at runtime.
</details>

<details>
<summary><strong>Does it decrypt TLS?</strong></summary>

No. The encrypted-traffic channel uses metadata and JA3 fingerprints against a fixed watchlist. The novelty layer is off because its made-up baseline is not meaningful; the system says so instead of inventing a result.
</details>

<details>
<summary><strong>Why is the ML score on a new dataset so low?</strong></summary>

Because flow-context features learn patterns that are specific to each dataset. On CIC-DDoS2019, a dataset the shipped model never trained on, average F1 is 0.005954, and it found none of the DDoS and slow-DoS cases. That is a failure to transfer, not a rounding error. The rule layer and the checked channels form the system used in practice; the ML result is published to prevent a stronger claim.
</details>

<details>
<summary><strong>Can I expose the wall on a network?</strong></summary>

Not safely with the current browser flow. The API and WebSocket accept a token header, but the shipped browser does not complete a token login. Keep it on this computer for the demo; track `FU-03` for the login work.
</details>

<details>
<summary><strong>What does “verified” mean on the status page?</strong></summary>

It means a committed file or a command on the recorded host reproduces the claim. “Scoped” means the claim is true only for a named dataset, platform, cutoff, or privilege level. “Open” means the proof is missing. The page enforces this legend; it is not a matter of opinion.
</details>

## Repository map

```text
DiodeWatch/
├── run.py                 One launcher: web dashboard/wall or CLI rehearsal
├── apps/                  Streamlit dashboard, Mission Control server, UI panels
├── docs/                  Pipeline, rules, ML, alerts, status, evaluation, models
├── frontend/              React wall source and built assets
├── scripts/               Benchmarks, checks, generators, fetch and experiment tools
├── setup/                 Windows/Linux setup and offline package folder
├── waf/                   Separate web firewall test harness
├── src/
│   ├── alerts/            Schema, store, chain, calibration, drift, exports, packs
│   ├── detectors/         Rules, windows, ML channels, scoring engine
│   ├── diode/             Enforcer, monitor, CLI
│   ├── features/          Frozen specs, engine, pipeline
│   ├── ingest/            PCAP, table, NetFlow, TLS metadata, unify
│   └── triage/            Laya runtime, questions, worker
├── tests/                 Behavior, contracts, claim guard, UI and deploy checks
├── data/                  Generated captures, replay state and logs (ignored by Git)
├── models/                Runtime model copies, restored from fixed files (ignored)
└── results/               Generated evaluation outputs (ignored by Git)
```

### What ships, and what a run creates

Git tracks source code and proof, not one person's test output.

| Shipped in Git | Created locally and ignored |
|---|---|
| Application source, launcher, setup, CI, the test suite, and the web firewall test harness | `data/`: generated pcaps, replay databases, logs, and exports |
| Demo generators and the fixed evaluation files under [`docs/evaluation/`](docs/evaluation) | `models/`: runtime copies restored from those fixed files |
| Documentation, screenshots, and the measured result files the docs cite | `results/`: benchmark and evaluation output |
| Check scripts and their test files | `.venv/`, caches, coverage, and test summaries |

The tests, WAF harness, and demo generators are there on purpose: they are the repeatable check path, and CI uses them. Individual test output, one-off probes, and generated demo files are not tracked. So a Git clone or archive has no replay database, logs, generated capture, copied model, or test summary. `python run.py web` and `python run.py cli` recreate the demo state, and tests write to temporary folders or the ignored `data/` tree.

## Documentation

| Document | What it answers |
|---|---|
| [Pipeline](docs/pipeline.md) | How a packet becomes an alert, step by step. |
| [Rules](docs/rules.md) | Thresholds, scope, and why each rule exists. |
| [Features](docs/features.md) | The 79-spec registry, 64 active numeric features, and 9 meta fields. |
| [ML](docs/ml.md) | Training, quality checks, cutoff settings, data-shift checks, and the transfer method. |
| [Alerts](docs/alerts.md) | Schema, stable identity, store, chain, and exports. |
| [OCSF](docs/ocsf.md) | OCSF 1.10 Detection Finding mapping. |
| [Diode](docs/diode.md) | Enforcement, monitor-only fallback, and documented limits. |
| [Threat model](docs/threat-model.md) | Trust assumptions and non-goals. |
| [Benchmarks](docs/benchmarks.md) | Throughput, accuracy, method, and caveats. |
| [Evaluation](docs/evaluation/README.md) | Where the numbers come from and the cross-dataset results. |
| [Models](docs/models/README.md) | Model cards, fixed versions, and feature-order rules. |
| [Dashboard](docs/dashboard.md) | Both analyst screens. |
| [Deployment](docs/deployment.md) | nginx, systemd, state paths, and offline install. |
| [Datasets](docs/datasets.md) | Five datasets, fixed URLs, and SHA-256. |
| [Status](docs/status.md) | Verified, scoped, open, and planned — with the full roadmap. |
| [Judge brief](docs/competition/judge-brief.md) | Five-minute briefing and failure drills. |
| [Readiness](docs/competition/readiness.md) | Internal readiness audit and environment-blocked items. |

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you open a pull request. Short version: keep every claim traceable, write a failing test before the fix, run the claim guard, and never commit dataset files or secrets.

For a vulnerability, use the private security report in [SECURITY.md](SECURITY.md), not a public issue. For commercial licensing, open a [licensing inquiry](https://github.com/therayyanawaz/DiodeWatch/issues/new?title=Commercial%20license%20inquiry).

## References

- Datasets are fixed by URL and SHA-256 in [docs/datasets.md](docs/datasets.md).
- CIC-IDS2017: Sharafaldin et al., *Toward Generating a New Intrusion Detection Dataset*, ICISSP 2018, [doi:10.5220/0006639801080116](https://doi.org/10.5220/0006639801080116).
- CIC-DDoS2019: Sharafaldin et al., *Developing Realistic Distributed Denial of Service (DDoS) Attack Dataset and Taxonomy*, ICCST 2019, [doi:10.1109/CCST.2019.8888419](https://doi.org/10.1109/CCST.2019.8888419).
- CSE-CIC-IDS2018: UNB Canadian Institute for Cybersecurity, [dataset page](https://www.unb.ca/cic/datasets/ids-2018.html).
- CTU-13: García et al., *An empirical comparison of botnet detection methods*, Computers & Security 45, 2014, [doi:10.1016/j.cose.2014.05.011](https://doi.org/10.1016/j.cose.2014.05.011).
- UNSW-NB15: Moustafa and Slay, MilCIS 2015, [doi:10.1109/MilCIS.2015.7348942](https://doi.org/10.1109/MilCIS.2015.7348942).
- DGA corpus: Catania et al., CACIC 2018, [doi:10.1007/978-3-030-20787-8_23](https://doi.org/10.1007/978-3-030-20787-8_23); Cisco Umbrella top-1M; abuse.ch JA3 feed.
- Methods: LightGBM (Ke et al., NeurIPS 2017), Isolation Forest (Liu et al., ICDM 2008), scikit-learn (Pedregosa et al., JMLR 2011), NumPy (Harris et al., Nature 2020), pandas (McKinney, 2010).
- Standards: MITRE ATT&CK, STIX 2.1, OCSF 1.10, and JA3.

---

<div align="center">

<sub>Smart India Hackathon 2026 · problem statement from NTRO · proprietary source, published for evaluation</sub>

[Status](docs/status.md) · [Security](SECURITY.md) · [License](LICENSE)

</div>
