<div align="center">

# DiodeWatch

**Passive AI threat detection for one-way (data-diode) networks**

[![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)](https://www.python.org/downloads/release/python-3110/)
[![License](https://img.shields.io/badge/License-Proprietary-red)](LICENSE)
[![Version](https://img.shields.io/github/v/tag/therayyanawaz/DiodeWatch?label=version&color=blue)](https://github.com/therayyanawaz/DiodeWatch/tags)
[![CI](https://github.com/therayyanawaz/DiodeWatch/actions/workflows/ci.yml/badge.svg)](https://github.com/therayyanawaz/DiodeWatch/actions/workflows/ci.yml)

<img src="docs/img/dashboard_overview.png" alt="DiodeWatch mission-control dashboard" width="100%">

</div>

DiodeWatch inspects traffic that can leave a protected network but cannot return. It detects five threat classes from one-way evidence, runs offline, and exports auditable alerts. It never probes, blocks inline, or decrypts payloads.

## Detections

| Threat class | One-way signals | ATT&CK |
|---|---|---|
| Volumetric DDoS | Flow rate, packet-size entropy, byte volume, reflection asymmetry | T1498 |
| Botnet C2 beaconing | Inter-arrival periodicity, low-volume asymmetric flows | T1071.001 |
| DNS tunnelling and DGA | Domain entropy, query rate, NXDOMAIN ratio, record-type diversity | T1568 |
| Reconnaissance and scanning | Unique-port cardinality, TCP flags, short-lived flows | T1046 |
| Data exfiltration | Byte asymmetry, sustained destination volume, baseline deviation | T1048 |

## Architecture

```mermaid
flowchart LR
    A["Protected network"] -- "one-way traffic" --> D["Data diode"]
    D --> I["Ingest and diode guard"]
    I --> F["Feature engine"]
    F --> R["Rules and ML detectors"]
    R --> E["Alerts and evidence"]
    E --> U["Streamlit and web UI"]
```

| Layer | Responsibility |
|---|---|
| Ingest and diode guard | PCAP, CIC tables, and NetFlow exports become canonical flows; kernel egress deny plus monitor prove one-way operation |
| Feature engine | Frozen 73-feature registry built with pandas |
| Detection | Auditable rules plus gated LightGBM channels; a channel that fails its gate is disabled |
| Alerts and evidence | ATT&CK-tagged envelopes, SQLite store, STIX 2.1, OCSF 1.10, and HTML reports |
| Analyst UI | Streamlit dashboard and offline React mission-control wall |

## Results

| Check | Measured result |
|---|---|
| Sustained throughput | 10,000 flows/s on 4 cores and 8 GB |
| Rule DDoS F1 | 0.989026 on CIC-IDS2017 and 0.996426 on CIC-DDoS2019; gate at least 0.95 |
| Flow false-positive rate | 5,523 / 2,273,108 = 0.00242971 on CIC-IDS2017 and 51 / 113,828 = 0.00044804 on CIC-DDoS2019; gate at most 0.02 |
| Detection latency | p95 11.81 s at 5,000 flows/s and 12.68 s at 10,000 flows/s, from canonical flow to alert |
| Outbound bytes | 0 on the enforced Linux path; Windows runs in monitor-only mode |
| Validation breadth | 5 public corpora, 50 files, 109,643,423 flows from 2017-2019 |

Every number traces to a committed artifact. Methodology is in [`docs/benchmarks.md`](docs/benchmarks.md); detailed counts are in [`docs/evaluation/`](docs/evaluation/README.md).

The ML flow-context channel reports zero recall on corpora it was not trained for and fails closed on distribution shift. See [`docs/evaluation/transfer.md`](docs/evaluation/transfer.md).

## Quick start

**Windows** (Python 3.10+, no administrator rights):

```bat
git clone https://github.com/therayyanawaz/DiodeWatch.git
cd DiodeWatch
setup\setup.bat
run_demo.bat
```

**Linux, macOS, or WSL**:

```bash
git clone https://github.com/therayyanawaz/DiodeWatch.git
cd DiodeWatch
bash setup/setup.sh && bash run_demo.sh
```

Useful variants:

```bash
run_demo.bat --port 8510              # choose a port
run_rehearsal.bat                     # headless pre-flight
setup\setup.bat --offline            # install from setup\wheels\
.venv\Scripts\python.exe -m pytest tests/ -q
```

| Profile | Minimum |
|---|---|
| Demo | 4 cores, 8 GB RAM, 3 GB disk, Python 3.10+ |
| Benchmark | 4 cores, 8 GB RAM |
| Enforced Linux | Same, plus root for nftables egress deny |

Without root or administrator access the system runs in monitor-only mode and reports it. Without network access it installs from the offline wheelhouse. Without trained models the rule detectors still run; the launcher restores pinned evaluation models when present. The demo capture is synthetic and regenerates locally.

For an air-gapped room, build the wheelhouse once on a networked machine:

```bash
pip download -r requirements.txt -d setup/wheels --python-version 3.11 --only-binary=:all:
```
Then run `setup\setup.bat --offline`, `run_rehearsal.bat`, and `run_demo.bat`. Disable Streamlit telemetry with `[browser] gatherUsageStats = false` in `~/.streamlit/config.toml`. The application makes no external calls.

## Documentation

| Document | Contents |
|---|---|
| [`docs/pipeline.md`](docs/pipeline.md) | End-to-end pipeline and stage ownership |
| [`docs/diode.md`](docs/diode.md) | Diode enforcement and monitor-only mode |
| [`docs/benchmarks.md`](docs/benchmarks.md) | Throughput and accuracy methodology |
| [`docs/ml.md`](docs/ml.md) | Training, gates, and transfer protocols |
| [`docs/rules.md`](docs/rules.md) | Rule detectors and thresholds |
| [`docs/alerts.md`](docs/alerts.md) | Alert schema and evidence model |
| [`docs/ocsf.md`](docs/ocsf.md) | OCSF 1.10 mapping |
| [`docs/dashboard.md`](docs/dashboard.md) | Both analyst surfaces |
| [`docs/deployment.md`](docs/deployment.md) | nginx, systemd, and state paths |
| [`docs/evaluation/`](docs/evaluation/README.md) | Cross-corpus transfer and scale results |
| [`docs/models/`](docs/models/README.md) | Model cards and feature-order pin |
| [`docs/status.md`](docs/status.md) | Current status and remaining work |
| [`docs/competition/judge-brief.md`](docs/competition/judge-brief.md) | Competition brief and evidence framing |
| [`docs/competition/readiness.md`](docs/competition/readiness.md) | Internal readiness audit |

For an up-to-date view of what is verified, remaining, and planned, see the status page above.

## License

Proprietary, all rights reserved. Source is published for evaluation only. For commercial licensing, open a [GitHub issue](https://github.com/therayyanawaz/DiodeWatch/issues/new?title=Commercial%20license%20inquiry) or a [private security advisory](https://github.com/therayyanawaz/DiodeWatch/security/advisories/new). See [`LICENSE`](LICENSE).

## References

- Datasets are pinned by URL and SHA-256 in [`docs/datasets.md`](docs/datasets.md).
- CIC-IDS2017: Sharafaldin et al., *Toward Generating a New Intrusion Detection Dataset*, ICISSP 2018, [doi:10.5220/0006639801080116](https://doi.org/10.5220/0006639801080116).
- CIC-DDoS2019: Sharafaldin et al., *Developing Realistic Distributed Denial of Service (DDoS) Attack Dataset and Taxonomy*, ICCST 2019, [doi:10.1109/CCST.2019.8888419](https://doi.org/10.1109/CCST.2019.8888419).
- CSE-CIC-IDS2018: UNB Canadian Institute for Cybersecurity, [dataset page](https://www.unb.ca/cic/datasets/ids-2018.html).
- CTU-13: García et al., *An empirical comparison of botnet detection methods*, Computers & Security 45, 2014, [doi:10.1016/j.cose.2014.05.011](https://doi.org/10.1016/j.cose.2014.05.011).
- UNSW-NB15: Moustafa and Slay, MilCIS 2015, [doi:10.1109/MilCIS.2015.7348942](https://doi.org/10.1109/MilCIS.2015.7348942).
- DGA corpus: Catania et al., CACIC 2018, [doi:10.1007/978-3-030-20787-8_23](https://doi.org/10.1007/978-3-030-20787-8_23); Cisco Umbrella top-1M; abuse.ch JA3 feed.
- Methods: LightGBM (Ke et al., NeurIPS 2017), Isolation Forest (Liu et al., ICDM 2008), scikit-learn (Pedregosa et al., JMLR 2011), NumPy (Harris et al., Nature 2020), pandas (McKinney, 2010).
- Standards: MITRE ATT&CK, STIX 2.1, TAXII 2.1, OCSF 1.10, RFC 9000, and RFC 9369.

Built for Smart India Hackathon 2026 under a problem statement from NTRO. No proprietary or PII-bearing data is ingested.