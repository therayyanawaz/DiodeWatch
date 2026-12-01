# Authors

DiodeWatch is built by a six-person team for **Smart India Hackathon 2026**. The problem statement is *AI-Based Detection of Cyber Threats in Unidirectional IP Traffic*, sponsored by NTRO. [`.github/CODEOWNERS`](.github/CODEOWNERS) enforces who owns each area.

| Person | Area | Owns |
|---|---|---|
| **Dikshita Konwar** | Framework, detection core | [`src/ingest/`](src/ingest), [`src/features/`](src/features), [`src/detectors/`](src/detectors) (rule and window channels), [`src/diode/`](src/diode), [`scripts/checks/`](scripts/checks) |
| **Md Rayyan Nawaz** | Framework, evidence and documentation | [`src/alerts/`](src/alerts), [`src/triage/`](src/triage), STIX 2.1 export, incident reports, [`docs/`](docs), [`README.md`](README.md) |
| **Prateek Dagar** | AI / machine learning | [`src/detectors/ml/`](src/detectors/ml), model artifacts and pins, [`scripts/experiments/`](scripts/experiments), [`scripts/fetch/`](scripts/fetch), [`scripts/benchmarks/`](scripts/benchmarks), [`docs/evaluation/`](docs/evaluation) |
| **Aayush** | Frontend | [`apps/dashboard/`](apps/dashboard), [`frontend/`](frontend) (the React wall), [`docs/dashboard.md`](docs/dashboard.md) |
| **Deependra** | Backend | [`apps/mission_control/`](apps/mission_control) (server, routes, shipped bundles), the launchers that serve the wall |
| **kuldeep sharma** | DevOps | [`setup/`](setup), [`.github/`](.github), [`waf/`](waf), packaging, release hygiene |

## Contributing

The project is proprietary (see [`LICENSE`](LICENSE)). We accept contributions through pull requests under the terms in [`CONTRIBUTING.md`](CONTRIBUTING.md). The owner of each area reviews every change to it.

## Citing this work

See [`CITATION.cff`](CITATION.cff), or use the "Cite this repository" button on the GitHub sidebar.
