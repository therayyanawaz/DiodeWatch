# Security

## Supported versions

| Version | Supported |
|---|---|
| main branch | active development |

## Reporting a security problem

**Do not open a public issue for a security problem.**

Use GitHub's **private vulnerability reporting** (Security tab → Report a vulnerability) on this repository, or contact the repository owner directly. Include a way to reproduce the problem and the part it affects ([`src/ingest`](src/ingest), [`src/detectors`](src/detectors), [`src/alerts`](src/alerts), [`apps/mission_control/server.py`](apps/mission_control/server.py), and so on).

## What to expect

- We will acknowledge your report within **7 days**. For a confirmed problem, we will give a fix or a mitigation plan within **30 days**.
- Please include the affected part, the steps to reproduce it, what you saw versus what you expected, and (if possible) a small dataset or PCAP that triggers it.

## Safe deployment

DiodeWatch is built to be evaluated as part of an analytics enclave. When you deploy it:

- Keep the wall on the local machine (`--host 127.0.0.1`, the default) and end TLS at the nginx template that ships with the project (see [`docs/deployment.md`](docs/deployment.md)). The wall itself has **no built-in TLS and no browser login**. The template adds TLS and a one-worker service, not login. Keep its listener on a trusted management network until that gap is closed. Its optional access token protects API and WebSocket clients, but the shipped browser does not send it. The wall also checks the Host name, caps request bodies at 1 MiB, and limits API calls per process. These are transport protections, not identity checks; anyone with the token still shares the same rate-limit bucket.
- The Streamlit dashboard and diode panel are a separate surface. The repository's [`.streamlit/config.toml`](.streamlit/config.toml) binds them to `127.0.0.1`, and [`apps/dashboard/auth.py`](apps/dashboard/auth.py) locks them by default. Set `DIODE_DASHBOARD_PASSWORD` (12 or more characters) or `DIODE_DASHBOARD_PASSWORD_FILE` (mode 0600 on POSIX). `DIODE_DASHBOARD_ALLOW_ANONYMOUS=1` is only for a local demo on the loopback address and is refused on a network bind. This is one shared password, not user accounts or roles, and it travels in the Streamlit WebSocket. End TLS at a reverse proxy before any remote access. See [`docs/dashboard.md`](docs/dashboard.md).
- Run the dashboard as a normal user. Give nftables/iptables rights only to the enforcement profile that needs them (see [`docs/diode.md`](docs/diode.md)).
- On classified or air-gapped hosts, turn off Streamlit usage telemetry (README → Offline install (air-gapped)).
