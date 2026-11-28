# Status

DiodeWatch 1.0.0 is the shipped detection stack: ingest, frozen 73-feature registry, rule and gated ML channels, tamper-evident alert evidence, STIX 2.1 / OCSF 1.10 exports, and both analyst surfaces. This page summarizes what is verified, what remains, and what is planned. The internal audit trail is [`docs/competition/readiness.md`](competition/readiness.md).

## Verified

| Area | Evidence |
|---|---|
| Detection | Rule, window-ensemble, flow-context, DGA/tunnel, beacon, TLS/JA3 novelty, and triage channels with run records under [`evaluation/runs/`](evaluation/runs/) |
| Quality gates | `scripts/checks/check_claims.py`, `check_calibration.py`, and `check_drift.py` reconcile documented metrics against committed artifacts |
| Test suite | `python -m pytest tests/ -q`; corpus-gated cells skip locally when corpora are absent and run in `.github/workflows/integration.yml` |
| Diode posture | Mode-aware panel reports enforced, monitor-only, or unavailable; the application makes no external calls |
| Evidence chain | Alert digests are verifiable with `python -m src.alerts.attest --verify <file>` |

## Remaining

These items are open. None has a committed date.

| Item | What is needed |
|---|---|
| Rootless diode proof | End-to-end proof that diode deny persists without root on the target Linux path |
| Live-interface rehearsal | A full rehearsal on a real capture interface (Linux/veth or mirror), not only the synthetic demo pack |
| Scan and slow-DoS recall | Port-sweep rule covers 15/27 CIC-IDS2017 PortScan units; slow-DoS recall remains limited by the held-connection shape assumption |
| Wall browser authentication | The wall can require a bearer token, but the shipped browser does not send one; a reachable listener is open to anyone who can reach it |

## Planned

| Item | Notes |
|---|---|
| Startup config validation | Validate environment variables at startup; most are currently read at call sites |
| Alert-store schema versioning | Record schema version and provide a migration path; tables are currently created if absent |
| Triage daemon entry point | Triage currently ticks only while a dashboard session is open |

## Deliberately out of scope

- No in-app TLS, RBAC, or multi-tenancy. TLS terminates at the shipped nginx template; the app serves HTTP on loopback.
- No public API documentation routes. `docs_url` and `redoc_url` remain off.
- No CORS. The wall is same-origin by design.
- No claim of container or process-level enforcement until rootless proof is closed.

## Verify locally

```bash
python -m pytest tests/ -q
python -m scripts.checks.check_claims
python -m scripts.checks.check_calibration
python -m scripts.checks.check_drift
python -m src.alerts.attest --verify <file>
```

CI: `.github/workflows/ci.yml` runs on every push. `.github/workflows/integration.yml` fetches corpora and requires corpus-gated cells to run.
