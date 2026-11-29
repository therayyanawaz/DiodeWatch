# Status

This page is a brief, evidence-backed snapshot of the repository state.

## Shipped and verified

- Pipeline, API, dashboard, wall, alerting, STIX export, WAF, drift, calibration, evaluation, and diode guard are present in the repository.
- Full local suite with the project dev environment: 670 passed, 1 skipped, 488 warnings in 185.93s (2026-11-29, `C:/Users/tariqul/Documents/copy/.venv/Scripts/python.exe -m pytest tests/ -q`).
- `python -m scripts.checks.check_claims` passes; the claim guard re-derives the canonical collected count (671 collected, 2026-11-28).
- `python -m scripts.checks.check_calibration` and `python -m scripts.checks.check_drift` pass with the project dev environment.
- CI (`.github/workflows/ci.yml`) runs lint, claim guard, calibration, drift, tests, secret scan, dependency audit, SBOM, and bundle checks on push/PR.
- Corpus integration (`.github/workflows/integration.yml`) is separate and fetches corpus-backed datasets that the repository does not commit.

## Remaining evidence gaps

- **P0-4 Rootless diode proof (OPEN, env-blocked).** Container `--network=none` self-test and Windows elevated `.bat` auto-rollback proof are not published from a clean evaluator host on this dev box. Linux enforce mode and monitor-only fallback are implemented and tested where privileges allow; see [docs/diode.md](diode.md).
- **P1-5 Live-interface rehearsal (OPEN, env-blocked).** No veth-pair or mirror-interface rehearsal clip is recorded from this Windows dev box; see [docs/competition/readiness.md](competition/readiness.md).
- **P1-4 Dual-UI convergence audit (IN PROGRESS).** Streamlit and wall read the same session store, but the first demo on a machine with no existing `data/alerts/live_session.db` still needs the documented chained-session caveat; see [docs/competition/readiness.md](competition/readiness.md).

## Quick verification

```bash
python -m ruff check src/ tests/
python -m scripts.checks.check_claims
python -m scripts.checks.check_calibration
python -m scripts.checks.check_drift
python -m pytest tests/ -q
```

## References

- [Competition readiness ledger](competition/readiness.md)
- [Threat model](threat-model.md)
- [Diode guard](diode.md)
- [Evaluation](evaluation/README.md)
