# Contributing

We welcome contributions. The project is **proprietary** (see [`LICENSE`](LICENSE)). If you send a pull request, you give the repository owner the right to include your work under the project license.

## Set up for development

```bash
git clone https://github.com/therayyanawaz/DiodeWatch.git
cd DiodeWatch
bash setup/setup.sh          # or setup\setup.bat on Windows
.venv/bin/python -m pytest tests/ -q
```

## Hooks

`pre-commit install --hook-type pre-push` installs two hooks that match CI exactly: ruff over the same five folders, and the claim checker before a push. Both use this repository's pinned tools instead of downloading their own, so a hook cannot pass on your machine and fail in the Linux workflow.

## Ground rules

1. **Every claim must point to code or `results/`.** If you add a number to a user-facing page, add the measurement that produced it.
2. **Run the claim checker before committing docs or UI text:** `python -m scripts.checks.check_claims`. CI enforces it, and broad maturity or accuracy claims are rejected on purpose. The approved and banned wording list is in [docs/competition/readiness.md](docs/competition/readiness.md).
3. **Fail closed.** If a detector cannot meet its quality gate on new data, it must turn itself off and say so. It must never emit low-confidence guesses.
4. **Never report a zero you did not measure.** The diode proof must always show the real enforcement mode of the machine it runs on.
5. **Tests and lint must pass:** `pytest tests/ -q` and `python -m ruff check src/ scripts/ tests/ apps/ waf/` must pass before any commit. That is exactly CI's scope. A narrower list can hide a finding CI raises on Linux, which is how one `EXE001` (a shebang without the executable bit) reached the workflow. Note that `EXE001` cannot fire on Windows because there is no executable bit to miss, so file-mode checks only fail in CI.

## Commit style

Use conventional commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`) with a body that explains *why*.
