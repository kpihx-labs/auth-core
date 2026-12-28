# AGENTS Context — auth-core

`auth-core` is the sovereign local authentication orchestrator of KπX: it answers one
question — *does this operator prove this security tier, right now?* — over
fingerprint (`fprintd`/D-Bus), voice (`vox-core` socket/state) and password (PAM).
`CONTRACT.md` is the identity; `README.md` is the operator's view.

## Commands

- `uv sync` — the environment, runtime + dev.
- `uv run pytest` — the hermetic suite (no host access); `-m live` probes the real
  fprintd / vox-core / PAM, opt-in only.
- `uv run pytest --cov=auth_core --cov-report=term-missing` — 100% of statements and
  branches, enforced by `[tool.coverage.report] fail_under`.
- `uv run ruff check .` — lint, source and tests.
- `make check` — lint plus the covered suite.
- `uv build` — sdist and wheel.
- `uv run auth-core status | verify | daemon`.

## Invariants (the suite enforces them)

- Policy lives in `src/auth_core/tiers.py`; every decision number in
  `thresholds.py`; an adapter never decides a tier.
- A denial (exit `1`), a fault (`3`) and unavailability (`2`) are different outcomes.
- A challenge is minted at request time, single-use and TTL-bounded; a dead nonce
  fails the leg, never the whole exchange, so another alternative can still grant.
- No credential in argv, the environment, a log or the audit file; the audit redacts
  by key.
- Providers are injected in tests; nothing touches the host unless `-m live`.
- Deployment is `packaging/` plus `scripts/install.sh`; `tests/test_docs.py` fails on
  document drift.

## Working rules

- Python via `uv` only. Never `pip`, never system Python.
- `uv.lock` is owned by uv: never hand-edit; additions go through `uv add`.
- Zero magic, 100% control, zero hardcoded secrets.
- Tests in `tests/` run with `uv run pytest`, and write only under `tmp_path`.
- Conventional commits, one concern each.

## Planned voice backend migration

The intended voice backend is [pi-ear on GitHub](https://github.com/kpihx-labs/pi-ear), mirrored on [GitLab](https://gitlab.com/kpihx-labs/ai/pi-ear) and included as the `voice/ear` submodule of [Pi](https://github.com/kpihx-labs/pi). pi-ear is to provide reusable local voice services, transcription, speaker recognition, vocabulary, and a daemon for clients including auth-core.

The current auth-core voice adapter still expects the existing vox-core socket and state schema. Connecting it to pi-ear, reconciling its protocol and configuration, and validating real presence and spoken challenges are pending implementation. This migration plan does not assert interoperability.
