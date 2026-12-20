# Agent Operational Guide (`rule0`)

> **Adopting `rule0` in another repository?** Do **not** follow the maintainer rules below — follow [`skills/adopt-rule0/SKILL.md`](skills/adopt-rule0/SKILL.md) and [`HARNESS_INTEGRATION.md`](HARNESS_INTEGRATION.md) to mount `.rule0`, run `--baseline-report`, generate `.agents/rule0.json` and `docs/agents/DOMAIN_PROBES.md`, and configure hooks and air-gap exclusions.

This repository is the shared, harness-agnostic foundation for disciplined agentic development across multiple projects. Keep this root guide crisp (`< 24,000` bytes).

## Core Standards

- **Rule 0 (Zero Hacks, Fail-Closed Defaults, Zero Shims):** [`standards/RULE0.md`](standards/RULE0.md) — enforced mechanically on this repo via `python3 rule0/guard.py --repo-root . --check --no-cache`.
- **Spec-Driven Iterative Development (SDID):** [`standards/SDID.md`](standards/SDID.md) — validated via `rule0/spec.py` and audited via `skills/spec-distill-and-audit/SKILL.md`.
- **Self-Spec (`spec/`):** [`spec/SPEC_INDEX.md`](spec/SPEC_INDEX.md) — pull minimal edit context via `python3 rule0/spec.py --repo-root . --context-for <path_or_id>`.
- **GitHub Workflow, Clickable Links & Human Gates:** [`standards/GITHUB_WORKFLOW.md`](standards/GITHUB_WORKFLOW.md).
- **Proactive Audits ("Looking for Trouble"):** [`standards/LOOKING_FOR_TROUBLE.md`](standards/LOOKING_FOR_TROUBLE.md) — dogfooded probes in [`docs/agents/DOMAIN_PROBES.md`](docs/agents/DOMAIN_PROBES.md).
- **Parallel Work Queue & Rolling Integration Train:** [`standards/WORK_QUEUE_AND_TRAIN.md`](standards/WORK_QUEUE_AND_TRAIN.md).
- **Experiment Ledger & Golden Checkpoint Vault:** [`standards/EXPERIMENT_LEDGER.md`](standards/EXPERIMENT_LEDGER.md).
- **ML Hill-Climbing & Model Lifecycle:** [`standards/ML_HILL_CLIMBING.md`](standards/ML_HILL_CLIMBING.md).
- **Side-by-Side Eval & Two-Pass Output Audit:** [`standards/EVAL_AND_OUTPUT_AUDIT.md`](standards/EVAL_AND_OUTPUT_AUDIT.md).
- **Release, Pre-Prod & Deployment Hygiene:** [`standards/RELEASE_AND_DEPLOY.md`](standards/RELEASE_AND_DEPLOY.md).
- **Presentation & Technical Deck Prep:** [`skills/presentation-prep/SKILL.md`](skills/presentation-prep/SKILL.md).
- **Long-Job Active Monitoring:** [`standards/LONG_JOB_MONITORING.md`](standards/LONG_JOB_MONITORING.md).

## Maintainer Invariants

1. **Pure Python Standard Library in `rule0/`:** Never introduce third-party runtime dependencies into `rule0/` so every CLI and hook starts in `0s` inside Git hooks, CI, and remote sandboxes.
2. **Zero Consumer-Repo Hardcoding:** Never branch on a specific consumer repository name inside `rule0/`, `standards/`, or `skills/`. Put legitimate behavioral differences behind typed fields in `.agents/rule0.json` (`rule0/config.py`) or per-repo extension plugins (`rule0.extra_checks_module`).
3. **Dual-Profile Regression Tests Required:** Every change to `rule0/` MUST pass both Profile A (single-package `src/`+`scripts/`) and Profile B (monorepo `backend/`+`frontend/` + worktree + Dependabot train) tests in `tests/`.
4. **Keep Root & Adapter `AGENTS.md` Under `24,000` Bytes:** Enforced by `rule0/guard.py`.
5. **Upgrade-Safe Releases — Current Users First:** Every release MUST sync `adapters/antigravity/plugin.json`, `rule0/__init__.py` (`__version__`), `pyproject.toml`, `README.md`, `HARNESS_INTEGRATION.md`, `enforcement/github-actions/rule0-ci.yml`, `skills/adopt-rule0/SKILL.md`, and `CHANGELOG.md` — including an explicit `### Upgrade Notes` section under the current version heading documenting any breaking, behavioral, adapter, or default changes for existing consumers (enforced mechanically by `scripts/rule0_self_checks.py`). Before cutting any minor/major release tag, run the **Pre-Release Zero-Context Cold Audit** (`standards/RELEASE_AND_DEPLOY.md` Section 7 via `skills/looking-for-trouble/SKILL.md` + `docs/agents/DOMAIN_PROBES.md`).
