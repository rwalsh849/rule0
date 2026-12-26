# rule0

> **Stop yelling at your LLM.** Turn recurring agent failure modes into zero-dependency, fail-closed mechanical checks instead of louder prose.

Pure Python `>= 3.12` stdlib (`dependencies = []`, `0s` startup) mechanical guardrails for AI coding agents — AST/diff/test/hook enforcement, commit-bound PR review receipts (`review-pack`), engineering scorecards (`scorecard`), and an extensible `Rule0Plugin` seam. Harness-agnostic across **Antigravity, Claude Code, Codex, Devin, Cursor, Windsurf, Copilot, and plain CLI**.

## 60-Second Level-1 Quickstart

```bash
pip install "rule0==2.0.0"
rule0 init --repo-root . --level 1 --harness auto   # .agents/rule0.json, Git hooks, brownfield ratchets & harness adapters
rule0 verify --repo-root .                          # 1-line check: VERIFY [OK]: guard=0, diff=0, tests=static-ok
# Or run ephemerally with uvx: uvx --from "rule0==2.0.0" rule0 verify --repo-root .
```

Works standalone or underneath **OpenSpec, GitHub Spec Kit, BMAD, or `sdid`**. Start at Level 1 and adopt higher layers only when they pay for themselves; see [Extended Reference](https://github.com/rwalsh849/rule0/blob/v2.0.0/docs/REFERENCE.md) for submodule (`.rule0`) setup, one-prompt brownfield onboarding, polyglot hooks, and Day-2 workflows.

## Companion Ecosystem

| Package | Level | Scope | Install |
| :--- | :---: | :--- | :--- |
| **`rule0`** *(this repo)* | **1–2** | AST/diff guard, brownfield ratchets, test timing & diff micro-mutation, Git/CI hooks, PR review receipts, engineering scorecards | `pip install "rule0==2.0.0"` |
| **[`rule0-sdid`](https://github.com/rwalsh849/rule0-sdid)** | **2** | Clean-room `spec/` (SDID), Twin-Loop Design Development (`EVAL-*`), experiment `ledger`, `split-audit`, automatic `rule0.plugins` integration | `pip install "rule0[sdid]==2.0.0"` |
| **[`rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser)** | **3** | Multi-worker `queue`, rolling `train`, `worktree`, `bootstrap`, `quota-audit`, effort `benchmarks/`, SQLite subagent telemetry/routing | `pip install "rule0[poweruser]==2.0.0"` |

Both companion packages auto-register via the `rule0.plugins` entry point. See [Upgrading to `v2.0.0`](#upgrading-to-v200) below.

## Upgrading to `v2.0.0`

- **Level-1 & Level-2 users:** Zero breaking changes — run `pip install -U "rule0==2.0.0" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 checkout v2.0.0`).
- **Level-3 users (`queue`, `train`, `worktree`, `bootstrap`, `quota-audit`):** Install [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (`pip install -U "rule0[poweruser]==2.0.0"` or `pip install "git+https://github.com/rwalsh849/rule0-poweruser.git@v0.1.0"`), invoke `poweruser <subcommand>`, and run `rule0 sync --repo-root . --show-upgrade-notes`. Existing `.agents/rule0.json` keys keep working unchanged.
- **SDID / Ledger users:** Install `pip install -U "rule0[sdid]==2.0.0"` (or mount `.sdid` submodule via `rule0.plugin_modules`).
- Full migration details: [`CHANGELOG.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/CHANGELOG.md) (`## 2.0.0` → `### Upgrade Notes`) and [`HARNESS_INTEGRATION.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/HARNESS_INTEGRATION.md).

## Repository Layout

- **`rule0/`** — Pure-stdlib core modules: `cli.py`, `config.py`, `plugins.py`, `hook_python.py`, `guard.py`, `test_audit.py`, `review_pack.py`, `scorecard.py` ([module details](https://github.com/rwalsh849/rule0/blob/v2.0.0/docs/REFERENCE.md)).
- **`standards/` & `skills/`** — Harness-agnostic policies (`RULE0.md`, `GITHUB_WORKFLOW.md`, `LOOKING_FOR_TROUBLE.md`, `RELEASE_AND_DEPLOY.md`) and Open Agent Skills (`adopt-rule0`, `upgrade-rule0`, `looking-for-trouble`, `process-drift-audit`, `rule0-diff-audit`, `session-shutdown-check`, `presentation-prep`).
- **`enforcement/` & `adapters/antigravity/`** — Portable Git hooks (`pre-commit`, `pre-push`), reusable GitHub Actions workflows (`rule0-ci.yml`, `rule0-issue-lifecycle.yml`, `rule0-resolve-main.yml`, `rule0-review-pack.yml`, `rule0-scorecard-weekly.yml`), and optional Antigravity hooks.
- **`examples/`** — Starter configs (`examples/minimal/`, `examples/single-package/`, `examples/monorepo/`), Thin-Router `AGENTS.md` templates (`examples/agents-md/`), and custom tracker templates (`examples/trackers/`: `examples/trackers/linear_tracker.py`, `examples/trackers/beads_tracker.py`).
- **`spec/` & `tests/`** — Dogfooded SDID self-spec ([`spec/SPEC_INDEX.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/spec/SPEC_INDEX.md)) and dual-profile unit test suite.
- **`docs/`** — [Extended Reference](https://github.com/rwalsh849/rule0/blob/v2.0.0/docs/REFERENCE.md), [Distribution Guide](https://github.com/rwalsh849/rule0/blob/v2.0.0/docs/DISTRIBUTION.md), and [`HARNESS_INTEGRATION.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/HARNESS_INTEGRATION.md).

## Quick Verification & Contributing

```bash
python3 rule0/cli.py verify --repo-root . --with-tests --no-cache
```

See [`CONTRIBUTING.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/CONTRIBUTING.md) for upstreaming rules and release upgrade-note requirements. Licensed under [Apache-2.0](https://github.com/rwalsh849/rule0/blob/v2.0.0/LICENSE) ([`NOTICE`](https://github.com/rwalsh849/rule0/blob/v2.0.0/NOTICE)), provided **"AS IS"** without warranty.
