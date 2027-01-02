# rule0

> **Stop yelling at your LLM.** Turn recurring agent failure modes into zero-dependency, fail-closed mechanical checks instead of louder prose.

Pure Python `>= 3.12` stdlib (`dependencies = []`, `0s` startup, `$0`) mechanical guardrails for AI coding agents. **Deep Python AST + test-audit + diff micro-mutation out of the box; polyglot enforcement via `extra_check_commands`, `layer_gravity`, and `Rule0Plugin`.** Harness-agnostic across **Antigravity, Claude Code, Codex, Devin, Cursor, Windsurf, Copilot, and plain CLI**.

## Try in 30 Seconds (Zero Config)

Catch swallowed exceptions, silent fallbacks, hollow/weakened tests, and unverified diffs in `0s` with no LLM and no `.agents/rule0.json` required:

```bash
uvx --from "rule0==2.10.0" rule0 verify --repo-root .
uvx --from "rule0==2.10.0" rule0 test-audit --repo-root . --check-diff --base-ref main
```

Or drop a 10-line zero-config PR diff check into `.github/workflows/rule0-diff.yml`:

```yaml
name: Rule 0 PR Diff Check
on: [pull_request]
jobs:
  diff-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0 }
      - uses: actions/setup-python@v7
        with: { python-version: "3.12" }
      - run: pip install "rule0==2.10.0" && rule0 guard --check-diff --base-ref "origin/${GITHUB_BASE_REF}" && rule0 test-audit --check-diff --base-ref "origin/${GITHUB_BASE_REF}"
```

Ready to persist Git hooks and brownfield ratchets? Run `pip install "rule0==2.10.0" && rule0 init --repo-root . --level 1 --harness auto`. See [Extended Reference](https://github.com/rwalsh849/rule0/blob/v2.10.0/docs/REFERENCE.md) for submodule (`.rule0`) setup, two-layer `$0` → Tier-2 semantic review gating, polyglot `Rule0Plugin` language packs, and Day-2 workflows.

## Companion Ecosystem

| Package | Level | Scope | Install |
| :--- | :---: | :--- | :--- |
| **`rule0`** *(this repo)* | **1–2** | AST/diff guard, brownfield ratchets, test timing & diff micro-mutation, Git/CI hooks, PR review receipts, engineering scorecards | `pip install "rule0==2.10.0"` |
| **[`rule0-sdid`](https://github.com/rwalsh849/rule0-sdid)** | **2** | Clean-room `spec/` (SDID), Twin-Loop Design Development (`EVAL-*`), experiment `ledger`, `split-audit`, automatic `rule0.plugins` integration | `pip install "rule0[sdid]==2.10.0"` |
| **[`rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser)** | **3** | Multi-worker `queue`, rolling `train`, `worktree`, `bootstrap`, `quota-audit`, effort `benchmarks/`, SQLite subagent telemetry/routing | `pip install "rule0[poweruser]==2.10.0"` |

Both companion packages auto-register via the `rule0.plugins` entry point. See [Upgrading to `v2.10.0`](#upgrading-to-v2100) below.

## Why Not Just Ruff, Bandit, or Mutmut?

Point tools already exist for syntax and generic lints (`ruff`, `mypy`, `bandit`, `import-linter`, `mutmut`, `clippy`). `rule0` + `rule0-sdid` doesn't replace them — it closes the four gaps that keep off-the-shelf linters from catching agent-era regressions:

- **Spec-coupled, not syntax-only:** Stock linters don't know your module DAG, domain contracts, YAML FSM invariants, SI physical bounds, or forbidden `"auto"` fallbacks. `rule0-sdid` wires a machine-readable `spec/` graph directly into AST checks so code and specs cannot silently drift.
- **Brownfield-safe by default:** Strict error-swallower, magic-number, and size rules usually get disabled on day 1 due to legacy noise. `rule0` uses **diff-scoped checks** and **one-way brownfield ratchets** so legacy debt burns down without stalling shipping.
- **PR-speed diff mutation + commit-bound receipts:** Whole-repo mutation testing takes hours, so teams skip it. `rule0 review-pack` scopes micro-mutation strictly to changed branches and cryptographically binds design, test, and cold-audit proofs to the exact `HEAD` commit.
- **Defect-to-Defense closed loop:** Mechanical checks strip out structural noise in seconds so cold-context adversarial reviews focus purely on deep logic, security, and state-machine bugs — and every recurring bug class found in review gets promoted back into a deterministic AST check.

## Why Mechanical Guardrails & Specs? (Empirical Evidence)

Unlike static `AGENTS.md` prose or unvalidated `DESIGN.md` files that drift and get ignored, `rule0` and `sdid` enforce architecture, schemas, and test quality mechanically at commit time. All benchmark harnesses, analyzers, and strictly anonymized datasets are open-sourced in [`rwalsh849/rule0-poweruser/benchmarks/`](https://github.com/rwalsh849/rule0-poweruser/tree/main/benchmarks):

- **Mechanical Early-Warning & Escalation ([`144`-run effort benchmark](https://github.com/rwalsh849/rule0-poweruser/blob/main/benchmarks/reports/issue_276_empirical_report.md)):** `rule0` mechanical signals (`[Rule0ThrashAdvisory]`, `max_same_rule_send_backs`) predicted gate exhaustion at **`ROC-AUC = 0.930–0.971`** (`p = 0.001`), enabling `LOW → HIGH` escalation on Attempt-1 test failures that rescued **`71.4%`** of recoverable failures at **`-35%` lower cost** than `Always HIGH`.
- **Executable Specs Over Static Prose ([`64`-run paired SDID ablation](https://github.com/rwalsh849/rule0-poweruser/blob/main/benchmarks/reports/sdid_ablation_v1_report.md)):** Across `32` matched pairs (`0` out-of-sandbox leak reads), mechanically drift-checked specs + surgical `--context-for` slicing improved file-targeting Jaccard (`+14.5%`, `p = 0.0023`) and recall (`+12.6%`, `p = 0.0129`) with **`0` holdout regressions**, doubled `polyglot_arch` holdout pass rate (`12.5% → 25.0%`), and tripled holdout accuracy (`25% → 75%`, `-31.6%` BCU, `-37.5%` wall time) when paired with machine-checked JSON Schemas (`--check-boundary-schemas`). *(A follow-up 3-arm study isolating static `prose_design_doc_only` is tracked in [`rwalsh849/rule0-poweruser#9`](https://github.com/rwalsh849/rule0-poweruser/issues/9).)*

## Upgrading to `v2.10.0`

- **Level-1 & Level-2 users:** Zero breaking changes — run `pip install -U "rule0==2.10.0" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 checkout v2.10.0`).
- **Level-3 users (`queue`, `train`, `worktree`, `bootstrap`, `quota-audit`):** Install [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (`pip install -U "rule0[poweruser]==2.10.0"` or `pip install "git+https://github.com/rwalsh849/rule0-poweruser.git@v0.1.0"`), invoke `poweruser <subcommand>`, and run `rule0 sync --repo-root . --show-upgrade-notes`. Existing `.agents/rule0.json` keys keep working unchanged.
- **SDID / Ledger users:** Install `pip install -U "rule0[sdid]==2.10.0"` (or mount `.sdid` submodule via `rule0.plugin_modules`).
- Full migration details: [`CHANGELOG.md`](https://github.com/rwalsh849/rule0/blob/v2.10.0/CHANGELOG.md) (`## 2.10.0` → `### Upgrade Notes`) and [`HARNESS_INTEGRATION.md`](https://github.com/rwalsh849/rule0/blob/v2.10.0/HARNESS_INTEGRATION.md).

## Repository Layout

- **`rule0/`** — Pure-stdlib core modules: `cli.py`, `config.py`, `plugins.py`, `hook_python.py`, `guard.py`, `test_audit.py`, `review_pack.py`, `scorecard.py` ([module details](https://github.com/rwalsh849/rule0/blob/v2.10.0/docs/REFERENCE.md)).
- **`standards/` & `skills/`** — Harness-agnostic policies (`RULE0.md`, `GITHUB_WORKFLOW.md`, `LOOKING_FOR_TROUBLE.md`, `RELEASE_AND_DEPLOY.md`) and Open Agent Skills (`adopt-rule0`, `upgrade-rule0`, `looking-for-trouble`, `process-drift-audit`, `rule0-diff-audit`, `session-shutdown-check`, `presentation-prep`).
- **`enforcement/` & `adapters/antigravity/`** — Portable Git hooks (`pre-commit`, `pre-push`), reusable GitHub Actions workflows (`rule0-ci.yml`, `rule0-issue-lifecycle.yml`, `rule0-resolve-main.yml`, `rule0-review-pack.yml`, `rule0-scorecard-weekly.yml`), and optional Antigravity hooks.
- **`examples/`** — Starter configs (`examples/minimal/`, `examples/single-package/`, `examples/monorepo/`), Thin-Router `AGENTS.md` templates (`examples/agents-md/`), and custom tracker templates (`examples/trackers/`: `examples/trackers/linear_tracker.py`, `examples/trackers/beads_tracker.py`).
- **`spec/` & `tests/`** — Dogfooded SDID self-spec ([`spec/SPEC_INDEX.md`](https://github.com/rwalsh849/rule0/blob/v2.10.0/spec/SPEC_INDEX.md)) and dual-profile unit test suite.
- **`docs/`** — [Extended Reference](https://github.com/rwalsh849/rule0/blob/v2.10.0/docs/REFERENCE.md), [Distribution Guide](https://github.com/rwalsh849/rule0/blob/v2.10.0/docs/DISTRIBUTION.md), and [`HARNESS_INTEGRATION.md`](https://github.com/rwalsh849/rule0/blob/v2.10.0/HARNESS_INTEGRATION.md).

## Quick Verification & Contributing

```bash
python3 rule0/cli.py verify --repo-root . --with-tests --no-cache
```

See [`CONTRIBUTING.md`](https://github.com/rwalsh849/rule0/blob/v2.10.0/CONTRIBUTING.md) for upstreaming rules and release upgrade-note requirements. Licensed under [Apache-2.0](https://github.com/rwalsh849/rule0/blob/v2.10.0/LICENSE) ([`NOTICE`](https://github.com/rwalsh849/rule0/blob/v2.10.0/NOTICE)), provided **"AS IS"** without warranty.
