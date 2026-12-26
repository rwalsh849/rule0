# rule0

> **Stop yelling at your LLM.** Turn recurring agent failure modes into zero-dependency, fail-closed mechanical checks instead of louder prose.

Standalone, harness-agnostic **mechanical guardrails for AI coding agents** — pure-stdlib AST/diff/test/hook enforcement, commit-bound PR review receipts (`review-pack`), single-repo engineering scorecards (`scorecard`), and extensible `Rule0Plugin` seam (optional Level-3 multi-worker SDLC `queue`/`train`/`worktree`/`bootstrap` and subagent telemetry/routing live in [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser)).

> **Companion Repositories:**
> - **SDID (`spec/`), Twin-Loop Design Development, Experiment Ledger (`ledger`), & Split-Audit (`split-audit`):** [`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid) (`pip install "rule0[sdid]"`).
> - **Level-3 Multi-Worker SDLC (`queue`, `train`, `worktree`, `bootstrap`), Antigravity `quota-audit`, Multi-Model Effort Benchmarks (`benchmarks/`), & Continuous SQLite Subagent Telemetry/Routing:** [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (`pip install "rule0[poweruser]"`). Both companion packages automatically register into `rule0` via the `rule0.plugins` entry point. See [Upgrading to `v2.0.0`](#upgrading-to-v200) below.

## Why This Project Exists

Projects using AI coding agents rapidly accumulate duplicated governance rules, AST guards, PR merge-train tooling, and session checklists that drift apart across repositories. `rule0` gives you a focused, zero-dependency mechanical enforcement layer (`rule0 guard`, `rule0 test-audit`, `rule0 review-pack`, Git hooks, CI) while keeping each consumer repo's domain layer thin via `.agents/rule0.json`, optional `scripts/rule0_repo_checks.py`, and pure-stdlib `Rule0Plugin` extensions (such as [`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid)).

## Incremental Adoption (Start Small)

Every `.agents/rule0.json` section and CLI in `rule0/` is independent — adopt only what pays for itself today:

| Level | What You Enable | What You Skip |
| :--- | :--- | :--- |
| **Level 1 — Code Guard & Hooks** | `rule0 verify` / `rule0 guard --check-diff` + Git hooks/CI (+ optional `extra_check_commands` for `tsc`/`eslint`/`golangci-lint`/`clippy`) + compact `AGENTS.md` | No `review-pack`, no `sdid`, no `queue`/`train` |
| **Level 2 — + Audits, Review Pack & Optional `sdid`** | Add `rule0 review-pack`, `docs/agents/DOMAIN_PROBES.md`, `looking-for-trouble` — and optionally install [`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid) for `spec/` (Twin-Loop SDID) & experiment ledgers | No multi-worker `queue`/`train` |
| **Level 3 — + Multi-Worker Queue, Train & Subagent Optimization** | Install [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (`pip install "rule0[poweruser]"`) for `poweruser queue`, `poweruser train`, `poweruser worktree`, `poweruser bootstrap`, `poweruser quota-audit`, and SQLite subagent telemetry/routing | Only needed for parallel/remote workers or subagent optimization |

Any single CLI (`guard.py`, `test_audit.py`, `review_pack.py`, `scorecard.py`) also runs standalone.

## Token-Lean by Design

- **`0s` Pure-Stdlib Startup (`dependencies = []`):** Every CLI and Git/harness hook runs on Python `>= 3.12` standard library with zero third-party runtime dependencies.
- **`< 8 KB` Thin-Router `AGENTS.md`:** Replaces bloated always-on system prompt dumps with 1-line stop-rules and on-demand `<trigger> -> <pointer>` skill routing.
- **1-Line `rule0 verify` (`>95%` Stdout Token Savings):** Consolidates `guard`, `diff`, installed plugins (e.g. `sdid` spec checks when installed), and `test-audit` (`--with-tests`) into a single `VERIFY [OK]: guard=0, diff=0, tests=static-ok` line — emitting details only when a violation fails closed.
- **Surgical Upgrade Deltas:** `rule0 upgrade-notes --from-version <X.Y.Z>` streams `< 60` lines of `### Upgrade Notes` instead of reading full `CHANGELOG.md` history.
- **Single-Agent Lean Default:** SDLC sessions default to `1` warm-cache session (`0` spawned workers) for `<= 4` or `XS`/`S` issues, reserving multi-worker `/swarm` fan-out strictly for `>= 5` file-disjoint issues.

## Works Underneath OpenSpec, GitHub Spec Kit, BMAD & `sdid`

`rule0` is **standalone mechanical guardrails first** — you do **not** need to adopt any particular spec framework to get immediate value.

- If your team uses **OpenSpec**, **GitHub Spec Kit**, or **BMAD**, run `rule0` **Level 1** underneath them (`rule0 init --level 1 --harness auto`) to mechanically catch broad exception swallows, silent fallbacks, diff regressions, slow/flaky tests, and dev-governance air-gap leaks on every commit and PR.
- If your team wants **Twin-Loop Spec-Driven Iterative Development (Design Development + Verified Embodiment)**, governed evaluation contracts (`EVAL-*`), or append-only experiment ledgers, pair `rule0` with **[`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid)**.

### What's in `rule0/` (by Level)

| Level | Module | Purpose |
| :--- | :--- | :--- |
| **Level 1** | `cli.py` | Unified `rule0` CLI entrypoint (`init`, `sync`, 1-line `verify`, `upgrade-notes`, `guard`/`check`, `stats`, `scorecard`, and subcommand dispatch) |
| **Level 1** | `config.py` | Fail-closed `.agents/rule0.json` loader & schema contract (with `plugins` passthrough for `sdid` and custom plugins) |
| **Level 1** | `plugins.py` | Pure-stdlib `Rule0Plugin` extension seam (`rule0.plugins` entry points & repo-confined `rule0.plugin_modules`) |
| **Level 1** | `hook_python.py` | Python 3.9 → 3.12 re-exec bootstrap for hook environments |
| **Level 1** | `guard.py` | AST/diff Rule 0 guard, air-gap, brownfield ratchets, `--baseline-report`, `--advise`, lifecycle hooks |
| **Level 1** | `test_audit.py` | Unit-test timing budgets, JUnit XML ingestion, baseline ratchet, diff-affected selection, micro-mutation, static anti-patterns |
| **Level 2** | `review_pack.py` | Commit-bound PR review receipt (`review-pack` / `pr-receipt`, `--verify-receipt`), Pillar 2 testing/hotspots & Tier 0/1/2 risk routing (plugins contribute Pillar 1/3) |
| **Level 2** | `scorecard.py` | Read-only single-repo engineering goodness scorecard (`rule0 scorecard`: Fault Slippage S0–S5, 3d/7d/14d hunk code survival, effort/leverage, Design-to-Prod lead time, gated vs. ungated canaries, Governance ROI; plugins contribute SDID Design Survival via `on_scorecard`) |

*(Level-3 multi-worker SDLC modules — `tracker`, `queue`, `train`, `worktree`, `bootstrap`, `quota-audit` — plus multi-model effort benchmarks and continuous SQLite subagent telemetry/routing now live in [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser).)*

## Where Did SDID, Experiment Ledger & Split-Audit Go? → [`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid)

To keep `rule0` lean and focused on mechanical code guardrails rather than becoming a Swiss Army knife, **`spec.py`, `ledger.py`, `split_audit.py`**, and their standards (`SDID.md`, `EXPERIMENT_LEDGER.md`, `ML_HILL_CLIMBING.md`, `EVAL_AND_OUTPUT_AUDIT.md`) and `spec-distill-and-audit` skill moved to **[`https://github.com/rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid)** (PyPI package **`rule0-sdid`**):

- **Standalone `sdid` CLI:** `sdid spec`, `sdid ledger`, `sdid split-audit` (pure Python `>= 3.12` stdlib, zero hard dependency on `rule0`).
- **Twin-Loop Design Development (opt-in):** Layer 7 governed evaluation contracts (`spec/evals/EVAL-*.md`), 4-mode `resolution_mode` with `project_goals` / `best_so_far` / `hard_case_slices`, `spec.probe_dirs`, `--stale-decisions`, and `--design-maturity`.
- **Automatic `rule0` Integration:**
  - **Pip / `uv` users:** Install both via `pip install "rule0[sdid]==2.0.0"` (or `pip install "rule0==2.0.0" "rule0-sdid>=0.8.0"`). `rule0` discovers `sdid` automatically via the `rule0.plugins` entry point — enabling `rule0 verify`, `rule0 guard --check-diff`, `PreToolUse`, and `rule0 review-pack` Pillar 1/3 hooks with zero extra config.
  - **Git submodule users:** Mount `.rule0` and `.sdid` (`https://github.com/rwalsh849/rule0-sdid.git`) and add `"plugin_modules": [".sdid/sdid/rule0_plugin.py"]` under `"rule0"` in `.agents/rule0.json`.

## Upgrading to `v2.0.0`

- **Level-1 & Level-2 consumers (no `queue`/`train`/`worktree`/`bootstrap`/`quota-audit`):** Zero breaking changes — upgrade with `pip install -U "rule0==2.0.0" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 checkout v2.0.0`).
- **Level-3 consumers using `queue`, `train`, `worktree`, `bootstrap`, or `quota-audit`:** Install companion [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (`pip install -U "rule0[poweruser]==2.0.0"` or `pip install "git+https://github.com/rwalsh849/rule0-poweruser.git@v0.1.0"`), replace `rule0 queue|train|worktree|bootstrap|quota-audit` with `poweruser queue|train|worktree|bootstrap|quota-audit`, and run `rule0 sync --repo-root . --show-upgrade-notes`. Existing `.agents/rule0.json` `queue`/`train`/`worktree` keys continue working unchanged.
- **Level-2/3 consumers using SDID / Ledger / Split-Audit:** Install via `pip install -U "rule0[sdid]==2.0.0"` (or `.sdid` submodule with `"plugin_modules": [".sdid/sdid/rule0_plugin.py"]`).
- See [`CHANGELOG.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/CHANGELOG.md) (`## 2.0.0` → `### Upgrade Notes`) and [`HARNESS_INTEGRATION.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/HARNESS_INTEGRATION.md) for full CI and hook migration details.

## Getting Started (For Humans & AI Agents)

**Harness Support:** All core CLIs, standards, Open Agent Skills, Git hooks, and CI workflows are harness-agnostic and work with **Antigravity, Claude Code, OpenAI Codex, Devin, Cursor, Windsurf, Copilot, or plain CLI**. Run `rule0 init --level 1 --harness auto|claude|cursor|codex|antigravity` to generate non-clobbering native configs alongside `.agents/rule0/`; Antigravity also ships an optional plugin bundle in `adapters/antigravity/`.

### Option A — Install via `pip` / `uvx` (Recommended — Zero Submodule, 60 Seconds)

Install the unified `rule0` CLI (plus standalone `rule0-*` console scripts) directly from PyPI — wheels bundle `standards/`, `skills/`, `enforcement/git-hooks/`, `enforcement/github-actions/`, `examples/`, and `CHANGELOG.md`:

```bash
pip install "rule0==2.0.0"
rule0 init --repo-root . --level 1 --harness auto   # writes .agents/rule0.json, .agents/rule0/, Git hooks, and detected harness adapters
# or target specific harness(es) explicitly:
# rule0 init --repo-root . --level 1 --harness claude,cursor
rule0 verify --repo-root .                          # 1-line check: VERIFY [OK]: guard=0, diff=0, tests=static-ok
rule0 sync --repo-root . --show-upgrade-notes       # refreshes .agents/rule0/ & prints only intermediate ### Upgrade Notes
# or run ephemerally without installing:
uvx --from "rule0==2.0.0" rule0 verify --repo-root .
```

*(Note: `rule0 init --level 1|2|3 [--harness auto|claude|cursor|codex|antigravity|none]` materializes only the chosen Level's `standards/` and `skills/` into a version-stamped `.agents/rule0/` directory, computes one-way brownfield ratchets automatically, installs non-clobbering Git hooks, and records selected harnesses in `.agents/rule0/MANIFEST.json` for `rule0 sync`. To call the hosted CI workflow without a submodule, pass `rule0_path: ""` and `rule0_ref: v2.0.0`.)*

### Option B — Zero-Install Git Submodule (`.rule0`)

If you prefer zero Python package installation inside consumer environments, mount `rule0` as a pinned Git submodule at `.rule0`:

```bash
git submodule add https://github.com/rwalsh849/rule0.git .rule0
git -C .rule0 checkout v2.0.0
python3 .rule0/rule0/guard.py --repo-root . --baseline-report --json
sh .rule0/enforcement/git-hooks/install_hooks.sh
python3 .rule0/rule0/cli.py verify --repo-root .
```

### Option C — One-Prompt Agent Onboarding

Paste this prompt into your AI coding agent inside any new or existing ("brownfield") repository (defaults to the token-lean Level 1 fast path unless you ask for Level 2 or Level 3):

```markdown
Install `rule0` via `pip install "rule0==2.0.0"` (or attach
`https://github.com/rwalsh849/rule0.git` as a `.rule0` submodule at `v2.0.0`), then follow
`adopt-rule0` at **Level 1** (`<= 5` commands, `0` subagents — or specify Level 2 / Level 3):
1. Run `rule0 init --repo-root . --level 1 --harness auto` and `rule0 guard --repo-root . --baseline-report --json`,
   locking clean directories in `locked_clean_paths` and decreasing-only `ratchet_caps` for any legacy debt
   (never use `# rule0-ok: legacy`).
2. Exclude `.agents/` (and `.rule0/` if using a submodule) from `.dockerignore` / deploy bundles.
3. Run `rule0 verify --repo-root . --no-cache` and stop for review before committing or merging to `main`.
```

> **Language Scope & Clean-Room Polyglot Ports:** Built-in AST enforcement (`guard.py`, `test_audit.py`) defaults to **Python** (pure stdlib), while Git/harness hooks, `review_pack.py`, `scorecard.py`, `rule0-test-audit --junit-xml`, and `rule0.extra_check_commands` (`tsc`/`eslint`/`golangci-lint`/`clippy`) already work across any language. Teams wanting native AST/CLI enforcement in another language (TypeScript, Rust, Go, etc.) can build plugins or a clean-room port directly from `rule0`'s own dogfooded spec ([`spec/SPEC_INDEX.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/spec/SPEC_INDEX.md), [`spec/decisions/DEC-005.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/spec/decisions/DEC-005.md), [`spec/decisions/DEC-008.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/spec/decisions/DEC-008.md)).

*(In Antigravity, the optional `Stop` hook is a single-bounce nudge to avoid infinite loops — portable Git hooks and CI remain the airtight gates.)*

See [`HARNESS_INTEGRATION.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/HARNESS_INTEGRATION.md) for harness-specific wiring (Antigravity, Devin, Codex, Claude Code, Cursor, GitHub Actions CI) and [`examples/`](https://github.com/rwalsh849/rule0/tree/v2.0.0/examples) for starter `.agents/rule0.json` manifests.

### Day-2 Daily Workflows

| When You Want To… | Skill / Command |
| :--- | :--- |
| Run 1-line token-lean verification across active layers | `rule0 verify --repo-root . [--with-tests]` |
| Onboard a new or brownfield repo | [`skills/adopt-rule0/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/skills/adopt-rule0/SKILL.md) + `rule0 init --level 1 --harness auto` |
| Upgrade `rule0` & extract surgical `### Upgrade Notes` | [`skills/upgrade-rule0/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/skills/upgrade-rule0/SKILL.md) + `rule0 upgrade-notes --from-version <X.Y.Z>` + `rule0 guard --advise` |
| Cold-audit your diff before committing/merging | [`skills/rule0-diff-audit/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/skills/rule0-diff-audit/SKILL.md) + `rule0 verify --repo-root .` |
| Run a proactive codebase / live-system audit | [`skills/looking-for-trouble/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/skills/looking-for-trouble/SKILL.md) |
| Run a read-only process drift & exemption harvest retro | [`skills/process-drift-audit/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/skills/process-drift-audit/SKILL.md) + `rule0 guard --advise --json` + `rule0 stats --json` |
| Author/validate `spec/` (SDID) or experiment ledgers | [`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid) (`sdid spec --check`, `sdid ledger`, `sdid split-audit`) |
| Run a pre-close audit (`ssc`) or tear down a worktree (`ctw`) | [`skills/session-shutdown-check/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/skills/session-shutdown-check/SKILL.md) / [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (`close-the-worktree`) |
| Prepare an audience-calibrated technical deck or visuals | [`skills/presentation-prep/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/skills/presentation-prep/SKILL.md) |

## Layout

- `rule0/` — Pure-stdlib Python `>= 3.12` package (`cli.py`, `config.py`, `plugins.py`, `hook_python.py`, `guard.py`, `test_audit.py`, `review_pack.py`, `scorecard.py`). *(Level-3 `tracker`, `queue`, `train`, `worktree`, `bootstrap`, `quota-audit`, `benchmarks/`, and SQLite subagent telemetry/routing live in [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser).)*
- `spec/` — `rule0`'s own clean-room specification dogfooded via companion [`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid) (`architecture/system_graph.json`, `schemas/`, `capabilities/`, `decisions/`, `contracts/`, and compiled `SPEC_INDEX.md` / `spec_graph.json`).
- `standards/` — Harness-agnostic engineering policies (`RULE0.md`, `GITHUB_WORKFLOW.md`, `LOOKING_FOR_TROUBLE.md`, `RELEASE_AND_DEPLOY.md`). *(SDID/Ledger standards moved to [`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid); Level-3 queue/train/monitoring & subagent routing standards moved to [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser).)*
- `skills/` — Open Agent Skills (`SKILL.md` with YAML frontmatter, written in capability terms for any harness, including `adopt-rule0`, `upgrade-rule0`, `looking-for-trouble`, `process-drift-audit`, `rule0-diff-audit`, `session-shutdown-check`, and `presentation-prep`). *(Level-3 `work-queue`, `pr-integration-train`, `close-the-worktree`, and `subagent-routing` moved to [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser).)*
- `enforcement/` — Portable Git hooks (`pre-commit`, `pre-push`) and reusable GitHub Actions CI, issue-lifecycle & weekly scorecard templates (`rule0-ci.yml`, `rule0-issue-lifecycle.yml`, `rule0-resolve-main.yml`, `rule0-review-pack.yml`, `rule0-scorecard-weekly.yml`).
- `adapters/antigravity/` — Optional Antigravity plugin bundle, lifecycle hooks (`PreInvocation`/`PreToolUse`/`Stop`), and `/swarm` Mode A orchestration.
- `examples/` — Starter `.agents/rule0.json` manifests for Level 1 (`examples/minimal/`), single-package (`examples/single-package/`), and monorepo (`examples/monorepo/`) profiles, pure-stdlib custom tracker templates (`examples/trackers/linear_tracker.py`, `examples/trackers/beads_tracker.py`), and Thin-Router `AGENTS.md` templates (`examples/agents-md/minimal-root-AGENTS.md`, `examples/agents-md/level3-sdlc.md`).
- `tests/` — Dual-profile unit test suite covering Profile A (`src/`+`scripts/`) and Profile B (`backend/`+`frontend/`+worktrees).

## Quick Verification

```bash
# Single-command token-lean verification (guard + diff + installed plugins + timed unittest suite):
python3 rule0/cli.py verify --repo-root . --with-tests --no-cache
```

See [`HARNESS_INTEGRATION.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/HARNESS_INTEGRATION.md) for mounting `rule0` in Antigravity, Devin, Codex, Claude Code, Cursor, or CI.

## Contributing & Upstreaming

PRs and issues from both humans and coding agents are welcome! If a failure mode, guard, skill, or tracker adapter discovered in a consumer repository is domain-neutral and pure Python stdlib, see [`CONTRIBUTING.md`](https://github.com/rwalsh849/rule0/blob/v2.0.0/CONTRIBUTING.md) for the upstreaming bar and release upgrade-note rules.

## License

Licensed under the [Apache License, Version 2.0](https://github.com/rwalsh849/rule0/blob/v2.0.0/LICENSE) (see also [`NOTICE`](https://github.com/rwalsh849/rule0/blob/v2.0.0/NOTICE)).

`rule0` is a general developer workflow and static-check toolkit provided on an **"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND**, either express or implied. Users remain solely responsible for independently verifying any code, configurations, or systems in which it is used.
