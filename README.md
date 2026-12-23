# rule0

> **Stop yelling at your LLM.** Turn recurring agent failure modes into zero-dependency, fail-closed mechanical checks instead of louder prose.

Standalone, harness-agnostic **mechanical guardrails for AI coding agents** — pure-stdlib AST/diff/test/hook enforcement first (Level 1), with opt-in living specs, experiment ledgers, and multi-worker SDLC tooling (Levels 2–3).

## Why This Project Exists

Projects using AI coding agents rapidly accumulate duplicated governance rules, AST guards, PR merge-train tooling, and session checklists that drift apart across repositories. `rule0` gives you a standalone, zero-dependency enforcement layer (`rule0 guard`, `rule0 test-audit`, Git hooks, CI) while keeping each consumer repo's domain layer thin via `.agents/rule0.json` and an optional `scripts/rule0_repo_checks.py` plugin.

When you want more than Level 1 mechanical guardrails, you can optionally opt into [**Spec-Driven Iterative Development (SDID)**](#engineering-philosophy-spec-driven-iterative-development-sdid) (Level 2) — a two-stroke workflow where teams explore and measure against real data first, then distill verified architecture, contracts, decisions, and optional FMEA hazards into a mechanically validated `spec/` tree so agents never lose institutional memory or repeat failed experiments.

## Incremental Adoption (Start Small)

Every `.agents/rule0.json` section and CLI in `rule0/` is independent — adopt only what pays for itself today:

| Level | What You Enable | What You Skip |
| :--- | :--- | :--- |
| **Level 1 — Code Guard & Hooks** | `rule0 verify` / `rule0 guard --check-diff` + Git hooks/CI (+ optional `extra_check_commands` for `tsc`/`eslint`/`golangci-lint`/`clippy`) + compact `AGENTS.md` | No `spec/`, no `ledger`, no `queue`/`train` |
| **Level 2 — Living Specs (SDID)** | Add `spec/` + `rule0 spec --check --context-for` (+ optional `ledger.py` for empirical/ML repos) | No multi-worker `queue`/`train` |
| **Level 3 — Multi-Worker Queue & Train** | Add `rule0/queue.py` (`github`, `local`, or `custom` tracker via `tracker.py`), `train.py`, and `worktree.py` | Only needed for parallel/remote workers |

Any single CLI (`guard.py`, `spec.py`, `ledger.py`, `queue.py`) also runs standalone.

## Token-Lean by Design

- **`0s` Pure-Stdlib Startup (`dependencies = []`):** Every CLI and Git/harness hook runs on Python `>= 3.12` standard library with zero third-party runtime dependencies.
- **`< 8 KB` Thin-Router `AGENTS.md`:** Replaces bloated always-on system prompt dumps with 1-line stop-rules and on-demand `<trigger> -> <pointer>` skill routing.
- **1-Line `rule0 verify` (`>95%` Stdout Token Savings):** Consolidates `guard`, `diff`, `spec` (auto-skipped when `spec/` is absent), and `test-audit` (`--with-tests`) into a single `VERIFY [OK]: guard=0, diff=0, spec=ok, tests=static-ok` line — emitting details only when a violation fails closed.
- **Surgical Context Slices & Upgrade Deltas:** `rule0 spec --context-for <target>` retrieves only the touched node's `CAP-*`/`DEC-*`/`anti_specs`/`HAZ-*`, and `rule0 upgrade-notes --from-version <X.Y.Z>` streams `< 60` lines of `### Upgrade Notes` instead of reading full `CHANGELOG.md` history.
- **Single-Agent Lean Default:** SDLC sessions default to `1` warm-cache session (`0` spawned workers) for `<= 4` or `XS`/`S` issues, reserving multi-worker `/swarm` fan-out strictly for `>= 5` file-disjoint issues.

## Works Underneath OpenSpec, GitHub Spec Kit & BMAD

`rule0` is **standalone mechanical guardrails first** — you do **not** need to adopt SDID or replace an existing spec/planning framework to get immediate value.

If your team already uses **OpenSpec**, **GitHub Spec Kit**, or **BMAD** to author pre-code feature specs and task plans, run `rule0` **underneath** them as the deterministic CI/AST enforcement layer:

- **Keep your pre-code workflow untouched:** Continue planning features in OpenSpec / Spec Kit / BMAD, and enable `rule0` **Level 1** (`rule0 init --level 1 --harness auto`) to mechanically catch broad exception swallows, silent fallbacks, diff regressions, slow/flaky tests, and dev-governance air-gap leaks on every commit and PR.
- **Layer architectural & empirical checks selectively:** Add only `spec/architecture/system_graph.json` (`rule0 spec --check-graph-imports`) for acyclic module-boundary enforcement and/or `rule0 ledger` for append-only benchmark/eval provenance — without migrating your feature specs away from OpenSpec, Spec Kit, or BMAD.

### What's in `rule0/` (by Level)

| Level | Module | Purpose |
| :--- | :--- | :--- |
| **Level 1** | `cli.py` | Unified `rule0` CLI entrypoint (`init`, `sync`, 1-line `verify`, `upgrade-notes`, `quota-audit`, `guard`/`check`, and subcommand dispatch) |
| **Level 1** | `config.py` | Fail-closed `.agents/rule0.json` loader & schema contract |
| **Level 1** | `plugins.py` | Pure-stdlib `Rule0Plugin` extension seam (`rule0.plugins` entry points & repo-confined `plugin_modules`) |
| **Level 1** | `hook_python.py` | Python 3.9 → 3.12 re-exec bootstrap for hook environments |
| **Level 1** | `guard.py` | AST/diff Rule 0 guard, air-gap, brownfield ratchets, `--baseline-report`, `--advise` |
| **Level 1** | `test_audit.py` | Unit-test timing budgets, JUnit XML ingestion, baseline ratchet, static anti-patterns |
| **Level 2** | `spec.py` | SDID 5-layer + optional Layer 6 (`HAZ-*`) validator, compiler, `--context-for` |
| **Level 2** | `review_pack.py` | Commit-bound 3-pillar PR review receipt (`review-pack` / `pr-receipt`, `--verify-receipt`) & Tier 0/1/2 risk routing |
| **Level 2** | `ledger.py` | Append-only JSONL experiment ledger, P/R/F1 guard, SHA-256 checkpoint vault |
| **Level 2** | `split_audit.py` | Train/eval split-leakage auditor (content hash, group key, perceptual hash) |
| **Level 3** | `tracker.py` | Normalized `IssueRecord` & `IssueTrackerBackend` protocol (`github`, `local`, `custom`) |
| **Level 3** | `queue.py` | Multi-worker issue queue, file-overlap locking, `blocked_by` DAG enforcement |
| **Level 3** | `train.py` | Rolling `--no-ff` PR/MR integration train sweep with drift cap & rollback |
| **Level 3** | `worktree.py` | Dry-run-first, symlink/junction-safe Git worktree cleanup |
| **Level 3** | `bootstrap.py` | Optional `SessionStart` worktree status emitter & opt-in safe sync |

## Getting Started (For Humans & AI Agents)

**Harness Support:** All core CLIs, standards, Open Agent Skills, Git hooks, and CI workflows are harness-agnostic and work with **Antigravity, Claude Code, OpenAI Codex, Devin, Cursor, Windsurf, Copilot, or plain CLI**. Run `rule0 init --level 1 --harness auto|claude|cursor|codex|antigravity` to generate non-clobbering native configs (`.claude/settings.json` hook merge, `.cursor/rules/rule0.mdc`, root `AGENTS.md`, or `.agents/rules/rule0.md`) alongside `.agents/rule0/`; Antigravity also ships an optional full plugin bundle in `adapters/antigravity/`.

### Option A — Install via `pip` / `uvx` (Recommended — Zero Submodule, 60 Seconds)

Install the unified `rule0` CLI (plus all standalone `rule0-*` console scripts) directly from PyPI — wheels bundle `standards/`, `skills/`, `enforcement/git-hooks/`, `examples/`, `CHANGELOG.md`, and `adapters/antigravity/quota_audit.py` for materialized Level-1/2/3 onboarding, `rule0 upgrade-notes`, and `rule0 quota-audit`:

```bash
pip install "rule0==0.25.0"
rule0 init --repo-root . --level 1 --harness auto   # writes .agents/rule0.json, .agents/rule0/, Git hooks, and detected harness adapters
# or target specific harness(es) explicitly:
# rule0 init --repo-root . --level 1 --harness claude,cursor
rule0 verify --repo-root .                          # 1-line check: VERIFY [OK]: guard=0, diff=0, spec=n/a, tests=static-ok
rule0 sync --repo-root . --show-upgrade-notes       # refreshes .agents/rule0/ & prints only intermediate ### Upgrade Notes
# or run ephemerally without installing:
uvx --from "rule0==0.25.0" rule0 verify --repo-root .
```

*(Note: `rule0 init --level 1|2|3 [--harness auto|claude|cursor|codex|antigravity|none]` materializes only the chosen Level's `standards/` and `skills/` into a version-stamped `.agents/rule0/` directory, computes one-way brownfield ratchets automatically, installs non-clobbering Git hooks, and records selected harnesses in `.agents/rule0/MANIFEST.json` for `rule0 sync`. To call the hosted CI workflow without a submodule, pass `rule0_path: ""` and `rule0_ref: v0.25.0`.)*

### Option B — Zero-Install Git Submodule (`.rule0`)

If you prefer zero Python package installation inside consumer environments, mount `rule0` as a pinned Git submodule at `.rule0`:

```bash
git submodule add https://github.com/rwalsh849/rule0.git .rule0
git -C .rule0 checkout v0.25.0
python3 .rule0/rule0/guard.py --repo-root . --baseline-report --json
sh .rule0/enforcement/git-hooks/install_hooks.sh
python3 .rule0/rule0/cli.py verify --repo-root .
```

### Option C — One-Prompt Agent Onboarding

Paste this prompt into your AI coding agent inside any new or existing ("brownfield") repository (defaults to the token-lean Level 1 fast path unless you ask for Level 2 or Level 3):

```markdown
Install `rule0` via `pip install "rule0==0.25.0"` (or attach
`https://github.com/rwalsh849/rule0.git` as a `.rule0` submodule at `v0.25.0`), then follow
`adopt-rule0` at **Level 1** (`<= 5` commands, `0` subagents — or specify Level 2 / Level 3):
1. Run `rule0 init --repo-root . --level 1 --harness auto` and `rule0 guard --repo-root . --baseline-report --json`,
   locking clean directories in `locked_clean_paths` and decreasing-only `ratchet_caps` for any legacy debt
   (never use `# rule0-ok: legacy`).
2. Exclude `.agents/` (and `.rule0/` if using a submodule) from `.dockerignore` / deploy bundles.
3. Run `rule0 verify --repo-root . --no-cache` and stop for review before committing or merging to `main`.
```

> **Language Scope & Clean-Room Polyglot Ports:** Built-in AST enforcement (`guard.py`, `spec.py --check-graph-imports`, `--check-api-drift`, `test_audit.py`) defaults to **Python** (pure stdlib), while SDID (`spec/` + `spec.source_extensions`), experiment ledgers, Git/harness hooks, `queue`/`train`, `rule0-test-audit --junit-xml`, and `rule0.extra_check_commands` (`tsc`/`eslint`/`golangci-lint`/`clippy`) already work across any language. Teams wanting native AST/CLI enforcement in another language (TypeScript, Rust, Go, etc.) can build native language plugins or a full clean-room port directly from `rule0`'s own SDID specification ([`spec/SPEC_INDEX.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/spec/SPEC_INDEX.md), [`spec/decisions/DEC-005.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/spec/decisions/DEC-005.md), [`spec/decisions/DEC-008.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/spec/decisions/DEC-008.md)).

*(In Antigravity, the optional `Stop` hook is a single-bounce nudge to avoid infinite loops — portable Git hooks and CI remain the airtight gates.)*

See [`HARNESS_INTEGRATION.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/HARNESS_INTEGRATION.md) for harness-specific wiring (Antigravity, Devin, Codex, Claude Code, Cursor, GitHub Actions CI) and [`examples/`](https://github.com/rwalsh849/rule0/tree/v0.25.0/examples) for starter `.agents/rule0.json` manifests.

### Day-2 Daily Workflows

| When You Want To… | Skill / Command |
| :--- | :--- |
| Run 1-line token-lean verification across active layers | `rule0 verify --repo-root . [--with-tests]` |
| Onboard a new or brownfield repo | [`skills/adopt-rule0/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/skills/adopt-rule0/SKILL.md) + `rule0 init --level 1 --harness auto` |
| Upgrade `rule0` & extract surgical `### Upgrade Notes` | [`skills/upgrade-rule0/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/skills/upgrade-rule0/SKILL.md) + `rule0 upgrade-notes --from-version <X.Y.Z>` + `rule0 guard --advise` |
| Cold-audit your diff before committing/merging | [`skills/rule0-diff-audit/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/skills/rule0-diff-audit/SKILL.md) + `rule0 verify --repo-root .` |
| Run a proactive codebase / live-system audit | [`skills/looking-for-trouble/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/skills/looking-for-trouble/SKILL.md) |
| Distill proven prototypes & ledger runs into `spec/` (SDID) | [`skills/spec-distill-and-audit/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/skills/spec-distill-and-audit/SKILL.md) + `rule0/spec.py --check --verify-ledger` |
| Run a pre-close audit (`ssc`) or tear down a worktree (`ctw`) | [`skills/session-shutdown-check/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/skills/session-shutdown-check/SKILL.md) / [`skills/close-the-worktree/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/skills/close-the-worktree/SKILL.md) |
| Prepare an audience-calibrated technical deck or visuals | [`skills/presentation-prep/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/skills/presentation-prep/SKILL.md) |

## Engineering Philosophy: Spec-Driven Iterative Development (SDID)

Traditional Spec-Driven Development (SDD) assumes you can write a perfect specification up front before writing code (`write spec -> generate code`). That assumption breaks down in empirical R&D, machine learning, robotics, and exploratory product work—where physical constraints, latency budgets, thresholds, and operator ergonomics only emerge through trial and error against real data and real hardware. Yet the opposite extreme—leaving hard-won discoveries buried inside throwaway prototypes, glue scripts, and PR threads—erodes institutional memory and invites agents to repeat failed experiments.

**Spec-Driven Iterative Development (SDID)** ([`standards/SDID.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/standards/SDID.md)) resolves both failure modes with a two-stroke iterative loop:

1. **Stroke 1 — Explore & Measure First:** Spike prototypes against real data and record every baseline, ablation, Pareto trade-off, and rejected dead end in the append-only experiment ledger (`rule0/ledger.py`).
2. **Stroke 2 — Distill & Lock into Clean-Room `spec/`:** Distill verified behavior into a 5-layer, stack-independent, UI-agnostic `spec/` tree enforced mechanically by `rule0/spec.py`:
   - `spec/architecture/system_graph.json`: acyclic component DAG with explicit `forbidden_deps` boundaries.
   - `spec/schemas/*.schema.json`: typed JSON Schema contracts.
   - `spec/capabilities/CAP-*.md`: UI-agnostic `CAP-*` capabilities (`## Purpose & Behavior`, `## Fail-Closed Invariants`, `## Abstract Operator Affordances`).
   - `spec/decisions/DEC-*.md`: evidence-anchored `DEC-*` records tied to ledger `evidence_refs`, falsifiable `reopen_triggers`, and explicit `anti_specs` (`## Anti-Specs (Do Not Rebuild)`).
   - `spec/contracts/CONTRACT-*.md` + deterministic `spec/spec_graph.json` & `spec/SPEC_INDEX.md`: stack-independent `CONTRACT-*` boundaries and compiled traceability indexes.
   - *(Optional Layer 6)* `spec/hazards/HAZ-*.md`: structured Hazard / FMEA registry with `--hazards` safety-case readouts and automatic `--context-for` injection before editing affected nodes.
   - **Cold Clean-Room Rebuild Audit** ([`skills/spec-distill-and-audit/SKILL.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/skills/spec-distill-and-audit/SKILL.md)): dispatch a fresh subagent with read access *only* to `spec/` (never `src/` or UI code) to expose unstated invariants or framework leaks before locking the spec.

## Layout

- `rule0/` — Pure-stdlib Python `>= 3.12` package (`cli.py`, `config.py`, `hook_python.py`, `guard.py`, `test_audit.py`, `spec.py`, `review_pack.py`, `ledger.py`, `split_audit.py`, `tracker.py`, `queue.py`, `train.py`, `worktree.py`, `bootstrap.py`).
- `spec/` — `rule0`'s own dogfooded 5-layer SDID specification (`architecture/system_graph.json`, `schemas/`, `capabilities/`, `decisions/` including agent-toolkit and public-library principles, `contracts/`, and compiled `SPEC_INDEX.md` / `spec_graph.json`).
- `standards/` — Harness-agnostic engineering policies (`RULE0.md`, `SDID.md`, `GITHUB_WORKFLOW.md`, `LOOKING_FOR_TROUBLE.md`, `WORK_QUEUE_AND_TRAIN.md`, `EXPERIMENT_LEDGER.md`, `ML_HILL_CLIMBING.md`, `EVAL_AND_OUTPUT_AUDIT.md`, `RELEASE_AND_DEPLOY.md`, `LONG_JOB_MONITORING.md`).
- `skills/` — Open Agent Skills (`SKILL.md` with YAML frontmatter, written in capability terms for any harness, including `adopt-rule0`, `upgrade-rule0`, `looking-for-trouble`, `rule0-diff-audit`, `session-shutdown-check`, `close-the-worktree`, `pr-integration-train`, `work-queue`, `spec-distill-and-audit`, and `presentation-prep`).
- `enforcement/` — Portable Git hooks (`pre-commit`, `pre-push`) and reusable GitHub Actions CI (`rule0-ci.yml`).
- `adapters/antigravity/` — Optional Antigravity plugin bundle, lifecycle hooks (`PreInvocation`/`PreToolUse`/`Stop`), and `/swarm` Mode A orchestration.
- `examples/` — Starter `.agents/rule0.json` manifests for Level 1 (`examples/minimal/`), single-package (`examples/single-package/`), and monorepo (`examples/monorepo/`) profiles, pure-stdlib custom tracker templates (`examples/trackers/linear_tracker.py`, `examples/trackers/beads_tracker.py`), and Thin-Router `AGENTS.md` templates (`examples/agents-md/minimal-root-AGENTS.md`, `examples/agents-md/level3-sdlc.md`).
- `tests/` — Dual-profile unit test suite covering Profile A (`src/`+`scripts/`) and Profile B (`backend/`+`frontend/`+worktrees).

## Quick Verification

```bash
# Single-command token-lean verification (guard + diff + spec + timed unittest suite):
python3 rule0/cli.py verify --repo-root . --with-tests --no-cache
# Surgical pre-edit SDID context slice:
python3 rule0/spec.py --repo-root . --context-for rule0/guard.py
```

See [`HARNESS_INTEGRATION.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/HARNESS_INTEGRATION.md) for mounting `rule0` in Antigravity, Devin, Codex, Claude Code, Cursor, or CI.

## Contributing & Upstreaming

PRs and issues from both humans and coding agents are welcome! If a failure mode, guard, skill, or tracker adapter discovered in a consumer repository is domain-neutral and pure Python stdlib, see [`CONTRIBUTING.md`](https://github.com/rwalsh849/rule0/blob/v0.25.0/CONTRIBUTING.md) for the upstreaming bar and release upgrade-note rules.

## License

Licensed under the [Apache License, Version 2.0](https://github.com/rwalsh849/rule0/blob/v0.25.0/LICENSE) (see also [`NOTICE`](https://github.com/rwalsh849/rule0/blob/v0.25.0/NOTICE)).

`rule0` is a general developer workflow and static-check toolkit provided on an **"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND**, either express or implied. Users remain solely responsible for independently verifying any code, configurations, or systems in which it is used.
