# `rule0` Extended Reference & Companion Ecosystem Guide

> Companion reference extracted from root [`README.md`](../README.md) so the main README stays a `< 8 KB` Level-1 front door.

## Why This Project Exists

Projects using AI coding agents rapidly accumulate duplicated governance rules, AST guards, PR merge-train tooling, and session checklists that drift apart across repositories. `rule0` gives you a focused, zero-dependency mechanical enforcement layer (`rule0 guard`, `rule0 test-audit`, `rule0 review-pack`, `rule0 scorecard`, Git hooks, CI) while keeping each consumer repo's domain layer thin via `.agents/rule0.json`, optional `scripts/rule0_repo_checks.py`, and pure-stdlib `Rule0Plugin` extensions.

## Token-Lean by Design

- **`0s` Pure-Stdlib Startup (`dependencies = []`):** Every CLI and Git/harness hook runs on Python `>= 3.12` standard library with zero third-party runtime dependencies.
- **`< 8 KB` Thin-Router `AGENTS.md`:** Replaces bloated always-on system prompt dumps with 1-line stop-rules and on-demand `<trigger> -> <pointer>` skill routing.
- **1-Line `rule0 verify` (`>95%` Stdout Token Savings):** Consolidates `guard`, `diff`, installed plugins (e.g. `sdid` spec checks when installed), and `test-audit` (`--with-tests`) into a single `VERIFY [OK]: guard=0, diff=0, tests=static-ok` line — emitting details only when a violation fails closed.
- **Surgical Upgrade Deltas:** `rule0 upgrade-notes --from-version <X.Y.Z>` streams `< 60` lines of `### Upgrade Notes` instead of reading full `CHANGELOG.md` history.
- **Single-Agent Lean Default:** SDLC sessions default to `1` warm-cache session (`0` spawned workers) for `<= 4` or `XS`/`S` issues, reserving multi-worker `/swarm` fan-out strictly for `>= 5` file-disjoint issues.

## Works Underneath OpenSpec, GitHub Spec Kit, BMAD & `sdid`

`rule0` is **standalone mechanical guardrails first** — you do **not** need to adopt any particular spec framework to get immediate value.

- If your team uses **OpenSpec**, **GitHub Spec Kit**, or **BMAD**, run `rule0` **Level 1** underneath them (`rule0 init --level 1 --harness auto`) to mechanically catch broad exception swallows, silent fallbacks, diff regressions, slow/flaky tests, and dev-governance air-gap leaks on every commit and PR.
- If your team wants **Twin-Loop Spec-Driven Iterative Development (Design Development + Verified Embodiment)**, governed evaluation contracts (`EVAL-*`), or append-only experiment ledgers, pair `rule0` with **[`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid)** (`pip install "rule0[sdid]"`).
- If your team runs **Level-3 multi-worker SDLC (`queue`, `train`, `worktree`, `bootstrap`), Antigravity `quota-audit`, effort benchmarks, or continuous SQLite subagent telemetry/routing**, pair `rule0` with **[`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser)** (`pip install "rule0[poweruser]"`).

## Modules in `rule0/` (by Level)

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

## Zero-Install Git Submodule (`.rule0`)

If you prefer zero Python package installation inside consumer environments, mount `rule0` as a pinned Git submodule at `.rule0`:

```bash
git submodule add https://github.com/rwalsh849/rule0.git .rule0
git -C .rule0 checkout v2.10.0
python3 .rule0/rule0/guard.py --repo-root . --baseline-report --json
sh .rule0/enforcement/git-hooks/install_hooks.sh
python3 .rule0/rule0/cli.py verify --repo-root .
```

For submodule SDID integration, mount `.sdid` (`https://github.com/rwalsh849/rule0-sdid.git`) and add `"plugin_modules": [".sdid/sdid/rule0_plugin.py"]` under `"rule0"` in `.agents/rule0.json`.

## One-Prompt Agent Onboarding

Paste this prompt into your AI coding agent inside any new or brownfield repository:

```markdown
Install `rule0` via `pip install "rule0==2.10.0"` (or attach
`https://github.com/rwalsh849/rule0.git` as a `.rule0` submodule at `v2.10.0`), then follow
`adopt-rule0` at **Level 1** (`<= 5` commands, `0` subagents — or specify Level 2 / Level 3):
1. Run `rule0 init --repo-root . --level 1 --harness auto` and `rule0 guard --repo-root . --baseline-report --json`,
   locking clean directories in `locked_clean_paths` and decreasing-only `ratchet_caps` for any legacy debt
   (never use `# rule0-ok: legacy`).
2. Exclude `.agents/` (and `.rule0/` if using a submodule) from `.dockerignore` / deploy bundles.
3. Run `rule0 verify --repo-root . --no-cache` and stop for review before committing or merging to `main`.
```

## Day-2 Daily Workflows

| When You Want To… | Skill / Command |
| :--- | :--- |
| Run 1-line token-lean verification across active layers | `rule0 verify --repo-root . [--with-tests]` |
| Onboard a new or brownfield repo | [`skills/adopt-rule0/SKILL.md`](../skills/adopt-rule0/SKILL.md) + `rule0 init --level 1 --harness auto` |
| Upgrade `rule0` & extract surgical `### Upgrade Notes` | [`skills/upgrade-rule0/SKILL.md`](../skills/upgrade-rule0/SKILL.md) + `rule0 upgrade-notes --from-version <X.Y.Z>` + `rule0 guard --advise` |
| Cold-audit your diff before committing/merging | [`skills/rule0-diff-audit/SKILL.md`](../skills/rule0-diff-audit/SKILL.md) + `rule0 verify --repo-root .` |
| Run a proactive codebase / live-system audit | [`skills/looking-for-trouble/SKILL.md`](../skills/looking-for-trouble/SKILL.md) |
| Run a read-only process drift & exemption harvest retro | [`skills/process-drift-audit/SKILL.md`](../skills/process-drift-audit/SKILL.md) + `rule0 guard --advise --json` + `rule0 stats --json` |
| Author/validate `spec/` (SDID) or experiment ledgers | [`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid) (`sdid spec --check`, `sdid ledger`, `sdid split-audit`) |
| Run a pre-close audit (`ssc`) or tear down a worktree (`ctw`) | [`skills/session-shutdown-check/SKILL.md`](../skills/session-shutdown-check/SKILL.md) / [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (`close-the-worktree`) |
| Prepare an audience-calibrated technical deck or visuals | [`skills/presentation-prep/SKILL.md`](../skills/presentation-prep/SKILL.md) |

## Two-Layer PR Review Gating (`$0` Deterministic Floor → Tier-2 Semantic Review)

`rule0 review-pack` runs deterministically in `0s` for `$0` on every PR and classifies each change into **Tier 0** (fast-track), **Tier 1** (contract/spec delta), or **Tier 2** (core/security/CI/exemption/test-weakening hotspot). `enforcement/github-actions/rule0-review-pack.yml` exports `risk_tier` (`"0"`, `"1"`, or `"2"`) and `receipt_sha256` under `workflow_call.outputs`, letting you gate expensive LLM/semantic security reviewers strictly on **Tier 2** PRs:

```yaml
name: Two-Layer PR Review
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
  pull-requests: read
jobs:
  review-pack:
    uses: ./.github/workflows/rule0-review-pack.yml
    with:
      rule0_path: ""
      rule0_ref: "v2.10.0"

  semantic-security-review:
    needs: review-pack
    if: needs.review-pack.outputs.risk_tier == '2'
    runs-on: ubuntu-latest
    steps:
      - name: Run semantic security / architecture reviewer on Tier 2 PRs only
        env:
          RECEIPT_SHA256: ${{ needs.review-pack.outputs.receipt_sha256 }}
        run: echo "Tier 2 PR detected (receipt=${RECEIPT_SHA256}); invoke semantic reviewer here"
```

## Language Scope & `Rule0Plugin` Language Packs

**Deep Python AST + test-audit + diff micro-mutation out of the box; polyglot enforcement via `extra_check_commands`, `layer_gravity`, and `Rule0Plugin`.**

| Capability | Python (Day 1 Core) | JS / TS / Go / Rust / Java |
| :--- | :--- | :--- |
| **AST anti-swallower, timeouts, NaN, complexity, `DEC-013`/`DEC-014` test/mutation** | Native pure-stdlib `ast` (`guard.py`, `test_audit.py`) | Opt-in Java guard (`check_java_guard`), native linters via `rule0.extra_check_commands`, or a `Rule0Plugin` language pack |
| **Multi-stack `layer_gravity` & dev-governance air-gap** | Native | Native (Python, JS/TS, Rust, Java lexing + `--check-bundle` / `.dockerignore`) |
| **Git/harness hooks, `review-pack`, `scorecard`, JUnit `test-audit`** | Native | Native (`--junit-xml` from Vitest, Jest, Go, Cargo, Gradle/Maven) |

### Authoring an External Language Pack (`Rule0Plugin`)

To add deep AST checks for non-Python stacks (e.g., `rule0-ts`, `rule0-rust`) without adding third-party parsers to `rule0` core, implement `Rule0Plugin` (`rule0/plugins.py`) and register it via `[project.entry-points."rule0.plugins"]` (or repo-confined `rule0.plugin_modules`):

```python
from pathlib import Path
from typing import Any, List
from rule0.plugins import Rule0Plugin

class RustLangPackPlugin(Rule0Plugin):
    name = "rule0-rust"

    def on_check(self, repo_root: Path, config: Any, *, use_cache: bool = True) -> List[str]:
        return []  # Run repo-scoped Rust/clippy structural invariants

    def on_check_diff(self, repo_root: Path, config: Any, **kwargs: Any) -> List[str]:
        return []  # Run diff-scoped Rust checks

def create_plugin() -> Rule0Plugin:
    return RustLangPackPlugin()
```

Teams wanting a full clean-room port can also build directly from `rule0`'s dogfooded spec ([`spec/SPEC_INDEX.md`](../spec/SPEC_INDEX.md), [`spec/decisions/DEC-005.md`](../spec/decisions/DEC-005.md), [`spec/decisions/DEC-008.md`](../spec/decisions/DEC-008.md)).

### Per-Function Complexity Ceilings (Python Core + Rust Clippy Parity)

- **Python (`rule0` core, opt-in):** Configure `rule0.max_function_lines`, `rule0.max_cyclomatic_complexity`, and stricter ceilings for custom AST guards via `rule0.guard_module_globs` + `rule0.guard_max_function_lines` / `rule0.guard_max_cyclomatic_complexity` (brownfield-ratchetable under `rule0.ratchet_caps.function_complexity`).
- **Rust (native `clippy.toml` parity):** Rather than adding a Rust AST parser to `rule0` core, configure `too-many-lines-threshold` and `cognitive-complexity-threshold` in `clippy.toml` and run `["cargo", "clippy", "--all-targets", "--", "-D", "clippy::too_many_lines", "-D", "clippy::cognitive_complexity"]` via `rule0.extra_check_commands`.

*(In Antigravity, the optional `Stop` hook is a single-bounce nudge to avoid infinite loops — portable Git hooks and CI remain the airtight gates.)*
