# Harness Integration Guide

`rule0` is designed **universal-first**: ~85% of the repository works in **any** coding agent harness (Antigravity, Devin, OpenAI Codex, Claude Code, Cursor, Windsurf, Copilot, or plain developer CLI) with zero vendor lock-in.

> **Fastest Path (60 Seconds, Zero Submodule):** Run `pip install "rule0==2.10.0"`, `rule0 init --repo-root . --level 1 --harness auto`, and `rule0 verify --repo-root .` — or ask your AI coding agent to execute the Level-1 fast path in [`skills/adopt-rule0/SKILL.md`](skills/adopt-rule0/SKILL.md) and stop for review before committing.
>
> **Need SDID (`spec/`), Twin-Loop Design Development, or Experiment Ledgers?** Install the companion [`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid) package (`pip install "rule0[sdid]==2.10.0"` or `pip install rule0-sdid` for automatic `rule0.plugins` discovery, or mount `.sdid` submodule + `rule0.plugin_modules: [".sdid/sdid/rule0_plugin.py"]`).
>
> **Need Level-3 Multi-Worker SDLC (`queue`, `train`, `worktree`, `bootstrap`), Antigravity `quota-audit`, or Continuous SQLite Subagent Telemetry/Routing?** Install the companion [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) package (`pip install "rule0[poweruser]==2.10.0"` or `pip install "git+https://github.com/rwalsh849/rule0-poweruser.git@v0.1.0"`).

---

## 1. Universal Consumption Patterns

### Option A — `pip` / `uvx` CLI Setup (Recommended — Zero Submodule, 60 Seconds)

Install the unified pure-stdlib `rule0` CLI (plus standalone `rule0-guard`, `rule0-test-audit`, `rule0-review-pack`, and `rule0-scorecard` console scripts) directly from PyPI — wheels bundle `standards/`, `skills/`, `enforcement/git-hooks/`, `enforcement/github-actions/`, `examples/`, and `CHANGELOG.md` for Option A materialized onboarding and `rule0 upgrade-notes`:

```bash
pip install "rule0==2.10.0"
rule0 init --repo-root . --level 1 --harness auto   # materializes .agents/rule0/, .agents/rule0.json, Git hooks, and native harness configs
rule0 verify --repo-root .                          # 1-line check: VERIFY [OK]: guard=0, diff=0, tests=static-ok
rule0 sync --repo-root . --show-upgrade-notes       # refreshes .agents/rule0/ & extracts only intermediate ### Upgrade Notes
# or ephemeral:
uvx --from "rule0==2.10.0" rule0 verify --repo-root .
```

*(`rule0 init --level 1|2|3 --harness auto` materializes only the selected Level's Markdown `standards/` and `skills/` into a version-stamped `.agents/rule0/` directory, computes one-way brownfield ratchets, and installs non-clobbering Git hooks and harness adapters. CI can call the hosted `rwalsh849/rule0/.github/workflows/rule0-ci.yml@v2.10.0` workflow directly with `rule0_path: ""` and `rule0_ref: v2.10.0`.)*

### Option B — Zero-Install Git Submodule (`.rule0`)

Mount `rule0` at `.rule0/` inside a consumer repository, pinned to an explicit SemVer tag or commit SHA:

```bash
git submodule add https://github.com/rwalsh849/rule0.git .rule0
git -C .rule0 checkout v2.10.0
python3 .rule0/rule0/guard.py --repo-root . --baseline-report --json
sh .rule0/enforcement/git-hooks/install_hooks.sh
python3 .rule0/rule0/cli.py verify --repo-root .
```

*(If your repo also uses SDID `spec/` or experiment ledgers in submodule mode, attach `git submodule add https://github.com/rwalsh849/rule0-sdid.git .sdid`, add `"plugin_modules": [".sdid/sdid/rule0_plugin.py"]` under `"rule0"` in `.agents/rule0.json`, and exclude `.sdid/` in `.dockerignore`.)*

### Option C — One-Prompt Agent Onboarding

Tell your coding agent inside the target repository: *"Install `rule0==2.10.0` from PyPI (or attach `.rule0` at `v2.10.0`), follow `adopt-rule0` at **Level 1** (`<= 5` commands, `0` subagents), verify with `rule0 verify --repo-root .`, and stop for my review before committing."*

For existing ("brownfield") repositories or custom setup, see [`skills/adopt-rule0/SKILL.md`](skills/adopt-rule0/SKILL.md) and `rule0 guard --repo-root . --baseline-report --json` to configure decreasing-only brownfield ratchets (`locked_clean_paths` + `ratchet_caps`, plus optional Level-2 `docs/agents/DOMAIN_PROBES.md`) without weakening `--check-diff` on new code.

Then add two thin files inside the consumer repository:
1. **`.agents/rule0.json`** — Declarative repo settings (`scan_dirs`, `area_labels`, `seam_files`, `venv_candidates`, `extra_checks_module`).
2. **`scripts/rule0_repo_checks.py`** *(optional)* — Domain-only Rule 0 checks (`audit_repo(repo_root, config, *, use_cache=True) -> list[str]`; use `rule0.guard.resolve_plugin_cache_path(repo_root, "repo_checks")` for any plugin AST cache so `<gitdir>/rule0_ast_cache.json` stays isolated to `rule0/guard.py`).

And enable universal mechanical enforcement at the Git + CI boundary:
```bash
sh .rule0/enforcement/git-hooks/install_hooks.sh
```
*(Sets a repo-relative `core.hooksPath` and fails closed if another hook manager such as `pre-commit`, `husky`, or `lefthook` already owns `core.hooksPath` — invoke `python3 .rule0/rule0/guard.py --repo-root . --check --check-diff` inside that manager instead, or pass `--force` to replace it.)*

For GitHub Actions CI, either call the hosted reusable workflow directly:
```yaml
jobs:
  rule0:
    uses: rwalsh849/rule0/.github/workflows/rule0-ci.yml@v2.10.0
    with:
      rule0_path: .rule0 # or "" to install rule0 via pip from rule0_ref
      rule0_ref: v2.10.0
      # Optional for private repos using self-hosted runners (defaults to '"ubuntu-latest"'):
      # runs_on_json: '["self-hosted", "linux", "ARM64"]'
```
or copy `.rule0/enforcement/github-actions/rule0-ci.yml` into your own `.github/workflows/` (GitHub Actions only allows `workflow_call` targets directly inside `.github/workflows/`). All four reusable templates (`rule0-ci.yml`, `rule0-issue-lifecycle.yml`, `rule0-review-pack.yml`, and `rule0-resolve-main.yml`) accept `runs_on_json` so private repos can route jobs to self-hosted runners without hand-patching template YAML.

### Dev-Governance Air-Gap Checklist (Production Builds & Bundles)
`.rule0/`, `.agents/`, and `docs/agents/` are strictly **dev/CI-time** governance files:
- `rule0/guard.py` automatically blocks production `strict_src_dirs` from importing `rule0` (`check_runtime_airgap: true`).
- Exclude `.rule0/`, `.agents/`, and `docs/agents/` from deploy tarballs, `.dockerignore` (`check_dockerignore_airgap: true`), and published packages, and optionally verify archives in CI via `python3 .rule0/rule0/guard.py --check-bundle <archive_or_dir>`.

---

## 2. How Each Harness Consumes the Universal Layer

| Capability | Universal Source in `rule0` | How Any Harness Wires It |
| :--- | :--- | :--- |
| **Always-on operational rules** | Consumer root `AGENTS.md` pointing to `.rule0/standards/*.md` | Read natively by Antigravity, Devin, Codex, Cursor, Copilot, etc. For harnesses reading `CLAUDE.md`, add a 1-line `CLAUDE.md` referencing `AGENTS.md`. |
| **On-demand workflows / playbooks** | `.rule0/skills/<name>/SKILL.md` | Natively discovered by Open Agent Skills harnesses (Antigravity via `.agents/skills.json`, Codex, Claude Code, Cursor); directly usable as plain-Markdown playbooks in Devin or any other harness. |
| **Mechanical Rule 0 gates** | `rule0/guard.py` + `enforcement/git-hooks/` + `enforcement/github-actions/` | Runs automatically on every `git commit`, `git push`, and PR CI run — regardless of which agent or human authored the diff. Built-in AST rules target Python; polyglot repos wrap `tsc`/`eslint`/`clippy` via `extra_check_commands`. |
| **Test timing & inefficiency audit** | `rule0/test_audit.py` (`rule0-test-audit`) | Enforces suite/per-test timing budgets, baseline regression ratchets, and static anti-patterns for Python (`--run-unittest --check-static`) or polyglot suites (`--junit-xml` from `pytest`, Vitest, Jest, Go, Cargo). |
| **SDID spec guard & ledgers (optional plugin)** | [`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid) (`sdid spec`, `sdid ledger`, `sdid split-audit`) | Automatically discovered via `rule0.plugins` when pip-installed alongside `rule0`, or wired via `rule0.plugin_modules: [".sdid/sdid/rule0_plugin.py"]` for Git submodules. |
| **Cold-context diff review** | `skills/rule0-diff-audit/SKILL.md` + `enforcement/github-actions/rule0-review-pack.yml` | Dispatch via whatever fresh-context mechanism the harness offers (read-only subagent or second session using risk/spec/reopen slices) and wire the optional PR review-pack CI card template (which exports `risk_tier` and `receipt_sha256` outputs so costly semantic security reviewers can run strictly on Tier 2 PRs — see [`docs/REFERENCE.md`](docs/REFERENCE.md)). |
| **Optional `SessionStart` bootstrap (companion `rule0-poweruser`)** | [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (`poweruser bootstrap` / `poweruser-bootstrap`) | Wire as an optional `SessionStart` hook or CLI check to emit `.env.local` summaries (and opt-in `worktree.auto_sync_fresh_worktree` sync). Pass `--format plain` for vendor-neutral JSON without Antigravity's `injectSteps` wrapper. |
| **Parallel multi-worker SDLC (companion `rule0-poweruser`)** | [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (`poweruser queue` / `train` / `worktree`) + `enforcement/github-actions/rule0-issue-lifecycle.yml` | Use `poweruser queue claim <N> --create-worktree` for atomic local claim+worktree creation, opt into `queue.enforce_issue_claim_on_push: true` for pre-push/`PreToolUse` claim checks, and wire `rule0-issue-lifecycle.yml` for server-side PR `pr-open:*` sync and default-branch stale-label cleanup. |
| **Harness-native extras** | `adapters/<harness>/` | Optional. Currently ships [`adapters/antigravity/`](adapters/antigravity/) for Antigravity lifecycle hooks (`PreInvocation`/`PreToolUse`/`Stop` — `Stop` is a single-bounce nudge while Git hooks/CI are the airtight gates), plugin manifest, and the human operator quota/cache playbook ([`adapters/antigravity/OPERATOR_BEST_PRACTICES.md`](adapters/antigravity/OPERATOR_BEST_PRACTICES.md)). Level-3 `/swarm` Mode A rolling-train orchestration (`adapters/antigravity/skills/start-sdlc-session/SKILL.md`) lives in companion [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser). |

### Antigravity Operator Playbook (`adapters/antigravity/`)

For Antigravity human-side UI controls that automated hooks cannot enforce (standalone single-model selection vs. Orchestrator on `> 2 min` idle-wakeup tabs, auditing `Settings -> Agent -> Models -> Orchestrator Settings`, verifying Workspace Trust / hook liveness, `ssc` fresh-tab rollover vs. `/compact` around `~200k` context, staggering `/swarm` trains, isolating `10–15 min` Ops watchers, and batching mid-run replies), see [`adapters/antigravity/OPERATOR_BEST_PRACTICES.md`](adapters/antigravity/OPERATOR_BEST_PRACTICES.md).

> **Antigravity `2.43.0+` Workspace Trust & Hook Liveness:** Confirm the repository is **Trusted** (`Settings -> Projects`, no `This project is in Restricted Mode` banner) and clear any **`Needs review`** badge after desktop ↔ Remote Agents plugin syncs so `.agents/hooks.json` / `adapters/antigravity/hooks.json` is not silently blocked while `AGENTS.md` still loads; prefer global `plugins.json` registration alongside Git hooks for full worktree coverage (including `<appDataDir>`-managed worktrees).

---

## 3. Resolving Cross-Project Differences Without Breaking Siblings

1. **Pin per consumer repo:** Every consumer pins a specific tag/SHA of `.rule0`. Updating `rule0` for Repo B never silently breaks Repo A.
2. **Use typed config knobs (`.agents/rule0.json`), never repo-name checks:** Optional behaviors (e.g., `check_inline_vocab_in_diff`, `enforce_dependabot_gate`, `check_hardcoded_paths_in_src`) are explicit booleans/fields in `.agents/rule0.json`.
3. **Keep domain invariants in `scripts/rule0_repo_checks.py`:** Anything tied to one project's stack (simulator parity, search-engine index rules, Pydantic↔TS schemas) stays out of `rule0`.
4. **Workspace precedence:** If a single consumer must override a shared skill, placing `.agents/skills/<name>/SKILL.md` in that workspace cleanly takes precedence over the shared skill.

---

## 4. Non-Python & Polyglot Repositories

`rule0`'s core AST scanner checks Python files; non-Python and polyglot repositories get native enforcement without custom regex parsers via two typed config fields in `.agents/rule0.json`:

1. **`spec.source_extensions`** *(default `[".py"]`)* — Tells the optional [`sdid`](https://github.com/rwalsh849/rule0-sdid) plugin (`sdid spec --check-module-coverage` and `rule0/guard.py --check-diff` with `spec.require_spec_touch_on_new_module`) which source file extensions belong in `spec/architecture/system_graph.json` (e.g., `[".ts", ".tsx"]`, `[".go"]`, `[".rs"]`).
2. **`rule0.extra_check_commands`** *(default `[]`)* — List of argv string lists executed directly (`shell=False`) inside `rule0/guard.py --check` (and therefore Git hooks and CI). Any missing executable or non-zero exit code fails closed with `[ExtraCheckCommand]`.

```json
{
  "rule0": {
    "strict_src_dirs": ["frontend/src"],
    "extra_check_commands": [
      ["npx", "tsc", "--noEmit"],
      ["npx", "eslint", "src"]
    ]
  },
  "spec": {
    "source_extensions": [".ts", ".tsx"],
    "enforce_module_coverage": true,
    "require_spec_touch_on_new_module": true
  }
}
```

Other ecosystem examples: `["npx", "biome", "check", "."]`, `["npx", "dependency-cruiser", "src"]`, `["golangci-lint", "run"]`, or `["cargo", "clippy", "--", "-D", "warnings"]`.

---

## 5. Pluggable Issue Trackers (`github`, `local`, `custom`)

Companion [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (`poweruser/queue.py`) talks to an `IssueTrackerBackend` protocol defined in `poweruser/tracker.py` so repositories are not locked to GitHub Issues:

| `queue.tracker_backend` | Behavior | PR Operations |
| :--- | :--- | :--- |
| `"github"` *(default)* | Built-in `GitHubTrackerBackend` using GitHub REST/GraphQL (`github_repo` or `--repo`). Supports `--blocked-by` and `update_issue(..., blocked_by=...)` via GraphQL `addBlockedBy` / `removeBlockedBy` (requires `GITHUB_TOKEN` / `GH_TOKEN`). | Supported (`create-pr`, `flag-context --create-draft-pr`, `retarget-pr`, `promote`). |
| `"local"` | Built-in offline `LocalJsonlTrackerBackend` stored at `queue.local_queue_relpath` (default `.agents/local_queue.jsonl`, strictly confined inside `repo_root`). Allocates `LOCAL-1`, `LOCAL-2`, ... and enforces `blocked_by` edges. | Fails closed (`supports_prs = False`) before mutating labels/comments. |
| `"custom"` | Loads a repo-confined Python plugin at `queue.tracker_module` (e.g., `"scripts/linear_tracker.py"` or `"scripts/beads_tracker.py"`). | Opt-in via `supports_prs = True` and PR methods. |

### Custom Tracker Plugin Contract

Expose `create_tracker(repo_root, config)` in `queue.tracker_module`, returning an object with:
- `backend_name: str` (non-empty) and `supports_prs: bool`
- Callable methods: `ensure_labels(desired)`, `list_open_issues()`, `get_issue(issue_id)`, `create_issue(title=..., body=..., labels=..., blocked_by=...)`, `update_issue(issue_id, labels=..., state=..., title=..., body=..., blocked_by=...)`, `add_comment(issue_id, body)`
- Optional when `supports_prs = True`: `create_pr(...)`, `retarget_pr(...)`, `promote_pr(...)`

Copy-pasteable reference templates (pure Python standard library):
- [`examples/trackers/linear_tracker.py`](examples/trackers/linear_tracker.py) — Linear GraphQL API adapter (`LINEAR_API_KEY`, `LINEAR_TEAM_KEY`)
- [`examples/trackers/beads_tracker.py`](examples/trackers/beads_tracker.py) — Beads (`bd` CLI) adapter

This keeps external SDKs and credentials (Linear, Jira, GitLab, Beads `bd`) strictly out of `rule0/` so `rule0/` stays pure Python standard library.
