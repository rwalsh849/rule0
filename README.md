# rule0

Shared, harness-agnostic standards, Open Agent Skills, pure-stdlib mechanical enforcement CLIs, and optional harness adapters for disciplined agentic software engineering.

## Why This Repo Exists

Projects using AI coding agents rapidly accumulate duplicated governance rules, AST guards, PR merge-train tooling, and session checklists that drift apart across repositories. `rule0` extracts the ~80% that is domain-agnostic into one version-pinned repository while keeping each consumer repo's domain layer thin via `.agents/rule0.json` and an optional `scripts/rule0_repo_checks.py` plugin.

## Getting Started (For Humans & AI Agents)

Works out of the box with **Antigravity, Claude Code, OpenAI Codex, Devin, Cursor, Windsurf, Copilot, or plain CLI**.

### Option A — One-Prompt Agent Onboarding (Recommended)

Paste this prompt into your AI coding agent inside any new or existing ("brownfield") repository:

```markdown
Attach https://github.com/rwalsh849/rule0.git as a Git submodule at `.rule0` pinned to `v0.11.0`,
then follow `.rule0/skills/adopt-rule0/SKILL.md` end-to-end:
1. Discover this repo's architecture and generate `.agents/rule0.json` (plus `.agents/skills.json`
   and, if using Antigravity, `.agents/plugins.json`).
2. Run `python3 .rule0/rule0/guard.py --repo-root . --baseline-report --json`. If legacy violations
   exist, lock clean directories in `locked_clean_paths` and configure decreasing-only `ratchet_caps`
   (never use `# rule0-ok: legacy`) while enforcing zero new debt on Day 1 via `--check-diff`.
3. Draft a project-tailored `docs/agents/DOMAIN_PROBES.md` covering this repo's real failure modes.
4. Install portable Git hooks (`sh .rule0/enforcement/git-hooks/install_hooks.sh`), configure the
   Dev-Governance Air-Gap (excluding `.rule0/`, `.agents/`, `docs/agents/` from deploys), and add a
   compact root `AGENTS.md`.
Stop and present the baseline report, proposed `DOMAIN_PROBES.md`, and verification output for review
before committing or merging to `main`.
```

### Option B — Manual 3-Command Setup

```bash
git submodule add https://github.com/rwalsh849/rule0.git .rule0
git -C .rule0 checkout v0.11.0
python3 .rule0/rule0/guard.py --repo-root . --baseline-report --json
sh .rule0/enforcement/git-hooks/install_hooks.sh
```

See [`HARNESS_INTEGRATION.md`](HARNESS_INTEGRATION.md) for harness-specific wiring (Antigravity, Devin, Codex, Claude Code, Cursor, GitHub Actions CI) and [`examples/`](examples/) for starter `.agents/rule0.json` manifests.

### Day-2 Daily Workflows

| When You Want To… | Skill / Command |
| :--- | :--- |
| Onboard a new or brownfield repo | [`skills/adopt-rule0/SKILL.md`](skills/adopt-rule0/SKILL.md) + `rule0/guard.py --baseline-report` |
| Cold-audit your diff before committing/merging | [`skills/rule0-diff-audit/SKILL.md`](skills/rule0-diff-audit/SKILL.md) + `rule0/guard.py --check --check-diff` |
| Run a proactive codebase / live-system audit | [`skills/looking-for-trouble/SKILL.md`](skills/looking-for-trouble/SKILL.md) |
| Distill proven prototypes & ledger runs into `spec/` (SDID) | [`skills/spec-distill-and-audit/SKILL.md`](skills/spec-distill-and-audit/SKILL.md) + `rule0/spec.py --check --verify-ledger` |
| Run a pre-close audit (`ssc`) or tear down a worktree (`ctw`) | [`skills/session-shutdown-check/SKILL.md`](skills/session-shutdown-check/SKILL.md) / [`skills/close-the-worktree/SKILL.md`](skills/close-the-worktree/SKILL.md) |
| Prepare an audience-calibrated technical deck or visuals | [`skills/presentation-prep/SKILL.md`](skills/presentation-prep/SKILL.md) |

## Engineering Philosophy: Spec-Driven Iterative Development (SDID)

Traditional Spec-Driven Development (SDD) assumes you can write a perfect specification up front before writing code (`write spec -> generate code`). That assumption breaks down in empirical R&D, machine learning, robotics, and exploratory product work—where physical constraints, latency budgets, thresholds, and operator ergonomics only emerge through trial and error against real data and real hardware. Yet the opposite extreme—leaving hard-won discoveries buried inside throwaway prototypes, glue scripts, and PR threads—erodes institutional memory and invites agents to repeat failed experiments.

**Spec-Driven Iterative Development (SDID)** ([`standards/SDID.md`](standards/SDID.md)) resolves both failure modes with a two-stroke iterative loop:

1. **Stroke 1 — Explore & Measure First:** Spike prototypes against real data and record every baseline, ablation, Pareto trade-off, and rejected dead end in the append-only experiment ledger (`rule0/ledger.py`).
2. **Stroke 2 — Distill & Lock into Clean-Room `spec/`:** Distill verified behavior into a 5-layer, stack-independent, UI-agnostic `spec/` tree enforced mechanically by `rule0/spec.py`:
   - `spec/architecture/system_graph.json`: acyclic component DAG with explicit `forbidden_deps` boundaries.
   - `spec/schemas/*.schema.json`: typed JSON Schema contracts.
   - `spec/capabilities/CAP-*.md`: UI-agnostic `CAP-*` capabilities (`## Purpose & Behavior`, `## Fail-Closed Invariants`, `## Abstract Operator Affordances`).
   - `spec/decisions/DEC-*.md`: evidence-anchored `DEC-*` records tied to ledger `evidence_refs`, falsifiable `reopen_triggers`, and explicit `anti_specs` (`## Anti-Specs (Do Not Rebuild)`).
   - `spec/contracts/CONTRACT-*.md` + deterministic `spec/spec_graph.json` & `spec/SPEC_INDEX.md`: stack-independent `CONTRACT-*` boundaries and compiled traceability indexes.
   - **Cold Clean-Room Rebuild Audit** ([`skills/spec-distill-and-audit/SKILL.md`](skills/spec-distill-and-audit/SKILL.md)): dispatch a fresh subagent with read access *only* to `spec/` (never `src/` or UI code) to expose unstated invariants or framework leaks before locking the spec.

## Layout

- `rule0/` — Pure-stdlib Python `>= 3.12` package (`config.py`, `hook_python.py`, `guard.py`, `spec.py`, `ledger.py`, `queue.py`, `train.py`, `worktree.py`, `bootstrap.py`).
- `standards/` — Harness-agnostic engineering policies (`RULE0.md`, `SDID.md`, `GITHUB_WORKFLOW.md`, `LOOKING_FOR_TROUBLE.md`, `WORK_QUEUE_AND_TRAIN.md`, `EXPERIMENT_LEDGER.md`, `ML_HILL_CLIMBING.md`, `EVAL_AND_OUTPUT_AUDIT.md`, `RELEASE_AND_DEPLOY.md`, `LONG_JOB_MONITORING.md`).
- `skills/` — Open Agent Skills (`SKILL.md` with YAML frontmatter, written in capability terms for any harness, including `adopt-rule0`, `looking-for-trouble`, `rule0-diff-audit`, `session-shutdown-check`, `close-the-worktree`, `pr-integration-train`, `work-queue`, `spec-distill-and-audit`, and `presentation-prep`).
- `enforcement/` — Portable Git hooks (`pre-commit`, `pre-push`) and reusable GitHub Actions CI (`rule0-ci.yml`).
- `adapters/antigravity/` — Optional Antigravity plugin bundle, lifecycle hooks (`PreInvocation`/`PreToolUse`/`Stop`), and `/swarm` Mode A orchestration.
- `examples/` — Reference `.agents/rule0.json` and repo-check plugins for both single-package (`examples/single-package/`) and monorepo (`examples/monorepo/`) profiles.
- `tests/` — Dual-profile unit test suite covering Profile A (`src/`+`scripts/`) and Profile B (`backend/`+`frontend/`+worktrees).

## Quick Verification

```bash
python3 rule0/guard.py --repo-root . --check --no-cache
python3 -m unittest discover -s tests -v
# In consumer repos adopting Spec-Driven Iterative Development (SDID):
python3 rule0/spec.py --repo-root . --check --check-index-fresh
python3 rule0/spec.py --repo-root . --context-for <path_or_node>
```

See [`HARNESS_INTEGRATION.md`](HARNESS_INTEGRATION.md) for mounting `rule0` in Antigravity, Devin, Codex, Claude Code, Cursor, or CI.

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (see also [`NOTICE`](NOTICE)).

`rule0` is a general developer workflow and static-check toolkit provided on an **"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND**, either express or implied. Users remain solely responsible for independently verifying any code, configurations, or systems in which it is used.
