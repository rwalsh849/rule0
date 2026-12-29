---
name: adopt-rule0
description: Guided cold-start onboarding when attaching `rule0` to a new or existing (brownfield) repository: discovers architecture, generates `.agents/rule0.json` and a project-tailored `docs/agents/DOMAIN_PROBES.md`, runs a read-only Rule 0 baseline, configures one-way brownfield ratchets, and plans P0-P2 burn-down issues.
---

# Cold-Start Repository Onboarding (`adopt-rule0`)

Run this modular workflow when attaching `rule0` to a new repository or an existing ("brownfield") codebase that may already contain legacy Rule 0 violations. Every component is independently adoptable — **only configure the level the user asks for.**

**Core Principle:** Never weaken Rule 0 for new code and never paper over legacy debt with `# rule0-ok: legacy`. Lock every clean module at `0` immediately, block `100%` of new violations on Day 1 via `--check-diff`, and burn down existing debt systematically using one-way ratchets.

## Level-1 Token-Lean Fast Path (`<= 5` Commands, `0` Subagents — Default)

Unless the user explicitly asks for Level 2 (`spec/` + `DOMAIN_PROBES.md`) or Level 3 (`queue` + `train`), execute **only** this 4-command Level-1 fast path in-process:

```bash
# 1. Install rule0 from PyPI (or attach .rule0 submodule at v2.3.13) & materialize Level-1 config, hooks, and harness rules:
pip install "rule0==2.3.13"
rule0 init --repo-root . --level 1 --harness auto

# 2. Inspect brownfield baseline (rule0 init already writes suggested locked_clean_paths & ratchet_caps):
rule0 guard --repo-root . --baseline-report --json

# 3. Exclude .agents/ (and .rule0/ if using submodule) from .dockerignore / deploy bundles if applicable.

# 4. Verify in 1 line (VERIFY [OK]: guard=0, diff=..., spec=n/a, tests=...):
rule0 verify --repo-root . --no-cache
```

> **Hard Level-1 Stop Rule:** When onboarding at **Level 1**, **STOP** and present the baseline summary once `rule0 verify --repo-root .` passes. Do **NOT** read Level 2/3 standards (`SDID.md`, `WORK_QUEUE_AND_TRAIN.md`, `EXPERIMENT_LEDGER.md`), do **NOT** spawn subagents, and do **NOT** generate `spec/` or `docs/agents/DOMAIN_PROBES.md`.

---

## Step 0 — Choose Adoption Scope

Confirm which level applies (**default to Level 1** if the user did not specify):

- **Level 1 — Code Guard & Hooks:** `rule0/guard.py` (`--check-diff` / `--check` / optional `extra_check_commands`), Git hooks/CI, Dev-Governance Air-Gap, and compact root `AGENTS.md`. Do **not** generate `spec/`, `docs/agents/DOMAIN_PROBES.md`, `queue.area_labels`, `queue.seam_files`, or `train` settings.
- **Level 2 — + Proactive Audits, Review Pack & Optional `sdid`:** Adds `rule0 review-pack`, `docs/agents/DOMAIN_PROBES.md`, and `looking-for-trouble`. For Twin-Loop SDID living specs (`spec/`), governed `EVAL-*` contracts, or empirical experiment ledgers, install the companion [`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid) package (`pip install "rule0[sdid]==2.3.13"` or `pip install rule0-sdid` or `.sdid` submodule with `rule0.plugin_modules: [".sdid/sdid/rule0_plugin.py"]`).
- **Level 3 — + Multi-Worker Queue, Train & Subagent Optimization (companion `rule0-poweruser`):** Install [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (`pip install "rule0[poweruser]==2.3.13"` or `pip install "git+https://github.com/rwalsh849/rule0-poweruser.git@v0.1.0"`) and configure `queue` (`github`, `local`, or `custom` tracker), `queue.area_labels`, `queue.seam_files`, `train`, and `worktree` settings for parallel or remote workers.

---

## Step 1 — Read-Only Architecture & Stack Discovery

Inspect the repository layout, build/test configuration, CI workflows, deployment targets, and recent Git history / issues (strictly read-only):

1. Identify:
   - Production source roots (`strict_src_dirs`) vs. dev/script roots (`scan_dirs`)
   - Virtual environments (`venv_candidates`) and minimum Python version (`min_python_version`) — or `spec.source_extensions` / `rule0.extra_check_commands` for non-Python stacks
   - *(Level 3 only)* Natural subsystem boundaries (`queue.area_labels`), cross-cutting `queue.seam_files`, and `queue.tracker_backend` (`github`, `local`, or `custom`)
   - Deployment artifacts (Dockerfiles, release bundles, packaged wheels/archives) that require the **Dev-Governance Air-Gap** (excluding `.rule0/`, `.agents/`, `docs/agents/`)
2. Draft a **minimal** `.agents/rule0.json` containing only the sections for the chosen level (starting from `.rule0/examples/minimal/rule0.json` for Level 1, or `.rule0/examples/single-package/rule0.json` / `.rule0/examples/monorepo/rule0.json` for Level 3) and validate it fail-closed:
   ```bash
   python3 -c "import sys; from pathlib import Path; sys.path.insert(0, '.rule0'); from rule0.config import load_config; print(load_config(Path('.'), require_config=True).repo_name)"
   ```

---

## Step 2 — Cold-Start Domain Probes (`docs/agents/DOMAIN_PROBES.md`) *(Optional / Level 2+)*

Because what *"looking for trouble"* means depends entirely on the project's stack and failure modes, calibrate a starter `docs/agents/DOMAIN_PROBES.md` before running the first `looking-for-trouble` audit:

1. Survey the codebase's high-impact failure surfaces and historical bug commits/issues across relevant lenses:
   - **Web / API / Data services:** Auth/RBAC boundaries, N+1 or memory exhaustion, schema/migration drift, PII/secret leakage, serving vs. offline-tooling air-gap.
   - **ML / Data / Geospatial pipelines:** Train/val/holdout leakage, coordinate/CRS/unit parity, `NaN`/`Inf`/nodata silent propagation, checkpoint/artifact provenance, batch OOM / edge seams.
   - **Hardware / Robotics / Simulation:** Safety supervisors/watchdogs, sim-to-real math parity, stale-telemetry fail-closed behavior, destructive cleanup guards, honest-harness non-masking (negative calibration tests proving harnesses fail on illegal inputs, finite inertia/fault fidelity, and test-until-failure boundary sweeps persisted to the ledger; `standards/RULE0.md` §7).
   - **CLI / Libraries / Infra:** Destructive path/symlink safety, lockfile/dependency drift, non-deterministic builds, CI/release path scoping.
2. Draft concise, read-only probes (4 lines per probe: **Failure class**, **Origin / Rationale**, **Read-only check & sibling surfaces**, **Fail criterion**) in `docs/agents/DOMAIN_PROBES.md` — including a **Harness Honesty & Boundary-Envelope Probe** (`standards/LOOKING_FOR_TROUBLE.md` §6) whenever the repo contains simulators, control loops, concurrency engines, rate limiters, or stateful test doubles — and propose any statically checkable invariants for `scripts/rule0_repo_checks.py`.
3. Present the proposed probes to the user for quick confirmation/trimming so every probe reflects real risk in *this* project.

---

## Step 3 — Brownfield Rule 0 Baseline & One-Way Ratchet

Run a strictly read-only baseline scan across the repository:

```bash
python3 .rule0/rule0/guard.py --repo-root . --baseline-report --json
python3 .rule0/rule0/guard.py --repo-root . --list-data-swallowers <scan_dirs>
```

- **If `dirty_file_count == 0` (greenfield or already clean):**
  - Keep `ratchet_caps` empty (`{}`) so `--check` enforces `0` violations across every scanned file immediately.
- **If legacy violations exist (brownfield):**
  1. **Day-1 Zero-New-Debt Gate:** Always enforce `rule0/guard.py --check-diff` on every commit/PR so zero new violations can enter the codebase from Day 1.
  2. **Lock All Clean Modules Immediately:** Copy `suggested_locked_clean_paths` into `rule0.locked_clean_paths` in `.agents/rule0.json` so clean directories can never regress.
  3. **Set Decreasing-Only `ratchet_caps`:** Copy `suggested_ratchet_caps` into `rule0.ratchet_caps` ONLY for categories with legacy debt. Never add `# rule0-ok: legacy` to bypass the baseline.
  4. **Draft `P0` → `P2` Burn-Down Issues (Approval Gate):** Group existing debt by subsystem (`area:*`) and severity — **`P0`** silent data-corruptors & safety/air-gap bugs first, **`P1`** broad swallowers & `="auto"` downgrades second, **`P2`** private imports & hardcoded paths last — and present numbered burn-down issues for user approval. As each category or directory reaches `0`, tighten `ratchet_caps` downward (and delete the key once `0`) and add the clean path to `locked_clean_paths`.

---

## Step 4 — Wire Enforcement & Dev-Governance Air-Gap

1. Install portable Git hooks (`sh .rule0/enforcement/git-hooks/install_hooks.sh` — refuses to clobber an existing `core.hooksPath` without `--force`) and wire CI via `uses: rwalsh849/rule0/.github/workflows/rule0-ci.yml@v2.3.13` (or copy `.rule0/enforcement/github-actions/rule0-ci.yml` into your own `.github/workflows/`; ensure `submodules: recursive` on `actions/checkout`).
   - *(Antigravity `2.43.0+`)* Confirm the repository is **Trusted** (`Settings -> Projects`, no `This project is in Restricted Mode` banner) and clear any **`Needs review`** plugin-sync badge so `.agents/hooks.json` is not silently paused; prefer global `plugins.json` registration alongside Git hooks for `<appDataDir>`-managed worktree coverage.
2. Add `.rule0/`, `.agents/`, and `docs/agents/` to `.dockerignore` (set `check_dockerignore_airgap: true` when a `Dockerfile` exists) and any deploy archive exclusion list (verify via `--check-bundle <archive_or_dir>`).
3. Enable automatic remote/local branch hygiene so merged PR branches do not accumulate and slow `git fetch` or IDE Git views: run `gh repo edit --delete-branch-on-merge` (deletes merged PR head branches on GitHub while preserving PR history and `refs/pull/<N>/*`) and `git config --global fetch.prune true` (prunes stale local `refs/remotes/origin/*` refs on fetch).
4. Add a compact **Thin-Router** root `AGENTS.md` (`< 8 KB` target, `< 24,000` bytes hard cap), starting from `.rule0/examples/agents-md/minimal-root-AGENTS.md`: keep entries as 1-line stop-rules or 1-line `<trigger> → <pointer>` rows, and **replace** duplicated local prose instead of appending summaries of `.rule0/standards/*.md` (at Level 3, optionally append `.rule0/examples/agents-md/level3-sdlc.md`). Run `rule0/guard.py --repo-root . --check --no-cache` to verify exit code `0`.
