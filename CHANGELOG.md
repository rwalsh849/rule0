# Changelog

All notable changes to `rule0` are documented here. Consumer repositories should pin explicit tags or commit SHAs before upgrading.

## 0.14.0 — Split-Leakage Audit Gate, Checkpoint `train_groups` Vault & Ratcheted Ledger Provenance

- **Reusable Split-Leakage Audit Engine & CLI (`rule0/split_audit.py`, `rule0-split-audit` — closes #30):**
  - Added pure-stdlib `audit_splits()`, `verify_split_audit_block()`, `verify_eval_groups_disjoint()`, `load_records_manifest()`, `hamming_distance_hex()`, and `rule0-split-audit` CLI checking exact content-hash disjointness (`sha256`/`md5`), group-key disjointness, optional perceptual-hash Hamming-radius near-duplicates, broken symlinks, missing files/labels, empty splits, and tamper-evident `audit_sha256` seals.
- **Checkpoint `train_groups` Locking, Ratcheted Ledger Gate & Jump Advisory (`rule0/ledger.py`, `rule0/config.py`, `rule0/guard.py` — closes #30):**
  - Extended `lock_checkpoint()` to seal `train_groups` and `train_split_manifest_sha256` inside `content_sha256` (auto-populated from validated `run_record["split_audit"]` or passed explicitly), and added `verify_eval_against_locked_checkpoint()` enforcing `eval_groups ∩ train_groups == ∅` with full `content_sha256` verification even when training media is offline.
  - Added `ledger.require_split_audit_for_promoted`, `ledger.split_audit_legacy_run_ids`, and `ledger.jump_warning_pp` (default `20.0`, rejecting `NaN`/`Infinity` in `load_config()`), wired fail-closed into `rule0/guard.py --check` (`audit_ledger_split_provenance` + `audit_ledger_prf1`) and non-blocking into `--advise` (`detect_suspicious_metric_jumps`).
- **Presentation, Eval Audit & ML Hill-Climbing Integration (`skills/presentation-prep/SKILL.md`, `standards/EVAL_AND_OUTPUT_AUDIT.md`, `standards/ML_HILL_CLIMBING.md`):**
  - Required ML benchmark figures and eval audits to cite JSON artifacts carrying `"zero_leakage_verified": true` and model SHA-256 digests verifiable against `locked_checkpoints.json`.
- **Pre-Release Zero-Context Cold-Audit Hardening & Rung-2 Defense (`scripts/rule0_self_checks.py`, `docs/agents/DOMAIN_PROBES.md`):**
  - Caught and fixed **1 P0 + 7 P1 blockers before tagging**: added `sys.path` bootstrap to `rule0/ledger.py`, enforced mandatory `audit_sha256` / `content_sha256` tamper-seal verification and `train_groups ∩ eval_groups == ∅` on all read/gate/CLI paths, rejected ungrouped eval records in `--verify-checkpoint-lock`, fixed custom `--group-field` overrides, fixed absolute `spec.ledger_paths` globs in `guard.py`, rejected bare-string/`None` group inputs and non-finite config constants, and promoted `_check_cli_script_sys_path_bootstrap()` + clean subprocess `--help` tests + Probe 6 tamper-seal checks.

### Upgrade Notes
- **Drop-in backwards compatible** with `v0.13.2`: `ledger.require_split_audit_for_promoted` defaults to `false`. Opt in via `.agents/rule0.json` (`"ledger": {"require_split_audit_for_promoted": true, "split_audit_legacy_run_ids": [...]}`) to ratchet promoted runs cleanly without failing legacy historical entries.
- **New console script:** `rule0-split-audit` (`rule0.split_audit:main`) is now installed by `pyproject.toml` and runnable directly via `python3 .rule0/rule0/split_audit.py`.
- **Direct CLI safety:** `rule0/ledger.py` now includes the `sys.path` bootstrap so `python3 .rule0/rule0/ledger.py ...` runs cleanly without `pip install`.

## 0.13.2 — Shared Ledger P/R/F1 Harmonic-Mean Guard

- **Experiment Ledger Metric Consistency Guard (`rule0/ledger.py`, `rule0/spec.py`, `spec/capabilities/CAP-004.md` — closes #13):**
  - Added `check_metrics_prf1_consistency()` and `audit_ledger_prf1()` emitting `[LedgerPrecisionRecallF1Mismatch]` for matching `<prefix>{precision,recall,f1}<suffix>` triples (including nested dicts, fraction/percentage scales, and non-numeric/`bool` rejections) whose `F1` diverges from `2*P*R/(P+R)` beyond tolerance (`0.015` fraction / `1.5` percent).
  - Wired `[LedgerPrecisionRecallF1Mismatch]` fail-closed into `verify_ledger_file()`, `upsert_experiment_run()` (both opt-outtable via `check_prf1=False`), and `rule0/spec.py --verify-ledger`.

### Upgrade Notes
- **Drop-in backwards compatible** with `v0.13.1`. Note that `verify_ledger_file()`, `upsert_experiment_run()`, and `rule0/spec.py --verify-ledger` now fail closed on mixed-matcher P/R/F1 triples logged under the same prefix/suffix — rename mismatched metrics to distinct prefixes/suffixes (or pass `check_prf1=False` explicitly if reading legacy rows).

## 0.13.1 — `src/`-Layout Spec Imports, `.rule0` Hook Root, `merge-base` Diffs & Pre-Release Cold Audit Gate

- **PEP 517 `src/`-Layout & `backend/` Spec Import Enforcement (`rule0/spec.py` — closes #28):**
  - Updated `_module_to_candidate_relpaths()` / `audit_spec_graph_imports()` to also probe configured `strict_src_dirs` and `scan_dirs` prefixes so `forbidden_deps` catches absolute imports inside standard `src/`-layout and `backend/`-rooted packages.
- **Submodule-Aware Hook Python Root & `merge-base` Diffs (`rule0/hook_python.py`, `rule0/guard.py` — closes #28):**
  - Added Python 3.9-compatible `resolve_hook_repo_root()` so `<consumer>/.rule0/rule0/guard.py` probes `<consumer>/.agents/rule0.json` and `<consumer>/.venv/` instead of `.rule0/`.
  - Updated `_resolve_diff_base_ref()` to compute `git merge-base <base_ref> HEAD` for explicit `--base-ref` refs, eliminating false positives from post-branch commits on `main`.
- **CI Hygiene, Label Pagination, Packaging & Release Gate (`.github/workflows/ci.yml`, `rule0/queue.py`, `pyproject.toml`, `scripts/rule0_self_checks.py`, `standards/RELEASE_AND_DEPLOY.md`, `docs/agents/DOMAIN_PROBES.md`, `AGENTS.md` — closes #28):**
  - Moved `github.base_ref` into step `env:` in `.github/workflows/ci.yml`, paginated `GitHubTrackerBackend.ensure_labels()` across up to 20 pages, registered `rule0-bootstrap = "rule0.bootstrap:main"` in `pyproject.toml`, clarified `pip`/`uvx` CLI-only scope in `README.md` / `HARNESS_INTEGRATION.md`, and silenced expected `argparse` error stderr in unit tests.
  - Promoted `${{ github.* }}` `run:` injection checks and `pyproject.toml` `[project.scripts]` CLI parity into `scripts/rule0_self_checks.py`, added Probe 6 to `docs/agents/DOMAIN_PROBES.md`, and formalized the **Pre-Release Zero-Context Cold Audit** gate in `standards/RELEASE_AND_DEPLOY.md` Section 7 and `AGENTS.md` Maintainer Invariant #5.

### Upgrade Notes
- **Drop-in backwards compatible** with `v0.13.0`. Note that `rule0/spec.py --check-graph-imports` now detects previously missed forbidden absolute imports in PEP 517 `src/`-layout and `backend/`-rooted repositories — if a consumer repo had an existing latent violation, fix the import or annotate with `# rule0-ok: <reason>`.

## 0.13.0 — Cold-Audit Hardening, Self-Referential Domain Probes & Level-3 Modernization

- **CI Workflow Security, Hook Safety & Self-Referential Probes (`.github/workflows/rule0-ci.yml`, `enforcement/`, `docs/agents/DOMAIN_PROBES.md`, `scripts/rule0_self_checks.py`):**
  - Eliminated direct `${{ inputs.* }}` interpolation inside `run:` blocks via step `env:`, synced `permissions: contents: read` across hosted and template `rule0-ci.yml` workflows, and added fail-closed base-ref resolution supporting non-`main` branches.
  - Hardened `enforcement/git-hooks/install_hooks.sh` to detect existing non-`*.sample` hooks in `.git/hooks/` (e.g., Python `pre-commit`) before overriding `core.hooksPath` without `--force`.
  - Synced `spec/schemas/rule0_config.schema.json` with all `rule0/config.py` dataclass fields, moved `rule0/hook_python.py` to `config_core` in `spec/architecture/system_graph.json` (`CAP-001` / `CAP-007`), created `docs/agents/DOMAIN_PROBES.md`, and enforced all three via new Rung-2 checks in `scripts/rule0_self_checks.py`.
- **Queue & Tracker Seam Fixes (`rule0/queue.py`, `examples/trackers/` — closes #23):**
  - Enabled `hydrate_blocked_by=True` automatically in `resolve_tracker()` whenever a GitHub token is present (with `--no-hydrate-blocked-by` CLI opt-out), populated `newly_unblocked_on_train` in `mark_integrated()`, defaulted `flag-context` / `complete` `--base` to `queue.integration_branch`, resolved default upstream refs dynamically in `resolve_issues()`, and reconciled the `queue.py` docstring.
  - Added bounded cursor pagination (labels & issues) to `examples/trackers/linear_tracker.py` and stale `blocked_by` relation removal to both `linear_tracker.py` and `beads_tracker.py`.
- **Opt-In Worktree Sync & Dynamic Base Refs (`rule0/bootstrap.py`, `rule0/guard.py` — closes #24):**
  - Made `SessionStart` worktree auto-sync (`git reset --hard` / `git rebase`) strictly opt-in via `worktree.auto_sync_fresh_worktree` (default `false`), checked all `worktree.sandbox_marker_paths`, recorded `<gitdir>/rule0_bootstrapped` to run at most once per linked worktree, and resolved default branches dynamically via config / `origin/HEAD` / `origin/main` / `origin/master`.
- **Modernized `rule0/train.py` (`rule0/train.py`, `rule0/config.py` — closes #25):**
  - Removed legacy `--skip-full-t0` CLI alias, upgraded `--mark-integrated` and `marked_issues` to alphanumeric string IDs, added `train.test_command`, accepted both argv arrays and legacy strings for `train.extra_validation_commands`, and resolved default upstream branches cleanly (accepting `master` merge commits).
- **Ledger Atomicity, Telemetry, Timeouts & `pip`/`uvx` Docs (`rule0/ledger.py`, `rule0/queue.py`, `rule0/guard.py`, `rule0/worktree.py`, `README.md`, `HARNESS_INTEGRATION.md` — closes #26):**
  - Switched `rule0/ledger.py` writes to atomic `NamedTemporaryFile` + `fsync` + `os.replace`, defaulted ledger resolution to `ledger.jsonl` (falling back to existing `experiment_ledger.jsonl`), replaced hardcoded `16384`-byte macOS page size in `probe_host_resources()` with dynamic lookup, added `rule0.extra_check_command_timeout_seconds` (default `60`), generalized `worktree.py` CLI help text per `DEC-002`, and documented `pip` / `uvx` installation alongside Git submodules.

### Upgrade Notes
- **Breaking (`rule0/train.py`):** Removed legacy `--skip-full-t0` CLI alias — replace with `--skip-full-tests`. `marked_issues` in `run_sweep()` JSON output now returns strings (supporting alphanumeric ticket IDs) instead of integers.
- **Behavioral change (`rule0/bootstrap.py`):** `SessionStart` worktree auto-sync (`git reset --hard` / `git rebase`) is now **opt-in** via `worktree.auto_sync_fresh_worktree: true` (default `false`). Existing consumers relying on automatic worktree sync on `SessionStart` should add `"auto_sync_fresh_worktree": true` under `"worktree"` in `.agents/rule0.json`.
- **Behavioral change (`rule0/queue.py`):** `resolve_tracker()` now enables GitHub GraphQL `blockedBy` hydration automatically whenever a GitHub token is present (pass `--no-hydrate-blocked-by` to opt out). `flag-context` and `complete` CLI `--base` now default to `queue.integration_branch`.
- **Drop-in enhancements:** `rule0.extra_check_command_timeout_seconds` (default `60`), `train.test_command`, argv-list `train.extra_validation_commands`, `worktree.default_branch`, `pip`/`uvx` installation option, and fail-closed `.git/hooks/*` protection in `install_hooks.sh`.

## 0.12.1 — Dynamic Queue User-Agent & Repo-Wide Version Pin Self-Checks

- **Dynamic HTTP `User-Agent` (`rule0/queue.py`):**
  - Wired `default_github_request()` to send `User-Agent: rule0-queue/<__version__>` instead of the hardcoded `rule0-queue/0.3`, with unit-test coverage in `tests/test_queue.py`.
- **Repo-Wide Version Pin Self-Check (`scripts/rule0_self_checks.py`):**
  - Added `_check_repo_wide_version_pins()` to scan newly added documentation, config, workflow, and script files for stale `vX.Y.Z` pins against `adapters/antigravity/plugin.json`, failing closed on unreadable/non-UTF-8 files.
  - Added explicit inline opt-out marker `rule0-version-exempt` for intentional historical examples (applied to `skills/upgrade-rule0/SKILL.md`), with regression tests in `tests/test_self_checks.py`.

### Upgrade Notes
- **Drop-in backwards compatible** with `v0.12.0`. No consumer config or workflow changes are required beyond optionally bumping pinned `.rule0` tags or `uses:` references to `@v0.12.1`.

## 0.12.0 — Dogfooded Self-SDID Spec, Non-Intrusive Advisor, Upgrade Skill, Hosted Reusable CI & Safe Hook Installer

- **Dogfooded 5-Layer SDID Self-Spec (`spec/`, `.agents/rule0.json`, `.github/workflows/ci.yml`):**
  - Added `rule0`'s own clean-room `spec/` tree (`architecture/system_graph.json`, `schemas/{rule0_config,issue_record,system_graph}.schema.json`, `CAP-001`–`CAP-007`, `DEC-001`–`DEC-006` covering agent-toolkit and public-library stewardship principles, `CONTRACT-001`–`CONTRACT-002`, and compiled `SPEC_INDEX.md` / `spec_graph.json`), enforced mechanically by `spec.enforce_graph_imports`, `spec.enforce_module_coverage`, `spec.enforce_unique_module_ownership`, and `spec.require_spec_touch_on_new_module` (#21).
- **Non-Intrusive Capability Advisor & Upgrade Skill (`rule0/guard.py`, `skills/upgrade-rule0/SKILL.md`):**
  - Added read-only `build_adoption_advice()` / `--advise` (zero noise on `--check` / `--check-diff`) surfacing `dockerignore_airgap`, `ratchet_tighten`, `agents_md_bloat` (`> 8,000` bytes or `>= 3` fenced blocks), `polyglot_extensibility`, `sdid_module_coverage`, `sdid_ledger_verify`, and fail-closed `sdid_system_graph_corrupt` (#20).
- **Hosted Reusable CI, Safe Hook Installer & Release Sync (`scripts/rule0_self_checks.py`, `.github/workflows/rule0-ci.yml`, `enforcement/git-hooks/install_hooks.sh`):**
  - Added hosted `on: workflow_call` workflow at `.github/workflows/rule0-ci.yml`, made `install_hooks.sh` repo-relative (`pwd -P`) and fail-closed against clobbering existing `core.hooksPath` without `--force`, synced `rule0/__init__.py` & `pyproject.toml`, and enforced all 8 release version surfaces + mandatory `### Upgrade Notes` in `scripts/rule0_self_checks.py` (#20).
- **Thin-Router `AGENTS.md` Templates & Upstream Contribution Loop (`examples/agents-md/`, `CONTRIBUTING.md`, `.github/`):**
  - Added `examples/agents-md/minimal-root-AGENTS.md`, tightened `level3-sdlc.md`, added `CONTRIBUTING.md` + PR/issue templates, formalized the agent-facing *Upstream Candidate* loop (`LOOKING_FOR_TROUBLE.md`, `ssc`), fixed `RULE0.md` heading numbering (`## 5`), added `"summary"` to `bootstrap.py`, and added the *"Stop yelling at your LLM."* tagline to `README.md` (#20, #21).

### Upgrade Notes
- **Drop-in backwards compatible** for existing consumers pinned to `v0.11.1` (if upgrading from `v0.10.x` or earlier, also read `## 0.11.1` Upgrade Notes below regarding the lean 3-rule `adapters/antigravity/rules/AGENTS.md`).
- **Fixes `rule0.__version__` mismatch** present in `v0.11.1` (`"0.10.0"` → `"0.12.0"`), now mechanically enforced across all 8 release files.
- **GitHub Actions reusable workflow:** Switch `uses:` references to `rwalsh849/rule0/.github/workflows/rule0-ci.yml@v0.12.0` (or copy `.rule0/enforcement/github-actions/rule0-ci.yml` into your `.github/workflows/`).
- **Optional after bumping:** Run `python3 .rule0/rule0/guard.py --repo-root . --advise` (via `.rule0/skills/upgrade-rule0/SKILL.md`) to see tailored opt-in suggestions (e.g., Thin-Router `AGENTS.md` trimming, `dockerignore_airgap`, or `ratchet_tighten`).

## 0.11.1 — Incremental Adoption Ladder, Lean Antigravity Core, Self-Checks & CI

- **Incremental Adoption Ladder (`README.md`, `skills/adopt-rule0/SKILL.md`, `examples/minimal/rule0.json`):**
  - Added Level 1 (Code Guard & Hooks) → Level 2 (Living Specs / SDID) → Level 3 (Multi-Worker Queue & Train) onboarding ladder, Step 0 scope selection in `adopt-rule0`, and a 9-line Level-1 `examples/minimal/rule0.json` starter manifest (#19).
- **Lean 3-Rule Antigravity Core (`adapters/antigravity/rules/AGENTS.md`, `examples/agents-md/level3-sdlc.md`):**
  - Trimmed the default Antigravity plugin rules from 7 bundled rules to the 3 universal core rules (Rule 0, Human Authorization Gate, Audit Footer) and moved the Level-3 SDLC rules into an opt-in snippet (#19).
- **Self-CI & Dogfooded Self-Enforcement (`.github/workflows/ci.yml`, `scripts/rule0_self_checks.py`, `.agents/rule0.json`):**
  - Added GitHub Actions CI running `unittest`, `guard.py --check --no-cache`, and `guard.py --check-diff`, plus `scripts/rule0_self_checks.py` enforcing canonical version parity, tag-vs-files safety, and README layout parity (#19).
- **Lazy Ledger Import (`rule0/spec.py`):**
  - Deferred `from rule0.ledger import load_ledger_entries` into `_load_ledger_outcomes()` so `rule0/spec.py` avoids eager coupling to `rule0/ledger.py` (#19).

### Upgrade Notes
- **Breaking for Antigravity plugin users relying on bundled Rules 2, 4, 5, or 7:** `adapters/antigravity/rules/AGENTS.md` now ships only the 3 universal rules. Existing repos that still want clickable issue/PR links, `ssc`/`ctw`, long-job monitoring, or Micro-`ssc` follow-up harvesting should append `.rule0/examples/agents-md/level3-sdlc.md` to their root `AGENTS.md` when bumping to `v0.11.1`.
- **Config & CLI:** Fully backwards compatible (`enforce_pr_integration_guard` and `enforce_dependabot_gate` remain `true` by default; `examples/minimal/rule0.json` opts out of Dependabot gating for Level-1 repos).

## 0.11.0 — Multi-Language Extensibility, Pluggable Issue Trackers, GitHub GraphQL `blockedBy` & UTF-8 Spec JSON

- **Multi-Language Extensibility (`rule0/config.py`, `rule0/spec.py`, `rule0/guard.py`):**
  - Added `spec.source_extensions` (default `[".py"]`), `rule0.extra_check_commands` (argv string lists executed with `shell=False`), and alphanumeric ticket keys (`ENG-142`, `LOCAL-1`, `bd-a1b2.1`) on `issue:` evidence refs and `tracking_issue` (#15).
- **Pluggable Issue Tracker Layer (`rule0/tracker.py`, `rule0/queue.py`, `examples/trackers/`):**
  - Added `IssueRecord`, `IssueTrackerBackend` protocol, built-in offline `LocalJsonlTrackerBackend`, `GitHubTrackerBackend` with GraphQL `addBlockedBy`/`removeBlockedBy`/`blockedBy` hydration (#16), repo-confined `queue.tracker_module` plugin loader, and reference templates for Linear and Beads `bd` (#17).
- **Readable UTF-8 Spec JSON (`rule0/spec.py`):**
  - Switched `render_compiled_index()` (`spec/spec_graph.json`) and CLI `--json` stdout to `ensure_ascii=False` while keeping `rule0/ledger.py` canonical hashes byte-stable (#18).

### Upgrade Notes
- **Drop-in backwards compatible:** `queue.tracker_backend` defaults to `"github"`, `spec.source_extensions` defaults to `[".py"]`, and `GitHubTrackerBackend(..., hydrate_blocked_by=False)` avoids extra GraphQL calls on existing REST callers.
- **Optional for non-ASCII SDID specs:** Re-run `python3 .rule0/rule0/spec.py --repo-root . --compile-index` once if you want readable unescaped UTF-8 in `spec/spec_graph.json`.

## 0.10.0 — Domain-Neutral SDID Enum & Heading Names (Breaking)

- **Breaking SDID Renames (`rule0/spec.py`, `standards/SDID.md`, `skills/spec-distill-and-audit/SKILL.md`, `README.md`):**
  - Replaced `blocking_for: "field_flight"` (and `--fail-on-blocking-decisions field_flight`) with `"preprod"` (`none` | `preprod` | `release`), `DEC-*` `status: "provisional_pending_field_test"` with `"provisional"`, and `CAP-*` required heading `## Purpose & Physics` with `## Purpose & Behavior` (zero backwards-compatibility shims per Rule 0; consumer repos using SDID should update those strings and re-run `rule0/spec.py --compile-index`) (#14).

## 0.9.1 — Micro-`ssc` Follow-Up Harvest in Adapter Rules, Train & `ssc`

- **Micro-`ssc` Follow-Up Harvest (`adapters/antigravity/rules/AGENTS.md`, `skills/pr-integration-train/SKILL.md`, `skills/session-shutdown-check/SKILL.md`):**
  - Added Rule 7 to `adapters/antigravity/rules/AGENTS.md`, updated `pr-integration-train` Step 6 to harvest actionable `Follow-ups / Unlogged Discoveries:` items into tracked GitHub issues with clickable URLs (or explicitly state `None`) before closing a train, and updated `ssc` to flag prose-only follow-up bullets lacking clickable issue URLs or explicit waivers (#11, #12).

## 0.9.0 — Surgical SDID Context Retrieval (`--context-for`)

- **Surgical Pre-Edit Context Retrieval (`rule0/spec.py`, `standards/SDID.md`, `skills/spec-distill-and-audit/SKILL.md`):**
  - Added `query_spec_context()`, `render_context_markdown()`, `--context-for <PATH_OR_ID>` (repeatable), and `--include-bodies` (with compact Markdown and `--json` outputs) to retrieve only the owning node(s), direct `depends_on` / `dependent_nodes`, `forbidden_deps` (with `module_globs`) / `forbidden_by`, relevant `CAP-*`, `DEC-*`, `anti_specs`, `pending_decisions` / `open_questions`, and referenced schemas/contracts — failing closed on unknown targets, path escapes, or invalid spec state (#10).

## 0.8.0 — Generalized ML Hill-Climbing, Eval Auditing, Presentation Prep, Swarm & Release Standards

- **ML Hill-Climbing & Model Lifecycle (`standards/ML_HILL_CLIMBING.md`, `standards/EXPERIMENT_LEDGER.md`):**
  - Added group-aware splits & locked zero-shot holdouts, real-data grounding & synthetic disclosure, mechanistic ablation attribution & no synthetic backfills, `Tier 0–3` retraining with the capacity-wall stop rule & read-only drift monitoring, fail-closed promotion gates, and regime-conditional routing (#9).
- **Presentation & Technical Deck Prep (`skills/presentation-prep/SKILL.md`):**
  - Added audience identification & tailored detail level, prose/acronym hygiene, example-once generic framing, reproducible visuals & modeled-vs-measured honesty, reserve slides, and numeric-parity auditing (#9).
- **Side-by-Side Eval & Two-Pass Output Auditing (`standards/EVAL_AND_OUTPUT_AUDIT.md`):**
  - Added production-faithful baseline-vs-candidate human review gates and two-pass raw-output audits (automated invariants + manual inspection including visual-contrast honesty and symptom-vs-capability separation) (#9).
- **Swarm Efficiency & Worker Prompt Deliverables (`standards/WORK_QUEUE_AND_TRAIN.md` §§4–5):**
  - Added lane-specific deliverables, zero silent `"pre-existing"` test waivers, fresh worker rotation, zero board chatter, single-call sweeps, complexity-based model tiering, two-phase long jobs, resource mutexes & 2-deep max contract stacking, and micro-`ssc` follow-up harvesting (#9).
- **Release, Pre-Prod & Deployment Hygiene (`standards/RELEASE_AND_DEPLOY.md`, `standards/GITHUB_WORKFLOW.md`):**
  - Added separate `"cut release"` vs. `"deploy"`, **roll back** default in production vs. **iterate forward** in prod-like pre-prod, pre-agreed post-deploy validation plan, release & `main` freeze during prod recovery, blast-radius ceiling & two-step wave splitting, declarative one-off migrations, commit-bound pre-prod receipts, and read-only prod diagnostics (#9).

## 0.7.0 — First-Class SDID Pending Decisions & Open Questions Tracking

- **First-Class `pending_decision` Status & `open_questions` (`rule0/spec.py`, `standards/SDID.md`):**
  - Added `pending_decision` to `VALID_DECISION_STATUSES`, extended the YAML-subset parser to support flat mapping lists, and enforced fail-closed anti-bloat fields (`default_in_code`, `blocking_for` in `none` | `field_flight` | `release`, non-empty `options`, optional validated `tracking_issue`) on `pending_decision` ADRs and `open_questions` entries.
- **Compiled Index & CLI Milestone Gates (`rule0/spec.py`, `skills/session-shutdown-check/SKILL.md`, `skills/spec-distill-and-audit/SKILL.md`):**
  - Added `## Pending Decisions & Open Questions` to `SPEC_INDEX.md` and `pending_decisions` to `spec_graph.json`, added `--pending-decisions` and `--fail-on-blocking-decisions field_flight|release`, and wired `--pending-decisions` into `ssc` (#6, #7).

## 0.6.0 — Mechanical SDID Drift Prevention & Getting Started Entry Point

- **Unmapped Module Coverage Gate (`rule0/spec.py`, `rule0/config.py`, `rule0/guard.py`):**
  - Added `--check-module-coverage`, `--disallow-ambiguous-ownership`, `audit_spec_module_coverage()`, public `match_module_glob()` with zero-or-more `**/` segment matching, and `.agents/rule0.json` keys `spec.enforce_module_coverage` (default `false`), `spec.enforce_unique_module_ownership` (default `false`), and `spec.module_coverage_ignore_globs` (default `["**/__init__.py"]`).
- **New-Module SDID Diff Gate (`rule0/guard.py`, `rule0/config.py`):**
  - Added opt-in `spec.require_spec_touch_on_new_module` (default `false`) failing closed (`[Diff SpecDrift]`) in `--check-diff` whenever a newly added `strict_src_dirs` module lacks updates to `<spec_dir>/architecture/system_graph.json` AND at least one of `capabilities/`, `contracts/`, `decisions/`, or `schemas/`.
- **Audit & Session Shutdown Checklists (`skills/rule0-diff-audit/SKILL.md`, `skills/session-shutdown-check/SKILL.md`, `standards/SDID.md`):**
  - Added SDID spec-drift cold-diff audit check and `ssc` `spec.py --check --check-index-fresh --check-graph-imports --check-module-coverage` verification.
- **Onboarding Entry Point (`README.md`, `AGENTS.md`):**
  - Added Getting Started (Humans & AI Agents) guide and consumer-agent redirect (#3).

## 0.5.1 — Plugin Cache Isolation, `use_cache` Forwarding & Warm-Run Cache Efficiency

- **Collision-Free Plugin Cache Helper (`rule0/guard.py`, `HARNESS_INTEGRATION.md`):**
  - Added public `resolve_plugin_cache_path(repo_root, plugin_name)` returning `<gitdir>/rule0_plugin_<name>_cache.json` so repo-specific `extra_checks_module` plugins never clobber `rule0/guard.py`'s `<gitdir>/rule0_ast_cache.json`.
- **Clean `use_cache` Forwarding to Plugins (`rule0/guard.py`):**
  - Inspects `audit_repo` signature and passes `use_cache=<bool>` cleanly when accepted (preserving 2-arg `audit_repo(repo_root, config)` backwards compatibility), eliminating the need for plugins to inspect `sys.argv` for `--no-cache`.
- **Warm-Run Cache Efficiency (`rule0/guard.py`):**
  - Included `rule0/config.py` in `_guard_cache_key()` and skipped redundant disk rewrites of `<gitdir>/rule0_ast_cache.json` when cached entries are unchanged.

## 0.5.0 — Spec-Driven Iterative Development (SDID) Multi-Ledger, Typed Evidence & AST Graph Bridge

- **SDID Naming (`standards/SDID.md`, `README.md`, `AGENTS.md`, `skills/spec-distill-and-audit/SKILL.md`):**
  - Renamed *Evidence-Backed (Two-Stroke) SDD* to **SDID (Spec-Driven Iterative Development)** (`standards/EVIDENCE_BACKED_SDD.md` → `standards/SDID.md`) to highlight iterative trial-and-error refinement over up-front waterfall specs.
- **Multi-Ledger & Config Auto-Discovery (`rule0/config.py`, `rule0/spec.py`):**
  - Added optional `"spec"` section in `.agents/rule0.json` (`spec_dir`, `ledger_paths` with glob support, `enforce_graph_imports`).
  - Made `--ledger-path` repeatable (`action="append"`, supporting globs) and added `--verify-ledger` to auto-discover ledgers and `spec_dir` from `.agents/rule0.json`.
- **Typed `evidence_refs` & Dead-End Outcome Guard (`rule0/spec.py`):**
  - Supported typed prefixes in `DEC-*.md` `evidence_refs` (`run:<id>`, `pr:<N>`, `issue:<N>`, `commit:<sha>`, `doc:<path>`, `test:<path>`, `audit:<path>`, while keeping bare `<run_id>` backwards compatible) so non-ML architectural/security ADRs coexist cleanly with ML experiment ledger runs.
  - Added semantic fail-closed check rejecting `status: accepted` decisions that cite *only* `rejected_dead_end` ledger runs.
- **`system_graph.json` ↔ Python AST Import Bridge (`rule0/spec.py`, `rule0/guard.py`):**
  - Added optional `module_globs` on `system_graph.json` nodes, `audit_spec_graph_imports()`, `--check-graph-imports` CLI flag, and automatic enforcement inside `rule0/guard.py` when `spec.enforce_graph_imports: true` (honoring `# rule0-ok:`).

## 0.4.0 — Cold-Start Onboarding, Brownfield One-Way Ratchet & Defect-to-Defense Feedback Loop

- **Cold-Start Onboarding (`skills/adopt-rule0/SKILL.md`, `HARNESS_INTEGRATION.md`, `standards/RULE0.md`):**
  - Added guided 4-step `adopt-rule0` skill for attaching `rule0` to greenfield or brownfield repositories: architecture discovery, `.agents/rule0.json` drafting, project-specific `docs/agents/DOMAIN_PROBES.md` calibration, and Day-1 brownfield triage.
- **Brownfield One-Way Ratchet (`rule0/config.py`, `rule0/guard.py`):**
  - Added optional `rule0.ratchet_caps` (decreasing-only legacy caps per violation category), `rule0.locked_clean_paths` (always strictly `0` violations even while brownfield caps exist elsewhere), `rule0.domain_probes_doc`, and the read-only `--baseline-report` CLI flag.
  - Diff-level enforcement (`--check-diff`) remains strictly `0` violations on Day 1 for all new/edited lines.
- **Cold-Start Calibration & Defect-to-Defense Feedback Loop (`standards/LOOKING_FOR_TROUBLE.md`, `skills/{looking-for-trouble,rule0-diff-audit,session-shutdown-check}/SKILL.md`):**
  - Added Step 0 cold-start calibration in `looking-for-trouble` when a repository lacks `docs/agents/DOMAIN_PROBES.md`.
  - Codified the 4-Rung Defect-to-Defense Ladder (regression test → deterministic guard → domain probe → upstream `rule0`), anti-bloat graduate-and-prune rules, 4-line probe schema, and automatic feedback triggers across `rule0-diff-audit`, `session-shutdown-check`, and `looking-for-trouble` Step 1.
- **Shared `.git/config` Safe Submodule Worktree Removal (`rule0/worktree.py`, `skills/close-the-worktree/SKILL.md`):**
  - Replaced `git submodule deinit --all` with clean `--ignore-submodules=none` verification + `git worktree remove --force --force` so removing a clean merged submodule worktree never clears `submodule.<name>.url` in the primary repository's shared `.git/config`.

## 0.3.2 — Vendor-Neutral Adapter & UTF-8 BOM Support

- **Vendor-Neutral Antigravity Adapter (`adapters/antigravity/`, `README.md`, `HARNESS_INTEGRATION.md`):**
  - Removed hardcoded personal/vendor-specific model restrictions from `adapters/antigravity/rules/AGENTS.md` and `adapters/antigravity/skills/start-sdlc-session/SKILL.md` so consumers configure model preferences strictly in their own user/workspace rules.
- **UTF-8 BOM Support (`rule0/guard.py`):**
  - Switched `scan_python_file()` to `encoding="utf-8-sig"` so Windows UTF-8 BOM-prefixed `.py` files parse cleanly without false `SyntaxError` findings.

## 0.3.1 — Dev-Governance Air-Gap, Clean-Submodule Teardown & Min Python Version

- **Dev-Governance Air-Gap Enforcement (`rule0/guard.py`, `rule0/config.py`, `standards/RULE0.md`, `HARNESS_INTEGRATION.md`):**
  - Added `[RuntimeAirgap]` AST check (`check_runtime_airgap`, default `True`) blocking `strict_src_dirs` from importing `rule0` (unless `# rule0-ok:`).
  - Added `check_bundle_airgap()` and `--check-bundle PATH` CLI flag supporting directories, `.tar.*`, and `.zip` deployment bundles (rejecting `.rule0/`, `.agents/`, `docs/agents/`).
  - Added opt-in `check_dockerignore_airgap` check verifying `.dockerignore` excludes `.rule0` and `.agents` when a `Dockerfile` is present.
- **Configurable `min_python_version` (`rule0/config.py`, `rule0/guard.py`):**
  - Added `rule0.min_python_version` (`[major, minor]`, default `[3, 12]`) so consumer repos can enforce stricter Python interpreter baselines (e.g. `[3, 14]`) fail-closed without forking `guard.py`.
- **Clean-Submodule Worktree Teardown (`rule0/worktree.py`, `skills/close-the-worktree/SKILL.md`):**
  - Updated `collect_audit()` to pass `--ignore-submodules=none` so dirty or untracked submodule changes fail closed as blocked.
  - Updated `apply_cleanup()` to cleanly `git submodule deinit --all` (without `-f`) and remove merged, clean submodule-containing worktrees without manual intervention.

## 0.3.0 — Rename to `rule0`, Tightened Package Layout & Evidence-Backed SDD

- **Breaking Clean Rename (Zero Shims):**
  - Renamed repository and package to **`rule0`** (avoiding collision with Google ADK and generic `core.*` imports).
  - Replaced `core/` with tightened `rule0/` modules: `config.py`, `hook_python.py`, `guard.py`, `spec.py`, `ledger.py`, `queue.py`, `train.py`, `worktree.py`, `bootstrap.py`.
  - Renamed CLI entrypoints to `rule0-guard`, `rule0-spec`, `rule0-ledger`, `rule0-queue`, `rule0-train`, `rule0-worktree`.
  - Renamed default submodule directory to `.rule0`, config manifest to `.agents/rule0.json` (fallback `.rule0.json`), config types to `ProjectConfig` / `ConfigError` / `load_config`, and env vars to `RULE0_DIR` / `RULE0_CHECKPOINT_VAULT_ROOT` / `RULE0_MLFLOW_TRACKING_URI` / `_RULE0_HOOK_REEXEC`.
- **Evidence-Backed (Two-Stroke) SDD:**
  - Added `rule0/spec.py`, `standards/EVIDENCE_BACKED_SDD.md`, and `skills/spec-distill-and-audit/SKILL.md` for 5-layer clean-room spec validation and deterministic index compilation.

## 0.2.1 — Rule 0 Parity Patch

- `guard.py`: Treat HTTP error-response calls (`send_error`, `send_response`, `send_json`, `_send_json`), `append`/`add`, and error/status variable assignments as recorded handlers; preserve leading dot prefix on relative private imports.

## 0.2.0 — Initial Public Release (Phases 1 & 2)

- Pure-stdlib `config.py`, `hook_python.py`, `guard.py` (with `PreInvocation` turn-baseline tracking), `ledger.py`, `train.py`, `worktree.py`, `bootstrap.py`, `queue.py`, universal `standards/` & `skills/`, portable Git hooks + CI workflow, Antigravity adapter, and Apache-2.0 license.
