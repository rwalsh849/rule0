# Changelog

All notable changes to `rule0` are documented here. Consumer repositories should pin explicit tags or commit SHAs before upgrading.

## 2.10.0 (2027-01-02)

Minor feature & hardening release introducing the **Failure-Inversion Cold-Audit Brief generator** (`rule0 review-pack --cold-audit-brief`), an opt-in **Signal Handler `BaseException` AST guard** (`rule0.check_signal_handler_base_exception`), Presumption-of-Guilt cold-audit skill upgrades, Python 3.11 syntax hygiene + `HardcodedPath` URL-route precision, and local AST schema-parity self-checks (PR #409, PR #410, PR #411), verified via Pre-Release Tier-2 Zero-Context Cold Audit (`P0=0, P1=0`).

### Added & Hardened
- **Presumption-of-Guilt Failure-Inversion Cold Audit Protocol & `--cold-audit-brief` (`rule0/_review_cold_audit.py`, `rule0/review_pack.py`, `standards/LOOKING_FOR_TROUBLE.md`, `skills/looking-for-trouble/SKILL.md`, `skills/rule0-diff-audit/SKILL.md`, `rule0/guard.py`, `tests/test_cold_audit_brief_and_signal_guard.py` — PR #410):**
  - Added pure-stdlib `build_cold_audit_brief()` / `render_cold_audit_brief_markdown()` and CLI flag `rule0 review-pack --cold-audit-brief [--base-ref <ref>] [--allow-dirty] [--json] [--output <path>]` generating diff-tailored adversarial attack hypotheses, 2-Hop Boundary Pull targets, and Proof-of-Breakage / Disproved-Hypotheses output contracts across 8 risk surfaces.
  - Upgraded `looking-for-trouble` and `rule0-diff-audit` skills and `LOOKING_FOR_TROUBLE.md` from passive checklist scanning to Presumption-of-Guilt Failure Inversion + Disproved-Hypotheses verification.
- **Opt-In Signal Handler `BaseException` AST Guard (`rule0/_guard_ast.py`, `rule0/_guard_advise.py`, `rule0/guard.py`, `rule0/_config_models.py`, `rule0/config.py`, `spec/schemas/rule0_config.schema.json`, `tests/test_cold_audit_brief_and_signal_guard.py` — PR #410):**
  - Added opt-in `rule0.check_signal_handler_base_exception` (`bool`, default `false`) and `ratchet_caps.signal_handler_base_exception` flagging `signal.signal(...)` handlers raising `Exception` subclasses (swallowable by callee/forked-worker `except Exception:` blocks) instead of `BaseException`, with LEGB scoping, transitive/multiple inheritance resolution, multiline diff-span detection, `--advise` discovery (`signal_handler_base_exception_guard`), and AST cache invalidation (`_AST_CACHE_VERSION = 9`).
- **Python 3.11 Syntax Hygiene, `HardcodedPath` URL-Route Precision & Local AST Schema Parity (`rule0/_guard_ast.py`, `rule0/_guard_java.py`, `scripts/rule0_self_checks.py` — `#395`, `#407`, PR #409, PR #411):**
  - Refined `HardcodedPath` matching (`is_hardcoded_local_path_literal`) so case-sensitive OS home prefixes (`/Users/<name>`, `/home/<name>`) no longer false-positive on lowercase URL routes (`/users/...`, `/home/`, `https://...`), and removed Python 3.12-only f-string backslash syntax in `rule0/_guard_java.py`.
  - Switched `scripts/rule0_self_checks.py` schema-parity checks to inspect local `rule0/_config_models.py` strictly via AST (eliminating stale site-packages shadowing).

### Upgrade Notes
- **Drop-in minor release (`2.9.0` → `2.10.0`):** Zero breaking CLI, config, schema, or workflow changes for existing repositories. `rule0.check_signal_handler_base_exception` defaults to `false` (opt in via `.agents/rule0.json` once `rule0 guard --advise` reports 0 debt or set `ratchet_caps.signal_handler_base_exception`).
- **Recommended upgrade command:** `pip install -U "rule0==2.10.0" && rule0 sync --repo-root . --show-upgrade-notes` (companion trio: `rule0==2.10.0`, `rule0-sdid==0.20.0`, `rule0-poweruser==0.5.0`).

## 2.9.0 (2027-01-01)

Minor security release introducing a default-on, fail-closed **Public-Repo PR Author & Head-SHA TOCTOU Guard** (`PublicPrAuthorGuard`) across `gh pr` / `gh api` / `git fetch|pull` PR commands and hardened POSIX shell lexing (`#405`, PR #406).

### Added & Hardened
- **Public-Repo PR Author & Head-SHA TOCTOU Guard (`rule0/_guard_pr_author.py`, `rule0/_guard_pr_shell.py`, `rule0/_config_models.py`, `rule0/config.py`, `rule0/guard.py`, `spec/schemas/rule0_config.schema.json`, `spec/contracts/CONTRACT-004-hook-protocols.md`, `standards/GITHUB_WORKFLOW.md`, `tests/test_public_pr_author_guard.py`, `tests/test_conformance.py` — `#405`, PR #406):**
  - Added typed config fields `rule0.enforce_public_pr_author_guard` (`bool`, default `true`) and `rule0.trusted_pr_authors` (`tuple[str, ...]`, default `()`) with strict GitHub login validation and schema/conformance coverage.
  - Added fail-closed `PreToolUse` enforcement (`[PublicPrAuthorGuard]`) guarding `gh pr view|diff|checkout|merge|review|comment|edit|close|reopen|ready|checks`, `gh pr list` (requiring `--author @me` or a trusted author), `gh api` PR endpoints, and `git fetch|pull` targeting `refs/pull/*` or dynamic PR refmaps/configs on `PUBLIC` GitHub repositories.
  - Enforced `--match-head-commit <40-hex-sha>` TOCTOU protection on `gh pr merge` targeting public repositories, verified PR author and same-repo head branch invariants, and added hardened POSIX shell lexing (`rule0/_guard_pr_shell.py`) to fail closed on dynamic substitutions, `xargs`, and shell bypasses.

### Upgrade Notes
- **New default-ON security behavior (`2.8.0` → `2.9.0`):** On `PUBLIC` GitHub repositories, `PreToolUse` shell hooks now enforce `[PublicPrAuthorGuard]` by default: PR read/write/checkout/merge commands require the PR author to be the repository owner (`OWNER`) or listed in `rule0.trusted_pr_authors`, `gh pr list` requires `--author @me` (or a trusted author), and `gh pr merge` requires `--match-head-commit <sha>`. Set `"rule0": {"enforce_public_pr_author_guard": false}` in `.agents/rule0.json` to opt out. Private/internal repositories are unaffected.
- **Recommended upgrade command:** `pip install -U "rule0==2.9.0" && rule0 sync --repo-root . --show-upgrade-notes` (companion trio: `rule0==2.9.0`, `rule0-sdid==0.19.0`, `rule0-poweruser==0.4.0`).

## 2.8.0 (2026-12-31)

Minor feature release introducing opt-in Python per-function complexity ceilings, a Mode B cold-audit `P1`-oscillation circuit-breaker, `risk_tier`/`receipt_sha256` reusable workflow outputs for two-layer Tier-2 semantic review gating, a zero-config single-command + 10-line GitHub Action onboarding wedge, and explicit Python-deep core scoping (`#396`–`#401`, PR #402, PR #403), hardened via Pre-Release Tier-2 Zero-Context Cold Audit.

### Added & Hardened
- **Opt-In Python Per-Function LOC & Cyclomatic-Complexity Guard (`rule0/_guard_ast.py`, `rule0/_guard_advise.py`, `rule0/guard.py`, `rule0/config.py`, `docs/REFERENCE.md` — `#400`, PR #402):**
  - Added opt-in typed config fields `rule0.max_function_lines`, `rule0.max_cyclomatic_complexity`, `rule0.guard_module_globs`, `rule0.guard_max_function_lines`, and `rule0.guard_max_cyclomatic_complexity` (`None` = disabled by default for upgrade safety).
  - Pure-stdlib `ast` McCabe cyclomatic-complexity and line-span scanner integrated with `--check`, `--check-diff`, `# rule0-ok:` (including decorator lines), `locked_clean_paths`, `ratchet_caps.function_complexity`, and AST cache invalidation (`_AST_CACHE_VERSION = 8`).
  - Documented native Rust `clippy.toml` (`too-many-lines-threshold`, `cognitive-complexity-threshold`) parity via `extra_check_commands`.
- **Mode B Cold-Audit `P1`-Oscillation Circuit-Breaker (`rule0/_review_cold_audit.py`, `rule0/review_pack.py`, `skills/rule0-diff-audit/SKILL.md` — `#401`, PR #402):**
  - Added `evaluate_cold_audit_oscillation()` and `rule0 review-pack --check-cold-audit-oscillation <COUNTS> [--max-stalled-rounds N]` to detect upward rebounds or stalled non-decreasing blocking-finding trajectories and trigger an architectural step-back before further local patching.
- **Two-Layer Tier-2 Semantic Review Gating Outputs (`enforcement/github-actions/rule0-review-pack.yml`, `docs/REFERENCE.md`, `HARNESS_INTEGRATION.md` — `#399`, PR #403):**
  - Exported `risk_tier` (`"0"`, `"1"`, or `"2"`) and `receipt_sha256` from `enforcement/github-actions/rule0-review-pack.yml` via `on.workflow_call.outputs` and `jobs.review-pack.outputs` with fail-closed BOM/CR/non-finite-safe parsing into `$GITHUB_OUTPUT`, and documented gating downstream LLM security reviewers strictly on `needs.review-pack.outputs.risk_tier == '2'`.
- **Zero-Config Onboarding Wedge (`rule0/guard.py`, `rule0/_cli_verify.py`, `rule0/test_audit.py`, `README.md` — `#397`, PR #403):**
  - Enabled automatic zero-config diff scanning on repositories lacking `.agents/rule0.json` and `src/` (including `<pkg>/` + `scripts/` and monorepo `backend/` layouts, with symlink containment and nested `tests/`/`conftest.py` exclusion), `HEAD` diff fallback for single-branch dirty repos in `rule0 verify`, and automatic nested test-directory discovery (`backend/tests/`, `test/`) in `rule0 test-audit --check-diff`.
  - Replaced the README quickstart with a 30-second zero-config `uvx` wedge and 10-line PR diff GitHub Action.
- **Python-Deep Core Scope & `DEC-013` Anti-Specs (`README.md`, `docs/REFERENCE.md`, `spec/decisions/DEC-013.md` — `#396`, `#398`, PR #403):**
  - Clarified upfront that `rule0` core delivers deep pure-stdlib Python AST + test-audit + diff micro-mutation while externalizing non-Python depth via `extra_check_commands`, `layer_gravity`, and `Rule0Plugin` language packs.

### Upgrade Notes
- **Drop-in minor release (`2.7.1` → `2.8.0`):** Zero breaking CLI, config, or workflow changes for existing repositories with `.agents/rule0.json`. All new per-function complexity budgets default to `null` (disabled until opted in).
- **Reusable workflow consumers:** Existing callers of `enforcement/github-actions/rule0-review-pack.yml` continue working unchanged and can now consume `needs.review-pack.outputs.risk_tier` and `needs.review-pack.outputs.receipt_sha256` after bumping `rule0_ref` to `v2.8.0`.
- **Recommended upgrade command:** `pip install -U "rule0==2.8.0" && rule0 sync --repo-root . --show-upgrade-notes` (companion trio: `rule0==2.8.0`, `rule0-sdid==0.18.0`, `rule0-poweruser==0.3.0`).

## 2.7.1 (2026-12-31)

Drop-in patch release fixing `gh 2.107.0` compatibility in `[IssueClaimGate]` (`fetch_github_issue_via_gh`), fixing the `[SelfCheckCompanionCli]` parser failure on `standards/GITHUB_WORKFLOW.md` when `rule0-poweruser` is installed, and clarifying in `README.md` how `rule0` + `rule0-sdid` complement off-the-shelf linters.

### Fixed & Added
- **`gh` CLI Compatibility in `[IssueClaimGate]` (`rule0/_guard_issue_claim.py`, `tests/test_issue_lifecycle.py`):**
  - Removed the invalid `authorAssociation` field from `gh issue view --json` (which fails on `gh 2.107.0` with `Unknown JSON field: "authorAssociation"`), querying only supported GraphQL fields (`state,labels,title,url,author`).
  - Added best-effort read-only `gh api repos/{owner}/{repo}/issues/{number}` enrichment for open issues to populate `authorAssociation` from REST `author_association` (resolving repo slug from explicit arg, issue URL, or git origin), and normalized REST (`user`, `author_association`, `html_url`) and GraphQL (`author`, `authorAssociation`, `url`) keys in `is_trusted_issue_author()` and `audit_push_issue_claims()` while continuing to fail closed for untrusted external public-repo authors.
- **Companion CLI Self-Check & Workflow Doc Parity (`standards/GITHUB_WORKFLOW.md`, `scripts/rule0_self_checks.py`, `tests/test_self_checks.py`):**
  - Replaced the nonexistent `poweruser queue list/next/claim` shorthand in `standards/GITHUB_WORKFLOW.md` with concrete valid invocations (`poweruser queue list` and `poweruser queue claim <issue>`).
  - Updated `_check_companion_cli_invocations()` to validate slash-delimited subcommand tokens against argparse subparser choices so valid shorthands (`poweruser queue list/claim`) pass while unknown subcommands or invalid trailing flags fail closed.
- **Documentation (`README.md`):**
  - Added `## Why Not Just Ruff, Bandit, or Mutmut?` explaining the four gaps (`spec`-coupled checks, diff-scoped brownfield ratchets, PR-speed diff mutation + commit-bound receipts, and the Defect-to-Defense closed loop) that `rule0` + `rule0-sdid` close alongside point linters.

### Upgrade Notes
- **Drop-in patch release (`2.7.0` → `2.7.1`):** Zero breaking CLI, config, or Python public API changes. Recommended immediately for any host running `gh >= 2.107.0` with `queue.enforce_issue_claim_on_push` enabled.
- **Recommended upgrade command:** `pip install -U "rule0==2.7.1" && rule0 sync --repo-root . --show-upgrade-notes` (companion trio: `rule0==2.7.1`, `rule0-sdid==0.17.0`, `rule0-poweruser==0.3.0`).

## 2.7.0 (2026-12-31)

Minor security & diagnostics release adding a default-on fail-closed **Public-Repo Issue Author Trust Guard** (`#390`, PR #391) and preserving failing test names and bounded tracebacks when unmutated mutation-audit baseline tests fail (`#379`, PR #392).

### Added & Fixed
- **Public-Repo Issue Author Trust Guard (`rule0/_config_models.py`, `rule0/config.py`, `rule0/_guard_issue_claim.py`, `rule0/guard.py`, `standards/GITHUB_WORKFLOW.md`, `skills/looking-for-trouble/SKILL.md`, `spec/`, `tests/test_issue_lifecycle.py` — `#390`, PR #391):**
  - Added typed config fields `rule0.enforce_public_issue_author_guard` (`bool`, default `true`) and `rule0.trusted_issue_authors` (`list[str]`, default `[]`, allowing `@me` and the repository owner by default with zero consumer-repo hardcoding).
  - Added `check_public_issue_author_guard()` to `PreToolUse` blocking unfiltered `gh issue list` / `gh issue ls` and `gh search issues` targeting `PUBLIC` GitHub repositories unless an explicit trusted `--author` / `-A` or positive `author:<login>` search filter is passed (and rejecting shell command substitution). Private, internal, and unresolvable/local-only repositories are unaffected.
  - Extended `fetch_github_issue_via_gh()` and `audit_push_issue_claims()` to query `author,authorAssociation` and fail closed (`[PublicIssueAuthorGuard]`) when pushing work referencing open `PUBLIC`-repo issues authored by untrusted external accounts.
- **Baseline Failure Excerpt Preservation in Diff Micro-Mutation Audit (`rule0/_guard_test_mutation.py`, `tests/test_test_audit_mutation.py` — `#379`, PR #392):**
  - Added `_format_baseline_failure_excerpt()` so unmutated baseline test failures preserve failing test node IDs (`FAILED ...`, `ERROR ...`, `FAIL: ...`, `ERROR: ...`) and a bounded multi-line traceback tail (up to 25 non-empty lines / 2,000 chars) instead of slicing only the last summary-count line.

### Upgrade Notes
- **New default-ON behavior (`2.6.1` → `2.7.0`):** `rule0.enforce_public_issue_author_guard` defaults to `true` on `PUBLIC` GitHub repositories, requiring `--author @me` (or `--author <owner>` / `rule0.trusted_issue_authors`) on `gh issue list` and `gh search issues` so external issues and untrusted bodies cannot enter agent context during batch runs. Set `"rule0": {"enforce_public_issue_author_guard": false}` or list trusted collaborators in `"trusted_issue_authors"` to customize. Private/internal repositories are unaffected.
- **Recommended upgrade command:** `pip install -U "rule0==2.7.0" && rule0 sync --repo-root . --show-upgrade-notes` (companion trio: `rule0==2.7.0`, `rule0-sdid==0.17.0`, `rule0-poweruser==0.3.0`).

## 2.6.1 (2026-12-31)

Drop-in patch release eliminating incremental multi-turn hook feedback when edits introduce `>10` violations or both structural and diff violations (PR #388).

### Fixed
- **Full-Batch Hook Violation Reporting (`rule0/guard.py`, `tests/test_guard.py` — PR #388):**
  - Raised the hook violation display limit in `PreToolUse` and `Stop` from `10` to `100` (`_HOOK_MAX_VIOLATIONS = 100`) and added an explicit `... (+N more; run 'rule0 guard --repo-root . --check --no-cache' to see all)` overflow footer instead of silent truncation.
  - Combined structural (`[Rule 0 AST Gate]`) and diff (`[Rule 0 Diff AST Gate]`) violations into a single hook response so agents see all findings in one pass.

### Upgrade Notes
- **Drop-in patch release (`2.6.0` → `2.6.1`):** Zero breaking CLI, config, or Python public API changes.
- **Recommended upgrade command:** `pip install -U "rule0==2.6.1" && rule0 sync --repo-root . --show-upgrade-notes` (companion trio: `rule0==2.6.1`, `rule0-sdid==0.16.0`, `rule0-poweruser==0.2.16`).

## 2.6.0 (2026-12-31)

Minor feature & hardening release graduating recurring pre-main audit catches into mechanical S1 diff checks (`#382`, PR #383), preventing false hook denials on provably read-only inspection shell segments (`#380`, PR #381, PR #384), and adding custom hook-wrapper divergence advice with persisted user acceptance in `.agents/rule0.json` (`#385`, PR #386), plus pre-release cold-audit hardening.

### Added & Hardened
- **Read-Only Shell Inspection Exemption in `classify_release_cmd` (`rule0/_guard_hooks.py`, `rule0/guard.py`, `spec/contracts/CONTRACT-004-hook-protocols.md`, `tests/test_guard.py` — `#380`, PR #381, PR #384):**
  - Added `is_read_only_shell_segment()` and `matches_non_readonly_shell_patterns()` so read-only inspection commands (e.g. `rg`, `grep`, `cat`, `head`, `tail`, `git diff`/`log`/`show`) mentioning release script names in arguments no longer trigger false `PreToolUse` mutating-release denials.
  - Hardened against shell bypasses: rejects command substitutions, output redirections (including unspaced `file>/tmp/out`), `rg --pre`, `git -c`/`--config-env`/`--ext-diff`/`--output`, env-var prefixes (`GIT_EXTERNAL_DIFF=...`, `X=$(...)`, `AWS_PROFILE=...`), and non-allowlisted command runners (`env`, `fd`, `less`, `more`).
- **Diff-Scoped AST Checks (`rule0/_guard_ast.py`, `rule0/guard.py`, `tests/test_guard.py` — `#382`, PR #383):**
  - Added `[Diff HttpNoTimeout]` flagging newly added `requests.*` and `urllib.request.urlopen` calls without an explicit `timeout` (accepting 3rd positional `timeout` on `urlopen`).
  - Added `[Diff NanEquality]` flagging newly added direct `==`/`!=` comparisons against `float("nan")`, `math.nan`, `np.nan`, `numpy.nan`, or `cmath.nan`.
  - Added `[Diff NonAtomicStateWrite]` flagging newly added direct `write_text`/`write_bytes` calls on state/cache/stamp/checkpoint/manifest/baseline/lockfile/index paths using camelCase-aware word-token matching (ignoring temp-file writes and static web/doc `index.html`/`.md`/`.ts`/`.js` files).
- **Hook-Wrapper Divergence Advice & Persisted Acceptance (`rule0/_guard_advise.py`, `rule0/_config_models.py`, `rule0/config.py`, `spec/schemas/rule0_config.schema.json`, `spec/capabilities/CAP-001.md`, `tests/test_guard.py` — `#385`, PR #386):**
  - Added `custom_hook_wrapper_divergence` advisor check in `rule0 guard --advise` detecting local `.agents/hooks.json` Python wrappers that fork `PreToolUse`/`PostToolUse`/`Stop` dispatch instead of delegating to `rule0.guard.handle_hook_payload()` + `Rule0Plugin`.
  - Added `rule0.accepted_advice` (`Dict[str, str]`, mapping advice key to non-empty rationale) in `.agents/rule0.json` so users can persist intentional acceptances without repeated advisor nags.
- **Companion Workflow Pin (`enforcement/github-actions/rule0-issue-lifecycle.yml`):**
  - Bumped `DEFAULT_POWERUSER_REF` from `v0.2.13` to `v0.2.16`.

### Upgrade Notes
- **New default-ON diff checks (`2.5.0` → `2.6.0`):**
  1. **`[Diff HttpNoTimeout]`, `[Diff NanEquality]`, and `[Diff NonAtomicStateWrite]`** apply strictly to newly added Python lines in Git diffs (never legacy untouched code). Add explicit timeouts, use `math.isnan()`, write state atomically via temp-file + `os.replace()`, or annotate intentional exceptions with `# rule0-ok: <reason>`.
  2. **`rule0.accepted_advice`** is strictly opt-in (`{}` by default). Existing `.agents/rule0.json` configs require zero changes.
- **Recommended upgrade command:** `pip install -U "rule0==2.6.0" && rule0 sync --repo-root . --show-upgrade-notes` (companion trio: `rule0==2.6.0`, `rule0-sdid==0.16.0`, `rule0-poweruser==0.2.16`).

## 2.5.0 (2026-12-30)

Minor feature & fail-closed default release driven by empirical findings from the 3-arm Rule 0 enforcement ablation study: auto-auditing dirty Git diffs during `rule0 guard --check` (`#374`), auto-enabling `PreToolUse` pre-edit context hooks whenever an SDID `system_graph.json` is present (`#375`), adding `--mutate-diff` to `rule0 verify` (`#376`), and pre-release cold-audit hardening (PR #377, PR #378).

### Added & Hardened
- **Default Diff Audit on Dirty Git Trees (`rule0/guard.py`, `tests/test_default_diff_preedit_and_verify_mutate.py` — `#374`, PR #377, PR #378):**
  - `rule0 guard --check` now automatically audits working-tree and untracked diffs against `HEAD` (or staged index with `--staged`) whenever run inside a dirty Git repository, closing the gap where agents stopped on structural-only green output while leaving diff violations (`[Diff MagicNumber]`, etc.).
  - Added `--no-check-diff` opt-out flag (mutually exclusive with `--check-diff`, exit code `2`), canonical `build_canonical_git_diff_cmd` staged diff lookup, explicit stderr warnings on git status failures/timeouts, and single-event friction telemetry recording per `--check` invocation.
- **Automatic `PreToolUse` Pre-Edit Context Hook for SDID Repos (`rule0/_guard_assets.py`, `rule0/_cli_harnesses.py` — `#375`, PR #377, PR #378):**
  - Updated `is_pre_edit_context_enforced(config, repo_root=...)` so `spec.enforce_pre_edit_context: null` defaults to active whenever `workflow_mode == "spec_first"` **or** a repo-confined `<spec_dir>/architecture/system_graph.json` exists (rejecting absolute paths, `..` traversals, and symlinks), wiring `PreToolUse` pre-edit matchers automatically in `rule0 init` / `rule0 sync` for Claude and Antigravity.
- **Diff-Scoped Mutation Testing in `rule0 verify` (`rule0/cli.py`, `rule0/_cli_verify.py` — `#376`, PR #377, PR #378):**
  - Added `--mutate-diff`, `--min-mutation-score`, `--max-mutants`, and `--mutation-test-cmd` to `rule0 verify`, surfacing `mut=K/N` / `mut-fail(K/N)` in the 1-line summary and `tests.mutation` in `--json`, and failing closed on `--staged --mutate-diff` or modifier flags passed without `--mutate-diff`.

### Upgrade Notes
- **New default-ON behaviors (`2.4.1` → `2.5.0`):**
  1. **`rule0 guard --check` on dirty Git trees** now runs diff checks automatically (including untracked files). Pass `--no-check-diff` for structural-only sweeps.
  2. **`PreToolUse` pre-edit context hooks** now default ON during `rule0 init` / `rule0 sync` for any repository with `<spec_dir>/architecture/system_graph.json` (matching companion `rule0-sdid >= 0.16.0`). Set `"spec": {"enforce_pre_edit_context": false}` in `.agents/rule0.json` to explicitly opt out.
  3. **`rule0 verify --mutate-diff`** is opt-in and combines structural, diff, spec, test-audit, and AST diff-mutation checks in one command.
- **Recommended upgrade command:** `pip install -U "rule0==2.5.0" && rule0 sync --repo-root . --show-upgrade-notes` (companion trio: `rule0==2.5.0`, `rule0-sdid==0.16.0`, `rule0-poweruser==0.2.15`).

## 2.4.1 (2026-12-29)

Drop-in patch release fixing Antigravity skill discovery and `ssc` (Session Shutdown Check) rule wiring (`#371`, PR #372).

### Fixed
- **Antigravity `.agents/skills.json` Emission, Idempotent Merging & Structural Guard (`rule0/_guard_assets.py`, `rule0/_cli_harnesses.py`, `rule0/guard.py`, `rule0/cli.py`, `tests/test_cli.py` — `#371`, PR #372):**
  - `rule0 init` and `rule0 sync` for the `antigravity` harness now emit and idempotently merge `.agents/skills.json` (`{"entries": [{"path": ".agents/rule0/skills"}]}`), preserving user `inherits`, `entries` (`include_only`/`exclude`), and extra keys while deduplicating normalized paths.
  - Fails closed on corrupt JSON, non-finite JSON (`NaN`/`Infinity`/`-Infinity`), symlinks, directories, or invalid schema without clobbering user files, and writes strictly RFC 8259 JSON (`allow_nan=False`).
  - Added `[AntigravitySkillsConfig]` structural check to `rule0 guard` verifying `.agents/skills.json` on Antigravity-enabled repos with materialized `.agents/rule0/skills/` (zero false positives on non-Antigravity or submodule-only repos).
- **Antigravity `trigger: always_on` Frontmatter & `ssc` Pointer (`rule0/_cli_harnesses.py` — `#371`, PR #372):**
  - Updated `render_antigravity_rule_md()` with `trigger: always_on` YAML frontmatter, `.agents/skills.json` reference, and Level-2+ `session-shutdown-check` (`ssc`) rule + routing table row (with `ssc` parity in `render_codex_agents_md()`).

### Upgrade Notes
- **Backwards-compatible patch release (`2.4.0` → `2.4.1`):** Zero breaking CLI, config, or Python public API changes.
- **Recommended companion trio:** `pip install -U "rule0==2.4.1" "rule0-sdid==0.15.0" "rule0-poweruser==0.2.13" && rule0 sync --repo-root . --show-upgrade-notes`.

## 2.4.0 (2026-12-29)

Minor feature & bugfix release adding pure-stdlib Java polyglot support (`#360`), opt-in `rule0 sync --install-hooks` (`#361`), and first-class `"cold_audit"` friction telemetry (`#369`) in PR #370.

### Added
- **Pure-Stdlib Java Polyglot Support (`rule0/_guard_layer_lex.py`, `rule0/_guard_layer_gravity.py`, `rule0/_guard_java.py`, `rule0/_guard_advise.py`, `rule0/guard.py`, `tests/test_java_support.py` — `#360`, PR #370):**
  - Extended comment/string/char/Java 15+ text block (`"""..."""`) lexing and Layer Gravity import extraction (`package`, `import [static]`, wildcard imports, intra-package sibling references, and `src/main/java` root discovery).
  - Added opt-in Java guard checks (`rule0.check_java_guard: true` or `".java"` in `spec.source_extensions`) enforcing `[JavaSilentSwallower]`, `[JavaBroadCatch]`, `[JavaHardcodedPath]`, and `[JavaSwallowedAssertion]` with tight catch-level waiver scoping and Javadoc header `ModuleLineBudget` waiver support across `--check`, `--check-diff`, `ratchet_caps`, and `locked_clean_paths`.
  - Extended JUnit `*Test.java`/`*Tests.java`/`*IT.java` discovery in `--advise` (suggesting `rule0 test-audit --junit-xml`) while gating Python-only mutation-worker advisories on non-Java test suites.
- **`rule0 sync --install-hooks` (`rule0/cli.py`, `tests/test_cli.py` — `#361`, PR #370):**
  - Installs missing Rule 0-managed `pre-commit`/`pre-push` hooks on repos with pre-existing `.agents/rule0.json` without modifying `.agents/rule0.json`, running fail-closed hook preflight before disk writes, supporting `--dry-run` and `--json` (`installed_hooks`/`refreshed_hooks`), and rejecting `--install-hooks` combined with `--skip-hooks`.

### Fixed
- **Cold-Audit Friction Telemetry (`rule0/_config_models.py`, `spec/capabilities/CAP-001.md`, `spec/contracts/CONTRACT-004-hook-protocols.md`, `tests/test_friction.py` — `#369`, PR #370):**
  - Added `"cold_audit"` to `VALID_FRICTION_SOURCES` and `VALID_FRICTION_TOOLS` so `rule0 review-pack --record-cold-audit` exits 0 when `friction_telemetry: true` is enabled and feeds `scorecard.py` S3 `cold_audit_catches`.

### Upgrade Notes
- **Backwards-compatible minor release (`2.3.14` → `2.4.0`):** Zero breaking CLI, config, or Python public API changes.
- **Recommended companion trio:** `pip install -U "rule0==2.4.0" "rule0-sdid==0.15.0" "rule0-poweruser==0.2.13" && rule0 sync --repo-root . --show-upgrade-notes`.

## 2.3.14 (2026-12-29)

Drop-in patch release adding single-pass multi-timestamp scorecard series computation (`build_scorecard_series()`) with preloaded Git/structural inputs and a per-series `plugin_series_cache` dict forwarded via `context["series_cache"]` (PR #368, supporting `rule0-poweruser#48` and `rule0-sdid#103`), and bumping `DEFAULT_POWERUSER_REF` to `v0.2.13`.

### Added
- **Single-Pass Scorecard Series & Plugin Series Cache (`rule0/scorecard.py`, `spec/capabilities/CAP-008.md`, `tests/test_scorecard.py` — PR #368):**
  - Added optional preloaded inputs (`preloaded_commits`, `preloaded_tags`, `preloaded_snapshot`, `preloaded_process_drift`, `preloaded_milestones`, `preloaded_lg_viols`) and `plugin_series_cache` to `build_scorecard()`.
  - Added `build_scorecard_series()` to evaluate multiple `as_of_timestamps` while running only one Git hunk/tag/structural/drift/milestone/layer-gravity scan and sharing one per-series `context["series_cache"]` dict with `Rule0Plugin.on_scorecard()` plugins (omitted on standalone `build_scorecard()` calls; zero global state).
- **Companion Workflow Pin (`enforcement/github-actions/rule0-issue-lifecycle.yml`):**
  - Bumped `DEFAULT_POWERUSER_REF` from `v0.2.12` to `v0.2.13`.

### Upgrade Notes
- **Drop-in patch release (`2.3.13` → `2.3.14`):** Zero breaking CLI, config, or Python public API changes (`build_scorecard()` defaults remain unchanged and `build_scorecard_series()` is strictly additive).
- **Recommended companion trio:** `pip install -U "rule0==2.3.14" "rule0-sdid==0.14.4" "rule0-poweruser==0.2.13" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.3.14`).

## 2.3.13 (2026-12-29)

Drop-in patch release adding Stage 3 (`s3_pre_main_catches`) to `rule0 scorecard`, fail-closed `S5` observability (`unmeasured | tag_heuristic_only | instrumented`) with typed `ScorecardConfig` and generalized `rule0 record-incident` CLI (`.agents/prod_incidents.jsonl`), `RELEASE_AND_DEPLOY.md` §9, upper-bounded `--as-of-utc` friction windowing, and `S0`/`S1` `tool == "spec"` deduplication (`#366`, PR #367), and bumping `DEFAULT_POWERUSER_REF` to `v0.2.12`.

### Added & Fixed
- **S3 Pre-`main` Stage, Fail-Closed S5 Observability, `rule0 record-incident` & S0/S1 Dedup (`rule0/scorecard.py`, `rule0/_guard_friction.py`, `rule0/review_pack.py`, `rule0/_config_models.py`, `rule0/config.py`, `rule0/cli.py`, `spec/schemas/rule0_config.schema.json`, `standards/RELEASE_AND_DEPLOY.md`, `spec/capabilities/{CAP-001,CAP-002,CAP-008}.md`, `tests/test_scorecard.py` — PR #367, closes #366):**
  - Partitioned friction log failures cleanly into `s0_spec_friction_failures` (`tool == "spec"`, fallback-only when no plugin already reports `s0_design_catches`), `s1_local_hook_blocks` (`s1_breakdown`), and `s3_pre_main_catches` (`review_pack`, `cold_audit`, `train`, plus GraphQL PR `CHANGES_REQUESTED`), and added `--as-of-utc` with upper-bounded friction windowing.
  - Added typed `ScorecardConfig` (`scorecard.prod_escape_labels`, `scorecard.deploy_tag_pattern`, `scorecard.incident_log_path` default `".agents/prod_incidents.jsonl"`), fail-closed `s5_observability` (returning `s5_prod_release_escapes: null` when unmeasured rather than a false `0`), fix-only rapid hotfix tag classification, generalized `rule0 record-incident` CLI, and `standards/RELEASE_AND_DEPLOY.md` §9.
- **Companion Workflow Pin (`enforcement/github-actions/rule0-issue-lifecycle.yml`):**
  - Bumped `DEFAULT_POWERUSER_REF` from `v0.2.11` to `v0.2.12`.

### Upgrade Notes
- **Drop-in patch release (`2.3.12` → `2.3.13`):** Zero breaking CLI, config, or Python public API changes (`scorecard` config section is opt-in and `.agents/prod_incidents.jsonl` is inactive until created).
- **Recommended adoption:** Create the `escape:prod` GitHub label and wire deployment rollback paths to `rule0 record-incident --kind deploy_rollback ...` so `rule0 scorecard` tracks S5 escapes fail-closed rather than reporting `unmeasured`.
- **Recommended companion trio:** `pip install -U "rule0==2.3.13" "rule0-sdid==0.14.3" "rule0-poweruser==0.2.12" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.3.13`).

## 2.3.12 (2026-12-29)

Drop-in patch release adding opt-in tarball bundle and `pyproject.toml` wheel import-closure guards (`rule0.bundle_manifests` and `rule0.check_package_import_closure`, `#364`, PR #365), fixing AST inline-vocabulary detection for `BinOp` (`|` / `+`), `.union()`, `Starred` unpacking, and multi-line `--check-diff` edits (`#362`, PR #363), streamlining cold-audit & `ssc` skill workflows, and bumping `DEFAULT_POWERUSER_REF` to `v0.2.11`.

### Added & Fixed
- **Opt-In Bundle & Package Import-Closure Guards (`rule0/_guard_bundle_closure.py`, `rule0/_config_models.py`, `rule0/config.py`, `rule0/guard.py`, `spec/schemas/rule0_config.schema.json`, `spec/capabilities/{CAP-001,CAP-002}.md`, `tests/test_bundle_closure.py` — PR #365, closes #364):**
  - Added pure-stdlib `rule0/_guard_bundle_closure.py` supporting `rule0.bundle_manifests` (`[BundleImportClosure]` verifying every top-level local import transitively reachable from declared tarball/upload bundle manifests is included in the bundle or `empty_inits`) and `rule0.check_package_import_closure: true` (`[PackageImportClosure]` verifying every top-level import reachable from `pyproject.toml` packaged modules is shipped in the wheel).
  - Strictly opt-in (`bundle_manifests: []`, `check_package_import_closure: false` by default) with zero impact on existing repositories until enabled.
- **Inline-Vocabulary AST Coverage & Multi-Line Diff Guard (`rule0/_guard_ast.py`, `rule0/guard.py`, `skills/rule0-diff-audit/SKILL.md`, `skills/session-shutdown-check/SKILL.md`, `standards/LOOKING_FOR_TROUBLE.md`, `CHANGELOG.md`, `tests/test_guard.py` — PR #363, closes #362):**
  - Extended `_guard_ast.py` inline-vocabulary extraction to resolve `BinOp` (`|` / `+`), `.union()` / `.update()`, `Starred` unpacking, and full multi-line `end_line` spans so `--check-diff` catches newly grown inline vocabularies when any line of a multi-line constant is touched.
  - Updated `rule0-diff-audit`, `session-shutdown-check`, and `LOOKING_FOR_TROUBLE.md` workflows to pair parallel PR CI with warm-worker Cold-Audit fix loops and evidence-backed advisory rollover, and scrubbed legacy consumer references from `CHANGELOG.md`.
- **Companion Workflow Pin (`enforcement/github-actions/rule0-issue-lifecycle.yml`):**
  - Bumped `DEFAULT_POWERUSER_REF` from `v0.2.10` to `v0.2.11`.

### Upgrade Notes
- **Drop-in patch release (`2.3.11` → `2.3.12`):** Zero breaking CLI, config, or Python public API changes (`rule0.bundle_manifests` and `rule0.check_package_import_closure` are opt-in and disabled by default).
- **Recommended adoption:** Enable `rule0.check_package_import_closure: true` in `.agents/rule0.json` for Python packages built from `pyproject.toml`, and configure `rule0.bundle_manifests` for repositories that assemble tarball/worker code bundles.
- **Recommended companion trio:** `pip install -U "rule0==2.3.12" "rule0-sdid==0.14.2" "rule0-poweruser==0.2.11" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.3.12`).

## 2.3.11 (2026-12-28)

Drop-in patch release introducing Error-to-Error-Class Generalization (`RULE0.md`), opt-in private packaging & PyPI publish guards (`DEC-024`, `#356`, PR #357, PR #358) with publish-guard hardening (`#359`), and the §7 Multi-Repo & Abstract/Concrete LFT Sweep Taxonomy (`standards/LOOKING_FOR_TROUBLE.md`, PR #359).

### Added & Fixed
- **Error-to-Error-Class Generalization & Opt-In Private Packaging Guards (`DEC-024` — `rule0/_guard_packaging.py`, `rule0/_config_models.py`, `rule0/config.py`, `rule0/guard.py`, `standards/RULE0.md`, `skills/rule0-diff-audit/SKILL.md`, `spec/decisions/DEC-024.md`, `spec/capabilities/{CAP-001,CAP-002}.md`, `spec/schemas/rule0_config.schema.json`, `tests/test_private_namespace_guard.py` — PR #358, PR #357, PR #359):**
  - Added Error-to-Error-Class Generalization guidance in `standards/RULE0.md` and opt-in fail-closed packaging guards: `rule0.private_package_prefix` (`[PrivateNamespaceGuard]`) and `rule0.forbid_public_pypi_publish` (`[PrivateRepoNoPyPI]`).
  - Hardened `_guard_packaging.py` in PR #359 to catch additional PyPI publish toolchains, workflow/script patterns, and escaping workflow symlinks with regression tests in `tests/test_private_namespace_guard.py`.
- **§7 Multi-Repo & Abstract/Concrete LFT Sweep Taxonomy (`standards/LOOKING_FOR_TROUBLE.md` — PR #359):**
  - Added Section 7 defining six specialized inter-component LFT sweep classes (Conformance Negative Calibration, Abstract-Purity & Inheritance Leak, Bidirectional Wire-Contract Fuzz, Cross-Layer Envelope Alignment, Fleet Supply-Chain & Upgrade Lifecycle, and Numerical & `NaN`-Immunity Boundary) with authoritative ownership mapping.

### Upgrade Notes
- **Drop-in patch release (`2.3.10` → `2.3.11`):** Zero breaking CLI, config, or Python public API changes. Both `rule0.private_package_prefix` and `rule0.forbid_public_pypi_publish` are opt-in (`null` / `false` by default).
- **Recommended companion trio:** `pip install -U "rule0==2.3.11" "rule0-sdid==0.14.1" "rule0-poweruser==0.2.10" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.3.11`).

## 2.3.10 (2026-12-28)

Drop-in patch release aligning Antigravity operator `Gemini Hydrogen` guidance with `>= 5 min` cache-wipe telemetry, adding linked-worktree CLI path and exact `sdid spec --repo-root . --context-for <path>` dispatch instructions to Mode B cold audits (`#352`, PR #353), updating `test_issue_lifecycle.py` to assert SemVer `>= v0.2.7` on `DEFAULT_POWERUSER_REF` (PR #354), and bumping `DEFAULT_POWERUSER_REF` to `v0.2.10`.

### Changed & Fixed
- **Operator Best Practices & Mode B Worktree Cold-Audit Guidance (`adapters/antigravity/OPERATOR_BEST_PRACTICES.md`, `skills/looking-for-trouble/SKILL.md` — PR #353, closes #352):**
  - Updated `OPERATOR_BEST_PRACTICES.md` Section 1 to recommend standalone `Gemini Neon` or `Gemini Carbon` for long-lived / `>= 5 min` sleeping tabs (noting `Gemini Hydrogen`'s `~32%` `>= 5 min` cold-wipe rate and reserving it for `< 3 min` quota-forced bursts).
  - Updated `skills/looking-for-trouble/SKILL.md` Mode B Step 1 to specify the exact `sdid spec --repo-root . --context-for <path>` subcommand and require passing resolved primary-checkout `rule0` / `sdid` executable paths inside linked Git worktrees.
- **Lifecycle Workflow Pin & Test Resilience (`enforcement/github-actions/rule0-issue-lifecycle.yml`, `tests/test_issue_lifecycle.py` — PR #354):**
  - Bumped `DEFAULT_POWERUSER_REF` from `v0.2.9` to `v0.2.10` and updated `test_lifecycle_workflow_template_security_syntax_and_level3_materialization` to verify SemVer `>= v0.2.7` instead of a stale hardcoded patch pin.

### Upgrade Notes
- **Drop-in patch release (`2.3.9` → `2.3.10`):** Zero breaking CLI, config, or Python public API changes.
- **Recommended companion trio:** `pip install -U "rule0==2.3.10" "rule0-sdid==0.13.4" "rule0-poweruser==0.2.10" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.3.10`).

## 2.3.9 (2026-12-28)

Drop-in patch release adding `.html` and `.css` support to `NON_PYTHON_ASSET_EXTENSIONS` (with generic basenames `index.html`, `styles.css`, `style.css`, `main.css`, and `app.css` requiring parent-directory or repo-root-anchored context) so targeted test selection covers static frontend templates and stylesheets (`#349`, PR #350), and bumping `DEFAULT_POWERUSER_REF` to `v0.2.9`.

### Added & Fixed
- **`.html` & `.css` Targeted Test Selection (`rule0/_guard_test_selection.py`, `spec/capabilities/CAP-002.md`, `tests/test_tree_pass_cache_and_asset_selection.py` — PR #350, closes #349):**
  - Added `.html` and `.css` to `NON_PYTHON_ASSET_EXTENSIONS` and generic basenames (`index.html`, `styles.css`, `style.css`, `main.css`, `app.css`) to `GENERIC_ASSET_BASENAMES` so distinctive templates/stylesheets match directly while generic basenames require multi-segment path context.
  - Bumped `DEFAULT_POWERUSER_REF` in `enforcement/github-actions/rule0-issue-lifecycle.yml` from `v0.2.8` to `v0.2.9`.

### Upgrade Notes
- **Drop-in patch release (`2.3.8` → `2.3.9`):** Zero breaking CLI, config, or Python public API changes.
- **Recommended companion trio:** `pip install -U "rule0==2.3.9" "rule0-sdid==0.13.3" "rule0-poweruser==0.2.9" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.3.9`).

## 2.3.8 (2026-12-27)

Drop-in patch release adding a fail-closed `HEAD^{tree}` guard/diff pass cache eliminating redundant full-repo scans across `pre-commit`, `pre-push`, `PreToolUse`, and `poweruser train` (`#344`), extending `_guard_test_selection` with a cached non-Python config/infra asset reverse-reference index and `rule0 select-tests` CLI (`#345`), and documenting GitHub `deleteBranchOnMerge` + `fetch.prune` onboarding hygiene (`#346`) (PR #347).

### Added & Fixed
- **Fail-Closed `HEAD^{tree}` Guard & Diff Pass Cache (`rule0/_guard_pass_cache.py`, `rule0/guard.py`, `rule0/plugins.py`, `rule0/_cli_harnesses.py`, `enforcement/git-hooks/pre-push`, `spec/capabilities/{CAP-001,CAP-002,CAP-008}.md`, `spec/contracts/CONTRACT-004-hook-protocols.md`, `tests/test_tree_pass_cache_and_asset_selection.py` — PR #347, closes #344):**
  - Added pure-stdlib `rule0/_guard_pass_cache.py` persisting 0-violation structural (`check`) and diff (`check_diff:<base_sha>`) pass entries atomically under `<git-common-dir>/rule0_guard_pass_cache.json` (LRU-capped at 32 entries, shared safely across linked worktrees), keyed on `(tree_sha, config_sha256, extra_checks_sha256, rule0_version, plugin_versions, python_version, check_mode)` via `get_plugin_cache_fingerprint()`.
  - Strictly fail-closed: never caches failing runs, bypasses on dirty working trees or untracked files in `scan_dirs` / outside `skip_dirs`, bypasses on `--no-cache`, and warns + falls back to a full scan on corrupt or symlinked cache files.
  - `pre-commit` (`--check --check-diff --staged`) stamps the staged tree SHA (`git write-tree`) strictly when disk matches the index 100%, so `pre-push` (`v6` managed and portable hooks), `PreToolUse`, and `poweruser train` short-circuit in `< 1s` and log `[Rule 0 Cache HIT: tree=<short_sha>]`.
- **Non-Python Asset Reverse-Reference Test Selection & `rule0 select-tests` (`rule0/_guard_test_selection.py`, `rule0/cli.py`, `rule0/test_audit.py`, `spec/capabilities/{CAP-002,CAP-008}.md`, `tests/test_tree_pass_cache_and_asset_selection.py` — PR #347, closes #345):**
  - Added a cached AST reverse-reference index (`<gitdir>/rule0_test_asset_index.json`) matching changed non-Python config/infra/spec assets (`.conf`, `.json`, `.yaml`, `.yml`, `.toml`, `.service`, `.timer`, `.sh`, `.mjs`, `.js`, etc.) across multiline `Path` joins, `os.path.join`, `.joinpath`, Path-constant bindings, and string literals while requiring parent-directory (or repo-root anchor) context for generic basenames (`README.md`, `package.json`, `config.json`).
  - Added `selection_reasons` provenance (`asset_path_ref:<relpath>`) and exposed `rule0 select-tests [--base-ref REF] [--test-dir DIR] [--pattern GLOB] [--paths-only] [--json]`.
- **Onboarding Branch Hygiene & Companion Workflow Pin (`skills/adopt-rule0/SKILL.md`, `enforcement/github-actions/rule0-issue-lifecycle.yml` — PR #347, closes #346):**
  - Added `gh repo edit --delete-branch-on-merge` and `git config --global fetch.prune true` recommendations to `skills/adopt-rule0/SKILL.md` (Step 4) and bumped `DEFAULT_POWERUSER_REF` from `v0.2.7` to `v0.2.8`.

### Upgrade Notes
- **Drop-in patch release (`2.3.7` → `2.3.8`):** Zero breaking CLI, config, or Python public API changes. Run `rule0 sync --repo-root .` after upgrading to refresh managed Git hooks to `v6` so `pre-push` reuses verified clean `HEAD^{tree}` pass stamps (`--no-cache` remains available for forced cold sweeps).
- **Recommended companion trio:** `pip install -U "rule0==2.3.8" "rule0-sdid==0.13.3" "rule0-poweruser==0.2.8" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.3.8`).

## 2.3.7 (2026-12-27)

Drop-in patch release fixing fail-closed Git diff hooks on newly initialized unborn-`HEAD` (0-commit) repositories (including SHA-256 Git repos) while keeping corrupt/non-git repos fail-closed (`#339`, PR #340), and updating `skills/session-shutdown-check/SKILL.md` to invoke canonical `poweruser worktree --primary-repo .` backed by a new `[SelfCheckCompanionCli]` self-check (`#341`, PR #342).

### Fixed & Added
- **Unborn-`HEAD` (0-Commit) Repository Support & Hardened Ref Validation (`rule0/config.py`, `rule0/guard.py`, `rule0/_guard_test_diff.py`, `spec/capabilities/{CAP-001,CAP-002}.md`, `tests/test_unborn_head_diff.py` — PR #340, closes #339):**
  - Added `GIT_EMPTY_TREE_SHA`, `GIT_EMPTY_TREE_SHA256`, `GIT_EMPTY_TREE_SHAS`, and `resolve_git_head_or_empty_tree(repo_root)` — returning `"HEAD"` when commits exist, computing the repository's matching empty-tree SHA strictly when inside a valid worktree whose symbolic `refs/heads/*` ref is genuinely unborn (`git show-ref --verify --quiet` exit `1`), and returning `"HEAD"` for non-git directories, detached/corrupt `HEAD`, or broken refs so callers fail closed.
  - Updated `_resolve_diff_base_ref()`, `compute_code_diff_sha256()`, `resolve_git_merge_base()`, `_file_has_code_diff_rule0_ok()`, and `find_untested_code_diff_files()` so `Stop` and `PreToolUse` (`git commit`) diff guards enforce all Rule 0 AST/Layer-Gravity/test-diff invariants on unborn-`HEAD` repos instead of crashing with exit `128`.
- **Canonical `poweruser worktree` CLI in `session-shutdown-check` & Companion CLI Parity Self-Check (`skills/session-shutdown-check/SKILL.md`, `scripts/rule0_self_checks.py`, `tests/test_self_checks.py`, `tests/test_cli.py` — PR #342, closes #341):**
  - Updated `skills/session-shutdown-check/SKILL.md` to invoke `poweruser worktree --primary-repo .` (matching `rule0-poweruser`'s read-only dry-run audit CLI).
  - Added `_check_companion_cli_invocations()` (`[SelfCheckCompanionCli]`) in `scripts/rule0_self_checks.py` validating `poweruser` CLI invocations across `skills/`, `standards/`, and `adapters/` statically and against live `poweruser.*.build_parser()` parsers when installed.
- **Refreshed `DEFAULT_POWERUSER_REF` in `enforcement/github-actions/rule0-issue-lifecycle.yml`:** Bumped default companion pin from `v0.2.6` to `v0.2.7`.

### Upgrade Notes
- **Drop-in patch release (`2.3.6` → `2.3.7`):** Zero breaking CLI, config, or Python public API changes.
- **Recommended companion trio:** `pip install -U "rule0==2.3.7" "rule0-sdid==0.13.1" "rule0-poweruser==0.2.7" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.3.7`).

## 2.3.6 (2026-12-27)

Drop-in patch release adding automatic `pyproject.toml` vs. `.github/workflows/rule0-*.yml` version-pin drift detection (`rule0 guard --advise` and opt-in fail-closed `rule0.check_workflow_version_pins: true`) and deduplicating `POWERUSER_REF` in `enforcement/github-actions/rule0-issue-lifecycle.yml` behind a single top-level `env.DEFAULT_POWERUSER_REF: "v0.2.6"` (`#336`, PR #337).

### Added & Fixed
- **Workflow-vs-`pyproject.toml` Version-Pin Drift Detector (`rule0/_guard_assets.py`, `rule0/_guard_advise.py`, `rule0/guard.py`, `rule0/_config_models.py`, `rule0/config.py`, `spec/schemas/rule0_config.schema.json`, `spec/capabilities/{CAP-001,CAP-002}.md`, `tests/test_workflow_pin_drift.py` — PR #337, closes #336):**
  - Added pure-stdlib `audit_workflow_version_pin_drift()` comparing exact `rule0==<ver>` and `rule0-poweruser==<ver>` pins in `pyproject.toml` (`[project].dependencies`, `[project.optional-dependencies]`, `[dependency-groups]`, and Poetry sections) against `.github/workflows/rule0-*.yml` / `.yaml` `rule0_ref` / `poweruser_ref` input defaults, `DEFAULT_RULE0_REF` / `DEFAULT_POWERUSER_REF` / `RULE0_REF` / `POWERUSER_REF` env defaults (including `${{ inputs.* || 'v...' }}`), `${RULE0_REF:-...}` / `${POWERUSER_REF:-...}` shell fallbacks, inline `with:` inputs, and `uses: rwalsh849/rule0*@<ref>` refs.
  - Cleanly ignores commit-SHA pins (`[0-9a-fA-F]{7,40}`), dynamic expressions (`${{ ... }}`, `$VAR`), comments, non-exact specifiers, symlinks, and explicit `# rule0-version-exempt` overrides.
  - Automatically surfaces drift in `rule0 guard --advise` as high-priority `actionable_followup` (`workflow_version_pin_drift`), and provides opt-in `rule0.check_workflow_version_pins: true` (default `false`) for fail-closed `[WorkflowVersionPinDrift]` enforcement in `rule0 guard --check`.
- **Single-Source-of-Truth `DEFAULT_POWERUSER_REF` in `rule0-issue-lifecycle.yml` (`enforcement/github-actions/rule0-issue-lifecycle.yml`, `tests/test_issue_lifecycle.py` — PR #337, closes #336):**
  - Replaced three duplicated `v0.2.5` defaults with a single workflow-level `env: DEFAULT_POWERUSER_REF: "v0.2.6"`, set `inputs.poweruser_ref.default: ""` referencing `env.DEFAULT_POWERUSER_REF`, and updated both `pr-issue-lifecycle` and `push-cleanup-stale-labels` jobs to `POWERUSER_REF="${POWERUSER_REF:-$DEFAULT_POWERUSER_REF}"` (tested on direct `pull_request`/`push` `POWERUSER_REF=""` paths).

### Upgrade Notes
- **Drop-in patch release (`2.3.5` → `2.3.6`):** Zero breaking CLI, config, or Python public API changes (`rule0.check_workflow_version_pins` defaults to `false`).
- **Recommended adoption:** Run `rule0 guard --advise` after upgrading to catch any drifted `.github/workflows/rule0-*.yml` version pins, optionally set `rule0.check_workflow_version_pins: true` in `.agents/rule0.json` for fail-closed CI enforcement, and refresh `.github/workflows/rule0-issue-lifecycle.yml` if copied into your repository.
- **Recommended companion trio:** `pip install -U "rule0==2.3.6" "rule0-sdid==0.12.1" "rule0-poweruser==0.2.6" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.3.6`).

## 2.3.5 (2026-12-27)

Drop-in patch release shipping P0–P2 cold-audit hardening — canonical `git diff` prefix/rename pinning across all diff guards, `git mv` boundary & Cold-Audit hardening, CI `base_ref` alias fallback fixes, restored `[SelfCheckUnusedConfigField]` + new `[SelfCheckCanonicalGitDiff]` / `[SelfCheckWorkflowStandalone]` self-checks, standalone GitHub Actions template fixes, schema `"const"` & attestation parity, hook venv `import rule0` probing, and compact `SPEC_INDEX.md` config hygiene (PR #334) — alongside codifying the universal **Test-Until-Failure & Honest-Harness Principle** across `RULE0.md`, `LOOKING_FOR_TROUBLE.md`, audit/onboarding skills, and `DOMAIN_PROBES.md` (`#332`, PR #333).

### Fixed & Added
- **P0 Canonical `git diff` Pinning Across All Diff Guards (`rule0/config.py`, `guard.py`, `_guard_layer_gravity.py`, `_guard_test_diff.py`, `_guard_test_selection.py`, `_guard_context.py`, `_review_pillars.py`, `_review_cold_audit.py`, `scorecard.py`, `tests/test_cold_audit_hardening.py` — PR #334):**
  - Added `build_canonical_git_diff_cmd()` pinning `core.quotepath=false`, `color.ui=false`, `color.diff=false`, `diff.noprefix=false`, `diff.mnemonicPrefix=false`, `diff.renames=false`, `--no-color`, `--no-ext-diff`, and `--no-renames` so user Git config preferences (`diff.noprefix=true`, `diff.mnemonicPrefix=true`, `diff.renames=true`) can never silently bypass Rule 0 diff guards, Cascading Layer Gravity, diff mutation testing, or scorecard churn classification.
- **P1 `git mv` Boundary & Cold-Audit Hardening + CI `base_ref` Alias Fallback (`rule0/_review_pillars.py`, `rule0/review_pack.py`, `rule0/_review_cold_audit.py` — PR #334):**
  - Pinned `diff.renames=false` in `collect_diff_name_status()` and added rename defense-in-depth inspecting `old_p` in `classify_boundary_hotspots()` and `evaluate_cold_audit_gate()`, preventing `git mv` bypasses of boundary escalation or enforced pre-merge Cold Audit.
  - Propagated resolved `eff_live_base_ref` (`origin/main`) into Pillar 1 & Pillar 2 recomputation during `verify_review_receipt()` when verifying locally built `base_ref="main"` receipts in CI clones containing `tests/`.
- **P1 Defense-Loop Self-Checks & Standalone Workflow Template Fixes (`scripts/rule0_self_checks.py`, `enforcement/github-actions/{rule0-review-pack,rule0-resolve-main,rule0-ci}.yml`, `.github/workflows/rule0-ci.yml`, `tests/test_self_checks.py` — PR #334):**
  - Restored `[SelfCheckUnusedConfigField]` to scan both `rule0/config.py` and `rule0/_config_models.py` (failing closed if `0` fields are discovered), and added `[SelfCheckCanonicalGitDiff]` and `[SelfCheckWorkflowStandalone]`.
  - Added `RULE0_DIR_IS_SET: ${{ inputs.rule0_path != null }}` in `rule0-review-pack.yml` and `|| '3.12'` fallbacks on `inputs.python_version` in `rule0-resolve-main.yml` and `rule0-ci.yml` so standalone workflow triggers work reliably.
- **P2 Schema `"const"` & Attestation Parity, Hook Venv Probing & Robustness (`rule0/_review_render.py`, `rule0/_review_cold_audit.py`, `rule0/_cli_harnesses.py`, `rule0/guard.py`, `rule0/_guard_context.py`, `rule0/_review_pillars.py`, `rule0/_guard_layer_lex.py` — PR #334):**
  - Enforced JSON Schema `"const"` in `_validate_node_against_schema()`, aligned `validate_cold_audit_attestation()` with `review_receipt.schema.json` (required `notes`, `additionalProperties: false`, hex patterns), probed `"import rule0"` before `exec` in Antigravity and managed Git hooks, made Stop-hook stamp writes atomic and `invocationNum` parsing non-throwing, applied multi-segment `skip_dirs` in `_review_pillars.py`, and compacted `spec/SPEC_INDEX.md` (`38 KB` → `3 KB`) via `plugins.sdid.spec.index_mode: "auto"`.
- **Universal Test-Until-Failure & Honest-Harness Principle (`standards/RULE0.md`, `standards/LOOKING_FOR_TROUBLE.md`, `skills/{looking-for-trouble,rule0-diff-audit,adopt-rule0}/SKILL.md`, `docs/agents/DOMAIN_PROBES.md` — PR #333, closes #332):**
  - Codified monotonic stress sweeps until failure, honest-harness non-masking + the **"Prove the Harness Can Fail"** negative calibration litmus test, default append-only ledger persistence, and simultaneous 4-rung Defense Ladder escalation across standards, cold-context audit gates, and onboarding probes.

### Upgrade Notes
- **Drop-in patch release (`2.3.4` → `2.3.5`):** Zero breaking CLI, config, or Python public API changes.
- **Refreshing GitHub Actions workflow templates & hooks:** Copy refreshed `enforcement/github-actions/{rule0-review-pack,rule0-resolve-main,rule0-ci}.yml` if using standalone workflow triggers, and run `rule0 sync --repo-root . --show-upgrade-notes` to refresh managed hooks with `"import rule0"` venv probing and materialized `RULE0.md` / `LOOKING_FOR_TROUBLE.md` standards.
- **Recommended companion trio:** `pip install -U "rule0==2.3.5" "rule0-sdid==0.12.1" "rule0-poweruser==0.2.6" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.3.5`).

## 2.3.4 (2026-12-27)

Drop-in patch release updating `review_receipt.schema.json`, `FALLBACK_REVIEW_RECEIPT_SCHEMA`, Markdown receipt rendering, and `--verify-receipt` tamper checks so `rule0 review-pack` validates `pillar_design.co_amendment_prompts` and `decision_co_amendment_check` attention hotspots emitted by `rule0-sdid==0.12.0` (`#328`, PR #329).

### Fixed
- **SDID `0.12.0` Co-Amendment Prompt & Hotspot Receipt Schema Support (`spec/schemas/review_receipt.schema.json`, `rule0/_review_render.py`, `rule0/_review_pillars.py`, `rule0/review_pack.py`, `spec/capabilities/CAP-009.md`, `tests/test_review_pack.py`, `tests/test_plugins.py` — PR #329, closes #328):**
  - Added optional `pillar_design.co_amendment_prompts` (`decision_id`, `decision_path`, `untouched_capabilities[{id, path}]`, `untouched_companion_refs`, `message`, with `additionalProperties: false`) to both `spec/schemas/review_receipt.schema.json` and `FALLBACK_REVIEW_RECEIPT_SCHEMA`.
  - Added `"decision_co_amendment_check"` to `_ATTENTION_HOTSPOT_KINDS`, `attention_hotspots[].kind`, and `HOTSPOT_KIND_PRIORITY`.
  - Rendered non-empty `co_amendment_prompts` in the 3-Pillar summary row and Pillar 1 advisory section of Markdown receipts (leaving empty prompt arrays silent), and enforced fail-closed `[ReceiptTampered]` verification on `pillar_design.co_amendment_prompts` in `verify_review_receipt()`.
  - Added live `rule0-sdid` (Profile A) and standalone plugin-isolated (Profile B) regression tests verifying canonical/fallback schema parity, Markdown rendering, `--verify-receipt`, tamper rejection, and negative schema checks.

### Upgrade Notes
- **Drop-in patch release (`2.3.3` → `2.3.4`):** Zero breaking CLI, config, or Python public API changes. Resolves `[ReceiptSchema]` failures when running `rule0 review-pack` alongside `rule0-sdid==0.12.0`.
- **Recommended companion trio:** `pip install -U "rule0==2.3.4" "rule0-sdid==0.12.0" "rule0-poweruser==0.2.5" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.3.4`).

## 2.3.3 (2026-12-27)

Drop-in patch release hardening PR-body cold-audit parsing in `rule0-review-pack.yml` (`#323`), allowing `--verify-receipt` to ignore untracked `rule0.skip_dirs` runtime directories (`#325`), strengthening `ssc` multi-worktree audits (`#324`), documenting Antigravity `v2.43.0+` Workspace Trust / `Needs review` hook guards (`#320`), updating companion `start-sdlc-session` doc pointers (`#321`), and bumping `rule0-issue-lifecycle.yml`'s default `poweruser_ref` to `v0.2.5` (closing-keyword-only `sync-pr-issues` symmetry).

### Fixed & Added
- **Unified BOM/CR PR-Body Parser & `[ColdAuditParseError]` Fail-Fast (`enforcement/github-actions/rule0-review-pack.yml`, `tests/test_pre_merge_cold_audit.py` — PR #326, closes #323):**
  - Removed the duplicate POSIX `grep -Eq` pre-filter and unified PR-body detection into a single unconditional Python pass normalizing UTF-8 BOM (`\ufeff`), CRLF, and bare CR (`\r`), emitting explicit `[ColdAuditParseError]` diagnostics (with unset-safe `$GITHUB_STEP_SUMMARY` guards) on malformed standalone cold-audit attestation blocks.
- **`--verify-receipt` Untracked `rule0.skip_dirs` Filtering (`rule0/_review_pillars.py`, `rule0/review_pack.py`, `spec/capabilities/CAP-009.md`, `tests/test_review_pack.py`, `tests/test_pre_merge_cold_audit.py` — PR #326, closes #325):**
  - Ignored untracked (`??`) working-tree entries exclusively inside configured `rule0.skip_dirs` during `--verify-receipt`, `build_review_receipt()`, and `--record-cold-audit`, while continuing to fail closed (`[ReceiptDirtyTree]`) on any tracked/staged edit, untracked file outside `skip_dirs`, directory symlink matching `skip_dirs`, `os.walk` `OSError`, or POSIX literal-backslash filename spoofing.
- **Multi-Worktree `ssc` Audits & Antigravity `v2.43.0+` Docs (`skills/session-shutdown-check/SKILL.md`, `adapters/antigravity/OPERATOR_BEST_PRACTICES.md`, `skills/adopt-rule0/SKILL.md`, `HARNESS_INTEGRATION.md`, `spec/decisions/DEC-017.md`, `tests/test_cli.py` — PR #326, closes #320, #321, #324):**
  - Upgraded `ssc` §2 and the Next-Session Handoff Prompt to inspect every linked worktree via `git worktree list --porcelain`, cross-check `poweruser worktree --repo-root . audit`, surface non-`main` primary checkouts, and print the explicit `Active Worktree Path:`.
  - Documented Antigravity `v2.43.0+` Workspace Trust (`Restricted Mode`), plugin-sync `Needs review` hook pauses, global `plugins.json` worktree coverage, and companion `rwalsh849/rule0-poweruser` skill paths.
- **Coordinated `rule0-poweruser v0.2.5` Lifecycle Alignment (`enforcement/github-actions/rule0-issue-lifecycle.yml`, `tests/test_issue_lifecycle.py`):**
  - Bumped default `poweruser_ref` to `v0.2.5` so `sync-pr-issues` and `cleanup-merged-issues` operate symmetrically on closing-keyword references (`Closes`/`Fixes`/`Resolves #<N>`), leaving informational `Refs #<N>` untouched.

### Upgrade Notes
- **Drop-in patch release (`2.3.2` → `2.3.3`):** Zero breaking CLI, config, or Python public API changes.
- **Refreshing GitHub Actions workflow templates:** Update copied `.github/workflows/rule0-review-pack.yml` (unified BOM/CR parser + `[ColdAuditParseError]`) and `.github/workflows/rule0-issue-lifecycle.yml` (default `poweruser_ref: "v0.2.5"` — non-closing `Refs #<N>` mentions are no longer labeled `pr-open:*` or blocked by `blocked`/`needs-decision`).
- **Recommended companion trio:** `pip install -U "rule0==2.3.3" "rule0-sdid==0.12.0" "rule0-poweruser==0.2.5" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.3.3`).

## 2.3.2 (2026-12-26)

Drop-in patch release fixing Antigravity `.agents/hooks.json` `.venv`/worktree binary & repository-root resolution (`#317`) and preventing Linux `MAX_ARG_STRLEN` (`E2BIG`) failures in `enforcement/github-actions/rule0-issue-lifecycle.yml` on large (> 128 KiB) PR bodies (`#314`, coordinated with `rule0-poweruser v0.2.3`).

### Fixed
- **Antigravity `.agents/hooks.json` `.venv`/Worktree & Repo-Root Resolution (`rule0/_cli_harnesses.py`, `spec/capabilities/CAP-008.md`, `tests/test_pre_read_hook.py` — PR #318, closes #317):**
  - Replaced bare `"rule0 guard --repo-root ."` with `build_antigravity_guard_command()`, emitting a POSIX `sh`-compatible command (preserving `"rule0 guard"`) that resolves `ROOT` via `git rev-parse --show-toplevel` (with a non-git `.agents/` parent fallback) and `COMMON_ROOT` via `git -C "$ROOT" rev-parse --git-common-dir` so hooks invoked from `cwd=.agents/` under minimal `PATH` always target the repository root and never write transient baseline files into `.agents/`.
  - Respected configured `venv_candidates` from `.agents/rule0.json` across worktree-local and primary-repo virtualenvs (with fail-closed validation and `shlex.quote` escaping) before falling back to `PATH`, user/Homebrew bins, and venv `python -m rule0.cli`.
  - Upgraded legacy bare `"rule0 guard --repo-root ."` and previously generated managed commands in-place during `rule0 sync --harness antigravity` across `PreInvocation`, `PreToolUse`, and `Stop`, while preferring recognized guard items so preceding non-guard sibling hooks and custom user wrappers are preserved intact.
- **Avoid Linux `E2BIG` (`MAX_ARG_STRLEN`) in `rule0-issue-lifecycle.yml` (`enforcement/github-actions/rule0-issue-lifecycle.yml`, `enforcement/github-actions/rule0-review-pack.yml`, `tests/test_issue_lifecycle.py` — PR #318, closes #314):**
  - Removed `PR_BODY` and `PR_TITLE` from `env:` in `enforcement/github-actions/rule0-issue-lifecycle.yml`, validated `$GITHUB_EVENT_PATH` fail-closed (non-empty regular non-symlink file), passed `--github-event-path "$GITHUB_EVENT_PATH"` to `poweruser-queue sync-pr-issues`, and updated default `poweruser_ref` to `v0.2.3`.
  - Documented in `enforcement/github-actions/rule0-review-pack.yml` that PR bodies only need the compact `<!-- rule0-cold-audit-attestation:begin -->` block (~500 bytes) when CI assembles the full receipt automatically.

### Upgrade Notes
- **Drop-in patch release (`2.3.1` → `2.3.2`):** Zero breaking CLI, config, or Python public API changes.
- **Refreshing Antigravity `.agents/hooks.json`:** Run `rule0 sync --repo-root . --harness antigravity --show-upgrade-notes` to upgrade legacy bare `"rule0 guard --repo-root ."` entries in-place to the `.venv`/worktree/repo-root resolver (custom user wrapper commands are preserved untouched).
- **Updating `rule0-issue-lifecycle.yml`:** Copy the refreshed `enforcement/github-actions/rule0-issue-lifecycle.yml` template (or drop `PR_BODY`/`PR_TITLE` from `env:`, pass `--github-event-path "$GITHUB_EVENT_PATH"`, and bump `poweruser_ref` to `v0.2.3`).
- **Recommended companion trio:** `pip install -U "rule0==2.3.2" "rule0-sdid==0.11.1" "rule0-poweruser==0.2.3" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.3.2`).

## 2.3.1 (2026-12-26)

Drop-in patch release wiring Antigravity read-tool `PreToolUse` matchers and managed `.agents/hooks.json` sync for `rule0.pre_read_hook`, attributing Git `pre-commit` / `pre-push` friction events via `RULE0_FRICTION_SOURCE`, adding `RULE0_DISABLE_TELEMETRY=1` suppression for hermetic tests, and logging non-blocking `test_audit` budget warnings with `outcome="advisory"` (PR #315).

### Added & Fixed
- **Antigravity Read-Tool `PreToolUse` Matchers & Managed `.agents/hooks.json` Sync (`adapters/antigravity/hooks.json`, `rule0/_cli_harnesses.py`, `rule0/cli.py`, `spec/capabilities/CAP-008.md`, `tests/test_pre_read_hook.py` — PR #315):**
  - Added all 7 Antigravity read tools (`read_file`, `view_file`, `grep_search`, `find_by_name`, `list_dir`, `view_file_outline`, `view_code_item`) to `adapters/antigravity/hooks.json` (still zero-overhead when `rule0.pre_read_hook` is `false`).
  - Added `build_antigravity_hook_entries()`, `parse_and_validate_antigravity_hooks()`, and non-clobbering `merge_antigravity_hooks()` wired into `rule0 init` / `rule0 sync --harness antigravity` (preserving unrelated hook groups, custom matchers, and custom wrapper commands, and failing closed on corrupt JSON).
- **Git Hook `RULE0_FRICTION_SOURCE` Attribution & `RULE0_DISABLE_TELEMETRY=1` (`rule0/_config_models.py`, `rule0/_config_friction.py`, `rule0/_guard_friction.py`, `rule0/_cli_harnesses.py`, `enforcement/git-hooks/{pre-commit,pre-push}`, `spec/contracts/CONTRACT-004-hook-protocols.md`, `tests/test_friction.py` — PR #315):**
  - Added `"pre_push"` to `VALID_FRICTION_SOURCES`, bumped managed Git hooks to `v5`, and exported `RULE0_FRICTION_SOURCE` (`pre_commit` / `pre_push`) in managed and portable Git hooks.
  - Honored `RULE0_DISABLE_TELEMETRY=1` in `is_friction_telemetry_enabled()` and `record_hook_block()` so hermetic test suites and programmatic wrappers emit zero friction writes.
- **`test_audit` Advisory Outcome Logging (`rule0/test_audit.py`, `tests/test_friction.py` — PR #315):**
  - Logged `outcome="advisory"` (instead of `"pass"`) when `test_audit` exits `0` with non-blocking warning codes (such as `TestCaseRegression` / `TestCaseBudgetExceeded`) so `rule0 stats` surfaces timing drift clearly without distorting core pass/fail rates.

### Upgrade Notes
- **Drop-in patch release (`2.3.0` → `2.3.1`):** Zero breaking CLI, config, or Python public API changes.
- **Activating Antigravity `pre_read_hook` & `v5` Git hooks:** Run `rule0 sync --repo-root . --harness antigravity --show-upgrade-notes` to create/update `.agents/hooks.json` and refresh managed `.git/hooks/{pre-commit,pre-push}` to `v5`.
- **Suppressing telemetry in hermetic test suites:** Set `os.environ.setdefault("RULE0_DISABLE_TELEMETRY", "1")` in `conftest.py` (paired with `rule0-sdid==0.11.1`).
- **Recommended companion trio:** `pip install -U "rule0==2.3.1" "rule0-sdid==0.11.1" "rule0-poweruser==0.2.2" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.3.1`).

## 2.3.0 (2026-12-26)

Minor feature release pinning canonical `git diff` settings in `compute_commit_range_diff_sha256` (`#311`), adding an opt-in, default-off, strictly non-blocking `PreToolUse` read-tool observability seam + `rule0 stats` spec-gap telemetry summary (`#310`, paired with `rule0-sdid v0.11.0`), and hardening all Pre-Release Zero-Context Cold Audit findings.

### Fixed
- **Canonical Environment-Invariant `diff_sha256` (`rule0/_review_pillars.py`, `spec/capabilities/CAP-009.md`, `tests/test_pre_merge_cold_audit.py` — PR #312, closes #311):**
  - Pinned `-c core.quotepath=false -c color.ui=false -c color.diff=false -c diff.algorithm=myers -c diff.mnemonicPrefix=false -c diff.noprefix=false -c diff.renames=false -c diff.indentHeuristic=true` and `-O <devnull> --no-color --no-ext-diff --no-textconv --full-index --no-renames --submodule=short --inter-hunk-context=0 --binary -U3` inside `compute_commit_range_diff_sha256()` so cold-audit attestations and PR review receipts produce identical `diff_sha256` hashes across developer clones (`core.abbrev=8+`, custom `~/.gitconfig`) and fresh CI clones (`core.abbrev=7`).

### Added
- **Opt-In Non-Blocking `PreToolUse` Read-Tool Seam & Spec-Gap Telemetry Summary (`rule0/_config_models.py`, `rule0/config.py`, `rule0/plugins.py`, `rule0/_guard_assets.py`, `rule0/_cli_harnesses.py`, `rule0/guard.py`, `rule0/_guard_friction.py`, `rule0/_guard_advise.py`, `skills/session-shutdown-check/SKILL.md`, `skills/process-drift-audit/SKILL.md`, `tests/test_pre_read_hook.py` — PR #312, closes #310):**
  - Added opt-in `rule0.pre_read_hook: bool = False` (default off with zero plugin overhead when disabled; fail-closed config validation) and wired `build_claude_hook_entries(include_pre_read=...)` / `merge_claude_settings()` to register the `Read|Grep|Glob` `PreToolUse` matcher strictly when opted in.
  - Added `Rule0Plugin.on_read_tool_use(repo_root, config, payload)` and strictly non-blocking `run_plugin_read_tool_use()` (always returns `decision: "allow"`, ignores plugin denies, fails open with an explicit stderr warning on `PluginLoadError`/`ConfigError`/`ValueError`/`OSError`, and formats Claude Code `hookSpecificOutput.additionalContext` allow payloads cleanly).
  - Added `"advisory"` to `VALID_FRICTION_OUTCOMES` (excluded from core pass/block/fail & thrash math), integrated metadata-only `load_spec_gap_summary()` (`<common_gitdir>/rule0_spec_gaps.jsonl`, symlink-safe) into `rule0 stats` / `build_friction_report()`, registered `sdid_backfill_gap` and `sdid_prose_code_ref_hygiene` in `_guard_advise.py`, and added the §1 Code-Fallback Spec Gap check to `session-shutdown-check` and `process-drift-audit`.

### Upgrade Notes
- **Drop-in minor release (`2.2.0` → `2.3.0`):** Zero breaking CLI, config, or Python public API changes. `rule0.pre_read_hook` defaults to `false` with zero runtime overhead on existing repos.
- **Cold-audit attestation parity (`#311`):** Because `compute_commit_range_diff_sha256()` now passes `--full-index` and pinned diff flags, any in-flight PR with a cold-audit attestation sealed under `v2.2.0` should re-seal its attestation after upgrading CI to `v2.3.0`.
- **Opting into Design-First Q&A read-tool advisories:** Pair `rule0==2.3.0` with `rule0-sdid==0.11.0`, set `"rule0": {"pre_read_hook": true}` and `"plugins": {"sdid": {"spec": {"spec_gap_telemetry": true}}}` in `.agents/rule0.json`, and run `rule0 sync --repo-root . --show-upgrade-notes` to register the `Read|Grep|Glob` hook entry in `.claude/settings.json`.
- **Recommended companion pair:** `pip install -U "rule0==2.3.0" "rule0-sdid==0.11.0" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.3.0`).

## 2.2.0 (2026-12-26)

Minor feature release adding rich actionable `--advise` follow-up grouping & opt-in `--check-tracker` orphan detection (`#306`), upgrading `Rule0ContextAdvisory` to a multi-signal quota-burn advisor (`#307`), and hardening all Pre-Release Zero-Context Cold Audit findings.

### Added
- **Rich Actionable `--advise` Follow-Ups, Full Exemption Cluster Breakdowns & Opt-In `--check-tracker` (`rule0/_guard_advise.py`, `rule0/guard.py`, `skills/upgrade-rule0/SKILL.md`, `skills/process-drift-audit/SKILL.md`, `tests/test_process_drift.py` — PR #308, closes #306):**
  - Expanded `clustered_exemption_harvest` in `rule0/_guard_advise.py` to report every `>= cluster_min_files` `# rule0-ok:` cluster with occurrence count, file count, sorted repo-relative file paths, and extracted `#<N>` `referenced_issues` in both `--advise --json` and human-readable `--advise` output while keeping `build_process_drift_inventory()` strictly path-free (`metadata_only: True`) per `DEC-023`.
  - Classified all `--advise` recommendations into `actionable_followup` vs. `config_opt_in` (including companion `rule0-sdid` v0.10.0 advisories) and grouped human-readable `rule0 guard --advise` output under **Actionable Burn-Down / Hygiene Follow-Ups** vs. **Config Opt-Ins**.
  - Added strictly opt-in, read-only `rule0 guard --advise --check-tracker` (offline-safe default `False`, never executed on `--check`/`--check-diff`/CI hot paths) to query `gh` for `CLOSED` tracking issues (`orphaned_closed_issue_exemptions`) and open `blocked` governance issues citing older `rule0` / `rule0-sdid` versions (`stale_blocked_governance_issues`, comparing each package strictly against its own version and bailing out cleanly on `gh` timeouts/auth errors).
  - Updated `skills/upgrade-rule0/SKILL.md` and `skills/process-drift-audit/SKILL.md` to present grouped actionable follow-ups with tracker deduplication before proposing new issues.
- **Multi-Signal `Rule0ContextAdvisory` v2 (`rule0/_guard_context.py`, `rule0/_config_models.py`, `rule0/config.py`, `spec/schemas/rule0_config.schema.json`, `tests/test_guard_context_advisory.py` — PR #308, closes #307):**
  - Upgraded `evaluate_preinvocation_context_advisory()` to score 4 quota-burn signals per `conversationId`: (1) rolling cache hit rate (warm high-context boundary hint vs. cold-cache thrash alert), (2) idle-gap / KV-TTL cliff detection (suppressing redundant mid-burst nags while warning on `>= 150k` resumes past the KV TTL), (3) weighted burn (`uncached + alpha * cached`) & break-even horizon vs. a fresh single-model tab, and (4) boundary-aware hysteresis cooldown (firing on regime escalation, watermark crossing, or Git `HEAD` commit boundary) with graceful scalar-watermark fallback when cache/timestamp metadata is absent.
  - Added 5 validated `.agents/rule0.json` knobs (`rule0.context_cache_hit_warn_floor`, `rule0.context_cache_hit_warm_floor`, `rule0.context_idle_ttl_minutes`, `rule0.context_cached_token_weight`, `rule0.context_advisory_cooldown_turns`) in `Rule0Config` and `spec/schemas/rule0_config.schema.json`.
  - Hardened Probe 9 numeric parsing (`safe_finite_float` guards against `>308`-digit JSON integer `OverflowError`, cross-platform pre-1970 ISO timestamp guards) and confined `.git/HEAD` symbolic ref reads strictly under `<gitdir>/refs/`.

### Upgrade Notes
- **Drop-in minor release (`2.1.2` → `2.2.0`):** Zero breaking CLI, config, or Python public API changes. All 5 new `rule0.context_*` knobs carry conservative defaults and fail open gracefully to the existing scalar watermark when telemetry is absent.
- **New opt-in CLI flag (`#306`):** Run `rule0 guard --repo-root . --advise --check-tracker` interactively when online to surface closed-issue exemption orphans and stale `blocked` governance issues (default remains 100% offline/read-only).
- **Recommended companion pair:** Pair `rule0==2.2.0` with `rule0-sdid==0.10.0` and `rule0-poweruser==0.2.1` (`pip install -U "rule0==2.2.0" "rule0-sdid==0.10.0" && rule0 sync --repo-root . --show-upgrade-notes`, or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.2.0`).

## 2.1.2 (2026-12-26)

Drop-in patch release hardening PR Review Pack receipt detection & GitHub 65 KB body/comment limits (`#300`, `#303`), splitting all five `>1,500`-LOC core modules below `1,200` LOC (`#288`), completing migration of the Level-3 `start-sdlc-session` Antigravity skill to `rule0-poweruser` (`#287`), and adding empirical benchmark links to `README.md` (`#299`).

### Fixed
- **Standalone-Line Anchored Receipt Markers, Compact Cold-Audit Attestation Block & 60 KB PR Comment Guard (`rule0/_review_render.py`, `.github/workflows/ci.yml`, `enforcement/github-actions/rule0-review-pack.yml`, `spec/capabilities/CAP-009.md`, `tests/test_pre_merge_cold_audit.py` — PR #304, closes #300, #303):**
  - Anchored PR-body receipt detection in both workflows to standalone marker lines (`^[[:space:]]*<!-- rule0-review-receipt:begin -->[[:space:]]*$`) and updated `extract_receipt_payload_from_text()` to match standalone lines (CRLF-safe), preventing inline/backticked prose mentions from false-triggering `--verify-receipt`.
  - Added compact standalone `<!-- rule0-cold-audit-attestation:begin -->` / `<!-- rule0-cold-audit-attestation:end -->` extraction (`extract_cold_audit_attestation_from_text()`) so large hub-node PRs under `cold_audit_policy: "enforce"` stay well below GitHub's 65,536-character PR body cap.
  - Added a `60,000`-character sticky PR comment guard (`render_pr_comment_card()` + inline workflow guard in `rule0-review-pack.yml`) omitting raw `<details>` JSON on oversized receipts while keeping the full human review card and pointing to `$GITHUB_STEP_SUMMARY`.

### Changed
- **Core Module Decomposition Below `1,200` LOC (`rule0/_guard_test_quality.py`, `rule0/_guard_test_mocks.py`, `rule0/_guard_test_diff.py`, `rule0/config.py`, `rule0/_config_models.py`, `rule0/_config_layer_gravity.py`, `rule0/_config_friction.py`, `rule0/_guard_test_mutation.py`, `rule0/_guard_mutation_select.py`, `rule0/_guard_layer_gravity.py`, `rule0/_guard_layer_lex.py`, `rule0/cli.py`, `rule0/_cli_harnesses.py`, `spec/` — PR #302, closes #288):**
  - Split all 5 oversized core modules into cohesive single-responsibility internal helpers (`<= 1,105` LOC each) with zero public API or test regressions.
- **Moved Level-3 `start-sdlc-session` Skill to `rule0-poweruser` (`adapters/antigravity/skills/start-sdlc-session/SKILL.md`, `HARNESS_INTEGRATION.md` — PR #301, closes #287):**
  - Removed the Level-3 `/swarm` rolling-train playbook from core `rule0` now that it lives in `rwalsh849/rule0-poweruser` (`>= 0.2.1`).
- **Empirical Evidence README Summary (`README.md` — PR #299):**
  - Added a concise **Why Mechanical Guardrails & Specs? (Empirical Evidence)** section linking to the open-source harnesses and anonymized `144`-run effort & `64`-run SDID ablation reports in `rwalsh849/rule0-poweruser/benchmarks/`.

### Upgrade Notes
- **Drop-in patch release (`2.1.1` → `2.1.2`):** Zero breaking CLI, config, or Python public API changes.
- **Level-3 Antigravity `/swarm` operators (`#287`):** `adapters/antigravity/skills/start-sdlc-session/SKILL.md` now lives in companion [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (`v0.2.1+`).
- **Review Pack workflow consumers (`#300`, `#303`):** Refresh any local copy of `enforcement/github-actions/rule0-review-pack.yml` from `v2.1.2` (or reference `@v2.1.2`) to get standalone-line receipt detection, compact cold-audit attestation support, and the `60,000`-char PR comment guard.
- Upgrade via `pip install -U "rule0==2.1.2" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.1.2`). Pair with `rule0-sdid==0.9.2` and `rule0-poweruser==0.2.1`.

## 2.1.1 (2026-12-26)

Drop-in patch release fixing `enforcement/github-actions/rule0-review-pack.yml` under `cold_audit_policy: "enforce"` (`#295`) and enhancing `rule0 guard --advise` + `skills/upgrade-rule0/SKILL.md` to surface all applicable disabled opt-in capabilities in deterministic priority order (`#294`).

### Fixed
- **PR-Body Cold-Audit Attestation Extraction & Detached `PR_HEAD_SHA` Evaluation in `rule0-review-pack.yml` (`enforcement/github-actions/rule0-review-pack.yml`, `rule0/_review_cold_audit.py`, `rule0/review_pack.py`, `tests/test_pre_merge_cold_audit.py` — PR #296, closes #295):**
  - Updated `rule0-review-pack.yml` to fetch the PR body and create the detached `$PR_HEAD_SHA` worktree upfront (avoiding GitHub Actions' synthetic `refs/pull/<N>/merge` commit), extract any embedded `cold_audit.attestation` from the PR-body receipt and pass `--cold-audit-attestation`, and capture exit codes so `$GITHUB_STEP_SUMMARY` and sticky PR comments always surface failure details (`MISSING_ATTESTATION`, `[ColdAuditStale]`, tamper errors) before failing closed.
  - Added `normalize_base_ref_branch()` (`main` ↔ `origin/main`) in `rule0/_review_cold_audit.py` and `rule0/review_pack.py` so attestations and receipts sealed locally against `main` verify cleanly in CI against `origin/main` while still requiring exact `git_head_sha`, `merge_base_sha`, `diff_sha256`, and branch-name parity.

### Added
- **Priority-Ordered Complete Opt-In Discovery in `--advise` & `upgrade-rule0` (`rule0/_guard_advise.py`, `rule0/guard.py`, `skills/upgrade-rule0/SKILL.md`, `tests/test_guard.py` — PR #297, closes #294):**
  - Removed the `"at most 3"` cap in `skills/upgrade-rule0/SKILL.md` (Steps 3 & 4) so upgrade workflows present all applicable opt-in capabilities in priority order without auto-enabling gates.
  - Added repo-signal-gated advisories for `unsafe_path_strip_guard` (`rule0.check_unsafe_path_strip`), `pre_merge_cold_audit` (`rule0.cold_audit_policy`), `test_audit_mutation_workers` (`test_audit.mutation_workers`), and `poweruser_config_migration` (legacy top-level `queue`/`train`/`worktree` keys → `plugins.poweruser`), attached explicit `priority` (`"high"` | `"medium"` | `"low"`) + `priority_rank` metadata across core and `Rule0Plugin.on_advise()` recommendations, and sorted deterministically by `(priority_rank, level, id)`.

### Upgrade Notes
- **Drop-in patch release (`2.1.0` → `2.1.1`):** Zero breaking CLI, config, or schema changes.
- Consumers using `cold_audit_policy: "enforce"` with a local copy of `enforcement/github-actions/rule0-review-pack.yml` should refresh it from `v2.1.1` (or reference `v2.1.1`).
- Upgrade via `pip install -U "rule0==2.1.1" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.1.1`). Pair with `rule0-sdid==0.9.1` and `rule0-poweruser==0.2.0`.

## 2.1.0 (2026-12-26)

Opt-in risk-triggered pre-merge Diff-Scoped Cold Audit with commit-bound attestations (`#289`), 0-token `[UnsafePathLstrip]` AST guard, thinned plugin-owned Level-3 config (`#286`), trimmed `< 8 KB` Level-1 `README.md` front door (`#285`), and Pre-Release Zero-Context Cold-Audit hardening.

### Added
- **Risk-Triggered Pre-Merge Diff-Scoped Cold Audit & Commit-Bound Attestations (`rule0/_review_cold_audit.py`, `rule0/review_pack.py`, `rule0/_review_render.py`, `rule0/plugins.py`, `rule0/config.py`, `spec/schemas/review_receipt.schema.json`, `skills/looking-for-trouble/SKILL.md`, `standards/RELEASE_AND_DEPLOY.md` §7 — PR #292, closes #289):**
  - Added opt-in `rule0.cold_audit_policy` (`"off"` | `"advise"` | `"enforce"`, default `"off"`), `rule0.cold_audit_min_prod_loc` (`int >= 1`, default `200`), `rule0.cold_audit_trigger_globs`, and `Rule0Plugin.on_cold_audit_triggers` / `run_plugin_cold_audit_triggers()` so `rule0 review-pack` deterministically detects high-risk PR diffs (large production LOC, new production modules, high-risk globs including deletions, new `# rule0-ok:` exemptions, and boundary/security/CI/hazard hotspots).
  - Added `--record-cold-audit <path>`, `--cold-audit-attestation <path>`, `--p0-findings <N>`, `--p1-findings <N>`, and `--auditor-notes <text>` on `rule0 review-pack`, sealing commit- and diff-SHA-256-bound attestations that fail closed on tampering, open `P0`/`P1` findings, base-ref mismatch, or any subsequent commit.
  - Added Mode B (Diff-Scoped Cold Audit) to `skills/looking-for-trouble/SKILL.md` and documented the 3-tier cold-audit cadence in `standards/RELEASE_AND_DEPLOY.md` §7.
- **0-Token `[UnsafePathLstrip]` AST Guard (`rule0/_guard_ast.py`, `rule0/_guard_advise.py`, `rule0/guard.py`, `rule0/config.py` — PR #292, closes #289):**
  - Added opt-in `rule0.check_unsafe_path_strip` (default `false`; dogfooded `true` in `rule0` itself) flagging `.lstrip(...)` and `.strip(...)` calls with character sets combining `.` and `/` or `\\` that silently corrupt dot-directories (`.github/`, `.agents/`), plus `"unsafe_path_strip"` support in `VALID_RATCHET_CATEGORIES` for brownfield ratchets.

### Changed
- **Thinned `QueueConfig` / `TrainConfig` / `WorktreeConfig` into Plugin-Owned Config (`rule0/config.py`, `spec/schemas/rule0_config.schema.json`, `rule0/cli.py`, `tests/test_config.py`, `tests/test_conformance.py` — PR #291, closes #286):**
  - Narrowed `QueueConfig`, `TrainConfig`, and `WorktreeConfig` dataclasses to core hook/gate fields (`integration_branch`, `tracker_backend`, `enforce_issue_claim_on_push`, `base_branch`, `worker_verify_mode`, `protected_branches`, `default_branch`) while keeping `plugins.poweruser.{queue,train,worktree}` overlay precedence and backwards-compatible `.extra` / read-only attribute access for deprecated Level-3 keys throughout `v2.x`.
  - Updated `rule0 init --level 3` to emit Level-3-only knobs under `plugins.poweruser`.
- **Lean `< 8 KB` Root `README.md` & Extracted `docs/REFERENCE.md` (PR #290, closes #285):**
  - Trimmed root `README.md` from `19.9 KB` to `~5.4 KB` as a crisp Level-1 front door and extracted extended CLI/submodule/onboarding documentation into `docs/REFERENCE.md`.

### Fixed (Pre-Release Zero-Context Cold-Audit Hardening)
- **Live `cold_audit` Tamper Verification & Fail-Closed Hardening (`rule0/review_pack.py`, `rule0/_review_cold_audit.py`, `spec/schemas/review_receipt.schema.json`):**
  - Extended `verify_review_receipt()` to recompute and compare every `cold_audit` field (`policy`, `triggered`, `triggers`, `added_prod_loc`, `new_prod_modules`, `status`, `ok`) against live evaluation and fail closed on missing/tampered blocks.
  - Hardened `_count_added_prod_lines()` via `run_git_review` (`-c core.quotepath=false`, fail-closed on non-zero exit/timeout), ensured missing/corrupt attestations and plugin load errors fail closed across `"advise"` and `"enforce"`, triggered on deleted high-risk glob files, refused git-tracked attestation paths (`[ColdAuditTrackedPath]`), forwarded `cold_audit` violations into friction telemetry, and tightened `cold_audit.attestation` JSON Schema.
- **Brownfield Ratchet & Dot-Directory Cleanup (`rule0/config.py`, `rule0/_guard_advise.py`, `rule0/guard.py`, `rule0/_guard_context.py`, `rule0/_guard_gh_leak.py`, `rule0/_guard_test_mutation.py`):**
  - Added `"unsafe_path_strip"` to `VALID_RATCHET_CATEGORIES` so `build_brownfield_baseline_report()` and `rule0 init` round-trip cleanly through `load_config()`.
  - Replaced all 10 internal `.lstrip("./")` calls in `rule0/` with dot-directory-safe `./` prefix stripping and enabled `check_unsafe_path_strip: true` in `.agents/rule0.json`.

### Upgrade Notes
- **100% backwards-compatible minor release (`2.0.0` → `2.1.0`):** All new checks (`rule0.cold_audit_policy`, `rule0.check_unsafe_path_strip`) are opt-in and default off (`"off"` / `false`).
- **Existing `.agents/rule0.json` configs:** Legacy top-level `queue`/`train`/`worktree` Level-3 keys continue working seamlessly; when both top-level and `plugins.poweruser.<section>` define a key, `plugins.poweruser.<section>` now takes precedence (matching `rule0-poweruser` and `rule0-sdid`).
- **Companion packages:** Pair with `rule0-sdid==0.9.0` (BM25F `sdid spec --search` & compact `SPEC_INDEX.md`) and `rule0-poweruser==0.2.0` (dogfooded SDID self-spec & SDID causal ablation mode).
- Upgrade via `pip install -U "rule0==2.1.0" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v2.1.0`).

## 2.0.0 (2026-12-26)

Lean Level-1/Level-2 core release extracting Level-3 multi-worker SDLC (`queue`, `train`, `worktree`, `bootstrap`, `tracker`) and Antigravity `quota-audit` into companion repository **[`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser)** (`v0.1.0`), hardened by a Pre-Release Zero-Context Cold Audit.

### Changed (Breaking for Level-3 CLI Users)
- **Extracted Level-3 Multi-Worker SDLC & Antigravity `quota-audit` to [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (PR #281):**
  - Removed `rule0/{tracker,queue,_queue_lifecycle,_queue_spec_first,train,worktree,bootstrap}.py`, `adapters/antigravity/quota_audit.py`, `standards/{WORK_QUEUE_AND_TRAIN,LONG_JOB_MONITORING}.md`, `skills/{work-queue,pr-integration-train,close-the-worktree}/`, and their console scripts (`rule0-queue`, `rule0-train`, `rule0-worktree`, `rule0-bootstrap`) from core `rule0` (`~14.6k` lines moved to `rwalsh849/rule0-poweruser`).
  - Core `rule0` remains strictly focused on Level-1/Level-2 pure-stdlib mechanical guardrails (`guard`, `test-audit`, `review-pack`, `scorecard`, `verify`, `init`, `sync`, `upgrade-notes`, `stats`, and the `Rule0Plugin` extension seam).
  - Invoking removed subcommands via `rule0 queue|train|worktree|bootstrap|quota-audit` fails closed (exit `2`) with explicit migration guidance pointing to `rwalsh849/rule0-poweruser`.
  - Added optional `poweruser = ["rule0-poweruser>=0.1.0"]` extra to `pyproject.toml`; `rule0-poweruser` registers automatically via `rule0.plugins`.

### Fixed (Pre-Release Zero-Context Cold-Audit Hardening)
- **Release Wheel Smoke & Reusable Level-3 CI Templates (`.github/workflows/release.yml`, `enforcement/github-actions/{rule0-issue-lifecycle,rule0-resolve-main}.yml`):**
  - Replaced removed `rule0 quota-audit --json` in the isolated wheel smoke gate with `rule0 scorecard --offline --json`.
  - Updated `rule0-issue-lifecycle.yml` and `rule0-resolve-main.yml` to resolve `.poweruser/poweruser/queue.py` or install `rule0-poweruser@v0.1.0` (`poweruser-queue` / `poweruser.train.discover_promotion_issue_references`) while retaining legacy `rule0_path`/`rule0_ref` `workflow_call` inputs for backwards compatibility.
- **`DEC-020` `PreToolUse` & Hook Remediation Parity (`rule0/_guard_hooks.py`, `rule0/_guard_issue_claim.py`, `rule0/cli.py`):**
  - Extended `_parse_queue_create_targets()` to recognize `poweruser queue create`, `poweruser-queue create`, `python -m poweruser.queue`, `python -m poweruser.cli queue`, and `poweruser/queue.py` so migrating to `poweruser` never bypasses `DEC-020` `[SpecPreEditContext]` / `[SpecUnmappedTarget]` gating.
  - Updated `[PR Integration Gate]` and `[IssueClaimGate]` remediation instructions to `poweruser train --promote-main` and `poweruser queue claim ...`.
  - Updated `rule0 init --level 3` harness renderers (`cursor`, `codex`, `antigravity`) to point to companion `rwalsh849/rule0-poweruser` instead of removed `.agents/rule0/standards/WORK_QUEUE_AND_TRAIN.md`, and removed dead `_resolve_quota_audit_path()`.
- **CI Test Coverage & Self-Check Defense Loop (`tests/test_issue_lifecycle.py`, `tests/test_spec_dec_020.py`, `scripts/rule0_self_checks.py`):**
  - Scoped optional `rule0-poweruser` skip decorators strictly to `poweruser`-dependent test classes so core `rule0/_guard_issue_claim.py` and `DEC-020` `PreToolUse` tests always run in CI even without `rule0-poweruser` installed.
  - Expanded `scripts/rule0_self_checks.py` (`_check_no_stale_extracted_cli_refs`) to catch stale extracted `rule0-poweruser` CLI invocations and broken relative Markdown links across `skills/`, `standards/`, and `adapters/`.

### Upgrade Notes
- **Level-1 & Level-2 consumers (guard, test-audit, review-pack, scorecard, optional `rule0-sdid`):** Zero breaking changes — upgrade cleanly with `pip install -U "rule0==2.0.0" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 checkout v2.0.0`).
- **Level-3 consumers using `queue`, `train`, `worktree`, `bootstrap`, or `quota-audit`:**
  1. Install companion [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (`pip install "rule0[poweruser]==2.0.0"` once published on PyPI, or `pip install "git+https://github.com/rwalsh849/rule0-poweruser.git@v0.1.0"`).
  2. Replace `rule0 queue` / `rule0 train` / `rule0 worktree` / `rule0 bootstrap` / `rule0 quota-audit` (and `rule0-queue` / `rule0-train` / `rule0-worktree` / `rule0-bootstrap`) with `poweruser queue` / `poweruser train` / `poweruser worktree` / `poweruser bootstrap` / `poweruser quota-audit`.
  3. Existing `.agents/rule0.json` `queue`, `train`, and `worktree` sections continue working seamlessly with zero config edits.
  4. If you copy `enforcement/github-actions/rule0-issue-lifecycle.yml` or `rule0-resolve-main.yml`, refresh them from `v2.0.0` (defaults to `poweruser_ref: "v0.1.0"`).

## 1.6.1 (2026-12-26)

Drop-in patch release fixing `IssueClaimGate` false positives on rebased branch force-pushes and accelerating diff micro-mutation testing with fail-fast runners, closest-test ordering, and a worker pool.

### Fixed
- **Exclude Already-Merged Remote/Base Commits in `IssueClaimGate` on Rebased Force-Pushes (`rule0/_guard_issue_claim.py`, `tests/test_issue_lifecycle.py` — PR #282, closes #280):**
  - Updated `collect_unpushed_commit_messages()` so both the `pre-push` existing-branch range (`clean_remote..clean_ref`) and the `PreToolUse` upstream-tracking range (`@{u}..HEAD`) exclude `--remotes` whenever remote-tracking refs exist (and verified distinct local default/integration base refs in remote-less repos), preventing already-merged `origin/main` or `origin/integrate/train` commits referencing unrelated open multi-phase issues (`Refs #<N>`) from falsely blocking rebased feature-branch force-pushes while continuing to fail closed on unclaimed issues unique to the rebased branch.

### Performance
- **Fail-Fast Diff Micro-Mutation Runners, Closest-Test Ordering & Worker Pool (`rule0/_guard_test_mutation.py`, `rule0/test_audit.py`, `rule0/config.py`, `spec/schemas/rule0_config.schema.json`, `tests/test_test_audit_mutation.py` — PR #278):**
  - Added fail-fast mutant execution (`-x` / `--failfast`), closest-test prioritization, and parallel worker-pool execution (`test_audit.mutation_workers`) to cut diff micro-mutation wall time without weakening mutant detection.

### Upgrade Notes
- **Drop-in patch release (`1.6.0` → `1.6.1`):** Zero breaking config, CLI, or schema changes.
- Upgrade via `pip install -U "rule0==1.6.1" && rule0 sync --repo-root . --show-upgrade-notes` (or `pip install -U "rule0[sdid]==1.6.1" "rule0-sdid>=0.8.0"`, or `git -C .rule0 checkout v1.6.1`).

## 1.6.0 (2026-12-25)

Single-repo Engineering Goodness Scorecard (`rule0 scorecard` + `Rule0Plugin.on_scorecard()`), job-level CI disaggregation & weekly scorecard digest workflow template, AST-aware pytest mutation test runner (`test_audit.runner`), and opt-in code-diff test enforcement (`test_audit.code_diff_test_policy`).

### Added
- **Engineering Goodness Scorecard & Plugin Seam (`rule0/scorecard.py`, `rule0/plugins.py`, `rule0/cli.py`, `pyproject.toml`, `tests/test_scorecard.py` — PR #269, closes #268; PR #273, closes #272):**
  - Added pure-stdlib, read-only `rule0 scorecard` / `rule0-scorecard` (`--window-days`, `--offline`, `--json`, `--markdown`, strictly tagged `"human_diagnostic_only": true` per `DEC-023`) and `Rule0Plugin.on_scorecard()` / `run_plugin_scorecard()`.
  - Computes Fault Slippage Analysis (`S0–S5`, Left-Shift Index, Escape Rate / 10 features, Defense-Ladder Graduation Rate), strictly right-censored `3d / 7d / 14d` `--unified=0` diff-hunk Code Survival / Code Redos (all vs. non-refactor) + `7d / 14d` system turnover, friction retries & autonomy hours, Design-to-Prod lead time (`T_design`, `T_verify` CI vs. human wait & Tier 0/1/2, `T_ship`), gated hygiene paired with ungated bloat canaries (`P90` file LOC, `>500`/`>1000` LOC), job-level disaggregated `app_CI` vs. `rule0_CI` + `top_failing_jobs`, within-window tested-vs-untested stratification, and Governance ROI Over-Governance / Bureaucracy Alarms.
  - Added optional read-only scheduled workflow template `enforcement/github-actions/rule0-scorecard-weekly.yml` (Monday `cron` + `workflow_dispatch`, never runs on `pull_request`) that updates a single rolling GitHub Issue (`label: scorecard`), plus optional advisory pointer in `skills/session-shutdown-check/SKILL.md`.
- **Opt-In Code-Diff Test Policy (`rule0/config.py`, `rule0/_guard_test_quality.py`, `rule0/guard.py`, `rule0/_review_pillars.py`, `rule0/_review_render.py`, `rule0/review_pack.py`, `spec/schemas/{rule0_config,review_receipt}.schema.json`, `tests/test_code_diff_test_policy.py` — PR #274):**
  - Added `test_audit.code_diff_test_policy` (`"off"` default | `"advise"` | `"enforce"`) and `test_audit.code_diff_test_exempt_globs`.
  - `"advise"` surfaces `untested_code_diff` hotspots in `rule0 review-pack` Pillar 2 and routes PRs to at least Tier 1 without blocking local hooks.
  - `"enforce"` fails closed with `[Diff MissingTests]` in `rule0 guard --check-diff`, `pre-commit`, `rule0 verify`, and `rule0 review-pack` Pillar 2 (Tier 2) whenever governed code files under `scan_dirs` / `strict_src_dirs` (including research/probe directories when listed in `scan_dirs`) change with zero test updates, while honoring docs/spec-only diffs, `code_diff_test_exempt_globs`, and real comment `# rule0-ok: <reason>` / `// rule0-ok: <reason>` escape hatches.

### Fixed
- **AST-Aware Pytest Target Detection in Diff Micro-Mutation (`rule0/_guard_test_mutation.py`, `rule0/config.py`, `spec/schemas/rule0_config.schema.json`, `tests/test_test_audit_mutation.py` — PR #271, closes #270):**
  - Added `test_audit.runner` (`"auto"` default | `"unittest"` | `"pytest"`) and AST classification distinguishing bare top-level `def test_*` functions, plain pytest `Test*` classes, and `@pytest.mark.*` methods from `unittest.TestCase` classes (including `@unittest.mock.patch`-decorated methods and `*TestCase` subclasses).
  - Preserves `file.py::func` pytest node IDs under `python -B -m pytest -q` (eliminating `TypeError: returned None, not a test` crashes under `unittest`), keeps `python -B -m unittest` zero-dependency for pure `unittest` suites, fails closed if pytest-only targets are selected without `pytest` installed or under `runner="unittest"`, and fails closed if a `unittest` baseline exits `0` with `Ran 0 tests`.
- **Pre-Release Zero-Context Cold-Audit Hardening (`rule0/_guard_test_mutation.py`, `rule0/_guard_test_quality.py`, `rule0/scorecard.py`, `enforcement/github-actions/rule0-scorecard-weekly.yml`):**
  - Prevented `@unittest.mock.patch` positional mock parameters on `unittest.TestCase` methods from being misclassified as pytest fixtures.
  - Hardened `code_diff_test_policy` against Git error fail-open, `--staged` unstaged working-tree bypass, post-resolve symlink checks, dot-directory `.lstrip("./")` stripping, and string-literal `# rule0-ok:` spoofing.
  - Ordered `rule0 scorecard` PR-title refactor enrichment and `as_of_ts` filtering ahead of hunk-survival calculation, switched `git log` delimiters to `\x1f`/`\x1e`, excluded non-code fixture files from `test_loc`, caught `ConfigError` cleanly in CLI, and hardened `rule0-scorecard-weekly.yml` submodule fail-closed checks + `--no-deps`.

### Upgrade Notes
- **100% backwards-compatible minor release (`1.5.2` → `1.6.0`):**
  - `test_audit.code_diff_test_policy` defaults to `"off"` and `test_audit.runner` defaults to `"auto"` (keeping pure `unittest.TestCase` suites on `python -B -m unittest` unchanged while automatically fixing pytest-style `verification_tests` targets).
  - Upgrade via `pip install -U "rule0==1.6.0" && rule0 sync --repo-root . --show-upgrade-notes` (or `pip install -U "rule0[sdid]==1.6.0" "rule0-sdid>=0.8.0"`, or `git -C .rule0 checkout v1.6.0`).
  - **Opting into new capabilities:**
    - Run `rule0 scorecard --repo-root . --window-days 30` (or copy `enforcement/github-actions/rule0-scorecard-weekly.yml` into `.github/workflows/` for a weekly rolling GitHub Issue digest).
    - Set `"test_audit": {"code_diff_test_policy": "advise"}` (review-pack Tier 1 visibility) or `"enforce"` (strict fail-closed diff gate across `scan_dirs`) in `.agents/rule0.json`.

## 1.5.2 (2026-12-25)

- **Allow Optional `pillar_design.external_contracts` in PR Review Receipts & Add `plugins.sdid` Config Hint (`rule0/_review_render.py`, `spec/schemas/review_receipt.schema.json`, `rule0/review_pack.py`, `rule0/config.py`, `tests/test_plugins.py`, `tests/test_review_pack.py` — PR #266, closes #265):**
  - Added optional `pillar_design.external_contracts` (`ok`, `lock_path`, `verified_contracts`, `violations`, `additionalProperties: false`) to `review_receipt.schema.json` and `rule0/_review_render.py` (with PR Review Card Markdown summary rendering) so `rule0 review-pack` accepts external contract lock verification payloads emitted by `rule0-sdid>=0.7.0`.
  - Extended `verify_review_receipt()` to compare `pillar_design.external_contracts` against live diff evaluation, failing closed with `[ReceiptTampered]` if altered or dropped.
  - Added an explicit `ConfigError` placement hint on unknown top-level `spec` / `ledger` keys directing plugin-owned SDID settings to `plugins.sdid.spec` / `plugins.sdid.ledger` in `.agents/rule0.json` or `.agents/sdid.json`.

### Upgrade Notes
- **Drop-in patch release (`1.5.1` → `1.5.2`):** Zero breaking config, CLI, or schema changes.
- Upgrade via `pip install -U "rule0==1.5.2" && rule0 sync --repo-root . --show-upgrade-notes` (or `pip install -U "rule0[sdid]==1.5.2" "rule0-sdid>=0.7.1"`, or `git -C .rule0 checkout v1.5.2`).
- **Plugin-owned SDID settings:** Place `rule0-sdid`-specific config keys (such as `external_contracts_lock`, `enforce_logic_first_decisions`, `raw_ingest_modules`, `authoritative_domain_layers`, `probe_dirs`, `boundary_schemas`) under `"plugins": {"sdid": {"spec": {...}}}` in `.agents/rule0.json` or in `.agents/sdid.json`.

## 1.5.1 (2026-12-25)

- **Node 24-Native GitHub Actions Workflows & Reusable Templates (`.github/workflows/{ci,release,rule0-ci}.yml`, `action.yml`, `enforcement/github-actions/{rule0-ci,rule0-issue-lifecycle,rule0-resolve-main,rule0-review-pack}.yml`, `docs/DISTRIBUTION.md`, `tests/test_packaging.py` — PR #263):**
  - Upgraded all bundled, reusable, and hosted GitHub Actions workflows and `action.yml` from deprecated Node.js 20 action majors to Node 24-native major releases (`actions/checkout@v7`, `actions/setup-python@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, `actions/attest-build-provenance@v4`, `softprops/action-gh-release@v3`) so consumer repositories running `rule0 init` / `rule0 sync` or invoking `workflow_call` templates emit zero Node.js 20 deprecation warnings.

### Upgrade Notes
- **Drop-in patch release (`1.5.0` → `1.5.1`):** Zero breaking config, CLI, or workflow-input changes.
- Upgrade via `pip install -U "rule0==1.5.1" && rule0 sync --repo-root . --show-upgrade-notes` (or `pip install -U "rule0[sdid]==1.5.1" "rule0-sdid>=0.7.1"`, or `git -C .rule0 checkout v1.5.1`). Repositories referencing reusable workflows via `uses: rwalsh849/rule0/.github/workflows/rule0-ci.yml@v1.5.1` or copying `enforcement/github-actions/*.yml` immediately inherit Node 24-native actions.

## 1.5.0 (2026-12-25)

- **Declarative Multi-Stack Cascading Layer Gravity Enforcement (`rule0/config.py`, `rule0/_guard_layer_gravity.py`, `rule0/guard.py`, `spec/schemas/rule0_config.schema.json`, `spec/capabilities/CAP-001.md`, `spec/capabilities/CAP-002.md`, `standards/RULE0.md`, `skills/rule0-diff-audit/SKILL.md`, `tests/test_layer_gravity.py` — PR #261, closes #260):**
  - Added opt-in `rule0.layer_gravity` configuration in `.agents/rule0.json` supporting 100% repo-defined named `stacks` (ordered lowest/authoritative → highest/presentational) with strict fail-closed validation and zero breaking change when omitted.
  - Added pure-stdlib multi-language guard engine (`rule0/_guard_layer_gravity.py`) wired into both `rule0 guard --check` and `rule0 guard --check-diff [--staged]` across Python (AST/tokenize), JavaScript/TypeScript, and Rust (comment-stripped lexing):
    - `forbidden_imports_above_layer` (`[LayerGravityImport]`): cascading per-stack import restrictions.
    - `forbidden_patterns_above_layer` (`[LayerGravityPattern]`): comment- and docstring-aware cascading regex restrictions (`code_and_strings`, `code_only`, `strings_only`).
    - `cross_stack_rules` (`[LayerGravityCrossStack]`): explicit forbidden import isolation edges across distinct stacks.
    - `layer_complexity_ratchet` (`[LayerGravityComplexity]`): one-way caps on `max_mutable_globals`, `max_handler_lines`, `max_handler_branches`, and `max_file_lines`.
  - Documented the Cascading Push-Down Logic Gravity principle in `standards/RULE0.md` §6 and added the layer `L` vs `L-1` checklist item to `skills/rule0-diff-audit/SKILL.md`.
- **Pre-Release Zero-Context Cold-Audit Hardening (`rule0/_guard_layer_gravity.py`, `rule0/config.py`, `spec/schemas/rule0_config.schema.json`, `docs/agents/DOMAIN_PROBES.md`, `tests/test_layer_gravity.py`):**
  - Hardened Rust lexing for lifetimes (`'a`, `'static`), raw strings (`r#"..."#`, `r"C:\"`), nested block comments, multiline/grouped `use crate::{...}`, `self::`/`super::`, and workspace cross-crate imports (`<crate>/src/...`).
  - Hardened JS/TS lexing for regex literals (`/'/`), multiline imports, dotted module filenames (`.mjs`/`.cjs`), string-literal non-false-positives, destructured/multiline handler headers, and typed TS arrow functions.
  - Hardened Python lexing for PEP 701 f-strings (`FSTRING_*`), concatenated docstrings, multiline `from ... import (...)` per-alias line numbers, tuple-unpacking globals, and comment-token-only `# rule0-ok: <reason>` exemption matching (rejecting string-embedded spoofs and reasonless `/* rule0-ok: */`).
  - Hardened diff checks with `-c diff.noprefix=false`, `--no-renames` (catching `git mv` across layers), fail-closed staged `git show` errors, `is_link_or_junction` + repo-root confinement, dot-directory-preserving `./` prefix stripping, Next.js `[id]` / `[...]` glob matching, friction telemetry rule-code length (`_SAFE_RULE_CODE_RE`), strict config/schema parity, and added Probe 12 to `docs/agents/DOMAIN_PROBES.md`.

### Upgrade Notes
- **100% backwards-compatible minor release (`1.4.1` → `1.5.0`):** `rule0.layer_gravity` defaults to `null` (disabled) when omitted, so existing repositories experience zero behavior changes until explicitly opted in via `"rule0": {"layer_gravity": {"stacks": ...}}` in `.agents/rule0.json`.
- **Level-1/2/3 consumers:** Upgrade via `pip install -U "rule0==1.5.0" && rule0 sync --repo-root . --show-upgrade-notes` (or `pip install -U "rule0[sdid]==1.5.0" "rule0-sdid>=0.7.0"`, or `git -C .rule0 checkout v1.5.0`).

## 1.4.1 (2026-12-25)

- **Configurable Self-Hosted Runner Routing (`runs_on_json`) Across Reusable GitHub Actions Templates (`.github/workflows/rule0-ci.yml`, `enforcement/github-actions/rule0-ci.yml`, `enforcement/github-actions/rule0-issue-lifecycle.yml`, `enforcement/github-actions/rule0-review-pack.yml`, `enforcement/github-actions/rule0-resolve-main.yml`, `HARNESS_INTEGRATION.md`, `tests/test_packaging.py` — PR #255):**
  - Added optional `runs_on_json` input (default `'"ubuntu-latest"'`, evaluated via `fromJSON(inputs.runs_on_json || '"ubuntu-latest"')`) across all four reusable/copy-paste GitHub Actions templates so private repositories using self-hosted runners (e.g. `'["self-hosted", "linux", "ARM64"]'`) can route jobs without hand-patching templates or burning GitHub-hosted Actions minutes.
- **Ignore Embedded PR Review Receipt `#<N>` Refs in `sync_pr_issue_lifecycle` (`rule0/_queue_lifecycle.py`, `tests/test_issue_lifecycle.py` — PR #258, closes #257):**
  - Added `_strip_review_receipt_sections()` inside `_strip_code_and_noise_markup()` so historical Pillar 1 `source_issues` (`#<N>` tokens inside embedded `# PR Review Receipt` sections or receipt HTML comment markers) no longer trigger false-positive `blocked`/`needs-decision` failures or spurious `pr-open:*` label mutations (while author-written `#<N>` references before/after the receipt remain fail-closed).

### Upgrade Notes
- **Drop-in patch release (`1.4.0` → `1.4.1`):** Zero breaking changes. `runs_on_json` defaults to `'"ubuntu-latest"'` when omitted or when workflows run standalone on `pull_request`/`push`.
- Upgrade via `pip install -U "rule0==1.4.1" && rule0 sync --repo-root . --show-upgrade-notes` (or `pip install -U "rule0[sdid]==1.4.1" "rule0-sdid>=0.6.0"`, or `git -C .rule0 checkout v1.4.1`). Private repositories on self-hosted runners can pass `runs_on_json: '["self-hosted", "linux", "ARM64"]'` via `workflow_call`.

## 1.4.0 (2026-12-25)

- **Mechanical GitHub Issue Lifecycle Enforcement (`rule0/config.py`, `rule0/_queue_lifecycle.py`, `rule0/queue.py`, `rule0/_guard_issue_claim.py`, `rule0/_guard_hooks.py`, `rule0/guard.py`, `rule0/cli.py`, `enforcement/git-hooks/pre-push`, `enforcement/github-actions/rule0-issue-lifecycle.yml` — PR #253):**
  - Added atomic `rule0 queue claim <N> --create-worktree [--branch <name>] [--base <ref>]` combining `area:*` / `## Target Files` lock checks, fail-closed rejection on closed, pull-request, `blocked`, `needs-decision`, or already-claimed issues, `in-progress:local` label application (removing `needs-design-and-approval` if present), and isolated Git worktree/branch creation with automatic worktree rollback if worktree creation or tracker mutation fails.
  - Added opt-in `queue.enforce_issue_claim_on_push` (default `false` in `.agents/rule0.json`) enforced in managed `.git/hooks/pre-push` (`# rule0-managed-hook: v4`, `rule0 guard --check-issue-claim --pre-push-stdin`), portable `enforcement/git-hooks/pre-push`, and `PreToolUse` hooks: parses `#<N>` references from pushed refspecs, feature branch names, and unpushed commit messages (`Refs|Part of|Closes|Fixes|Resolves #<N>`), fails closed online via `gh` when an open issue lacks `in-progress:*` / `pr-open:*` or carries `blocked` / `needs-decision`, and emits an explicit stderr warning without hanging on air-gapped/offline hosts.
  - Added server-side GitHub Actions template `enforcement/github-actions/rule0-issue-lifecycle.yml` (backed by `rule0 queue sync-pr-issues` and `rule0 queue cleanup-merged-issues`, bundled in wheel assets and materialized on `rule0 init --level 3` / `rule0 sync`): passes PR/push metadata strictly via `env:` on non-fork `pull_request` (`opened`, `reopened`, `edited`, `synchronize`) to block `blocked`/`needs-decision` open issues and idempotently apply `pr-open:local`/`pr-open:remote` (preserving `pr-open:cloud`) while removing `in-progress:*` and `needs-design-and-approval`, and strips stale queue labels (`pr-open:*`, `in-progress:*`, `integrated:train`) on default-branch `push` strictly for closing keywords (`Closes|Fixes|Resolves #<N>`).
- **Pre-Release Zero-Context Cold-Audit Hardening (`rule0/_guard_issue_claim.py`, `rule0/_queue_lifecycle.py`, `rule0/guard.py`, `rule0/queue.py`, `rule0/cli.py`, `enforcement/git-hooks/pre-push`, `enforcement/github-actions/rule0-issue-lifecycle.yml`, `docs/agents/DOMAIN_PROBES.md`):**
  - Added `--pre-push-stdin` refspec consumption in `pre-push` hooks so pushes from `main` cannot bypass feature-branch checks and tag/delete pushes from feature branches do not false-positive; handled `--all`/`--branches`/`--mirror`, `@`, and both sides of `src:dst` refspecs in `PreToolUse`.
  - Replaced regex fence stripping with CRLF-safe CommonMark fence stripping plus HTML-comment and foreign PR-link filtering; hardened unauthenticated/repo-level HTTP `404` fail-closed checks; added standalone `.rule0/` submodule auto-detection (`RULE0_DIR_IS_SET`) in `rule0-issue-lifecycle.yml`; prevented duplicate `pr-open:cloud` + `pr-open:local` labels; registered `in-progress:remote` / `pr-open:remote` in `QUEUE_STATUS_LABELS`; and added Probe 11 to `docs/agents/DOMAIN_PROBES.md`.

### Upgrade Notes
- **100% backwards-compatible minor release (`1.3.0` → `1.4.0`):** `queue.enforce_issue_claim_on_push` defaults to `false`, so existing repositories experience zero push or `PreToolUse` behavior changes until explicitly opted in via `"queue": {"enforce_issue_claim_on_push": true}` in `.agents/rule0.json`.
- **Level-1/2/3 consumers:** Upgrade via `pip install -U "rule0==1.4.0" && rule0 sync --repo-root . --show-upgrade-notes` (or `pip install -U "rule0[sdid]==1.4.0" "rule0-sdid>=0.5.1"`, or `git -C .rule0 checkout v1.4.0`). Running `rule0 sync` refreshes managed `.git/hooks/pre-push` hooks from `v3` → `v4` (`--check-issue-claim --pre-push-stdin`) and materializes `enforcement/github-actions/rule0-issue-lifecycle.yml` for Level-3 repositories.
- **Server-side GitHub Actions opt-in:** Copy `enforcement/github-actions/rule0-issue-lifecycle.yml` (or `.agents/rule0/enforcement/github-actions/rule0-issue-lifecycle.yml`) into `.github/workflows/` to enable server-side PR `pr-open:*` sync and default-branch stale-label cleanup.

## 1.3.0 (2026-12-24)

- **Read-Only Process Drift & Exemption/Friction Harvest Audit (`DEC-023`, `CAP-002`, `rule0/_guard_advise.py`, `rule0/_guard_friction.py`, `rule0/guard.py`, `skills/process-drift-audit/SKILL.md`, `standards/RELEASE_AND_DEPLOY.md` §8, `tests/test_process_drift.py` — PR #249, PR #251, closes #244):**
  - Added pure-stdlib, strictly metadata-only `build_process_drift_inventory()` using `ast.parse` + `tokenize.generate_tokens` to extract `# rule0-ok: <reason>` directive comments (ignoring strings and prose comments), normalize and group clustered reasons (`>= 3` files), scrub embedded paths/credentials (`<path>`), surface disabled default-on core guards, zeroed/tightenable `ratchet_caps`, and missing `.agents/rule0.json` wiring, and fail closed on syntax/read errors or escaping symlinks.
  - Extended `rule0 guard --advise` and `rule0 stats` / `rule0 guard --friction-report` with `process_drift` and `high_frequency_rules` reporting while preserving zero hot-path output on `--check` / `--check-diff` / Git hooks (`DEC-003`).
  - Added the cadence-triggered `skills/process-drift-audit/SKILL.md` retro skill and `standards/RELEASE_AND_DEPLOY.md` §8 checklist gate (including `process-drift-audit` and `RELEASE_AND_DEPLOY.md` in `rule0 init --level 2`).
- **Pre-Release Zero-Context Cold-Audit Hardening (`rule0/config.py`, `rule0/_guard_ast.py`, `rule0/_guard_advise.py`, `rule0/_guard_friction.py`, `rule0/_review_render.py`, `rule0/test_audit.py`, `skills/rule0-diff-audit/SKILL.md`, `scripts/rule0_self_checks.py`):**
  - Eliminated unhandled `OverflowError` on `>308`-digit integers across config parsing, test-audit baselines, AST numeric literals, `rule0 stats --since`, and receipt schema validation (`safe_finite_float`).
  - Shared canonical `# rule0-ok:` directive regexes in `rule0/_guard_ast.py`, aligned `_CORE_DEFAULT_ON_GUARDS` with `rule0 init` / starter examples, suppressed `TestTiming` pytest collection warning, updated stale `rule0 spec`/`rule0 ledger` skill/doc pointers to `sdid`, and promoted 4 parity checks into `scripts/rule0_self_checks.py`.

### Upgrade Notes
- **100% backwards-compatible minor release (`1.2.1` → `1.3.0`):** Zero breaking config or CLI changes for existing Level-1/2/3 repositories (`rule0 init --level 2` / `rule0 sync` now also materializes `skills/process-drift-audit/` and `standards/RELEASE_AND_DEPLOY.md`).
- **Level-1 consumers:** Upgrade via `pip install -U "rule0==1.3.0" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 checkout v1.3.0`).
- **Level-2/3 consumers pairing with `rule0-sdid`:** Upgrade via `pip install -U "rule0[sdid]==1.3.0" "rule0-sdid>=0.5.1"`.

## 1.2.1 (2026-12-24)

- **CI `review-pack` Companion Receipt Parity (`.github/workflows/ci.yml` — PR #247, closes #245):** Installed companion `"rule0-sdid>=0.1.1"` (`--no-deps`) in the `review-pack` job so CI `--verify-receipt` matches local `rule0-sdid`-enriched `pillar_design` payloads.
- **`pytest` Helper Collection Fix (`tests/test_level3_two_tier_verify.py`, `tests/test_test_audit.py`, `tests/test_test_audit_mutation.py`, `tests/test_test_audit_quality.py` — PR #248, closes #246):** Aliased imported `main as audit_main` so `python3 -m pytest` runs cleanly with zero `-k` exclusions.
- **Friction Tool Validation & Docs Polish (`rule0/config.py`, `skills/session-shutdown-check/SKILL.md`, `docs/agents/DOMAIN_PROBES.md` — PR #241, PR #242, PR #243, closes #238, #239, #240):** Allowed `tool="review_pack"` in `VALID_FRICTION_TOOLS`, surfaced `ssc` close blockers at the top of readouts, and documented cold-audit regression probes 8–10.

### Upgrade Notes
- **Drop-in patch release (`1.2.0` → `1.2.1`):** Zero breaking changes.
- **Level-1 consumers:** Upgrade via `pip install -U "rule0==1.2.1" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 checkout v1.2.1`).
- **Level-2/3 consumers pairing with `rule0-sdid`:** Upgrade via `pip install -U "rule0[sdid]==1.2.1" "rule0-sdid>=0.5.1"`.

## 1.2.0 (2026-12-24)

- **Opt-In Diff-Level Magic-Number & Unguarded Env-Var Numeric Cast Guard (`rule0/config.py`, `rule0/_guard_ast.py`, `rule0/guard.py`, `spec/schemas/rule0_config.schema.json`, `spec/contracts/CONTRACT-003-ast-invariants.md`, `tests/test_magic_number_guard.py` — PR #236, closes #230):**
  - Added opt-in `rule0.check_magic_numbers_in_diff` (default `false`) and `rule0.magic_number_exempt_literals` (default `[-1, 0, 1, 2, 100]`, fail-closed finite number validation).
  - Flags newly added bare non-trivial numeric literals (`[Diff MagicNumber]`) and unguarded `int(os.getenv(...))` / `float(os.getenv(...))` / `os.environ` numeric casts (`[Diff UnguardedEnvCast]`) on touched diff lines under `rule0.strict_src_dirs`, exempting named `UPPER_CASE` module/class constants, `Enum`/`Flag` members, clamped or bounds-validated env casts (including `try/except` followed by range validation), `magic_number_exempt_literals`, booleans, test files, and `# rule0-ok:` annotated lines.
  - Hardened from the Pre-Release Zero-Context Cold Audit: eliminated `float()` `OverflowError` on >308-digit integer literals, added `from os import environ` and `or` fallback detection, tightened sibling bounds-validation checks to inspect the assigned variable directly, and enforced colocated `test_*.py` exemption.

### Upgrade Notes
- **100% backwards-compatible minor release (`1.1.0` → `1.2.0`):** `rule0.check_magic_numbers_in_diff` defaults to `false`, so existing repositories experience zero behavior changes unless opted in.
- **Level-1 consumers:** Upgrade via `pip install -U "rule0==1.2.0" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 checkout v1.2.0`).
- **Level-2/3 consumers pairing with `rule0-sdid`:** Upgrade via `pip install -U "rule0[sdid]==1.2.0" "rule0-sdid>=0.5.0"`.

## 1.1.0 (2026-12-23)

- **IP-Safe Engineering Assurance Brief (`rule0 assurance-brief`) & `Rule0Plugin.on_assurance_brief()` Composition Seam (`DEC-022`, `CAP-001`, `rule0/_cli_assurance.py`, `rule0/plugins.py`, `rule0/cli.py`, `tests/test_assurance_brief.py` — PR #233, PR #234, closes #231):**
  - Added pure-stdlib allowlist-only `rule0 assurance-brief [--redaction-level public|partner|auditor] [--format md|json] [--output PATH] [--forbid-terms-file PATH] [--allow-dirty] [--json]` emitting executive engineering guardrail, test-hygiene, and air-gap assurance telemetry with zero source code, file paths, or `rule0-ok` comments leaked.
  - Extended `Rule0Plugin` (`rule0/plugins.py`) with a backwards-compatible default no-op hook `on_assurance_brief(...) -> Optional[Dict[str, Any]]` + `run_plugin_assurance_brief()` helper so companion plugins (such as `rule0-sdid>=0.4.0`) automatically compose requirements, FMEA hazard, numeric bounds, and empirical evaluation assurance sections into one unified brief without coupling `rule0` core to SDID.
  - Hardened from the Pre-Release Zero-Context Cold Audit: fixed 2-tuple AST category unpacking on repositories with active findings/ratchets, enforced fail-closed Git cleanliness (`--untracked-files=all`) & HEAD verification, worktree-aware hook detection via `--git-common-dir`, repo-confined test walking, atomic symlink-safe `--output` writes, strict `--format md --output <md> --json` separation, redacted `forbid_term` error logs, and `ConfigError`/`PluginLoadError` fail-closed handling.

### Upgrade Notes
- **100% backwards-compatible minor release (`1.0.2` → `1.1.0`):** Zero breaking changes for existing repositories or third-party `Rule0Plugin` subclasses (`on_assurance_brief` defaults to returning `None`).
- **Level-1 consumers:** Upgrade via `pip install -U "rule0==1.1.0" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 checkout v1.1.0`).
- **Level-2/3 consumers pairing with `rule0-sdid`:** Upgrade via `pip install -U "rule0[sdid]==1.1.0" "rule0-sdid>=0.4.0"` to enable unified `rule0 assurance-brief` composition with `sdid` Requirements Assurance Briefs.

## 1.0.2 (2026-12-23)

- **Linked Git Worktree Venv Resolution in Managed Git Hooks (`rule0/cli.py`, `tests/test_cli.py` — closes #227):**
  - Bumped `_render_managed_hook()` from `# rule0-managed-hook: v2` to `v3` so `rule0 sync` upgrades existing managed `pre-commit` / `pre-push` hooks automatically.
  - Resolved the primary checkout root (`COMMON_ROOT`) via `git -C "$REPO_ROOT" rev-parse --git-common-dir` in POSIX `sh` (`set -eu`, safe across macOS, Linux, Windows Git Bash, and paths with spaces), probing worktree-local venvs first and primary-repo venvs second before falling back to `$HOME/.local/bin` and system Python.

### Upgrade Notes
- **Drop-in patch release (`1.0.1` → `1.0.2`):** Zero breaking changes. Upgrade via `pip install -U "rule0==1.0.2" && rule0 sync --repo-root . --show-upgrade-notes` (or `pip install -U "rule0[sdid]==1.0.2"` / `git -C .rule0 checkout v1.0.2`). Running `rule0 sync` automatically refreshes existing `v2` managed Git hooks to `v3` for seamless linked-worktree execution.

## 1.0.1 (2026-12-23)

- **PyPI Packaging Fix, `rule0[sdid]` Extra & Companion Rename (`pyproject.toml`, `scripts/rule0_self_checks.py`, `.github/workflows/release.yml`, `.github/workflows/ci.yml`, `action.yml`, `rule0/cli.py`, `README.md`, `HARNESS_INTEGRATION.md`, `tests/test_self_checks.py`):**
  - Replaced the PEP 508 direct-URL optional extra (`sdid @ git+...`, rejected by PyPI upload validation on `v1.0.0`) with the published PyPI distribution `sdid = ["rule0-sdid>=0.1.1"]`, enabling single-command `pip install "rule0[sdid]==1.0.1"` installs directly from PyPI.
  - Updated all companion repository links, CLI migration messages, CI workflows, and composite Action installs from `rwalsh849/sdid` to `rwalsh849/rule0-sdid` (PyPI distribution `rule0-sdid`).
  - Added mechanical `[SelfCheckPyPI]` guard in `scripts/rule0_self_checks.py` (blocking PEP 508 direct-URL dependencies in `pyproject.toml`) and `twine check --strict` in `.github/workflows/release.yml` so packaging metadata regressions fail closed before tagging.

### Upgrade Notes
- **Drop-in patch release (`1.0.0` → `1.0.1`) — restores PyPI availability & adds `rule0[sdid]` extra:**
  - **Level-1 consumers (`pip` / `uv`):** Run `pip install -U "rule0==1.0.1" && rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 checkout v1.0.1`).
  - **Level-2/3 consumers using SDID / Ledger / Split-Audit (`pip` / `uv`):** Run `pip install -U "rule0[sdid]==1.0.1"` (installs `rule0==1.0.1` + `rule0-sdid>=0.1.1` from PyPI; do not install the unrelated `sdid` PyPI package).
  - **Git submodule consumers (`.sdid`):** GitHub automatically redirects `rwalsh849/sdid.git`, or update `.gitmodules` to `https://github.com/rwalsh849/rule0-sdid.git`.

## 1.0.0 (2026-12-23)

- **Lean `rule0` Core + Pure-Stdlib `Rule0Plugin` Extension Seam (`DEC-021`, `CAP-001`, `CAP-002`, `CAP-009` — Epic #216, #211, #212, #213, #214, #215):**
  - Added pure-stdlib `rule0/plugins.py` (`Rule0Plugin` protocol, `importlib.metadata` `rule0.plugins` entry-point discovery, repo-confined `rule0.plugin_modules` per `CONTRACT-001-plugin-security.md`, and `ProjectConfig.plugins` passthrough in `rule0/config.py`).
  - Inverted `guard_engine`, `review_pack_engine`, `_cli_verify.py`, `train.py`, and `_queue_spec_first.py` so `rule0` core has zero dependency on SDID or experiment-ledger modules. Core `review-pack` (Pillar 2 Testing/Hotspots, Tier 0/1/2 risk routing, commit-bound `receipt_sha256`) runs standalone in `rule0` and fails closed with `[EvalPluginMissing]` if `--compare-runs` / `--require-eval` is requested without an evaluation plugin.
  - Extracted `spec.py`, `_spec_*.py`, `ledger.py`, `split_audit.py`, SDID/Ledger/ML/Eval standards (`SDID.md`, `EXPERIMENT_LEDGER.md`, `ML_HILL_CLIMBING.md`, `EVAL_AND_OUTPUT_AUDIT.md`), and `skills/spec-distill-and-audit/` into the standalone companion package **`sdid`** (`https://github.com/rwalsh849/rule0-sdid`), which adds opt-in Twin-Loop Design Development (`EVAL-*`, 4-mode `resolution_mode`, `--stale-decisions`, `probe_dirs`, `--design-maturity`) and registers automatically into `rule0` via `rule0.plugins`.
  - Updated `rule0 spec`, `rule0 ledger`, and `rule0 split-audit` in `rule0/cli.py` to fail closed (exit `2`) with explicit migration guidance pointing to `sdid` (`https://github.com/rwalsh849/rule0-sdid`), and removed `rule0-spec`, `rule0-ledger`, and `rule0-split-audit` console scripts from `pyproject.toml`.

### Upgrade Notes
- **Breaking split (`0.25.0` → `1.0.0`) — SDID, Experiment Ledger & Split-Audit moved to `https://github.com/rwalsh849/rule0-sdid`:**
  - **Level-1 consumers (no `spec/` or `ledger`):** Zero action required beyond bumping `rule0` (`pip install -U "rule0==1.0.0" && rule0 sync --repo-root . --show-upgrade-notes` or `git -C .rule0 checkout v1.0.0`).
  - **Option A (`pip` / `uv`) Level-2/3 consumers using SDID or Ledgers:** Install `sdid` alongside `rule0` (`pip install "rule0==1.0.0" "git+https://github.com/rwalsh849/rule0-sdid.git"`). `rule0` auto-discovers `sdid` via the `rule0.plugins` entry point so `rule0 verify`, `rule0 guard --check-diff`, `PreToolUse`, and `rule0 review-pack` Pillar 1/3 continue working with zero config edits. Replace CLI calls `rule0 spec` / `rule0 ledger` / `rule0 split-audit` with `sdid spec` / `sdid ledger` / `sdid split-audit`, then run `rule0 sync --repo-root . --show-upgrade-notes`.
  - **Option B (`.rule0` Git submodule) Level-2/3 consumers using SDID or Ledgers:** Bump `.rule0` to `v1.0.0`, attach `git submodule add https://github.com/rwalsh849/rule0-sdid.git .sdid`, add `"plugin_modules": [".sdid/sdid/rule0_plugin.py"]` under `"rule0"` in `.agents/rule0.json`, exclude `.sdid/` alongside `.rule0/` in `.dockerignore`, and switch direct script invocations from `.rule0/rule0/{spec,ledger,split_audit}.py` to `.sdid/sdid/{spec,ledger,split_audit}.py`.
  - **`.agents/rule0.json` & CI workflows:** Existing top-level `"spec"` and `"ledger"` sections in `.agents/rule0.json` remain accepted for backwards compatibility (new `sdid` Design Development keys like `evals_dir` / `probe_dirs` go under `"plugins": {"sdid": {...}}` or `.agents/sdid.json`). Update CI pins to `@v1.0.0` and install `sdid` (or check out `.sdid` with `submodules: recursive`) in workflows that validate `spec/` or ledgers.

## 0.25.0 (2026-12-22)

- **Mechanical `PreToolUse` `--context-for` Gate, All-Issue-Type `queue create` Context Injection & `--reopen-triggers` Export (`DEC-020`, `CAP-002`, `CAP-003`, `CAP-005`: `rule0/config.py`, `rule0/_guard_hooks.py`, `rule0/_guard_assets.py`, `rule0/guard.py`, `rule0/cli.py`, `rule0/_queue_spec_first.py`, `rule0/queue.py`, `rule0/_spec_decision_meta.py`, `rule0/spec.py`, `adapters/antigravity/hooks.json`, `spec/schemas/rule0_config.schema.json`, `spec/contracts/CONTRACT-004-hook-protocols.md`, `standards/SDID.md`, `tests/test_spec_dec_020.py` — PR #198, PR #199, PR #200, closes #197):**
  - Added `spec.enforce_pre_edit_context` (`bool | null`, default `null` auto-enabling when `spec.workflow_mode == "spec_first"` and disabled in `"iterative"` mode) and preserved `file_path` / `path` / `notebook_path` / `edits[].file_path` in `normalize_claude_hook_payload()`.
  - Added file-editing `PreToolUse` matchers in `adapters/antigravity/hooks.json` (`edit_file`, `write_file`, `write_to_file`, `replace_file_content`, `multi_replace_file_content`) and Claude Code `rule0 init` / `rule0 sync` (`Edit|Write|MultiEdit|NotebookEdit` when active), enforcing session-cached `--context-for` surfacing (`[SpecPreEditContext]`, invalidated on `spec/` tree fingerprint changes and honoring pre-warmed `rule0 spec --context-for` CLI receipts) on `strict_src_dirs` / `module_globs` targets and `rule0 queue create` / local `gh issue create` commands while failing closed with `[SpecUnmappedTarget]` on unmapped production files and excluding `tests/`, docs, `spec/`, and out-of-repo files.
  - Exported `resolve_pre_create_sdid_context()` and `format_sdid_context_markdown()` in `rule0/_queue_spec_first.py` / `rule0/queue.py` (invoking `rule0/spec.py --context-for --json` via subprocess to preserve `queue_tracker`'s `forbidden_deps: [spec_engine]` isolation), injecting `sdid_context`, `## SDID Context`, and `[SpecUnmappedTarget]` warnings on `create_issue()` / `queue create [--label ...]` across all issue types (`feat`, `bug`, `fix`, `ops`, `needs-design-and-approval`) without forcing bugfixes to author new `CAP-*` specs.
  - Added `rule0 spec --reopen-triggers [--context-for ...] [--json]` (`build_reopen_triggers_from_validated()`, `query_reopen_triggers()`) exporting active `DEC-*` and Layer-6 `HAZ-*` falsifiable `reopen_triggers`.
- **Pre-Release Cold-Audit Hardening (`rule0/guard.py`, `rule0/_guard_hooks.py`, `rule0/_guard_assets.py`, `rule0/_spec_decision_meta.py`, `rule0/spec.py`, `rule0/_queue_spec_first.py`, `docs/agents/DOMAIN_PROBES.md`):**
  - Preserved enclosing repository root resolution in `PreToolUse` when `cwd` / `tool_input.cwd` points to a subdirectory inside the repo, skipped top-level `rule0 queue` flags (`--repo`, `--repo-dir`, `--config`, `--no-hydrate-blocked-by`) before matching `create`, resolved `cd` chains and foreign `-R` isolation accurately in `extract_issue_create_targets()`, scanned custom `spec.hazards_dir` `HAZ-*.md` files in `compute_spec_fingerprint()`, preserved exempt file filtering when `system_graph.json` is absent, and rejected `--reopen-triggers --include-bodies`.
- **Zero-Core-Bloat Risk-Sliced Cold Review & CI PR Review-Pack Template (`skills/rule0-diff-audit/SKILL.md`, `enforcement/github-actions/rule0-review-pack.yml`, `HARNESS_INTEGRATION.md`, `tests/test_packaging.py`):**
  - Updated `skills/rule0-diff-audit/SKILL.md` Step 2 to compose `rule0 review-pack --json` hotspots, `rule0 spec --context-for`, `rule0 spec --reopen-triggers`, and `test-audit --check-diff` (`--mutate-diff` on focused PRs) before reading surrounding code.
  - Added reusable / copy-paste CI template `enforcement/github-actions/rule0-review-pack.yml` (`DEC-012` step summary card, optional `--verify-receipt`, optional `--include-mutation`, and opt-in sticky PR comment).

### Upgrade Notes
- **Opt-in / `spec_first`-scoped behavior change (`0.24.0` → `0.25.0`):** Repositories in `"iterative"` mode (default) see zero runtime change. Repositories using `spec.workflow_mode: "spec_first"` automatically enforce the `PreToolUse` `--context-for` surface-and-receipt gate and `queue create` `## SDID Context` injection (opt out explicitly with `"enforce_pre_edit_context": false` in `.agents/rule0.json` if needed). Upgrade via `pip install -U "rule0==0.25.0"` followed by `rule0 sync --repo-root . --show-upgrade-notes` to refresh `.claude/settings.json` / `.agents/rule0/` (or update `.rule0` submodules to `v0.25.0` and re-attach `adapters/antigravity/hooks.json`).

## 0.24.0 (2026-12-22)

- **Structured Tradeoff Matrices, Non-Empirical Evidence Prefixes, Operating Envelopes & Decision Lineage on `DEC-*.md` (`DEC-019`, `CAP-003`: `rule0/_spec_decision_meta.py`, `rule0/_spec_yaml.py`, `rule0/spec.py`, `rule0/_spec_pending.py`, `rule0/_spec_analysis.py`, `rule0/_review_pillars.py`, `spec/decisions/DEC-019.md`, `spec/capabilities/CAP-003.md`, `spec/schemas/spec_graph.schema.json`, `spec/contracts/CONTRACT-005-sdid-frontmatter-and-defrag.md`, `standards/SDID.md`, `tests/test_spec_dec_019.py` — PR #192, PR #193, PR #194, PR #195, closes #189):**
  - Added optional `alternatives_considered` (`{option, status, tradeoffs, rejected_reason?}`, unique `option`, `status` in `{"selected", "rejected", "deferred", "superseded"}`, requiring `rejected_reason` when `status == "rejected"`).
  - Extended `evidence_refs` validation in `rule0/spec.py` (`validate_decision_evidence_refs`) and `rule0/_spec_pending.py` with non-empirical provenance prefixes `datasheet:`, `estimate:`, and `assumption:`, while failing closed when a `status: accepted` ADR relies solely on non-empirical refs without at least one concrete traceability/verification ref (`run:`, `test:`, `doc:`, `audit:`, `pr:`, `issue:`, `commit:`, or legacy `run_id`).
  - Added opt-in 1-level `flat_mapping_keys` support in `parse_yaml_subset_frontmatter()` (`rule0/_spec_yaml.py`) for `DEC-*.md` `operating_envelope:` numeric/unit constraint budgets (preserving fail-closed rejection of arbitrary nested YAML blocks elsewhere) and threaded `DEC_FLAT_MAPPING_KEYS` across `spec.py`, `_spec_pending.py`, `_spec_analysis.py`, and `_review_pillars.py`.
  - Added optional `extends` and `supersedes` `DEC-*` lineage edges with fail-closed unknown-ID, self-reference, and cycle detection across `extends`, `supersedes`, and the combined `extends | supersedes` graph.
  - Surfaced optional `alternatives_considered`, `operating_envelope`, `extends`, and `supersedes` in `spec_graph.json`, `SPEC_INDEX.md` (`### Decision Lineage & Operating Envelopes`, `### Decision Alternatives & Tradeoffs`), and `rule0 spec --context-for`, omitting new keys and sections when unused for 100% backward compatibility.
- **Documentation & Packaging Alignment (`README.md`, `HARNESS_INTEGRATION.md`, `docs/DISTRIBUTION.md` — PR #190, PR #191, closes #187, #188):**
  - Renamed the `README.md` `## Why This Repo Exists` heading to `## Why This Project Exists` (#187).
  - Documented bundled `CHANGELOG.md` and `adapters/antigravity/quota_audit.py` in `HARNESS_INTEGRATION.md` and `docs/DISTRIBUTION.md`, along with the isolated wheel smoke checks for `rule0 upgrade-notes --from-version 0.18.0` and `rule0 quota-audit --json` (#188).

### Upgrade Notes
- **100% backwards-compatible minor release (`0.23.1` → `0.24.0`):** All new `DEC-*.md` frontmatter keys (`alternatives_considered`, `operating_envelope`, `extends`, `supersedes`) and `datasheet:`/`estimate:`/`assumption:` prefixes are strictly optional; existing `DEC-*.md` files and compiled `SPEC_INDEX.md`/`spec_graph.json` outputs remain unchanged unless those fields are used. Upgrade via `pip install -U "rule0==0.24.0"` followed by `rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v0.24.0`).

## 0.23.1 (2026-12-21)

- **PyPI Wheel Asset Bundling for `CHANGELOG.md` & `rule0 quota-audit` (`CAP-008`: `setup.py`, `MANIFEST.in`, `rule0/cli.py`, `skills/session-shutdown-check/SKILL.md`, `adapters/antigravity/skills/start-sdlc-session/SKILL.md`, `README.md`, `.github/workflows/release.yml`, `spec/capabilities/CAP-008.md`, `tests/test_cli.py`, `tests/test_cli_verify.py` — PR #185, closes #184):**
  - Bundled `CHANGELOG.md` and `adapters/antigravity/quota_audit.py` into `rule0/_bundled_assets/` in `setup.py` (and `MANIFEST.in` for source distributions) so wheel-only Option A consumers resolve `rule0 upgrade-notes` and `rule0 sync --show-upgrade-notes` without a `.rule0` submodule or local `CHANGELOG.md`.
  - Added `rule0 quota-audit` to `rule0/cli.py` (resolving `adapters/antigravity/quota_audit.py` from `_bundled_assets` or source checkout, failing closed when absent) and updated `skills/session-shutdown-check/SKILL.md` and `adapters/antigravity/skills/start-sdlc-session/SKILL.md` to invoke `rule0 quota-audit`.
  - Added isolated wheel smoke checks for `rule0 upgrade-notes --from-version 0.18.0` and `rule0 quota-audit --json` in `.github/workflows/release.yml`.

### Upgrade Notes
- **Drop-in compatible patch release (`0.23.0` → `0.23.1`):** Zero config, hook, or breaking CLI changes. Upgrade via `pip install -U "rule0==0.23.1"` (or `uv tool upgrade rule0`) followed by `rule0 sync --repo-root . --show-upgrade-notes` to refresh materialized `.agents/rule0/skills/session-shutdown-check/SKILL.md` with the new `rule0 quota-audit` command (or bump `.rule0` submodules to `v0.23.1`).

## 0.23.0 (2026-12-21)

- **Level-3 Two-Tier Worker-vs-Train Test Selection, Fast `spec_first` Diff Pre-Filter & Multi-Worktree Parity Cache, Configurable `Stop` Cold-Audit Scope & Session Context-Budget Preflight (`DEC-017`: `rule0/_guard_test_selection.py`, `rule0/test_audit.py`, `rule0/_spec_analysis.py`, `rule0/_guard_spec_first.py`, `rule0/_spec_parity.py`, `rule0/_guard_context.py`, `rule0/guard.py`, `rule0/cli.py`, `rule0/config.py`, `rule0/train.py`, `adapters/antigravity/skills/start-sdlc-session/SKILL.md`, `standards/WORK_QUEUE_AND_TRAIN.md`, `spec/decisions/DEC-017.md`, `tests/test_level3_two_tier_verify.py` — PR #178, PR #180, PR #181, PR #182, closes #168):**
  - Added pure-stdlib Python AST reverse-import test selection (`rule0 test-audit --affected-by-diff --base-ref <ref> [--run-unittest]`) supporting repo-root packages, PEP 517 `src/<pkg>` layouts, transitive helper imports, deleted/renamed modules (`git diff --name-status -z -M`), ancestor package `__init__.py` edits, dynamic `__import__`/`importlib` fail-closed seeding, nested non-package test subdirectories, and automatic full-suite fallback whenever shared test fixtures or project configs change.
  - Added `train.worker_verify_mode: "full" | "targeted"` (default `"full"`): when set to `"targeted"`, `rule0 verify --with-tests` on named worker feature branches executes only impacted `test_*.py` files, while `rule0/train.py` batch sweeps, `--no-cache` runs, default/integration branches, and detached-`HEAD` CI/tag checkouts always run the full authoritative test suite fail-closed.
  - Added a fast `spec_first` diff pre-filter in `audit_spec_first_diff_impl()` and `audit_spec_first_pr_backstop()` (short-circuiting full `validate_spec()` when `0` working-tree/committed `spec/**`, `tests/**`, or config files changed and `0` new `strict_src_dirs` modules/public symbols were introduced, bypassed under `--no-cache`) plus a multi-worktree-safe content-`sha256` test-parity cache (`<common_gitdir>/rule0_spec_parity_cache.json` schema v2 with `checker_sha256` fingerprint and NTFS junction guard).
  - Added `rule0.cold_audit_scope` (`"every_diff"` | `"default_branch_and_train"`, default `"every_diff"`) and `rule0.cold_audit_min_changed_lines` (default `0`, counting tracked + untracked changed lines) to scope post-gate `Stop` LLM cold-review bounce prompts without ever weakening deterministic `Stop` AST/diff/`spec_first` checks, plus `rule0 guard --check-session-budget [--transcript-path <path>]` for Step 0 SDLC session context-budget preflight.
- **Brownfield `spec_first` One-Way Unspec'd-Node Ratchet, `--advise` Readiness Probe & `--scaffold-missing-caps` Generator (`DEC-018`: `rule0/_spec_brownfield.py`, `rule0/spec.py`, `rule0/guard.py`, `rule0/config.py`, `skills/adopt-rule0/SKILL.md`, `skills/upgrade-rule0/SKILL.md`, `spec/decisions/DEC-018.md`, `tests/test_spec_brownfield_ratchet.py` — PR #178, PR #179, PR #181, PR #182, closes #169):**
  - Added decreasing-only `spec.unspecd_node_cap` (`int | null`, default `null`) and `spec.spec_first_legacy_nodes` (`list[str]`, default `[]`) so brownfield repositories with `spec/architecture/system_graph.json` can enable `spec.workflow_mode: "spec_first"` immediately across mixed-readiness tiers: already-spec'd sibling nodes and brand-new nodes remain strictly `spec_first`-enforced, while upward cap loosening or `CAP-*` detachment swaps against `merge-base` fail closed with `[SpecUnspecdNodeCap]` / `[SpecFirstMissingSpec]`.
  - Extended `rule0 guard --advise` with `sdid_unspecd_graph_nodes` reporting governed `capabilities: []` nodes and ratchet-tightening opportunities (without nagging Level-1.5 DAG-only `iterative` users).
  - Added `rule0 spec --scaffold-missing-caps [--nodes ID...] [--dry-run] [--json]` generating `status: provisional` `CAP-NNN.md` stubs with AST-discovered `verification_tests`, updating `system_graph.json`, auto-pruning scaffolded entries from `spec.spec_first_legacy_nodes`, recompiling `spec_graph.json`/`SPEC_INDEX.md`, and rolling back atomically on failure.

### Upgrade Notes
- **100% backwards-compatible defaults (`0.22.1` → `0.23.0`):** All new `.agents/rule0.json` fields default to existing `0.22.x` behavior (`train.worker_verify_mode: "full"`, `rule0.cold_audit_scope: "every_diff"`, `rule0.cold_audit_min_changed_lines: 0`, `spec.unspecd_node_cap: null`, `spec.spec_first_legacy_nodes: []`). Upgrade via `pip install -U "rule0==0.23.0"` followed by `rule0 sync --repo-root . --show-upgrade-notes` (or `git -C .rule0 fetch --tags && git -C .rule0 checkout v0.23.0`).
- **Opt-in Level-3 rolling-train token & latency diet (`DEC-017`, #168):** Repositories using `integrate/train` + `rule0/train.py` with large test suites can set `"train": {"worker_verify_mode": "targeted"}` and `"rule0": {"cold_audit_scope": "default_branch_and_train", "cold_audit_min_changed_lines": 50}` in `.agents/rule0.json` so worker PR branches run targeted AST reverse-import test verification and skip redundant per-worker `Stop` cold-subagent bounces while `train.py` runs the full suite and cold `--no-cache` sweep per batch.
- **Opt-in incremental brownfield `spec_first` adoption (`DEC-018`, #169):** Repositories with `system_graph.json` nodes that still have `capabilities: []` can inspect readiness via `rule0 guard --repo-root . --advise`, preview or generate provisional capability stubs via `rule0 spec --repo-root . --scaffold-missing-caps [--dry-run]`, or lock `"spec": {"workflow_mode": "spec_first", "unspecd_node_cap": <K>}` and burn `<K>` down monotonically toward `0`.

## 0.22.1 (2026-12-21)

- **PyPI `README.md` Link Integrity, PyPI-First Install Snippets & Mechanical `[SelfCheckReadmeLinks]` Guard (`README.md`, `HARNESS_INTEGRATION.md`, `skills/adopt-rule0/SKILL.md`, `scripts/rule0_self_checks.py`, `tests/test_self_checks.py`):**
  - Converted all `19` relative file and directory links in `README.md` (`standards/SDID.md`, `HARNESS_INTEGRATION.md`, `examples/`, `skills/*/SKILL.md`, `spec/SPEC_INDEX.md`, `spec/decisions/DEC-005.md`, `spec/decisions/DEC-008.md`, `CONTRIBUTING.md`, `LICENSE`, `NOTICE`) to tag-pinned `https://github.com/rwalsh849/rule0/(blob|tree)/v0.22.1/...` URLs so links resolve cleanly on both PyPI (`https://pypi.org/project/rule0/`) and GitHub.
  - Updated Option A onboarding commands in `README.md`, `HARNESS_INTEGRATION.md`, and `skills/adopt-rule0/SKILL.md` from pre-publish `git+https://` URLs to direct PyPI installs (`pip install "rule0==0.22.1"` and `uvx --from "rule0==0.22.1" rule0 verify --repo-root .`).
  - Added fail-closed `[SelfCheckReadmeLinks]` and `rule0==X.Y.Z` pin parity checks in `scripts/rule0_self_checks.py` rejecting any relative non-anchor Markdown link, unpinned GitHub ref, or non-existent repo target in `README.md`, and allowed clean forward SemVer bumps in `pre-commit` when `HEAD` itself points at the prior release tag.

### Upgrade Notes
- **Drop-in compatible patch release (`0.22.0` → `0.22.1`):** Zero CLI, config, hook, or schema changes. Consumers can install or upgrade directly from PyPI via `pip install -U rule0` (or `pip install "rule0==0.22.1"`) followed by `rule0 sync --repo-root . --show-upgrade-notes`, or bump `.rule0` Git submodules to `v0.22.1`.

## 0.22.0 (2026-12-21)

- **Token-Diet Verification, Surgical Upgrade Notes, Wakeup-Safe Swarm Briefs & `pip`-First Onboarding (`CAP-008`: `rule0/cli.py`, `skills/adopt-rule0/SKILL.md`, `skills/upgrade-rule0/SKILL.md`, `adapters/antigravity/skills/start-sdlc-session/SKILL.md`, `standards/WORK_QUEUE_AND_TRAIN.md`, `README.md`, `HARNESS_INTEGRATION.md`, `spec/capabilities/CAP-008.md`, `tests/test_cli.py` — PR #172, PR #173, closes #167, #171):**
  - Added single-command token-lean verification (`rule0 verify [--repo-root .] [--base-ref <ref> | --staged] [--with-tests] [--quiet] [--verbose] [--no-cache] [--json]`) consolidating `guard`, `diff`, `spec` (auto-skipped as `spec=n/a` when `spec/` is absent), and static/timed `test-audit` into one `VERIFY [OK]: ...` summary line (`>95%` stdout token reduction on green passes; failing violation lines emitted fail-closed on exit `1`).
  - Added surgical release-delta extraction (`rule0 upgrade-notes [--from-version <X.Y.Z>] [--to-version <X.Y.Z>] [--changelog-path <path>] [--json]` and `rule0 sync --show-upgrade-notes`) streaming only intermediate `## <ver>` + `### Upgrade Notes` subsections without reading full `CHANGELOG.md` history (`>110 KB`).
  - Made **Single-Agent Lean Mode (`1` warm-cache session, `0` spawned workers)** the default SDLC execution tier for `<= 4` or `XS`/`S` issues, added explicit Step 0 `swarm(action="models")` quota-threshold boot tiers (`>= 50%` parallel roster with `>= 5` disjoint issues, `25%–50%` Single-Agent Lean Mode or 1-worker sequential mode with `0` prematurely woken idle helpers, `< 25%` read-only SDID / issue-triage mode), eliminated raw `@` + `<role>` wakeup tokens from worker dispatch brief templates, and streamlined `README.md`, `HARNESS_INTEGRATION.md`, and `adopt-rule0` around 60-second `pip`/`uvx`-first Level-1 onboarding.
- **Commit-Bound 3-Pillar PR Review Receipt & Deterministic Tier 0/1/2 Routing (`DEC-012`, `CAP-009`: `rule0/review_pack.py`, `rule0/_review_*.py`, `rule0/cli.py`, `spec/decisions/DEC-012.md`, `spec/capabilities/CAP-009.md`, `tests/test_review_pack.py` — PR #158, PR #166, closes #147):**
  - Added `rule0 review-pack` (alias `rule0 pr-receipt`, standalone `rule0-review-pack`) producing commit-bound Markdown + JSON 3-pillar PR review receipts cryptographically tied to `(base_sha, head_sha, diff_sha256, receipt_sha256)` and refusing certification on dirty working trees unless `--allow-dirty` (`certified: false`).
  - **Pillar 1 (Architectural & Spec Integrity):** Touched SDID node lineage (`CAP-*`, `DEC-*`, `HAZ-*`, `anti_specs`), DAG boundary checks, public API/signature/default-param/enum drift, and explicit governance/hook/test tamper alerts.
  - **Pillar 2 (Test & Invariant Proof):** AST test-node traceability (`DEC-009`), static anti-tautology and diff assertion-weakening results, optional `--mutate-diff` branch-kill scores, and cyclomatic/LOC complexity hotspots.
  - **Pillar 3 (Empirical & Benchmark Delta):** Automatic `DEC-011` ledger comparison under `--strict-env-match` whenever ledger files change or `--ledger-compare <run_a> <run_b>` is passed.
  - Added deterministic **Tier 0 / Tier 1 / Tier 2** risk routing and fail-closed `rule0 review-pack --verify-receipt <path>` rejecting stale `head_sha`, drifted `diff_sha256`, or modified receipt contents.
- **Pure-Stdlib AST Test Anti-Tautology, Diff Weakening & Diff Micro-Mutation (`DEC-013`, `DEC-014`: `rule0/test_audit.py`, `rule0/_test_audit_*.py`, `spec/decisions/DEC-013.md`, `spec/decisions/DEC-014.md`, `spec/capabilities/CAP-002.md`, `tests/test_test_audit*.py` — PR #158, PR #162, PR #163, PR #166, closes #148, #149):**
  - Added pure-stdlib AST static checks `[TestNoAssertion]` (zero real assertions or constant/self-equality tautologies such as `assert True`) and `[TestMockTautology]` (asserting solely on mocked object attributes/calls without verifying production outputs or state), plus `--check-diff [--base-ref <ref>]` `[TestAssertionWeakened]` catching net assertion deletions, exact-to-broad assertion loosening, and newly skipped/xfailed tests lacking `# rule0-ok: <reason>`.
  - Added `rule0 test-audit --mutate-diff [--base-ref <ref>] [--min-mutation-score <float>]` running isolated temp-copy AST conditional-guard micro-mutations (`if`/`elif`/ternary conditions, comparison flips, boolean-operator flips, and boolean return flips) over changed `strict_src_dirs` Python lines with bounded per-mutant timeouts (`0` working-tree byte mutations, reporting `K/N` changed branches killed).
- **Two-Stage `spec_first` Intake Funnel, `train.py` Submodule Sync & Isolated Release Wheel Smoke Check (`DEC-015`: `rule0/queue.py`, `rule0/_queue_*.py`, `rule0/guard.py`, `rule0/train.py`, `.github/workflows/release.yml`, `docs/DISTRIBUTION.md`, `spec/decisions/DEC-015.md`, `spec/capabilities/CAP-005.md`, `spec/capabilities/CAP-006.md`, `tests/test_queue_spec_first_funnel.py`, `tests/test_train.py`, `tests/test_packaging.py` — PR #158, PR #160, PR #164, PR #166, PR #173, closes #150, #170, refs #68):**
  - Partitioned `spec.workflow_mode == "spec_first"` open enhancement/feature issues targeting governed `system_graph.json` nodes or unmapped code paths without a landed `Spec-Ref` into `needs_spec` (`queue.py list`, `dispatch-plan`, `list-needs-spec`, Stage-1 `claim-spec <issue> --spec-ref DEC-XXX` / `claim --stage spec` for `status: provisional` `spec/**`-only PRs), auto-promoting to `claimable_now` (`ready`) via `git ls-tree` once the provisional spec lands and enforcing `[SpecFirstMissingSpecRef]` in `guard.py --check-diff` on Stage-2 implementation branches (#150).
  - Updated `rule0/train.py` to run `git submodule update --init --recursive` fail-closed immediately after each `--no-ff` PR merge and mid-sprint `--merge-main` sync whenever `.gitmodules` is present — strictly before post-merge `guard.py` validation and `git push` — rolling back cleanly on failure (#170).
  - Hardened `.github/workflows/release.yml` with an isolated `$RUNNER_TEMP` wheel smoke gate (`pip install --no-deps --no-index dist/*.whl`, verifying `rule0 --version`, `rule0 init --level 1 --harness claude,cursor,codex,antigravity`, and `rule0 check --no-cache` outside `$GITHUB_WORKSPACE`) before publishing GitHub Release assets or SLSA provenance attestations (#160, refs #68).
- **Antigravity Quota, Prompt-Cache Telemetry & Session-Rollover Guards (`DEC-016`: `rule0/guard.py`, `rule0/_guard_hooks.py`, `rule0/config.py`, `adapters/antigravity/quota_audit.py`, `adapters/antigravity/OPERATOR_BEST_PRACTICES.md`, `adapters/antigravity/skills/start-sdlc-session/SKILL.md`, `skills/session-shutdown-check/SKILL.md`, `standards/LONG_JOB_MONITORING.md`, `spec/decisions/DEC-016.md`, `tests/test_antigravity_quota_audit.py`, `tests/test_guard_hooks.py` — PR #155, PR #156, PR #157, PR #158, PR #159, PR #161, PR #166, closes #143, #144, #145, #146, #151):**
  - Added read-only watermarked `PreInvocation` `injectSteps` context-rollover (`200k` / `350k` / `500k` token watermarks) and repeated `cache=0` cold-reload advisories (`DEC-016`, #151 — never blocking `PreToolUse`, `Stop`, `--check`, or CI, zero SQLite writes).
  - Added pure-stdlib read-only `adapters/antigravity/quota_audit.py` (`sqlite3` `file:...?mode=ro`, `--days`, `--json`) quantifying prompt-cache retention by model and idle gap, Orchestrator Plan↔Execute cold-reload overhead, context-tier distribution, and multi-train concurrency peaks, paired with `ssc` (`skills/session-shutdown-check/SKILL.md`) copy-paste fresh-tab carry-over handoff prompts (#145).
  - Added Step 0 Orchestrator cold-cache detection, local multi-train concurrency probe (`ConversationService/ListConversations`), wave-batched routing (`3–5` PRs/wave), and `~200k` persistent-role auto-rotation in `start-sdlc-session` (#143), lightweight single-model watcher delegation (`< 20k` context) for `>= 2 min` periodic polling in `standards/LONG_JOB_MONITORING.md` (#144), and `adapters/antigravity/OPERATOR_BEST_PRACTICES.md` (#146).

### Upgrade Notes
- **Token-lean `rule0 verify` & `rule0 upgrade-notes` (`CAP-008`, #167):** Existing `rule0 guard`, `rule0 spec`, and `rule0 test-audit` flags remain 100% backwards-compatible. Consumer agents and CI scripts can now replace 4–6 verbose CLI calls with 1-line `rule0 verify --repo-root . [--with-tests]` and replace full `CHANGELOG.md` reads with `rule0 upgrade-notes --from-version 0.21.0` (or `rule0 sync --repo-root . --show-upgrade-notes`).
- **Static anti-tautology & diff test-weakening checks in `rule0 test-audit` (`DEC-013`, `DEC-014`, #148, #149):** `rule0 test-audit --check-static` (and `rule0 verify`) now checks scanned test files for `[TestNoAssertion]` and `[TestMockTautology]`, while `rule0 test-audit --check-diff` flags `[TestAssertionWeakened]` on net assertion deletions, loosened assertions, or newly added skip/xfail decorators lacking `# rule0-ok: <reason>`. Diff micro-mutation (`rule0 test-audit --mutate-diff`) is opt-in.
- **Two-stage `spec_first` intake funnel & `train.py` submodule sync (`DEC-015`, #150, #170):** Repositories using the default `spec.workflow_mode: "iterative"` are unaffected. Repositories opting into `spec.workflow_mode: "spec_first"` now route open code-targeting feature/enhancement issues without a landed `Spec-Ref` into `needs_spec` (`rule0 queue list-needs-spec` -> `claim-spec <issue> --spec-ref DEC-XXX`) before Stage-2 implementation (`[SpecFirstMissingSpecRef]` in `guard.py --check-diff`). `rule0/train.py` now runs `git submodule update --init --recursive` automatically after `--no-ff` merges whenever `.gitmodules` exists on disk.
- **Commit-bound PR review receipts & `PreInvocation` context advisories (`DEC-012`, `DEC-016`, #147, #151):** `rule0 review-pack` / `rule0 pr-receipt` (`--verify-receipt`) is an additive CLI command. `PreInvocation` watermarked rollover/cold-reload hints (`rule0.context_rollover_advisories`, default `true`) emit read-only `injectSteps` hints only on Antigravity `PreInvocation` events and never fail `PreToolUse`, `Stop`, `--check`, or CI.
- **Antigravity Operator Guidance — Avoid `Gemini Helium` (`gemini-helium-*`) on `> 2 min` Idle-Wakeup Sessions (#143, #144, #145, #146, #171):** On Antigravity, **avoid `Gemini Helium` (`gemini-helium-*`) — both standalone and as an Orchestrator executor (`Settings -> Models -> Orchestrator Settings`) — on any session or role with `> 2 min` idle pauses**, and select a cache-durable standalone single model (**`Gemini Carbon`**, **`Gemini Neon`**, or **`Gemini Hydrogen (Medium)`**) for long-lived tabs (SDLC `/swarm` coordinators, sleeping `merge-train`/`decision` workers, Ops monitors, or multi-hour research/evaluation tabs). Prefer `ssc` + fresh-tab handoff rollover around `~200k` context tokens, never embed literal `@` + `<role>` prefixes for sleeping peers inside worker dispatch briefs, and respect the Step 0 quota-threshold boot tiers (`>= 50%` parallel roster, `25%–50%` Single-Agent Lean Mode / 1-worker sequential, `< 25%` read-only SDID / issue triage).

  **Empirical Same-Model Prompt-Cache Hit Rate by Idle Gap (`7`-day anonymized telemetry, `46,865` turns across prompts `> 25k` tokens):**

  | Model | `< 2 min` idle | `2–5 min` idle | `5–10 min` idle | `10–20 min` idle | `> 20 min` idle |
  | :--- | :---: | :---: | :---: | :---: | :---: |
  | `gemini-4-carbon-high` | `98.8%` (`989/1001`) | `95.3%` (`41/43`) | `100.0%` (`9/9`) | `100.0%` (`6/6`) | `100.0%` (`3/3`) |
  | `gemini-4-carbon-medium` | `97.8%` (`1264/1292`) | `100.0%` (`47/47`) | `90.3%` (`28/31`) | `81.0%` (`17/21`) | `77.8%` (`14/18`) |
  | `gemini-4-neon-high` | `99.3%` (`30327/30539`) | `92.2%` (`857/930`) | `89.6%` (`448/500`) | `86.1%` (`223/259`) | `46.2%` (`67/145`) |
  | `gemini-4-hydrogen-medium` | `99.0%` (`1520/1535`) | `88.6%` (`78/88`) | `96.2%` (`101/105`) | `84.8%` (`28/33`) | `36.8%` (`21/57`) |
  | `gemini-4-hydrogen-high` | `99.3%` (`2920/2942`) | `83.3%` (`30/36`) | `59.3%` (`16/27`) | `60.0%` (`15/25`) | `66.7%` (`8/12`) |
  | `gemini-helium-high` | `98.8%` (`6527/6608`) | **`18.0%`** (`20/111`) | **`1.7%`** (`1/58`) | **`0.0%`** (`0/132`) | **`0.0%`** (`0/52`) |

## 0.21.0 (2026-12-21)

- **Three-Way Design-Test-Code Parity — AST Test-Node Traceability, Negative Invariant Checks & Mutation Audit (`DEC-009`: `rule0/_spec_parity.py`, `rule0/spec.py`, `rule0/_spec_analysis.py`, `skills/spec-distill-and-audit/SKILL.md`, `standards/SDID.md`, `spec/decisions/DEC-009.md`, `spec/capabilities/CAP-003.md`, `tests/test_spec_parity.py` — PR #134, PR #141, closes #133):**
  - Extended `verification_tests` on `CAP-*`, `DEC-*`, and `HAZ-*` to accept pure-stdlib AST-verified pytest/unittest node IDs (`path/to/test_file.py::TestClass::test_method` and `path/to/test_file.py::test_fn`), failing closed with `[SpecMissingVerificationTest]` on missing files, classes, functions, or path/symlink escapes while remaining backwards-compatible with file-level paths.
  - Added `negative_verification_tests` requiring AST-verified node IDs containing at least one negative/rejection assertion (`assertRaises*`, `pytest.raises`, `assertFalse`, `assertNotEqual`, `assertNotIn`, `assert not`, non-zero exit/return code checks, or negative error/violation/deny assertions — `[SpecNegativeVerificationTest]`) on `HAZ-*` entries with `status: mitigated` and on `DEC-*` entries with non-empty `anti_specs` transitioning `provisional -> accepted` (preserving backwards compatibility on already-`accepted` legacy ADRs).
  - Upgraded `skills/spec-distill-and-audit/SKILL.md` and `standards/SDID.md` §5 to a **3-Way Parity & Mutation Sanity Audit** (`Design <-> Code`, `Design <-> Tests`, and `Mutation Sanity Check`).
- **Tamper-Evident SDID Compliance Snapshots & Tag-Verified `spec_version` (`DEC-007`: `rule0/_spec_snapshot.py`, `rule0/spec.py`, `spec/schemas/system_graph.schema.json`, `standards/SDID.md`, `spec/decisions/DEC-007.md`, `spec/capabilities/CAP-003.md`, `tests/test_spec_snapshot.py` — PR #138, PR #153, closes #127):**
  - Added `rule0 spec --export-snapshot [--output-dir <dir>] [--ref <sha|tag>] [--snapshot-archive <tar.gz>] [--snapshot-ledger [path]] [--allow-dirty]` producing deterministic `SDID_SNAPSHOT.md` and `SDID_SNAPSHOT.json` manifests with canonical GNU `sha256sum`-format `spec_tree_sha256`, provenance tuple (`git_commit_sha`, `git_tag`, `rule0_version`, `schema_version`), and embedded `rule0/spec.py` validation receipts.
  - Added optional SemVer `spec_version` in `spec/architecture/system_graph.json` verified fail-closed against `spec-v<spec_version>` / latest `spec-v*` Git tags (`--verify-spec-version`, `[SpecVersionDrift]`), clean-tree certification refusal by default (`--allow-dirty` marks `certified: false`), raw Git blob tree reconstruction via `git ls-tree -r -z` + `git cat-file --batch` (immune to `.gitattributes` `export-ignore`), deterministic `.tar.gz` + `SHA256SUMS.txt` bundles, and atomic append-only `snapshots.jsonl` compliance ledgers (`--verify-snapshot-ledger`).
- **Clean-Room Multi-Language Specification Contracts, JSON Schemas & 64-Case Conformance Suite (`DEC-008`: `spec/contracts/CONTRACT-003..005.md`, `spec/schemas/*.schema.json`, `spec/conformance/*.json`, `tests/test_conformance.py` — PR #139, PR #152, closes #131):**
  - Published language-neutral normative contracts `CONTRACT-003-ast-invariants.md`, `CONTRACT-004-hook-protocols.md`, and `CONTRACT-005-sdid-frontmatter-and-defrag.md` alongside 6 new strict finite JSON Schemas (`ledger_row.schema.json`, `env_provenance.schema.json`, `split_audit.schema.json`, `locked_checkpoints.schema.json`, `spec_graph.schema.json`, `sdid_ack.schema.json`) and aligned `rule0_config.schema.json` (`schema_version` optional with `"default": "1.0"`, closed `ratchet_caps`) and `system_graph.schema.json`.
  - Added 64 portable declarative JSON input-to-expected-output conformance fixtures across 5 suites in `spec/conformance/` verified by `tests/test_conformance.py`, plus recursive `spec_graph.json` / `system_graph.json` schema self-checks in `scripts/rule0_self_checks.py`.
- **Opt-In Local Friction Telemetry, `rule0 stats` & Hook-Only Thrash Circuit-Breaker (`DEC-010`: `rule0/_guard_friction.py`, `rule0/config.py`, `rule0/guard.py`, `rule0/cli.py`, `rule0/spec.py`, `rule0/test_audit.py`, `spec/decisions/DEC-010.md`, `spec/capabilities/CAP-002.md`, `spec/capabilities/CAP-008.md`, `tests/test_friction.py` — PR #136, PR #140, PR #153, closes #135):**
  - Added opt-in metadata-only append-only local telemetry (`rule0.friction_telemetry: true` or `RULE0_FRICTION_TELEMETRY=1`) writing to shared `<common_gitdir>/rule0_friction.jsonl` (`0o600`, zero remote telemetry, zero raw commands/diffs/file contents/secrets, zero disk/subprocess I/O when disabled, per-worktree branch attribution, optional `RULE0_MODEL` tag).
  - Added `rule0 stats [--since <days>] [--json]` and `rule0 guard --friction-report` surfacing top violated rules, first-try pass rate, same-branch thrash loops, retries-to-green, and per-model ROI comparisons, plus sliding-window `[Rule0ThrashAdvisory]` strictly on `PreToolUse` / `Stop` hook blocks (`rule0.friction_thrash_threshold`, `rule0.friction_thrash_window_minutes`; never on `--check`, `--check-diff`, or CI per `DEC-003`).
- **Opt-In 4-Layer `env_provenance`, Promoted Dirty-Tree Guard & `ENV_DRIFT` Comparator (`DEC-011`: `rule0/ledger.py`, `rule0/config.py`, `rule0/guard.py`, `standards/EXPERIMENT_LEDGER.md`, `spec/decisions/DEC-011.md`, `spec/capabilities/CAP-004.md`, `spec/capabilities/CAP-001.md`, `tests/test_ledger_env_provenance.py` — PR #137, PR #142, PR #153, closes #124):**
  - Added optional 4-layer `env_provenance` (`env_world_sha256`, `capabilities_sha256` + optional `capabilities_snapshot`, `artifacts_sha256`, `runtime_code_sha256` + `git_head_sha` + `git_dirty: bool`, and canonical self-integrity `provenance_sha256`) enforced whenever present across `upsert_experiment_run()`, `verify_ledger_file()`, `guard.py --check`, and `spec.py --verify-ledger`.
  - Added opt-in `ledger.require_env_provenance_for_promoted`, `ledger.forbid_dirty_tree_for_promoted`, and `ledger.env_world_watch_paths` config settings (preserving zero internal imports inside `ledger_engine`) and CLI comparator `rule0 ledger --compare <run_a> <run_b> [--strict-env-match] [--json]` emitting `MATCH | ENV_DRIFT | ENV_PROVENANCE_MISSING | ENV_PROVENANCE_INVALID` with layer-by-layer diffs.
- **Pre-Release Cold-Audit & 4-Rung Defense-Loop Hardening (`scripts/rule0_self_checks.py`, `docs/agents/DOMAIN_PROBES.md`, `rule0/_guard_assets.py` — PR #152, PR #153):**
  - Upgraded `_check_config_fields_consumed()` to AST attribute resolution, added `[SelfCheckGitCommonDir]` guarding against unannotated `--git-dir` literals in `rule0/*.py`, added `[SelfCheckSpecSchema]` validating `spec/spec_graph.json` and `spec/architecture/system_graph.json` against their JSON Schemas, and expanded `DOMAIN_PROBES.md` Probe 6.

### Upgrade Notes
- **`DEC-009` AST test-node `verification_tests` & required `negative_verification_tests` on hazard mitigations / new `spec_first` ADR promotions (#133, #141):** Existing file-level `verification_tests` entries and already-`accepted` ADRs remain 100% backwards-compatible. Under `DEC-009`, `HAZ-*` documents with `status: mitigated` and `DEC-*` documents with non-empty `anti_specs` transitioning `provisional -> accepted` now require non-empty node-level `negative_verification_tests` (`path/to/test.py::[TestClass::]test_fn`) verified via Python AST to contain at least one negative/rejection assertion (`[SpecNegativeVerificationTest]`).
- **Opt-in `DEC-007`, `DEC-010`, and `DEC-011` capabilities default off (zero breaking changes):** `rule0.friction_telemetry` (`false`), `ledger.require_env_provenance_for_promoted` (`false`), `ledger.forbid_dirty_tree_for_promoted` (`false`), and `system_graph.json` `spec_version` (optional) all default off so existing consumer repositories upgrade without config edits. Note that when an `env_provenance` block or `<spec_dir>/snapshots.jsonl` file *is* present, its schema and SHA-256 integrity are always validated fail-closed across `ledger.py`, `guard.py`, and `spec.py`.
- **Stricter CLI modifier flag validation (#153):** `rule0 ledger --strict-env-match` now requires `--compare`, `rule0 ledger --require-env-provenance` / `--forbid-dirty-tree` require `--verify`, and `rule0 guard --since` requires `--friction-report` (with finite non-negative `--since` enforced).
- **`rule0_config.schema.json` alignment (#131, #152):** Removed `schema_version` from top-level `required` (adding `"default": "1.0"` to match `rule0/config.py`) and tightened `rule0.ratchet_caps` to closed `VALID_RATCHET_CATEGORIES` non-negative integers.

## 0.20.0 (2026-12-21)

- **Multi-Harness `rule0 init --harness`, Native Claude Code Hook Protocol, Companion Positioning & PEP 639 Metadata (`rule0/cli.py`, `rule0/guard.py`, `rule0/_guard_assets.py`, `pyproject.toml`, `README.md`, `docs/DISTRIBUTION.md`, `skills/upgrade-rule0/SKILL.md`, `spec/capabilities/CAP-008.md`, `tests/test_cli.py`, `tests/test_guard.py` — PR #116, PR #126, closes #110, #113):**
  - Added `--harness auto|none|claude|cursor|codex|antigravity` (including comma-separated values) to `rule0 init` and `rule0 sync`, generating non-clobbering native adapters (`.claude/settings.json` hook merge failing closed on invalid JSON, `.cursor/rules/rule0.mdc`, root `AGENTS.md`, and `.agents/rules/rule0.md`) and persisting selected harnesses in `.agents/rule0/MANIFEST.json`.
  - Added native Claude Code `stdin`/`stdout` fail-closed hook protocol support (`hook_event_name`, `tool_input.command`, `stop_hook_active`, `cwd`; blocking `PreToolUse` / `Stop` via structured JSON / exit code `2`) and updated `rule0 init --harness claude` and `rule0 sync` to emit and upgrade legacy `.claude/settings.json` rule0 hook entries (PR #126).
  - Updated `README.md`, `docs/DISTRIBUTION.md`, and `skills/upgrade-rule0/SKILL.md` with standalone-first positioning, companion guidance for teams running **OpenSpec**, **GitHub Spec Kit**, or **BMAD** above `rule0`, and a clean-room polyglot porting callout referencing `spec/SPEC_INDEX.md`, `DEC-005`, and `DEC-008`.
  - Upgraded `pyproject.toml` `[build-system]` to PEP 639 (`setuptools>=77`, `license = "Apache-2.0"`, `license-files = ["LICENSE", "NOTICE"]`).
- **Atomic `train.py --promote-main`, Scoped `PreToolUse` Raw-Push Block & Server-Side Resolve Backstop (`rule0/train.py`, `rule0/_guard_hooks.py`, `rule0/queue.py`, `enforcement/github-actions/rule0-resolve-main.yml`, `standards/WORK_QUEUE_AND_TRAIN.md`, `skills/pr-integration-train/SKILL.md`, `spec/capabilities/CAP-002.md`, `spec/capabilities/CAP-006.md`, `tests/test_train.py`, `tests/test_guard_hooks.py`, `tests/test_queue.py`, `tests/test_packaging.py` — PR #117, PR #120, PR #125, closes #115):**
  - Added `rule0/train.py --promote-main [--dry-run]` to verify fast-forward ancestry of `origin/<default_branch>` (directing diverged trains to `--merge-main`), execute `--check-promotion-gate` (and optional `--check-api-drift`) when `spec/` or SDID gates are active while skipping cleanly (`promotion_gate_ok: None`) on non-SDID Level 3 repos (PR #125), push `<base>:<default_branch>`, discover closing-keyword issues (`Closes|Fixes|Resolves #N`, skipping `Refs #N` / `Part of #N` and avoiding misclassifying feature-commit `#N` issue refs as PR numbers — PR #120), and idempotently invoke `rule0/queue.py resolve --verify-on-main`.
  - Updated `PreToolUse` (`rule0/_guard_hooks.py`) to block raw `git push <remote> <ref>:<default_branch>` when `enforce_pr_integration_guard` is active with an explicitly configured integration branch in `.agents/rule0.json` or an existing Git integration ref (`refs/heads/<branch>` / `refs/remotes/origin/<branch>`), or when pushing from `integrate/*` / `batch/*`, directing callers to `rule0/train.py --promote-main` without blocking solo Level 1/2 repos (PR #125).
  - Added reusable server-side defense-in-depth workflow `enforcement/github-actions/rule0-resolve-main.yml` using `${{ github.token }}` (works in `workflow_call` without `secrets: inherit`, PR #125) triggered on `push` to the default branch to close landed closing-keyword issues idempotently for manual pushes, Web UI merges, or hookless harnesses.
- **Opt-In `spec.workflow_mode: "spec_first"`, Default-Param/Enum Drift, `verification_tests`, Accepted-Spec Amendments & Queue Fail-Closed Checks (`rule0/config.py`, `rule0/spec.py`, `rule0/_spec_analysis.py`, `rule0/_spec_pending.py`, `rule0/queue.py`, `rule0/guard.py`, `rule0/_guard_hooks.py`, `rule0/train.py`, `spec/schemas/rule0_config.schema.json`, `standards/SDID.md`, `spec/capabilities/CAP-003.md`, `spec/decisions/DEC-007.md`, `spec/decisions/DEC-008.md`, `spec/SPEC_INDEX.md`, `spec/spec_graph.json`, `.agents/rule0.json`, `tests/test_config.py`, `tests/test_spec.py`, `tests/test_queue.py`, `tests/test_guard.py`, `tests/test_guard_hooks.py`, `tests/test_train.py` — PR #128, PR #129, PR #130, PR #132, closes #121, #123, refs #127, #131):**
  - Added `spec.workflow_mode` (`"iterative"` default | `"spec_first"`) in `rule0/config.py` and `spec/schemas/rule0_config.schema.json`, and enabled `spec.workflow_mode: "spec_first"` on `rule0` itself in `.agents/rule0.json` (PR #128, PR #132).
  - Extended `--check-api-drift` in `rule0/_spec_analysis.py` to detect default-parameter value changes and `Enum` member drift, added `verification_tests` validation on `DEC-*`/`CAP-*` specs, and added `amended_accepted_specs` detection wired into `guard.py`, `_guard_hooks.py`, and `train.py --check-promotion-gate` (PR #128, PR #132).
  - Updated `rule0/queue.py` to enforce `Spec-Ref` on `claim` when `spec.workflow_mode == "spec_first"` and to fail closed when `--verify-on-main` or `--verify-on-branch` is passed without `--commit` (PR #130).
  - Recorded provisional `DEC-007` (tamper-evident SDID compliance snapshots & `spec-v*` tag-verified versioning, PR #129, refs #127) and provisional `DEC-008` (clean-room multi-language specification contracts & conformance suite, PR #132, refs #131).
- **Self-Check `action.yml`/`secrets` Scan, Wildcard Private-Module Diff Recognition & `--advise` Doc Bloat Nudge (`scripts/rule0_self_checks.py`, `rule0/_guard_assets.py`, `rule0/guard.py`, `spec/capabilities/CAP-002.md`, `tests/test_guard.py`, `tests/test_self_checks.py` — PR #118, closes #113, refs #112):**
  - Extended `scripts/rule0_self_checks.py` `_check_run_block_input_interpolation()` to scan root `action.yml`/`action.yaml` alongside workflow files and reject `${{ secrets.* }}` direct interpolation inside `run:` blocks.
  - Updated `spec.require_spec_touch_on_new_module` during `guard.py --check-diff` (`filter_unmapped_new_strict_modules()` in `rule0/_guard_assets.py`) to recognize newly added private `_*` helpers (excluding dunder files) already matched by existing wildcard `module_globs` across base and current `system_graph.json` states.
  - Added read-only Level-2 `sdid_leaf_doc_bloat` advisory (`advise_leaf_spec_doc_bloat()`, threshold `16,384` bytes) in `guard.py --advise` for oversized `CAP-*.md` / `DEC-*.md` / `CONTRACT-*.md` leaf docs.
- **`spec/pending/` Removal Verbs, `--elicit-decision`, `_spec_pending.py` Extraction & Opt-In Scale Guidance (`rule0/_spec_pending.py`, `rule0/_spec_analysis.py`, `rule0/spec.py`, `standards/SDID.md`, `skills/spec-distill-and-audit/SKILL.md`, `spec/architecture/system_graph.json`, `spec/capabilities/CAP-003.md`, `spec/SPEC_INDEX.md`, `spec/spec_graph.json`, `tests/test_spec.py` — PR #119, closes #111, #112):**
  - Added `resolve_reopen_triggers`, `remove_anti_specs`, and `remove_evidence_refs` structured removal/resolution verbs to `spec/pending/` `delta` fragments with fail-closed presence and non-empty invariant checks during `--check-pending-fragments` and deterministic pruning during `--defrag`.
  - Extracted pending-fragment validation and defrag logic into `rule0/_spec_pending.py`.
  - Added opt-in read-only `rule0/spec.py --elicit-decision <DEC-ID>` (3-question Markdown/JSON alignment card for unresolved `pending_decision` / `open_questions`) and opt-in task-scale doc-ceremony guidance in `standards/SDID.md` §8 (never bypassing Rule 0/AST/diff/`HAZ-*` gates).
- **Maintainer CI Budget Update (`.agents/rule0.json`):**
  - Raised `test_audit.max_total_seconds` from `35.0` to `60.0` to provide CI runner headroom as the test suite grew to `294` tests (`~32s` locally).

### Upgrade Notes
- **Atomic `train.py --promote-main` + scoped `PreToolUse` raw-push block (#115, #117, #120, #125):** When `enforce_pr_integration_guard` is active with an explicitly configured integration branch (`train.base_branch`/`queue.integration_branch`) in `.agents/rule0.json` or an existing Git integration ref, or when pushing from `integrate/*`/`batch/*`, `PreToolUse` denies raw `git push <remote> <ref>:<default_branch>` and directs callers to `rule0/train.py --promote-main` (with `--dry-run`, automatic `--check-promotion-gate` when `spec/` or SDID toggles are present and clean skip `promotion_gate_ok: None` on non-SDID Level 3 repos, and idempotent `queue.py resolve --verify-on-main` for `Closes|Fixes|Resolves` keywords only). Level 1/2 repos without an integration branch continue pushing to `main` unaffected. New `enforcement/github-actions/rule0-resolve-main.yml` server-side backstop uses `${{ github.token }}` (no `secrets: inherit` required).
- **Multi-harness `rule0 init --harness`, native Claude Code hook protocol & positioning (#110, #116, #126):** `rule0 init` / `rule0 sync` now accept `--harness auto|none|claude|cursor|codex|antigravity` generating non-clobbering native adapters (`.claude/settings.json`, `.cursor/rules/rule0.mdc`, `AGENTS.md`, `.agents/rules/rule0.md`). `rule0/guard.py` now speaks Claude Code's native fail-closed `stdin`/`stdout` hook protocol (`PreToolUse`/`Stop`); existing Claude Code users should run `rule0 sync` to upgrade legacy `.claude/settings.json` rule0 hook entries. `README.md` & `docs/DISTRIBUTION.md` add companion guidance for OpenSpec / GitHub Spec Kit / BMAD and clean-room polyglot porting pointers (`DEC-005`, `DEC-008`).
- **Opt-in `spec.workflow_mode: "spec_first"`, stricter drift/amendment gates & `queue.py` fail-closed `--commit` (#121, #123, #127, #128, #129, #130, #131, #132):** `spec.workflow_mode` defaults to `"iterative"` for full backwards compatibility; opting into `"spec_first"` (now enabled on `rule0` itself in `.agents/rule0.json`) enforces `Spec-Ref` on `rule0/queue.py claim`, default-parameter & `Enum` member drift in `--check-api-drift`, `verification_tests` checks, and `amended_accepted_specs` gates in `guard.py`/`train.py`. `rule0/queue.py resolve --verify-on-main` and `mark-integrated --verify-on-branch` now fail closed if `--commit` is omitted. Provisional `DEC-007` (compliance snapshots) and `DEC-008` (clean-room polyglot contracts) are recorded in `spec/decisions/`.
- **PEP 639 build requirement (#113, #116):** `[build-system]` now requires `setuptools>=77` (`license = "Apache-2.0"`, `license-files = ["LICENSE", "NOTICE"]`).
- **`spec/pending/` removal verbs, `--elicit-decision`, `_spec_pending.py` & opt-in UX (#111, #112, #118, #119):** Added `resolve_reopen_triggers`, `remove_anti_specs`, `remove_evidence_refs` for deterministic `--defrag` pruning; extracted `rule0/_spec_pending.py`; added opt-in `rule0/spec.py --elicit-decision <DEC-ID>`, opt-in `--advise` leaf-doc bloat nudge (`>16 KB`), and opt-in task-scale doc-ceremony guidance in `standards/SDID.md` §8 (never skipping Rule 0/AST/diff/`HAZ-*` checks).
- **Self-check & wildcard private-module polish (#113, #118):** `scripts/rule0_self_checks.py` now also scans root `action.yml`/`action.yaml` and `${{ secrets.* }}` inside `run:` blocks; `require_spec_touch_on_new_module` recognizes new private `_*` helpers already matched by existing wildcard globs in `system_graph.json`.
- **Maintainer repository config (`.agents/rule0.json`):** Enabled `spec.workflow_mode: "spec_first"` and raised `test_audit.max_total_seconds` from `35.0` to `60.0`.

## 0.19.0 (2026-12-21)

- **Automated GitHub Releases, `pre-commit` Hooks, Composite Action, Homebrew Tap Template & Distribution Guide (`.github/workflows/release.yml`, `.pre-commit-hooks.yaml`, `action.yml`, `docs/homebrew/rule0.rb`, `docs/DISTRIBUTION.md`, `tests/test_packaging.py` — PR #106, closes #69, #70, #71, refs #68):**
  - Added `.github/workflows/release.yml` triggered on `v*` tag pushes and manual `workflow_dispatch`: gates releases behind `verify` (`rule0/test_audit.py`, cold `rule0/guard.py --check --no-cache`, strict `rule0/spec.py`), validates tag-vs-version parity across `pyproject.toml`, `rule0/__init__.py`, and `adapters/antigravity/plugin.json`, extracts the matching `CHANGELOG.md` section (requiring `### Upgrade Notes`), builds `sdist` + wheel (`python -m build`), generates `dist/SHA256SUMS.txt`, publishes GitHub Releases (`softprops/action-gh-release@v2`) with SLSA build provenance attestations (`actions/attest-build-provenance@v2`), and supports opt-in zero-secret OIDC PyPI Trusted Publishing (`ENABLE_PYPI_PUBLISH == 'true'`, `environment: pypi`, `pypa/gh-action-pypi-publish@release/v1`).
  - Added root `.pre-commit-hooks.yaml` exposing `rule0-guard`, `rule0-guard-diff`, `rule0-spec`, and `rule0-test-audit`.
  - Added root composite GitHub Action (`action.yml`) with `python-version`, `base-ref`, `rule0-ref`, `check-diff`, and `spec-check` inputs passed strictly via `env:` (zero `${{ inputs.* }}` / `${{ github.* }}` interpolation in `run:`).
  - Added pure-stdlib Homebrew personal-tap formula template (`docs/homebrew/rule0.rb`) and comprehensive `docs/DISTRIBUTION.md` covering PyPI/TestPyPI availability (`404` on `2026-12-21`), Option A materialized assets, 3-step OIDC setup, Homebrew tap + `homebrew-core` graduation criteria, ecosystem channels, and the Docker/GHCR non-goal rationale.
- **Unified `rule0` CLI, Option A `init`/`sync`, Wheel Asset Bundling & Asset Version-Drift Guard (`rule0/cli.py`, `rule0/_guard_assets.py`, `rule0/guard.py`, `pyproject.toml`, `setup.py`, `MANIFEST.in`, `README.md`, `spec/architecture/system_graph.json`, `spec/capabilities/CAP-008.md`, `spec/decisions/DEC-001.md`, `spec/decisions/DEC-006.md`, `spec/SPEC_INDEX.md`, `spec/spec_graph.json`, `tests/test_cli.py` — PR #107, closes #72, refs #68):**
  - Added unified top-level `rule0` console entrypoint (`rule0 = "rule0.cli:main"`) supporting `--help`, `--version`, direct script execution (`sys.path` bootstrap), and subcommands `init`, `sync`, `guard`, `check`, `spec`, `test-audit`, `ledger`, `split-audit`, `queue`, `train`, `worktree`, and `bootstrap` while keeping all 9 existing `rule0-*` scripts untouched.
  - Bundled `standards/`, `skills/`, `enforcement/git-hooks/`, and `examples/` into wheel builds (`rule0/_bundled_assets/` via `setup.py` `build_py` hook and `MANIFEST.in`) read through stdlib `importlib.resources.files("rule0")` with clean fallback to source/submodule checkouts.
  - Added `rule0 init --level 1|2|3` (runs brownfield baseline, writes schema-validated `.agents/rule0.json`, materializes level-scoped `.agents/rule0/` assets stamped with `VERSION` + `MANIFEST.json`, and installs non-clobbering POSIX Git hooks) and `rule0 sync` (refreshes materialized assets and rule0-managed hooks fail-closed on invalid/missing `MANIFEST.json`).
  - Added `rule0/_guard_assets.py` wired into `rule0/guard.py` to emit a `[Rule0AssetVersionDrift]` warning on `stderr` during `rule0 guard --check` / `rule0 check` when `.agents/rule0/VERSION` (or `MANIFEST.json`) lags behind installed `rule0.__version__`, without false warnings on `.rule0/` submodule consumers.
  - Added `cli_entrypoint` node and `CAP-008.md` to `spec/` and updated `pyproject.toml` with PyPI metadata (`authors`, `keywords`, `classifiers`, `project.urls`, SPDX `Apache-2.0` license).
- **Post-v0.18.0 `spec.py` & `ledger.py` P2 Polish Backlog (`rule0/_spec_analysis.py`, `rule0/ledger.py`, `spec/capabilities/CAP-002.md`, `tests/test_spec.py`, `tests/test_ledger.py` — PR #108, closes #103):**
  - Tightened `--check-api-drift` waiver scoping in `audit_spec_api_drift_impl()` so touching a shared `spec/schemas/*.schema.json` or shared `DEC-*` ADR no longer blanket-waives `[SpecApiDrift]` across unrelated nodes.
  - Extended `--check-polyglot-roots` (`audit_unmapped_source_roots_impl()`) to detect repo-root polyglot manifests (`Cargo.toml`, `package.json`, `go.mod`, etc.) and depth-2 workspace directories (`crates/*`, `packages/*`) without double-reporting claimed subroots.
  - Eagerly validated fragment `evidence_refs` typed prefixes (`run:`, `pr:`, `issue:`, `commit:`, `doc:`, `test:`, `audit:`) and repo-relative path confinement in `--check-pending-fragments`, and fixed `--defrag` (`_append_yaml_frontmatter_lists()`) to consume and deduplicate 0-indented YAML block-list items cleanly.
  - Synced `spec/capabilities/CAP-002.md` with current `guard_engine` invariants (`enforce_cross_repo_leak_guard`, `private_repo_tokens`, `except ValueError` JSON swallower detection, and `.dockerignore` `!` negation enforcement).
  - Enforced fail-closed `FileNotFoundError` in `rule0/ledger.py` when `--ledger` does not exist for `--render-markdown`, `--check-jumps`, `--list`, `--verify-locks`, or zero action flags (and failed closed on zero action flags with an existing ledger), and consolidated multi-flag `--json` CLI output into a single valid JSON object.
- **Maintainer CI Budget Update (`.agents/rule0.json`):**
  - Raised `test_audit.max_total_seconds` from `20.0` to `35.0` to provide CI runner headroom as the test suite grew to `256` tests (`~19s`).

### Upgrade Notes
- **New unified top-level `rule0` CLI & Option A wheel-bundled assets (`rule0/cli.py`, `rule0/_guard_assets.py`, `rule0/guard.py`, `pyproject.toml`, `setup.py`):** Installs now provide the top-level `rule0` CLI (`rule0 init --level 1|2|3`, `rule0 sync`, `rule0 check`/`guard`, `rule0 spec`, `rule0 ledger`, `rule0 test-audit`, etc.) with Option A wheel-bundled assets via `importlib.resources`; all existing `rule0-*` console scripts and `.rule0/` Git submodule installs remain fully supported. Repositories adopting materialized `.agents/rule0/` assets now receive a `[Rule0AssetVersionDrift]` warning during `rule0 guard --check` / `rule0 check` whenever `.agents/rule0/VERSION` lags behind the installed `rule0.__version__` (run `rule0 sync` to refresh).
- **New distribution & ecosystem channels (`.github/workflows/release.yml`, `.pre-commit-hooks.yaml`, `action.yml`, `docs/homebrew/rule0.rb`, `docs/DISTRIBUTION.md`):** Adds automated GitHub Releases on `v*` tags (`sdist`/`wheel` + `SHA256SUMS.txt` + SLSA build provenance attestations + opt-in OIDC PyPI publishing via `ENABLE_PYPI_PUBLISH=true`), root `.pre-commit-hooks.yaml`, composite GitHub Action `action.yml`, Homebrew personal-tap formula template (`docs/homebrew/rule0.rb`), and operator/consumer guide (`docs/DISTRIBUTION.md`). Drop-in backwards compatible with existing `.github/workflows/rule0-ci.yml` callers and `.rule0/` submodules.
- **Tightened `rule0/spec.py` checks (`rule0/_spec_analysis.py`):** `--check-api-drift` no longer blanket-waives unrelated nodes when a shared schema or shared `DEC-*` ADR is edited (update an owning node's `CAP-*`/`CONTRACT-*`/node-specific `DEC-*`, reference the drifted symbol/module/node in the diff, or record a diff-SHA-bound `spec/.sdid_ack.json`); `--check-polyglot-roots` now covers repo-root manifests and depth-2 workspaces (`crates/*`, `packages/*`); `--check-pending-fragments` validates `evidence_refs` typed prefixes and repo-relative file existence eagerly; and `--defrag` handles 0-indented YAML block lists cleanly. Existing consumers using `--check-api-drift`, `--check-polyglot-roots`, or `--check-pending-fragments` may see newly surfaced findings where previously waived or missed.
- **Stricter fail-closed `rule0/ledger.py` CLI behavior:** Passing a missing `--ledger` path to `--render-markdown`, `--check-jumps`, `--list`, `--verify-locks`, or a no-op invocation now fails closed with `FileNotFoundError` (preventing `--render-markdown` from overwriting an existing file with an empty table), and invoking `rule0-ledger` with zero action flags fails closed. Combining multiple flags with `--json` now emits one unified JSON object to `stdout` instead of multiple concatenated JSON objects.
- **Maintainer repository config (`.agents/rule0.json`):** `test_audit.max_total_seconds` raised from `20.0` to `35.0`.

## 0.18.0 (2026-12-21)

- **Maintainer CI Budget Update (`.agents/rule0.json` — PR #93):**
  - Raised `test_audit.max_test_seconds` from `2.5` to `5.0` to accommodate slower CI runners without weakening static test-efficiency gates.
- **Fail-Closed `PreToolUse` Cross-Repo `gh` Leak Guard (`rule0/config.py`, `rule0/_guard_hooks.py`, `rule0/guard.py`, `spec/schemas/rule0_config.schema.json`, `standards/GITHUB_WORKFLOW.md`, `tests/test_config.py`, `tests/test_guard_hooks.py` — PR #97, closes #96):**
  - Added optional `rule0.enforce_cross_repo_leak_guard` (default `true`) and `rule0.private_repo_tokens` (default `()`) config fields and schema entries.
  - Added `check_cross_repo_gh_leak_guard()` and `resolve_gh_repo_visibility()` in `rule0/_guard_hooks.py` (wired into `PreToolUse` in `rule0/guard.py`) to block cross-repo `gh issue|pr create|edit|comment` writes from `PRIVATE`/`INTERNAL`/`UNKNOWN` repos to `PUBLIC`/unverifiable repos containing source repo names/slugs/URLs, local source paths under `strict_src_dirs`/`scan_dirs`, concrete spec IDs (`DEC-001`, `CAP-001`, `CONTRACT-001`, `HAZ-001`; generic `*-*` placeholders allowed), or configured `private_repo_tokens`, and fail closed on unreadable/`-` `--body-file` inputs.
  - Surfaces `[CrossRepoLeakGuard]` deny guidance with placeholder/human sign-off steps and the GitHub edit-history caveat.
- **SDID Strict Dependency, API Drift & Polyglot Root Gates (`rule0/_spec_analysis.py`, `rule0/spec.py`, `spec/capabilities/CAP-001.md`, `spec/capabilities/CAP-004.md`, `tests/test_spec.py` — PR #98, refs #92, #95):**
  - Added `--strict-undeclared-deps` (`[SpecUndeclaredImport]`) for cross-node imports omitted from `depends_on` without double-reporting `[SpecForbiddenImport]`.
  - Added `--check-api-drift --base-ref <ref>` (`[SpecApiDrift]`) via `audit_spec_api_drift_impl()` and `compute_spec_diff_sha256()`, detecting newly added public functions/classes and added/modified `UPPER_SNAKE_CASE` constants in owned `module_globs` unless accompanied by a matching `spec/` update or diff-SHA-256-bound `no_spec_change` rationale manifest (`spec/.sdid_ack.json` or `--no-spec-change-manifest`).
  - Added `--check-polyglot-roots` (`[SpecUnmappedSourceRoot]`) via `audit_unmapped_source_roots_impl()` to flag top-level directories with polyglot manifests and unmapped non-Python source files outside `spec.source_extensions`, `module_globs`, or `module_coverage_ignore_globs`.
  - Synced `spec/capabilities/CAP-001.md` and `spec/capabilities/CAP-004.md` prose with current config, ratchet, and ledger status invariants.
- **Ledger Write-Path Status Parity & Fail-Closed CLI Errors (`rule0/ledger.py`, `tests/test_ledger.py` — PR #99, refs #92):**
  - Exported public `validate_ledger_row_status()` (replacing private `_check_outcome_status_schema_drift()`) returning `(canonical_status_or_none, schema_drift_issues)`.
  - Enforced canonical lowercase `"status"` and rejected conflicting `"outcome"`-vs-`"status"` drift with `ValueError` inside `upsert_experiment_run()` before writing (preserving default `"ablation"` status and benign non-status `"outcome"` metadata).
  - Updated `verify_ledger_file()`, `audit_ledger_split_provenance()`, and `audit_ledger_prf1()` to fail closed with `FileNotFoundError` when `--ledger` does not exist (keeping `load_ledger_entries()` empty-bootstrap behavior intact).
  - Added `--json` and a clean `(FileNotFoundError, ValueError, OSError, json.JSONDecodeError)` CLI error boundary in `rule0/ledger.py` `main()`.
- **Per-PR `spec/pending/` Fragments, Merge-Order `--defrag` & Promotion SDID Gate (`rule0/_spec_analysis.py`, `rule0/spec.py`, `rule0/config.py`, `rule0/train.py`, `spec/schemas/rule0_config.schema.json`, `standards/SDID.md`, `spec/capabilities/CAP-003.md`, `spec/capabilities/CAP-004.md`, `spec/capabilities/CAP-006.md`, `tests/test_spec.py`, `tests/test_train.py` — PR #100, closes #95, refs #92):**
  - Added fail-closed fragment validation (`validate_pending_fragments()` / `--check-pending-fragments`, optional `--base-ref` diff-SHA-256 verification via `compute_pending_diff_sha256()`), leftover blocker (`check_no_pending_fragments()` / `--fail-on-pending-fragments`), and Git first-parent merge-order defrag (`defrag_pending_fragments()` / `--defrag [--dry-run]`), deterministically folding structured append fields into target frontmatter, atomically recompiling `spec_graph.json` + `SPEC_INDEX.md`, and preserving prose-carrying fragments in `manual_review_required`.
  - Added optional `spec.*` config fields: `pending_dir` (`"spec/pending"`), `enforce_declared_depends_on` (`false`), `enforce_polyglot_roots` (`false`), and `enforce_promotion_sdid_gate` (`false`).
  - Added `run_promotion_sdid_gate()` and `--check-promotion-gate` / `--check-api-drift` in `rule0/train.py` (invoking sibling `spec.py` strictly as a subprocess to preserve `train_engine` isolation, rolling back and printing `--defrag` remediation on failure).
  - Removed duplicate `_extract_canonical_ledger_status()` in `rule0/spec.py` in favor of `rule0.ledger.validate_ledger_row_status()`.
- **Pre-Release Cold-Audit `P1` Hardening: Leak-Guard Bypasses, Guard Wiring, Promotion Gate & `--defrag` Ack Handoff (`rule0/_guard_hooks.py`, `rule0/guard.py`, `rule0/train.py`, `rule0/_spec_analysis.py`, `rule0/spec.py`, `standards/SDID.md`, `tests/test_guard_hooks.py`, `tests/test_guard.py`, `tests/test_train.py`, `tests/test_spec.py` — PR #104, PR #105):**
  - **PR #104 (`PreToolUse` cross-repo leak guard & `guard.py` wiring):** Preserved `GH_REPO=` / `env GH_REPO=` / `export GH_REPO=` / `unset GH_REPO` / `os.environ["GH_REPO"]` target resolution; parsed attached & bundled `pflag` short options (`-F-`, `-F<file>`, `-b"..."`, `-t"..."`, `-R<slug>`, `-db`, `-df`); failed closed on cross-repo executable `$(...)` / unescaped backticks and `--fill`/`-f`/`--fill-first`/`--fill-verbose`; added `gh api` REST (`repos/<owner>/<repo>/issues|pulls...`) and `gh api graphql` mutation checks; fixed double-quoted `\\` escaping and subshell `(` / `)` stripping; passed workspace `source_root=root` from `rule0/guard.py` to block `cd`/tool-`Cwd` public-clone bypasses; wired `cfg.spec.enforce_polyglot_roots` into `audit_repo_rule0_invariants()` (`guard.py --check`); and allowed `cfg.spec.pending_dir` fragments in `require_spec_touch_on_new_module`.
  - **PR #105 (Promotion gate decoupling & `--defrag --base-ref` ack handoff):** Decoupled `run_promotion_sdid_gate()` from mid-sprint `--merge-main` (`origin/<default_branch>` → `integrate/train`) syncs so it runs strictly on `--check-promotion-gate` (added `--base-ref` on `rule0/train.py`); when `spec.enforce_promotion_sdid_gate: true` is active during mid-sprint sweeps, validates `spec.py --check-pending-fragments` without `--fail-on-pending-fragments` and sets `promotion_sdid_gate_required: true`. Allowed `rule0/spec.py --defrag --base-ref <ref>`, failed closed on `kind: no_spec_change` fragments when `--base-ref` is omitted or `diff_sha256` mismatches `compute_spec_diff_sha256()`, and atomically persisted verified entries into `<spec_dir>/.sdid_ack.json` (with rollback on compile failure) so subsequent `--check-promotion-gate --check-api-drift --base-ref <ref>` passes cleanly.
- **`except ValueError:` JSON Swallower Detection & Guard/Baseline/Dockerignore/AST Polish (`rule0/_guard_ast.py`, `rule0/guard.py`, `rule0/hook_python.py`, `tests/test_guard.py`, `tests/test_guard_ast.py`, `tests/test_hook_python.py` — PR #101, closes #88, #92):**
  - Extended `scan_python_file()` to flag silent `except ValueError:` (and tuples containing `ValueError`) around uncaught `json.loads()` / `json.load()` calls (including aliases) while tightening internal JSON handlers in `rule0/guard.py` and `rule0/hook_python.py` to explicit `json.JSONDecodeError` / `UnicodeDecodeError` with `sys.stderr` warnings.
  - Updated `_check_dockerignore_airgap()` to evaluate ordered rules sequentially, recognize parent-directory/allowlist exclusions, and fail closed with `[DockerignoreAirgap]` on subsequent `!` negation re-inclusions.
  - Pruned virtualenv, dependency, build, and cache infra directories from `--baseline-report` `skipped_dirs` discovery (`_collect_skipped_python_dirs()`, `_count_py_files_in_dir()`, `_discover_unscanned_python_dirs()`).
  - Extended `_stmt_always_exits()` to check `_stmts_may_yield()` across `handlers` and `orelse` before treating a raising `try/finally` `finalbody` as guaranteed exit.
  - Bumped `_AST_CACHE_VERSION` to `6`.

### Upgrade Notes
- **Cross-repo `gh` leak guard enabled by default (`rule0/guard.py`, `rule0/_guard_hooks.py`, `rule0/config.py`):** `rule0.enforce_cross_repo_leak_guard` defaults to `true` in `PreToolUse` (paired with new optional `rule0.private_repo_tokens`). Cross-repo `gh issue|pr create|edit|comment` and `gh api` REST/GraphQL mutation writes from `PRIVATE` to `PUBLIC`/unverifiable repos (including via `GH_REPO`, attached/bundled `-F`/`-b`/`-t`/`-R`, `--fill`, command substitutions, subshells, and `cd`/tool-`Cwd` public-clone redirects from a private workspace) containing private repo names, local source paths, concrete spec IDs, or configured tokens are blocked fail-closed with the GitHub edit-history caveat. Set `rule0.enforce_cross_repo_leak_guard: false` only if explicitly opting out.
- **Stricter ledger write-path & CLI fail-closed semantics (`rule0/ledger.py`):** `upsert_experiment_run()` now enforces canonical lowercase `"status"` and rejects conflicting `"outcome"`-vs-`"status"` drift with `ValueError`; `verify_ledger_file()`, `audit_ledger_split_provenance()`, and `audit_ledger_prf1()` now fail closed with `FileNotFoundError` when `--ledger` does not exist; `rule0-ledger` CLI now wraps errors cleanly (`--json` supported) instead of dumping raw tracebacks. Private `_check_outcome_status_schema_drift()` is replaced by public `validate_ledger_row_status()` (reused by `rule0/spec.py`, deleting `_extract_canonical_ledger_status()`).
- **New opt-in SDID gates, `spec/pending/` fragments & train promotion gate (`rule0/spec.py`, `rule0/train.py`, `rule0/guard.py`, `rule0/config.py`):** Adds `--strict-undeclared-deps`, `--check-api-drift --base-ref`, `--check-polyglot-roots` (also enforced in `guard.py --check` when `spec.enforce_polyglot_roots: true`), per-PR `spec/pending/` delta fragments (accepted by `require_spec_touch_on_new_module`) with Git merge-order `--defrag --base-ref <ref>` (`--check-pending-fragments`, `--fail-on-pending-fragments`; verifies `diff_sha256` and writes `<spec_dir>/.sdid_ack.json` for `no_spec_change` fragments), and new optional `spec.*` config fields (`pending_dir`, `enforce_declared_depends_on`, `enforce_promotion_sdid_gate`, `enforce_polyglot_roots`) defaulting to prior behavior (`"spec/pending"` / `false`). In `rule0/train.py`, `run_promotion_sdid_gate()` runs strictly on `--check-promotion-gate` (with optional `--base-ref` / `--check-api-drift`), never blocking mid-sprint `--merge-main` syncs; when `spec.enforce_promotion_sdid_gate: true` is active on mid-sprint sweeps, pending fragments are validated without `--fail-on-pending-fragments` and `promotion_sdid_gate_required: true` is reported.
- **Stricter AST & `.dockerignore` checks and cache bump (`rule0/_guard_ast.py`, `rule0/guard.py`, `rule0/hook_python.py`):** Silent `except ValueError:` around `json.loads()` / `json.load()` is now flagged as a data swallower (existing consumers may see newly flagged findings on upgrade; internal `guard.py` / `hook_python.py` handlers were tightened); `_check_dockerignore_airgap()` now catches `!` negation re-inclusions and accepts parent-directory exclusions; `--baseline-report` `skipped_dirs` no longer traverses virtualenv/build/cache infra dirs; `_stmt_always_exits()` checks `yield` in `try/finally` `handlers`/`orelse`; `_AST_CACHE_VERSION` bumped to `6`.
- **Maintainer repository config (`.agents/rule0.json`):** `test_audit.max_test_seconds` raised from `2.5` to `5.0` (PR #93).

## 0.17.0 (2026-12-20)

- **Scoped `split_audit` Gating & Outcome-vs-Status Drift Detection (`rule0/config.py`, `rule0/ledger.py`, `rule0/guard.py`, `spec/schemas/rule0_config.schema.json`, `standards/EXPERIMENT_LEDGER.md` — PR #81, closes #67):**
  - Added four optional `ledger.*` config fields (`split_audit_required_phases`, `split_audit_exempt_phases`, `split_audit_required_run_kinds`, `split_audit_exempt_run_kinds`, defaulting to `()`), failing closed on contradictory overlap in both `rule0/config.py` and `rule0/ledger.py`.
  - Passed scoping parameters explicitly from `rule0/guard.py` into `audit_ledger_split_provenance()` (preserving the SDID boundary: `ledger_engine` never imports `config_core`) and added matching repeatable CLI flags (`--required-phase`, `--exempt-phase`, `--required-run-kind`, `--exempt-run-kind`) on `rule0/ledger.py --check-split-audit`.
  - Initial fail-closed `[LedgerSchemaDrift]` detection for `"outcome": "promoted"` rows missing canonical `"status": "promoted"`, non-canonical status casing, and non-string `phase`/`run_kind` when scoping is active.
- **Deduplicate `[SpecForbiddenImport]` Findings (`rule0/_spec_analysis.py`, `tests/test_spec.py` — PR #82, closes #79):**
  - Deduplicates `[SpecForbiddenImport]` diagnostics per `(rel, lineno, src_node, dst_node)`, preferring the more specific `base_mod.alias` reference when both `base_mod` and `base_mod.alias` resolve to the same forbidden target on the same line, while preserving distinct multi-target findings and `base_mod` fallbacks.
- **Hardened `Stop` Hook & Enriched `--baseline-report` (`rule0/guard.py`, `tests/test_guard.py` — PR #84, closes #63, #80):**
  - Short-circuits `continuationActive: true` in the `Stop` hook before running `audit_repo_rule0_invariants()`, and wraps diff audit and stamp I/O (`RuntimeError`, `OSError`, `UnicodeDecodeError`) fail-closed with valid JSON.
  - Added `skipped_dirs` (mapping skipped directories containing `.py` files to counts), `noqa_flagged_lines`, and non-waiving `migration_hints` to `build_brownfield_baseline_report()` and `--baseline-report` text/JSON output.
- **Canonical Ledger `"status"` in `spec.py` (`rule0/spec.py`, `tests/test_spec.py` — PR #85, closes #83):**
  - Updated `_load_ledger_outcomes()` (via `_extract_canonical_ledger_status()`) to require canonical lowercase `"status"` in `VALID_RUN_STATUSES` and fail closed with `[LedgerSchemaDrift]` on `"outcome"`-only, missing/blank/non-string/non-canonical `"status"`, non-string `"outcome"`, or conflicting `"outcome"`-vs-`"status"` rows (preventing stale `"outcome": "promoted"` from masking canonical dead-end status).
- **Tightened AST Heuristics (`rule0/_guard_ast.py`, `tests/test_guard_ast.py` — PR #86, closes #62):**
  - Tokenizes camelCase/non-alpha segments for word-boundary error keyword matching (eliminating substring false positives like `token`/`override`/`permission`).
  - Restricts `.info()`/`.debug()`/`.log()` to logger receivers and `.write()` to `stderr`/`__stderr__` with non-empty payloads; restricts `.abort()`/`.exit()`/`._exit()` to known terminating targets (`sys.exit`, `os._exit`, `os.abort`, `flask.abort`, `werkzeug.exceptions.abort`, `builtins.exit`/`quit`, `pytest.exit`/`fail`).
  - Flags `except builtins.Exception:` / `builtins.BaseException:` (and `__builtins__.*`) in `is_broad_exception_handler()`.
  - Detects `yield` / `yield from` inside control-flow headers (`if`/`elif`, `while`, `for`/`async for`, `with`/`async with`, `match`, `except` types, `raise`/terminating call args, `assert`, `del`, assignment targets, eager comprehension iterables, and lambda defaults).
- **Canonical Ledger `"status"` Parity & `#64` Ledger/Dockerignore Polish (`rule0/ledger.py`, `rule0/guard.py`, `tests/test_ledger.py`, `tests/test_guard.py` — PR #89, closes #87, refs #64):**
  - Aligned `rule0/ledger.py` (`_check_outcome_status_schema_drift()` and `verify_ledger_file()`) with `rule0/spec.py` to enforce canonical lowercase `"status"` in `VALID_RUN_STATUSES` and fail closed with `[LedgerSchemaDrift]` while preserving benign non-status `"outcome"` metadata and matching redundant `"outcome": "promoted"`.
  - Added `--no-check-prf1` to `rule0-ledger --verify`, reused `_atomic_write_text()` in `write_ledger_markdown()`, and added optional `watch_paths` to `lock_checkpoint()`.
  - Updated `_check_dockerignore_airgap()` to support context-local `<Dockerfile>.dockerignore` (overriding root `.dockerignore`), skip `!` negations, normalize `./`/`/` prefixes and trailing `/`, and accept globs (`<p>/*`, `<p>/**`, `**/<p>`, `**/<p>/*`, `**/<p>/**`). Excluded `*.dockerignore` files from `find_dockerfiles()`.
- **Aliased `sleep`/`delay=` Detection & Queue Default PR Base (`rule0/test_audit.py`, `rule0/queue.py`, `tests/test_test_audit.py`, `tests/test_queue.py` — PR #90, closes #64):**
  - Extended `rule0/test_audit.py` with `_collect_sleep_aliases()` and `_sleep_call_duration()` to catch aliased `time`/`asyncio` `sleep` calls and `delay=` keyword arguments across `[TestSleepCall]` and `[TestWaitPollingLoop]` without flagging unrelated local `.sleep()` helpers.
  - Aligned `flag_context()` and `complete_issue()` default `base` with `cfg.queue.integration_branch` (falling back to `ProjectConfig().queue.integration_branch` when `cfg` is omitted, failing closed on empty/whitespace `base` or invalid `cfg`), and added `"base"` to `flag_context()`'s return payload.

### Upgrade Notes
- **Canonical ledger `"status"` & fail-closed `[LedgerSchemaDrift]`:** Both `rule0/ledger.py` (`--verify` & `audit_ledger_split_provenance`) and `rule0/spec.py` (`_load_ledger_outcomes` / `--verify-ledger`) now require canonical lowercase `"status"` in `VALID_RUN_STATUSES` on every ledger row and fail closed on `"outcome"`-only rows, missing/blank/non-string/non-canonical `"status"`, non-string `"outcome"`, or conflicting `"outcome"`-vs-`"status"` values. Benign non-status `"outcome"` metadata (e.g. `"outcome": "pass"`) and matching redundant `"outcome": "promoted"` remain allowed. Existing consumers with legacy `"outcome"`-only ledger rows must migrate them to canonical `"status"`.
- **New optional `ledger.*` scoping config fields:** `ledger.split_audit_required_phases`, `ledger.split_audit_exempt_phases`, `ledger.split_audit_required_run_kinds`, and `ledger.split_audit_exempt_run_kinds` default to `()` (preserving prior behavior) and fail closed on overlapping required/exempt entries on the same axis.
- **Tightened AST heuristics in `rule0/_guard_ast.py`:** `[BroadExcept]` now flags `builtins.Exception` / `builtins.BaseException` (and `__builtins__.*`) and control-flow header `yield` / `yield from`; error-keyword matching uses word boundaries; and `.abort()`/`.exit()`/`stderr.write`/logger checks are restricted to known targets/receivers with non-empty payloads. Consumers with previously missed handlers may see newly flagged findings on upgrade.
- **`guard.py --baseline-report` output additions:** Adds `skipped_dirs` (`.py` file counts per skipped directory), `noqa_flagged_lines`, and non-waiving `migration_hints` to JSON and text output. Violation counts and fail-closed ratchet behavior are unchanged.
- **Stricter `rule0/test_audit.py` static detection:** Now catches aliased `time`/`asyncio` `sleep` imports and `delay=` keyword arguments; existing test suites using aliased sleeps or `asyncio.sleep(delay=...)` may see newly flagged `[TestSleepCall]` / `[TestWaitPollingLoop]` findings.
- **`rule0/queue.py` default PR base alignment:** `flag_context()` and `complete_issue()` default `base` now resolves from `cfg.queue.integration_branch` instead of hardcoded `"main"` (failing closed on empty/whitespace `base` strings); `flag_context()` now also returns `"base"` in its payload.
- **`.dockerignore` air-gap & Dockerfile discovery:** `guard.py` `_check_dockerignore_airgap` now supports context-local `<Dockerfile>.dockerignore` (overriding root `.dockerignore`) and glob patterns (`/*`, `/**`, `**/`), and `find_dockerfiles()` no longer misclassifies `*.dockerignore` files as Dockerfiles.

## 0.16.8 — Cold Baseline Scan Warnings, Clean `test_audit` CLI Errors & `PrivateImport` Scoping

- **Zero-File Cold-Scan Warning & Directory Discovery (`rule0/guard.py` — PR #77, closes #74):**
  - Added `_dir_contains_python_file()` and `_discover_unscanned_python_dirs()` so `build_brownfield_baseline_report()` detects top-level Python source roots (including `.` for root-script layouts) when configured `rule0.scan_dirs` matches `0` files.
  - Exposes `configured_scan_dirs`, `suggested_scan_dirs`, and `warnings` in `--baseline-report` (JSON & text) and surfaces a Level-1 `configure_scan_dirs` recommendation in `build_adoption_advice()` (`--advise`).
- **Clean `test_audit` CLI Error Boundary (`rule0/test_audit.py`, `tests/test_test_audit.py` — PR #77, closes #75):**
  - Extracted `_execute_cli_audit()` and wrapped `main()` with a single `(FileNotFoundError, ValueError)` boundary emitting `{"ok": false, "repo_root": ..., "error": ...}` under `--json` or `ERROR: <msg>` on `stderr` with exit code `1` and no traceback, while keeping Python library functions (`audit_test_files_static()`, `run_unittest_timed()`, `parse_junit_xml()`, `load_timing_baseline()`, `load_config()`) raising directly.
- **`[PrivateImport]` `TYPE_CHECKING` Guard & Intra-Package Toggle (`rule0/_guard_ast.py`, `rule0/config.py`, `spec/schemas/rule0_config.schema.json`, `rule0/guard.py` — PR #77, closes #76):**
  - Always skips `ast.ImportFrom` descendants inside `if [mod.]TYPE_CHECKING:` bodies (excluding `else:`).
  - Added typed boolean `rule0.allow_intra_package_private_imports` (default `false`); when `true`, allows relative imports (`level > 0`) and absolute imports within the file's outermost Python package (including PEP 517 `src/<pkg>/`) while still flagging cross-package private imports.
  - Bumped `_AST_CACHE_VERSION` to `5`.

### Upgrade Notes
- **Drop-in backwards compatible** with `v0.16.7` for library callers and default `[PrivateImport]` enforcement (`rule0.allow_intra_package_private_imports` defaults to `false`).
- **CLI & cache changes:** `rule0-test-audit` now catches `(FileNotFoundError, ValueError)` at the CLI boundary to exit `1` with structured JSON (`--json`) or `ERROR:` on `stderr` instead of a traceback (library functions keep raising); `guard.py --baseline-report` adds `configured_scan_dirs`, `suggested_scan_dirs`, and `warnings` on `0`-file scans; `[PrivateImport]` ignores `if [mod.]TYPE_CHECKING:` bodies; and `_AST_CACHE_VERSION` bumps to `5`.

## 0.16.7 — Fix `[SpecForbiddenImport]` False Positives From Package `source_roots` & Stdlib Shadowing

- **Guarded `source_roots` Import Probing (`rule0/_spec_analysis.py`, `spec/capabilities/CAP-003.md`, `tests/test_spec.py` — PR #66):**
  - Added `_is_non_package_source_root()` so `audit_spec_graph_imports_impl()` only includes repo-confined directories with no `__init__.py` on themselves or any ancestor under `repo_root` as `sys.path` import roots (excluding Python packages such as `backend/app/`, `backend/pipeline/`, and `shared_core/` while preserving PEP 517 `src/`-layout and standalone `backend/` roots).
  - Updated `_module_to_candidate_relpaths()` to keep direct repo-root candidates unconditional while probing `source_roots`-prefixed candidates only for non-relative imports (`level == 0`), non-stdlib top-level module names (`parts[0] not in sys.stdlib_module_names`), and existing files on disk (`(repo_root / cand).is_file()`).
  - Added 3 regression tests covering phantom non-existent paths, subpackage/ancestor + stdlib shadowing (plus virtual `sqlite3` boundary glob enforcement), and non-package `source_root` stdlib guards alongside PEP 517 `src/` and `backend/` fail-closed checks.

### Upgrade Notes
- **Drop-in backwards compatible** with `v0.16.6`.
- **P0 bug fix:** Eliminates false-positive `[SpecForbiddenImport]` violations on stdlib, third-party, and internal imports in repositories whose `strict_src_dirs` / `scan_dirs` include Python package directories (reproduced at 2,882 false positives on a multi-package consumer monorepo → `0`). Real forbidden imports — including repo-root, PEP 517 `src/`/`backend/`, relative, and virtual stdlib boundary (`sqlite3.py` / `torch.py`) imports — continue to fail closed.

## 0.16.6 — Detached Launch Standard for Long Local Jobs

- **Detached Launch Policy for Long Local Jobs (`standards/LONG_JOB_MONITORING.md` — PR #65):**
  - Added `## 2. Detached Launch for Long Local Jobs` requiring local jobs expected to run `> 30 min` (or expensive to restart) to be launched detached from the coding harness / language-server PTY and process group so IDE/harness restarts do not kill them.
  - Documented POSIX (`setsid`, Python `start_new_session=True`, `tmux`/`screen`, noting macOS Apple Silicon `Aqua`/MPS preservation) and Windows (`Start-Process`, `CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS`) launch patterns, plus required PID/log/command artifacts and immediate detached-PID verification.
  - Renumbered `## 2. Monitoring Protocol` to `## 3. Monitoring Protocol` and extended the `10–15 min` scheduled PID/log/heartbeat follow-up cadence to detached local jobs alongside cloud jobs.

### Upgrade Notes
- **Drop-in backwards compatible** with `v0.16.5`.
- **Policy-only update:** No Python CLI, config schema, or Git hook behavior changed; agents adopting the updated standard should launch `> 30 min` local jobs detached and monitor them on a `10–15 min` cadence via PID and log/heartbeat artifacts.

## 0.16.5 — Ledger Git Column Fix, Symmetric Vault Confinement, `spec.py` P/R/F1 Toggle & Shared `gh pr` Parser

- **`render_ledger_markdown()` Git Provenance & Vault Confinement (`rule0/ledger.py` — closes #58):**
  - Updated `render_ledger_markdown()` to read flat `git_commit_sha` / `git_tree_dirty` fields written by `collect_git_provenance()` (with fallback to nested `git.commit` / `git.dirty`).
  - Applied strict `lock_id` (`_LOCK_ID_RE` + `relative_to(vault_root)`) and `vault_relpath` (`relative_to(vault_dir)`) confinement symmetrically in both `verify_locked_checkpoints()` and `restore_locked_checkpoint()`.
- **`spec.py --verify-ledger` P/R/F1 Toggle Parity (`rule0/spec.py` — closes #59):**
  - Threaded `check_prf1=cfg.ledger.check_prf1_consistency` into `_load_ledger_outcomes()` so `ledger.check_prf1_consistency: false` is respected consistently by both `guard.py` and `spec.py`.
- **Shared `gh pr` Subcommand Parser (`rule0/_guard_hooks.py` — closes #60):**
  - Extracted `_parse_gh_pr_subcmd()` and reused it across `check_pr_integration_command_guard()`, `classify_diff_guard_mode()`, and `classify_release_cmd()` so non-release commands like `gh pr list --search merge` and `gh pr comment 42 -b create` no longer false-trigger release/diff AST gates.

### Upgrade Notes
- **Drop-in backwards compatible** with `v0.16.4`.
- **Bug fixes:** `render_ledger_markdown()` now displays real commit SHAs and `(dirty)` status; `verify_locked_checkpoints()` fails closed on invalid `lock_id` or escaping `vault_relpath`; `spec.py` honors `ledger.check_prf1_consistency: false`; and `PreToolUse` stops false-triggering on `gh pr list` / `comment` arguments containing words like `merge` or `create`.

## 0.16.4 — Vault Restore Hardening, Fail-Closed `queue_script`, `LEDGER.md` Renderer, Unused-Config Self-Check & AST Nits

- **`restore_locked_checkpoint()` Integrity & Path Confinement (`rule0/ledger.py` — closes #54):**
  - Verifies `entry["content_sha256"]` fail-closed before reading or restoring any file, and confines `vault_relpath` strictly inside `vault_dir.resolve()` (rejecting absolute paths and `../` traversal even if `content_sha256` was recomputed).
- **Fail-Closed `train.queue_script` (`rule0/train.py` — closes #55):**
  - `train.py` now raises `TrainSweepError` instead of silently skipping `retarget-pr` or `mark-integrated` when a configured or expected `queue_script` path does not exist.
- **Deterministic `LEDGER.md` Renderer, Wired Config Fields, Unused-Config Self-Check & AST/Doc Nits (`rule0/ledger.py`, `rule0/queue.py`, `rule0/guard.py`, `rule0/_guard_ast.py`, `scripts/rule0_self_checks.py`, `spec/schemas/rule0_config.schema.json`, `standards/GITHUB_WORKFLOW.md` — closes #56):**
  - Added `render_ledger_markdown()`, atomic `write_ledger_markdown()`, and `rule0-ledger --render-markdown PATH`.
  - Wired `QueueConfig.bootstrap_commands` into `claim_issue()` and `dispatch-plan`, `LedgerConfig.vault_root_env_var` into sibling `locked_checkpoints.json` verification during `guard.py --check`, and `LedgerConfig.default_markdown_relpath` into `guard.py --advise`.
  - Documented `LedgerConfig.mlflow_uri_env_var` and `LedgerConfig.provenance_watch_paths` as declarative consumer-script defaults in `spec/schemas/rule0_config.schema.json`, and added `_check_config_fields_consumed()` (`[SelfCheckUnusedConfigField]`) to `scripts/rule0_self_checks.py`.
  - Tightened `rule0/_guard_ast.py` so unraised `SystemExit(1)` no longer counts as terminating and `x = yield 1` inside assignments is caught as escaping; bumped `_AST_CACHE_VERSION` to `4`.
  - Removed the leftover `(Rule 14)` parenthetical in `standards/GITHUB_WORKFLOW.md`.

### Upgrade Notes
- **Drop-in backwards compatible** with `v0.16.3`.
- **Stricter fail-closed checks:** `restore_locked_checkpoint()` now rejects missing/mismatched `content_sha256` and escaping `vault_relpath` values; `train.py` now fails closed if `train.queue_script` does not exist; `guard.py --check` automatically verifies any sibling `locked_checkpoints.json` next to discovered ledgers (and checks vault files when `ledger.vault_root_env_var` is set); and AST cache schema bumps to `4`.

## 0.16.3 — Mechanical Release-Quality Gates, `ast.Yield` Exit Fix & `merge --ff-only` Prefix Parity

- **Cross-Function Invariant Matrices (`tests/test_queue.py`, `tests/test_guard.py`, `rule0/_guard_ast.py`, `rule0/_guard_hooks.py`):**
  - Added state-machine parity matrix (`test_invariant_newly_unblocked_on_train_always_claimable`), shell-prefix invariance matrix (`test_invariant_shell_prefix_equivalence_for_release_and_diff_guards`), and AST control-flow combinator matrix (`test_invariant_ast_exit_analysis_combinator_matrix`).
  - **Bug fixed (`rule0/_guard_ast.py`):** `_stmt_may_escape_without_exit()` now detects `ast.Expr(value=ast.Yield | ast.YieldFrom)` so `if c: yield 1; raise` inside `except Exception:` is properly flagged under `[BroadExcept]` / `[SilentSwallower]`.
  - **Bug fixed (`rule0/_guard_hooks.py`):** removed the raw `_DEFAULT_MUTATING_RELEASE_CMD_RE` fallback in `classify_release_cmd()` so bare `git merge --ff-only`, `git -C <repo> merge --ff-only`, and `cd repo && git merge --ff-only` all identically return `(True, False, audit_root)`, and `gh pr create` is handled cleanly in the parsed loop.
- **Executable Reusable CI Workflow Bash Test (`tests/test_self_checks.py`):**
  - Extracts and executes the actual `run: |` script from `.github/workflows/rule0-ci.yml` against temp repos covering submodule present, broken `.gitmodules` (fails closed), `rule0_path: ""` `pip` mode, and unsafe `rule0_ref` rejection.
- **All-CLI Stdlib-Shadowing Probe (`tests/test_self_checks.py`):**
  - Dynamically executes every public `rule0/*.py` CLI with `rule0/` at `sys.path[0]` and verifies no colliding stdlib module (including `queue`) is shadowed.
- **Uniform `build_parser()`, `_THIS_DIR` Strip & Mocked CLI-Seam Self-Checks (`rule0/spec.py`, `rule0/ledger.py`, `rule0/split_audit.py`, `scripts/rule0_self_checks.py`):**
  - Extracted top-level `build_parser()` in `rule0/spec.py`, `rule0/ledger.py`, and `rule0/split_audit.py`, and added the `_THIS_DIR` `sys.path` strip bootstrap to `rule0/split_audit.py`.
  - Tightened `_check_cli_script_sys_path_bootstrap()` to cover every CLI defining `main()`, updated `_check_cli_uses_argparse()` to require top-level `build_parser()`, and added `_check_mocked_cli_seam_tests()` (`[SelfCheckCLISeamTest]`).

### Upgrade Notes
- **Drop-in backwards compatible** with `v0.16.2`.
- **Uniform CLI parser helpers:** `rule0.spec.build_parser()`, `rule0.ledger.build_parser()`, and `rule0.split_audit.build_parser()` are now exported at module top level; `rule0/split_audit.py` now strips `_THIS_DIR` from `sys.path` during direct-script execution.
- **Two latent bug fixes:** `except Exception:` handlers with `yield` / `yield from` before a trailing `raise` are now flagged (AST check tighter), and `classify_release_cmd()` behaves consistently across bare, `git -C`, and `cd && git` prefixes for `merge --ff-only`.

## 0.16.2 — Cold-Audit Fixes: Sequential AST Exits, `macro_*`/`weighted_*` P/R/F1, `integrated:train` Blockers, `PreToolUse` `git -C`/`cd`/`--staged` & Cross-Platform Polish

- **Sequential Control-Flow Exit Analysis (`rule0/_guard_ast.py`, `rule0/guard.py` — closes #47):**
  - Fixed `handler_raises_or_exits()` returning `True` when an early `return`, `yield`, `yield from`, or outer `break`/`continue` preceded a trailing `raise` (while still permitting `break`/`continue` inside inner loops). Bumped `_AST_CACHE_VERSION` to `3`.
- **Multi-Class `macro_*`/`weighted_*` P/R/F1 Fix & Config Toggle (`rule0/ledger.py`, `rule0/config.py`, `spec/schemas/rule0_config.schema.json`, `rule0/guard.py` — closes #48):**
  - Skipped harmonic-mean equality checks for non-harmonic aggregations (`macro`, `weighted`, `samples`, `mean`, `avg` prefixes/paths) while preserving finite-number validation on all triples and strict harmonic-mean enforcement on binary/`micro_*`/per-class/`_at_k` triples.
  - Added `ledger.check_prf1_consistency` (default `true`) so repositories can opt out of automatic ledger P/R/F1 checks in `guard.py --check`.
- **Queue/Train `integrated:train` Blocker Parity (`rule0/queue.py` — closes #49):**
  - Updated `_open_blockers()` (used by `list_queue()` and `claim_issue()`) to treat open blockers carrying `integrated:train` as satisfied, matching `_compute_newly_unblocked_on_train()`.
- **`PreToolUse` `git -C`, `cd`/`pushd` & `--staged` Parity (`rule0/_guard_hooks.py`, `rule0/guard.py` — closes #50):**
  - Added `_advance_shell_cwd()` tracking `cd`/`pushd` across chained shell segments in both `check_pr_integration_command_guard()` and `classify_release_cmd()`.
  - Added `classify_diff_guard_mode()` and replaced the raw `_DEFAULT_DIFF_GUARD_CMD_RE` gate so `git -C <dir> commit/push/merge` is always diff-audited, and standalone `git [-C <dir>] commit` audits the staged index (`staged=True`, matching Git's `pre-commit` hook) while `commit -a`/`-am`, `git add && git commit`, `push`, non-`--ff-only` `merge`, and `gh pr create/merge` audit the working tree.
- **Cross-Platform & Audit Polish (`rule0/queue.py`, `rule0/guard.py`, `rule0/split_audit.py`, `rule0/test_audit.py` — closes #51):**
  - Added pure-stdlib Windows free-RAM probing (`_probe_windows_free_ram_gb()` via `ctypes.windll.kernel32.GlobalMemoryStatusEx`) to `probe_host_resources()`.
  - Added `-c core.quotepath=false` to `git diff`, `git status`, and `git ls-files` calls in `rule0/guard.py` so non-ASCII Python paths match properly.
  - Pre-parsed perceptual hash hex strings once in `rule0/split_audit.py` (with $O(N_{\text{train}} + N_{\text{eval}})$ dict lookup when `max_hamming == 0`, `(a ^ b).bit_count()` otherwise, and single invalid-hex errors).
  - Updated `rule0/test_audit.py` to detect aliased `subprocess` imports (`import subprocess as sp`, `from subprocess import run as srun`) and scan unittest lifecycle fixtures (`setUp`, `setUpClass`, `tearDown`, `tearDownClass`, `setUpModule`, `tearDownModule`) plus `@pytest.fixture` / `@fixture` functions.
  - Clarified `Stop` hook single-bounce message wording to reflect that the current diff SHA is recorded for the turn.

### Upgrade Notes
- **Stricter AST exit check (cache auto-invalidates to version 3):** Handlers containing an early `return`/`yield`/`break`/`continue` before a trailing `raise` are now properly flagged under `[BroadExcept]` / `[SilentSwallower]`.
- **Drop-in backwards compatible:** `ledger.check_prf1_consistency` defaults to `true`, and `macro_*` / `weighted_*` / `samples_*` / `mean_*` / `avg_*` triples no longer produce false-positive `[LedgerPrecisionRecallF1Mismatch]` failures.
- **Stricter `PreToolUse` & `test_audit` checks:** `git -C <dir> commit/push/merge` and `cd <dir> && ...` are now audited in `PreToolUse` (standalone `git commit` checks `--staged`, matching `pre-commit`), and `rule0-test-audit --check-static` now scans `setUp`/fixtures and aliased `subprocess` imports.

## 0.16.1 — Cold-Audit Fixes: `train`/`queue` `--config` Ordering, Stdlib `queue` Shadowing, Non-Submodule CI, Tightened AST Guard & Docs Hygiene

- **CLI Integration & Direct-Script `sys.path` Fixes (`rule0/train.py`, `rule0/queue.py`, `rule0/guard.py`, `scripts/rule0_self_checks.py` — closes #42):**
  - Fixed `v0.16.0` regression where `rule0/train.py` appended `--config <path>` *after* `queue.py` subcommands (`retarget-pr`, `mark-integrated`); `--config` now precedes the subcommand, backed by a real `queue.build_parser()` / `guard.build_parser()` seam test in `tests/test_train.py`.
  - Exposed top-level `build_parser()` in `rule0/guard.py`.
  - Stripped `_THIS_DIR` (`rule0/`) from `sys.path` in all 7 remaining CLIs (`guard.py`, `spec.py`, `ledger.py`, `queue.py`, `train.py`, `worktree.py`, `bootstrap.py`) to match `rule0/test_audit.py` so `rule0/queue.py` can never shadow stdlib `queue` when invoked as a direct script, and enforced this check in `scripts/rule0_self_checks.py` (`[SelfCheckCLIBootstrap]`).
  - Fixed `queue.py` `resolve_issues()` to interpolate `default_branch` / `base_ref` instead of hardcoding ``Resolved on `main` ``.
- **Non-Submodule Support in Hosted & Template CI Workflow (`.github/workflows/rule0-ci.yml`, `enforcement/github-actions/rule0-ci.yml`, `README.md`, `HARNESS_INTEGRATION.md` — closes #43):**
  - Added optional `rule0_ref` input (passed via `env:` and strictly validated) so consumers without a `.rule0` submodule can call the reusable workflow with `rule0_path: ""` and install `rule0` from the pinned tag via `pip` while keeping fail-closed submodule checks when a submodule path exists or is declared in `.gitmodules`.
- **Tightened AST Guard & Modularized `rule0/_guard_ast.py` (`rule0/_guard_ast.py`, `rule0/guard.py`, `spec/capabilities/CAP-002.md` — closes #44):**
  - Extracted AST scanning helpers into `rule0/_guard_ast.py` (keeping `rule0/guard.py` well under `max_module_lines: 2200`), hashed `_guard_ast.py` into `_guard_cache_key()`, and bumped AST cache schema `version` to `2`.
  - Made `handler_raises_or_exits()` control-flow-aware (conditional `if debug: raise` and nested-function raises no longer suppress `[BroadExcept]`).
  - Tightened `handler_records_or_logs()` so generic `AugAssign` (`i += 1`) and unrelated `.append()`/`.add()` calls no longer suppress `[SilentSwallower]`.
  - Widened `[SubprocessNoTimeout]` to inspect `subprocess.run`, `call`, `check_call`, and `check_output` (including module aliases and direct `from subprocess import ...` imports; excluding `Popen`).
  - Fixed `--check-diff` `scan_dirs` untracked glob generation to handle single `.py` file entries.
- **Adapter Boundary, Integrity-Checksum Wording, Spec Regex & Docs Hygiene (`rule0/bootstrap.py`, `rule0/worktree.py`, `rule0/split_audit.py`, `rule0/ledger.py`, `rule0/_spec_analysis.py`, `rule0/spec.py`, `standards/`, `spec/`, `docs/agents/DOMAIN_PROBES.md` — closes #45):**
  - Fixed `rule0/bootstrap.py` so explicit `--repo-root` overrides stdin `workspacePaths`, and added `--format auto|plain|antigravity` for vendor-neutral JSON output without `injectSteps`.
  - Clarified `worktree.load_protected_conversation_workspaces` docstring as an opt-in Antigravity conversation-DB reader.
  - Replaced overstated `"tamper-evident"` wording for unkeyed SHA-256 checksums (`audit_sha256`, `content_sha256`) with accurate integrity-checksum wording across docstrings, `spec/`, and Probe 6 (preserving `content_sha256 mismatch` error substrings).
  - Aligned `rule0/_spec_analysis.py` `_RULE0_OK_RE` with `guard.py` / `test_audit.py` (`#\s*rule0-ok\s*:\s*\S+`, `re.IGNORECASE`) and removed dead `_RULE0_OK_RE` / `_HASH_DIGITS_RE` constants from `rule0/spec.py`.
  - Synced `standards/RULE0.md` (`subprocess_timeout` in `ratchet_caps`), `standards/SDID.md` (`hazards/` diff spec-touch layer), and `README.md` / `HARNESS_INTEGRATION.md` notes on Python-only built-in AST rules, single-bounce `Stop` hook semantics, `bootstrap.py --format plain`, and opt-in `worktree.harness_state_dir`.

### Upgrade Notes
- **Fixes `v0.16.0` regression:** Consumers using `rule0/train.py` with `.agents/rule0.json` should upgrade to `v0.16.1` so forwarded `--config` flags precede `queue.py` subcommands.
- **Stricter AST checks (may surface real latent bugs):** `rule0/guard.py` now flags conditional/nested-function raises under `[BroadExcept]`, generic `i += 1` / unrelated `.append()` under `[SilentSwallower]`, and `subprocess.call` / `check_call` / `check_output` (plus aliases) under `[SubprocessNoTimeout]` when opted in. AST cache schema bumps to `2` automatically.
- **Stricter `# rule0-ok:` in `spec.py`:** `audit_spec_graph_imports()` now requires a non-empty reason after `# rule0-ok:` (case-insensitive), matching `guard.py` and `test_audit.py`.
- **`bootstrap.py --repo-root` precedence:** Explicit `--repo-root` now always overrides stdin `workspacePaths`; `--format` defaults to `"auto"` (preserving `injectSteps` + `summary` compatibility).

## 0.16.0 — Forge-Agnostic Train Refspec, Subprocess Timeouts, Module Line Budgets & Modularized `guard`/`spec`

- **Configurable PR/MR Fetch Refspec (`rule0/train.py`, `rule0/config.py`, `spec/schemas/rule0_config.schema.json` — closes #37):**
  - Added `train.pr_refspec_template` (default `"pull/{pr}/head"`, enabling GitLab `"merge-requests/{pr}/head"` and other Git forges) validated fail-closed via `string.Formatter().parse()` so only a plain `{pr}` placeholder is allowed with no whitespace, `..`, `:`, or leading/trailing `/`.
- **Subprocess Timeout & Module Line Budget Guards, Default-Branch Wiring & Shared Dockerfile Helper (`rule0/guard.py`, `rule0/train.py`, `rule0/queue.py`, `scripts/rule0_self_checks.py`, `examples/` — closes #38):**
  - Promoted two opt-in mechanical checks (both enabled on `rule0` itself in `.agents/rule0.json`): `rule0.check_subprocess_timeout` (`[SubprocessNoTimeout]` / `[Diff SubprocessNoTimeout]`, ratchet category `"subprocess_timeout"`) and `rule0.max_module_lines` (`[ModuleLineBudget]`, set to `2200`).
  - Added explicit `timeout=` to every remaining `subprocess.run()` call across `rule0/guard.py`, `rule0/train.py`, `rule0/queue.py`, `scripts/rule0_self_checks.py`, `examples/single-package/rule0_repo_checks.py`, and `examples/trackers/beads_tracker.py`.
  - Extracted shared `find_dockerfiles()` used by both `_check_dockerignore_airgap()` and `build_adoption_advice()`, wired `worktree.default_branch` into `_resolve_diff_base_ref()`, `train.py`, and `queue.py`, updated `spec.py` / `system_graph.json` docs to mention optional Layer 6 `hazards/`, and removed dead `source_roots` in `audit_spec_module_coverage_impl()`.
- **Modularized `rule0/spec.py` and `rule0/guard.py` (`rule0/_guard_hooks.py`, `rule0/_spec_yaml.py`, `rule0/_spec_analysis.py` — closes #39):**
  - Split internal helpers into private submodules while preserving all public APIs, CLI entrypoints, pure-stdlib startup, and zero cross-module `_private` imports: `rule0/spec.py` shrunk from `3,214` → `1,997` lines and `rule0/guard.py` from `2,614` → `2,144` lines.
- **README Clarity & Harness-Support Transparency (`README.md` — closes #40):**
  - Added the 1-screen `### What's in rule0/ (by Level)` module mapping table covering all 12 public modules, and added an explicit harness-support note stating `rule0` is primarily developed and tested in Antigravity (currently the only first-party native lifecycle-hook adapter) while welcoming adapter PRs.
- **Section 7 Pre-Release Zero-Context Cold Audit Hardening:**
  - Caught and fixed **0 P0 + 5 P1 + 8 P2** items before tagging: fixed `_compute_newly_unblocked_on_train()` keying GitHub issues by DB `id` instead of `number`, wired `default_branch` into `queue.py resolve --verify-on-main`, fixed custom `default_branch` sync-merge counting and base protection in `train.py`, made `git ls-files` fail-closed + `skip_dirs`-filtered in `audit_diff_rule0_invariants()`, restored missing `Optional`/`Sequence` typing imports in `rule0/_spec_yaml.py`, rejected unknown `{...}` keys in `train.pr_refspec_template`, forwarded explicit `--config` to child `guard.py`/`queue.py` subprocesses in `train.py`, fixed `targets_overlap()` `/**` prefix boundary, tightened rebase target matching in `rule0/_guard_hooks.py` (no `"main" in "domain"` false positives), included custom `spec.hazards_dir` in diff spec-touch checks, failed closed on `blockedBy.pageInfo.hasNextPage`, confined config-sourced `spec.ledger_paths` inside `repo_root`, removed duplicate `_HAZARD_SEVERITY_ORDER`, added `"errors"` to `--fail-on-blocking-decisions --json`, and made `compile_index()` / `--stamp-diff` writes atomic.

### Upgrade Notes
- **Drop-in backwards compatible** with `v0.15.0`: `train.pr_refspec_template` defaults to `"pull/{pr}/head"`, `rule0.check_subprocess_timeout` defaults to `false`, and `rule0.max_module_lines` defaults to `null`.
- **Internal modularization:** All public imports and console scripts remain unchanged. Any external script that imported the private symbol `rule0.guard._branch_not_yet_landed_on_main` should switch to `rule0._guard_hooks.branch_not_yet_landed_on_main`.
- **Stricter defaults & fail-closed fixes:** `rule0/guard.py` hot-path `git` calls now enforce explicit timeouts (`5s`–`30s`) and fail closed on `git ls-files` errors; `rule0/spec.py` confines config-sourced `spec.ledger_paths` inside `repo_root`; `rule0/queue.py` fails closed if an issue has `> 100` `blockedBy` edges; and `rule0/train.py` rejects sweeping directly onto `worktree.default_branch`.

## 0.15.0 — Unit-Test Timing Audit (`rule0-test-audit`), SDID Layer 6 Hazards (`HAZ-*`), CLI Ergonomics & Release-Time Self-Checks

- **Optional SDID Layer 6: Structured Hazard / FMEA Registry (`rule0/spec.py`, `rule0/config.py`, `rule0/guard.py`, `standards/SDID.md` — closes #34):**
  - Added optional `spec/hazards/HAZ-*.md` registry (auto-discovered when `spec/hazards/` exists or configured via `spec.hazards_dir` / `--hazards-dir`) with strict YAML-subset frontmatter, path-confinement guards, and fail-closed invariants: valid node/CAP/DEC/contract/test references, non-empty bodies, `status: mitigated` requiring non-empty `mitigated_by_decisions` and `verification_tests`, and `status: open` `critical`/`high` hazards requiring non-empty `tracking_issues`.
  - Added subsystem-grouped `--hazards` safety-case readout (Markdown and `--json`), deterministic index compilation (`spec_graph.json` / `SPEC_INDEX.md` unchanged for 5-layer repos with 0 hazards), automatic `--context-for` hazard injection (plus direct `HAZ-*` ID and path matching), and recognized `spec/hazards/` as a valid layer touch in `guard.py --check-diff`.
- **Unit-Test Timing Bloat & Inefficiency Checker (`rule0/test_audit.py`, `rule0-test-audit` — closes #35):**
  - Added pure-stdlib `run_unittest_timed()`, `parse_junit_xml()` (supporting `<testsuites>`/`<testsuite>` from `pytest`, Vitest, Jest, Go, Cargo, failing closed on missing files, malformed XML, or non-finite/negative durations), `load_timing_baseline()` / atomic `write_timing_baseline()`, `evaluate_timing_budgets()`, `audit_test_files_static()` (`[TestSleepCall]`, `[TestWaitPollingLoop]`, `[TestSubprocessLoop]`, `[TestExcessiveSubprocesses]`, honoring `# rule0-ok: <reason>`), and `rule0-test-audit` CLI with `--json`.
  - Added typed fail-closed `TestAuditConfig` (`test_audit` in `rule0/config.py` and `spec/schemas/rule0_config.schema.json`), `test_timing_audit` recommendation in `rule0/guard.py --advise`, Probe 7 in `docs/agents/DOMAIN_PROBES.md`, and dogfooded `rule0-test-audit` in `.agents/rule0.json` and `.github/workflows/ci.yml`.
  - Parallelized CLI `--help` subprocess checks in `tests/test_self_checks.py` with `ThreadPoolExecutor` and stripped `rule0/` from `sys.path` in `rule0/test_audit.py`'s direct-script bootstrap so `rule0/queue.py` cannot shadow stdlib `queue`.
- **CLI Ergonomics, Default-Branch & Air-Gap Fixes (`rule0/bootstrap.py`, `rule0/guard.py`, `rule0/worktree.py`, `rule0/ledger.py`, `rule0/train.py`, `rule0/queue.py`, `enforcement/git-hooks/pre-commit` — closes #33):**
  - Added `argparse` (`--repo-root`, `--config`, `--no-fetch`, `-h/--help`) to `rule0/bootstrap.py`.
  - Made `rule0/guard.py` print help and exit `0` when invoked with no flags on an interactive TTY, extended `_check_dockerignore_airgap()` to detect nested/named Dockerfiles (`Dockerfile`, `Dockerfile.*`, pruning `skip_dirs`), ran `audit_ledger_prf1()` on discovered ledgers even when `ledger.require_split_audit_for_promoted` is `false`, added `--staged` to `--check-diff` (used by `enforcement/git-hooks/pre-commit`), and rejected mutually exclusive `--staged` + `--base-ref`.
  - Resolved default upstream branches (`origin/<worktree.default_branch>` → `origin/HEAD` → `origin/main` → `origin/master`) in `rule0/worktree.py` (`--merge-target` default `None`) and `rule0/guard.py` (`_resolve_upstream_default_ref()` with `timeout=5.0` hook timeouts), and removed residual hardcoded `origin/main` defaults in `rule0/bootstrap.py`, `rule0/train.py`, and `rule0/queue.py`.
  - Exposed `--check-split-audit`, repeatable `--legacy-run-id`, `--check-jumps`, and `--jump-threshold-pp` (default `20.0`) on `rule0/ledger.py`.
- **Release-Time Self-Checks & Section 7 Pre-Release Cold Audit (`scripts/rule0_self_checks.py`, `tests/test_self_checks.py`):**
  - Added `[SelfCheckCLIHelp]` (every public `rule0/*.py` defining `main()` uses `argparse`), `[SelfCheckDefaultBranch]` (flags bare `"origin/main"` literals outside fallback chains), and dynamic AST discovery for subprocess `--help` tests (eliminating hardcoded CLI lists).
  - Pre-Release Zero-Context Cold Audit caught and fixed **0 P0 + 6 P1 + 5 P2** items prior to release: prevented `--write-baseline` from poisoning baselines on failing runs, failed closed on non-existent `test_dirs` and missing configured `test_audit.baseline_path`, added `TestAuditConfig` and `exclusiveMinimum` checks to `_check_config_schema_parity`, aligned `rule0-ledger` `--check-split-audit` help text and `--jump-threshold-pp` default (`20.0`), wired `cfg.worktree.default_branch` + `timeout=5.0` into `_resolve_upstream_default_ref()`, fixed nested `<testsuite>` double-counting in `parse_junit_xml()`, saved/restored `sys.path` in `run_unittest_timed()`, rejected empty-after-strip `worktree.default_branch` (e.g. `"origin/"`), used `tempfile.mkstemp` with cleanup in `write_timing_baseline()`, and rejected mutually exclusive `--staged` + `--base-ref`.

### Upgrade Notes
- **Opt-in SDID Layer 6 hazards:** `spec.hazards_dir` defaults to `null` and existing 5-layer `spec/` repos without `spec/hazards/` see zero behavioral or compiled-index changes. Add `spec/hazards/HAZ-*.md` (or set `spec.hazards_dir`) to opt into FMEA validation, `--hazards` readouts, and automatic `--context-for` hazard injection.
- **Opt-in `rule0-test-audit`:** New `test_audit` config section in `.agents/rule0.json` is optional with non-breaking defaults (`max_total_seconds: null`, `max_test_seconds: null`). Add budgets and wire `rule0-test-audit` (`--run-unittest` or polyglot `--junit-xml`) in CI to enforce suite/per-test limits and static inefficiency checks.
- **Pre-commit staged diff:** `enforcement/git-hooks/pre-commit` now runs `--check --check-diff --staged`, so partial staging (`git add -p`) is no longer blocked by unstaged working-tree WIP edits.
- **Standalone ledger P/R/F1 check:** `rule0/guard.py --check` now runs `audit_ledger_prf1()` on any discovered ledger file even when `ledger.require_split_audit_for_promoted` is `false`. If a consumer repo has a legacy ledger with mismatched P/R/F1 triples under the same prefix/suffix, rename those metrics distinctly.
- **Default-branch merge target:** `rule0/worktree.py --merge-target` now defaults to `None`, resolving `origin/<worktree.default_branch>` → `origin/HEAD` → `origin/main` → `origin/master` automatically instead of assuming `origin/main`.
- **Stricter config & hook behavior:** `worktree.default_branch` now rejects values that strip to empty (such as `"origin/"` or `"refs/heads/"`), `rule0/guard.py --check-diff` rejects combining `--staged` and `--base-ref`, and `rule0-test-audit` fails closed on missing `test_dirs`, missing configured `baseline_path`, and refuses to write baselines on failing/empty runs.
- **New console script:** `rule0-test-audit` (`rule0.test_audit:main`) is now installed by `pyproject.toml` and runnable directly via `python3 .rule0/rule0/test_audit.py`.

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
