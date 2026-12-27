# Domain Probes for `rule0` (`LOOKING_FOR_TROUBLE.md`)

> Semantic, behavioral, and operational audit checklist for `rule0` itself. Statically checkable invariants (version parity, repo-wide pins, `rule0_config.schema.json` parity, CI workflow parity & `${{ inputs.* }}` injection, README layout parity, `DOMAIN_PROBES.md` presence, CLI `pyproject.toml` registration, `sys.path` bootstrap, CLI `argparse`/`--help` compliance (`[SelfCheckCLIHelp]`), AST config-field consumption (`[SelfCheckUnusedConfigField]`), `--git-dir` vs `--git-common-dir` worktree hygiene (`[SelfCheckGitCommonDir]`), and default-branch fallback chains (`[SelfCheckDefaultBranch]`)) are enforced automatically by `scripts/rule0_self_checks.py` — do **not** duplicate them here.

## Probe 1 — CLI-to-Backend Wiring & Dead Promises
- **Failure class:** Features implemented in a backend/helper or advertised in docstrings that are not wired through CLI parsers/resolvers or return hardcoded empty placeholders.
- **Origin:** Cold-context audit at `vX.Y.Z` (e.g., `GitHubTrackerBackend(hydrate_blocked_by=False)` not exposed in `resolve_tracker()`/`build_parser()`, `mark_integrated()` returning `"newly_unblocked_on_train": []`, docstring listing unimplemented `reconcile-merged`).
- **Read-only check & sibling surfaces:** Compare module docstrings, `build_parser()` flags, and backend constructor kwargs across `rule0/guard.py`, `rule0/test_audit.py`, `rule0/review_pack.py`, `rule0/scorecard.py`, `rule0/cli.py`, and `examples/trackers/*.py` (plus companion `rule0-sdid` and `rule0-poweruser` when installed).
- **Fail criterion:** Any advertised subcommand, flag, or backend capability is unreachable via CLI, silently disabled by default without opt-in, or returns a hardcoded empty/stub result where downstream callers parse it.

## Probe 2 — Consumer-Repo Safety & Hidden Repository Assumptions
- **Failure class:** Destructive, sidelining, or fail-open behavior on consumer repositories that do not match the author's default layout (`main` branch, `.env.local`, no existing `.git/hooks/*`, Git submodule install).
- **Origin:** Cold-context audit (`install_hooks.sh` sidelining Python `pre-commit` hooks in `.git/hooks/`, `bootstrap.py` running `git reset --hard origin/main` / `git rebase origin/main` when `.env.local` is absent, hardcoded `origin/main` refs).
- **Read-only check & sibling surfaces:** Inspect `enforcement/git-hooks/install_hooks.sh`, `.github/workflows/rule0-ci.yml`, `rule0/guard.py`, `rule0/cli.py`, and `skills/adopt-rule0/SKILL.md` for hardcoded `origin/main`/`main`, implicit reset/rebase/delete operations, or fail-open skips.
- **Fail criterion:** Any installer/hook/workflow silently disables existing user tooling, resets/rebases branches without explicit opt-in, or silently skips enforcement when a repo uses `master` or another default branch.

## Probe 3 — Harness-Agnostic Core Boundary Creep (`DEC-002`)
- **Failure class:** Single-vendor harness internals or unbounded hook latency leaking into `rule0/` core CLIs or hot-path lifecycle hooks.
- **Origin:** `spec/decisions/DEC-002.md` and cold-context audit (`worktree.py` querying Antigravity's `conversation_summaries.db`, `bootstrap.py` emitting `injectSteps.systemMessage`, `guard.py` running `extra_check_commands` without a timeout).
- **Read-only check & sibling surfaces:** Audit `rule0/*.py` for harness-specific SQLite schemas, tool names, environment paths, or JSON payload shapes, and check `subprocess.run` calls on hot hook paths (`pre-commit`, `Stop`) for missing timeouts.
- **Fail criterion:** New core modules hardcode vendor-specific protocols without a portable fallback/adapter seam, or hot hooks can block indefinitely on external commands.

## Probe 4 — Cross-Platform & Polyglot Parity
- **Failure class:** OS-specific constants or Python-only assumptions lagging behind `rule0`'s documented cross-platform and multi-language capabilities.
- **Origin:** Cold-context audit (`probe_host_resources()` hardcoding `16384`-byte pages on macOS, `train.py` enforcing `type=int` issue IDs and hardcoding `pytest` despite alphanumeric tracker support and `spec.source_extensions`).
- **Read-only check & sibling surfaces:** Review `rule0/guard.py`, `rule0/test_audit.py`, `rule0/review_pack.py`, `rule0/scorecard.py`, and `rule0/hook_python.py` for hardcoded OS assumptions, POSIX-only shell assumptions, hardcoded `pytest`, or non-atomic `write_text` overwrites on mutable state files.
- **Fail criterion:** Any documented cross-platform or multi-language path breaks on Intel Macs, Linux, Windows, alphanumeric issue IDs, or non-`pytest` repositories, or overwrites state files non-atomically.

## Probe 5 — Pre-Release Zero-Context Cold-Agent Audit (Mandatory Release Gate)
- **Failure class:** Subtle documentation drift, half-generalized seams, or self-contradictions that maintainers overlook due to familiarity.
- **Origin:** Repeated cold-context subagent audits catching release-blocking mismatches missed during incremental PR work; now formalized in `standards/RELEASE_AND_DEPLOY.md` Section 7 and `AGENTS.md` Maintainer Invariant #5.
- **Read-only check & sibling surfaces:** Before tagging any minor or major release (or public release with surface changes), dispatch a zero-backstory read-only research subagent across the full repository using `skills/looking-for-trouble/SKILL.md` and this file.
- **Fail criterion:** Any unaddressed `P0`/`P1` bug, self-contradiction between `spec/`, docs, and code, or security anti-pattern remains untriaged before release tagging.

## Probe 6 — Submodule Mount, `src/`-Layout, Merge-Base, Pagination & Integrity-Hash Read Paths
- **Failure class:** Code that passes inside `rule0`'s own standalone repo but breaks when consumed as `<consumer>/.rule0/`, in PEP 517 `src/`-layout / `backend/`-rooted repos, on PR branches behind `main`, on APIs with `> 100` items, or skips integrity-hash / compliance-ledger verification on read/gate paths.
- **Origin:** Issue #28 (`hook_python.py`, `src/`-layout imports, `merge-base` diffs, label pagination), Issue #30 pre-release cold audit (`verify_split_audit_block` allowing omitted `audit_sha256`, `verify_eval_against_locked_checkpoint` / `split_audit.py` skipping `content_sha256`), and subsequent pre-release cold audit (`spec.py --verify-ledger` skipping `env_provenance.provenance_sha256` / `env_provenance.capabilities_sha256` / `split_audit`, `snapshots.jsonl` allowing `certified: false` / `validation_ok: false`, and custom `snapshots.jsonl` skewing `spec_tree_sha256`).
- **Read-only check & sibling surfaces:** Sweep `rule0/hook_python.py`, `rule0/guard.py`, `rule0/_guard_hooks.py`, `rule0/_guard_assets.py`, `rule0/review_pack.py`, `rule0/plugins.py`, and `examples/trackers/*.py` for `Path(__file__).parent.parent`, repo-relative-only import resolution, raw `git diff <base_ref>`, subdirectory `cwd` hook bypasses, CLI top-level flags preceding subcommands (`poweruser queue --repo-dir . create`), unpaginated endpoints, and any read/CLI path touching SHA-256 integrity-checksum fields without failing closed on missing, `null`, or mismatched values.
- **Fail criterion:** Any path lookup breaks under `.rule0/` mounting, any `forbidden_deps` check misses `src/`/`backend/` absolute imports, any diff guard flags untouched commits from `main`, any list endpoint truncates silently at page 1, or any SHA-256 integrity-checksum or compliance-ledger field (`audit_sha256`, `content_sha256`, `env_provenance.provenance_sha256`, `env_provenance.capabilities_sha256`, `spec_tree_sha256`, `snapshots.jsonl`) can be omitted/`null`/uncertified/altered without failing closed.

## Probe 7 — Unit Test Timing Bloat & Suite Inefficiency
- **Failure class:** Test suites silently accumulating slow outlier tests, sequential subprocess startup loops, sleep/polling waits, redundant per-test Git/temp-repo setup, or missing timing budgets.
- **Origin:** Issue #35 (`rule0/test_audit.py` / `rule0-test-audit` and `test_self_checks.py` running CLI `--help` subprocesses sequentially).
- **Read-only check & sibling surfaces:** Run `python3 rule0/test_audit.py --repo-root . --run-unittest --check-static --fail-on-budget --fail-on-static` and inspect the top-N slowest tests and any `# rule0-ok:` exemptions across `tests/` and `.github/workflows/ci.yml`.
- **Fail criterion:** Any suite exceeds `test_audit.max_total_seconds`, any unexempted test exceeds `test_audit.max_test_seconds` or regresses past `test_audit.max_regression_pct`, or any test uses unannotated `sleep()`, polling loops, or sequential `sys.executable` subprocess loops.

## Probe 8 — Cross-Package `review_receipt.schema.json` Compatibility
- **Failure class:** Plugin hooks enriching or mutating a PR review receipt payload (for example, adding keys or nested fields in `SdidPlugin.on_review_pack()`) that break strict `additionalProperties: false` schema validation against `spec/schemas/review_receipt.schema.json`.
- **Origin:** Pre-release zero-context cold audits across `rule0` and `rule0-sdid` (`issue:240`).
- **Read-only check & sibling surfaces:** Inspect `rule0/review_pack.py`, `rule0/_review_receipt.py`, `spec/schemas/review_receipt.schema.json`, `rule0/plugins.py`, and companion plugin implementations (`SdidPlugin.on_review_pack()` in `rule0-sdid`) plus cross-package receipt validation tests (`tests/test_review_pack.py`, `tests/test_plugins.py`).
- **Fail criterion:** Any plugin-enriched review receipt emits undeclared keys, incompatible field types, or payloads rejected by `validate_review_receipt_schema()` / `spec/schemas/review_receipt.schema.json` (`additionalProperties: false`).

## Probe 9 — Untrusted Lockfile Path Traversal & Huge-Integer Float Overflow
- **Failure class:** External/cross-repo lockfile validators accepting `..` or absolute paths in untrusted entries, or numeric/schema/config parsers crashing with unhandled `OverflowError` when converting `>308`-digit integers via `float(...)`.
- **Origin:** Pre-release zero-context cold audits across `rule0` and `rule0-sdid` (`issue:240`).
- **Read-only check & sibling surfaces:** Sweep lockfile, manifest, config, and numeric parsing helpers across `rule0/config.py`, `rule0/_guard_ast.py`, `rule0/plugins.py`, `rule0/review_pack.py`, and companion `rule0-sdid` contract/numeric modules for unchecked `Path` joins, missing repo-root confinement, and unguarded `float(...)` conversions on arbitrary JSON integers or numeric strings.
- **Fail criterion:** Any untrusted lockfile/manifest entry can escape the target root via `..` or absolute paths, or any `>308`-digit integer input triggers an unhandled `OverflowError` instead of failing closed cleanly.

## Probe 10 — YAML Subset Frontmatter Option Parity
- **Failure class:** Secondary consumers (diff audits, exporters, assurance briefers, or plugin bridges) calling `parse_yaml_subset_frontmatter(...)` without document-family-specific options (such as `flat_mapping_keys=DEC_FLAT_MAPPING_KEYS` for `DEC-*.md`), causing valid frontmatter accepted by the primary validator to crash secondary paths.
- **Origin:** Pre-release zero-context cold audits across `rule0` and `rule0-sdid` (`issue:240`, `rule0-sdid#11`).
- **Read-only check & sibling surfaces:** Grep every `parse_yaml_subset_frontmatter(` call site across validators, diff audits, exporters, and plugin bridges, and verify every document family (`DEC-*.md`, `CAP-*.md`, `CONTRACT-*.md`, `EVAL-*.md`) passes identical parser options everywhere it is parsed.
- **Fail criterion:** Any secondary reader, diff audit, or exporter omits a document-family frontmatter option supported by the primary validator and fails on valid frontmatter.

## Probe 11 — CRLF PR/Commit Parsing, Git `pre-push` `stdin` Refspecs & Standalone/Reusable Workflow Submodule Resolution
- **Failure class:** Markdown/issue parsers failing to strip CRLF (`\r\n`) fenced code blocks, HTML comments, or foreign PR links; Git `pre-push` hooks inspecting only `HEAD` instead of `stdin` refspecs (`<local_ref> <local_sha> <remote_ref> <remote_sha>`); or dual-trigger (`pull_request`/`push` + `workflow_call`) workflows expanding `${{ inputs.rule0_path }}` to `""` on standalone runs and bypassing `.rule0/` submodules.
- **Origin:** Pre-release zero-context cold audit for `v1.4.0` <!-- rule0-version-exempt -->.
- **Read-only check & sibling surfaces:** Inspect `rule0/_guard_issue_claim.py`, `rule0/guard.py`, `rule0/cli.py`, `enforcement/git-hooks/pre-push`, and `enforcement/github-actions/*.yml`.
- **Fail criterion:** CRLF fenced blocks or HTML comments leak `#<N>` issue references, `pre-push` skips pushed feature branches when `HEAD` is on `main` or blocks tag/delete pushes, or standalone workflow runs silently bypass `.rule0/` submodules.

## Probe 12 — Polyglot Comment/String/Import Lexers, Diff Rename/Prefix Flags & Dot-Directory Path Normalization
- **Failure class:** Polyglot static-analysis lexers misparsing Rust lifetimes (`'static`, `'a`) or raw strings (`r#"..."#`), JS/TS regex literals (`/'/`) or multiline imports/handlers, Python 3.12+ PEP 701 f-strings (`FSTRING_*`), or string-embedded `# rule0-ok:` exemptions; diff guards silently bypassing `git mv` renames or `diff.noprefix=true`; or `.lstrip("./")` corrupting dot-directories (`.internal/`, `.github/`).
- **Origin:** Pre-release zero-context cold audit for `v1.5.0` <!-- rule0-version-exempt -->.
- **Read-only check & sibling surfaces:** Inspect `rule0/_guard_layer_gravity.py`, `rule0/config.py`, `rule0/_guard_ast.py`, and `rule0/guard.py` for C-style lexer edge cases, multiline import/handler scanning, comment-token-only exemption matching, `git -c diff.noprefix=false diff --no-renames`, `is_link_or_junction` confinement, and dot-preserving `./` prefix stripping.
- **Fail criterion:** Any Rust lifetime/raw string or JS regex literal desyncs lexing, any multiline import/use or `git mv` silently bypasses diff checks, any string literal spoofs `rule0-ok:`, or `.lstrip("./")` strips leading dots from hidden directories.

## Probe 13 — Test Harness Honesty & Boundary Failure-Threshold Verification
- **Failure class:** Test harnesses, synthetic repo/hook builders, or plugin stubs silently normalizing, clamping, or absorbing invalid inputs that the System Under Test (SUT) must reject, or verifying only nominal happy-path points without negative calibration or boundary-stress inputs.
- **Origin:** Issue #332 (`standards/RULE0.md` §7, `standards/LOOKING_FOR_TROUBLE.md` §6).
- **Read-only check & sibling surfaces:** Inspect fixture builders, synthetic Git/hook harnesses, and plugin test doubles across `tests/test_guard.py`, `tests/test_review_pack.py`, `tests/test_plugins.py`, `tests/test_pre_merge_cold_audit.py`, and `tests/test_test_audit.py`.
- **Fail criterion:** Any test harness pre-sanitizes or masks an illegal/boundary input before invoking the SUT, lacks a negative assertion proving the harness/check fails closed on bad input, or tests only nominal inputs on boundary-sensitive parsers/guards.
