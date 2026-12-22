# CONTRACT-005 — SDID YAML-Subset Frontmatter, Merge-Order `--defrag` & `spec_first` Lifecycle

## Scope

Defines the exact grammar of the pure-stdlib YAML-subset frontmatter parser, the deterministic Git-first-parent merge-order `--defrag` folding and pruning algorithm, pending-fragment validation rules, and `spec_first` lifecycle enforcement. Any clean-room SDID implementation MUST satisfy these rules without reading `rule0/*.py`.

## Strict YAML-Subset Frontmatter Grammar

### Delimiters & Encoding
- Strip an optional leading UTF-8 BOM (`\ufeff`).
- Line 1 (ignoring trailing whitespace) MUST be exactly `---`.
- A closing `---` line MUST appear at line >= 2; otherwise fail closed.
- Everything after the closing `---` is the Markdown body; H2 headings (`## ...`) are extracted outside fenced code blocks (```` ``` ```` / `~~~`).

### Whitespace, Comments & Keys
- **No Tab Indentation:** Any `\t` inside leading whitespace on any frontmatter line fails closed.
- Blank lines and `#`-prefixed comment lines are skipped.
- Inline comments strip `# ...` only outside quotes when `#` is at index 0 or preceded by whitespace.
- Top-level keys start at column 0 and match `^([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$`.
- Duplicate top-level keys or duplicate keys inside a mapping list item (or opt-in flat mapping) fail closed.
- Indented lines outside a list block (or opt-in `flat_mapping_keys`, such as `operating_envelope` on `DEC-*.md`) fail closed.

### Scalar Types
- **Quoted strings:**
  - Single-quoted `'...'`: literal text; `''` escapes a single quote; lone unescaped `'` fails closed.
  - Double-quoted `"..."`: supports only escapes `\"`, `\\`, `\n`, `\r`, `\t`, `\/`; any other escape, trailing backslash, or unescaped `"` fails closed.
- **Forbidden unquoted prefixes:** `{`, `[` (unless parsed as an inline list), `*`, `&`, `!`, `|`, `>`, `@`, `` ` `` fail closed.
- **Booleans:** case-insensitive `true` / `false`.
- **Null:** case-insensitive `null` / `~`.
- **Non-finite numeric literals (FORBIDDEN):** case-insensitive `nan`, `.nan`, `inf`, `+inf`, `-inf`, `.inf`, `+.inf`, `-.inf`, or floats overflowing IEEE-754 finite range fail closed.
- **Integers:** `^-?[0-9]+$`.
- **Floats:** `^-?(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)(?:[eE][+-]?[0-9]+)?$` (must satisfy `isfinite`).
- **Plain strings:** any other non-empty token.

### Lists & Lists of Flat Mappings
- **Inline list `[...]`:**
  - Flat scalars only; nested `[`, `]`, `{`, `}` fail closed.
  - Empty elements (e.g. `[a,,b]`) and trailing commas (`[a,]`) fail closed.
  - Empty list `[]` is valid.
- **Block list (key with empty/comment-only value):**
  - Items begin with `- <value>`; bare `-` or `- ` with no value fails closed.
  - Empty block list (no items) fails closed.
  - Cannot mix scalar items and mapping items (`- key: value`) under the same key.
  - Flat mapping list items support scalar values, inline lists, or one level of indented flat scalar block lists (`min_indent = key_indent + 1`), with all sibling keys aligned at exact `key_indent`.
  - Arbitrary nested mappings/blocks fail closed.

### Reference & Path Normalization Helpers
- `normalize_ref_list`: accepts lists of positive integers (rejecting booleans and `<= 0`) or non-empty strings (stripping leading `#` from `#<digits>`).
- `validate_tracking_issue`: accepts positive integer, `#N`, `owner/repo#N`, ticket key matching `^[A-Za-z][A-Za-z0-9_]*-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*$`, or `http(s)` URL without whitespace.
- `blocking_for`: enum `none` | `preprod` | `release`.
- **Repository-Root Confinement:** Every path resolved from frontmatter (`spec_dir`, `pending_dir`, schemas, contracts, `verification_tests`, `negative_verification_tests`, `doc:`/`test:`/`audit:` evidence refs) MUST be non-empty, NUL-free, repo-relative, and satisfy `resolved.relative_to(repo_root.resolve())` after symlink resolution.

## Leaf-Document Frontmatter & Heading Schemas

- **`spec/capabilities/CAP-*.md`:**
  - `id` MUST match filename stem `CAP-*`.
  - Required frontmatter keys: `id`, `title`, `status` (non-empty string), `owner_node` (existing `system_graph.json` node ID, symmetrical with `node.capabilities`), `tier` (`core` | `domain` | `service` | `adapter` | `interface` | `runtime` | `infra` | `data` | `eval` | `tooling`), `schemas` (validated `spec/schemas/*.schema.json` paths), `decisions` (`DEC-*` IDs, symmetrical with `decision.capabilities`), `contracts` (existing repo-relative contract paths), `source_issues`, `source_prs`.
  - Optional frontmatter keys: `verification_tests`, `negative_verification_tests`.
  - Required H2 headings: `## Purpose & Behavior`, `## Fail-Closed Invariants`, `## Abstract Operator Affordances`.
- **`spec/decisions/DEC-*.md`:**
  - `id` MUST match filename stem `DEC-*`.
  - Required frontmatter keys: `id`, `title`, `status` (`accepted` | `provisional` | `pending_decision` | `superseded` | `rejected`), `evidence_refs` (non-empty list of `run:<id>`, `pr:<N|owner/repo#N>`, `issue:<N|owner/repo#N|TICKET>`, `commit:<7-40 hex>`, `doc:<path>`, `test:<path>`, `audit:<path>`, `datasheet:<ref>`, `estimate:<ref>`, `assumption:<ref>`, or legacy `run_id`; an `accepted` ADR cannot rely solely on `datasheet:`/`estimate:`/`assumption:` without at least one concrete traceability/verification ref, and if citing ledger runs cannot rely solely on `rejected_dead_end` runs), `reopen_triggers` (non-empty string list), `anti_specs` (string list), `capabilities` (`CAP-*` IDs), `source_issues`, `source_prs`.
  - Conditional/optional keys: `default_in_code` (non-empty string), `blocking_for` (`none` | `preprod` | `release`), and `options` (non-empty string list) are required when `status == "pending_decision"` and optional otherwise; `tracking_issue`, `verification_tests`, `negative_verification_tests`, `alternatives_considered` (list of flat mappings with closed keys `{option, status, tradeoffs, rejected_reason?}`, unique `option`, `status` in `{"selected", "rejected", "deferred", "superseded"}`, `rejected_reason` required when `status == "rejected"`), `operating_envelope` (non-empty 1-level flat mapping of `[A-Za-z_][A-Za-z0-9_-]*` keys to finite numbers or non-empty strings, rejecting booleans/`null`/nested blocks), `extends` (acyclic `DEC-*` ID list), `supersedes` (acyclic `DEC-*` ID list, cycle-checked individually and across `extends | supersedes`), and `open_questions` (list of flat mappings with closed keys `{id?, question, default_in_code, blocking_for, options, tracking_issue?}`, requiring `question`, `default_in_code`, `blocking_for`, and non-empty `options`, defaulting `id` to `<DEC-ID>-OQ<1-based-index>` and rejecting duplicate IDs) are optional.
  - Required H2 headings: `## Context & Evidence`, `## Decision`, `## Anti-Specs (Do Not Rebuild)`.
- **`spec/hazards/HAZ-*.md` *(optional Layer 6)*:**
  - `id` MUST match `^HAZ-[A-Z0-9]+(?:-[A-Z0-9]+)*$` and equal filename stem; Markdown body MUST be non-empty.
  - Required frontmatter keys: `id`, `title`, `severity` (`critical` | `high` | `medium` | `low`), `status` (`mitigated` | `accepted_risk` | `open`), `affected_nodes` (non-empty node ID list), `capabilities` (`CAP-*` IDs), `mitigated_by_decisions` (`DEC-*` IDs), `mitigating_contracts` (existing contract paths), `verification_tests` (string list), `reopen_triggers` (non-empty string list).
  - Optional keys: `tracking_issues` (required non-empty when `status == "open"` and `severity` in `{"critical", "high"}`), `negative_verification_tests`. When `status == "mitigated"`, `mitigated_by_decisions`, `verification_tests`, and `negative_verification_tests` MUST all be non-empty.

## Test-Node AST Resolution & Negative Assertions (`DEC-009`)

- **`verification_tests`:** Accepts repo-confined file paths (`tests/test_x.py`) or `::`-delimited Python AST node IDs (`path/to/test_x.py::[Class::...]test_fn`) where the file ends with `.py` and every `::` segment is non-empty and satisfies `isidentifier()`. Missing files, syntax errors, or missing AST `ClassDef` / `FunctionDef` / `AsyncFunctionDef` targets fail closed with `[SpecMissingVerificationTest]`.
- **`negative_verification_tests`:** Requires `file.py::[Class::...]test_fn` Python AST node IDs (bare file paths fail closed with `[SpecNegativeVerificationTest]`). Each target AST function MUST contain at least one negative/rejection assertion — `pytest.raises(...)`, unittest negative methods (`assertRaises*`, `assertFalse`, `assertNotEqual*`, `assertNotAlmostEqual`, `assertNotIn`, `assertNotRegex*`), comparisons against literal `False`, non-zero integer comparisons on `returncode`/`exit_code`/`exitcode`, or assertions (`assertIn`, `assertRegex*`, `expect`, `assert not ...`, `!=`, `not in`, `in`, `any`/`all`) whose tested expression (excluding failure-message args) matches negative keywords (`error(s)`, `err`, `violation(s)`, `deny`/`denied`, `block(ed)`, `reject(ed)`, `refuse(d)`, `forbid(den)`, `fail(ed|ure)`, `invalid`, `escape(s)`, `missing`, `unauthorized`, `[Spec...]`, `[Rule0...]`) — failing closed with `[SpecNegativeVerificationTest]` otherwise.

## Pending Fragments (`spec/pending/*.md`)

### Directory Rules
- Only top-level `.md` files (plus `.gitkeep`) are allowed inside `pending_dir`; nested directories, non-Markdown files, and escaping symlinks fail closed (`[SpecPendingFragment]`).

### Allowed Frontmatter Keys
Exact closed set:
- Core: `kind` (`"delta"` | `"no_spec_change"`), `targets` (list of existing spec IDs/contract paths/stems; required non-empty for `delta`, optional for `no_spec_change`), `source_pr` (validated via `validate_tracking_issue`), `diff_sha256` (64-char lowercase hex; required for `no_spec_change`), `rationale` (non-empty string; required for `no_spec_change`).
- Structured append lists: `evidence_refs`, `anti_specs`, `reopen_triggers`, `source_issues`, `source_prs`.
- Structured removal/pruning lists: `resolve_reopen_triggers` -> `reopen_triggers`, `remove_anti_specs` -> `anti_specs`, `remove_evidence_refs` -> `evidence_refs`.
- Unknown keys fail closed.

### Target-Kind Field Matrix
| Target Kind | Supported Structured Fields | Required Non-Empty After Mutations |
| :--- | :--- | :--- |
| `decision` (`DEC-*`) | `evidence_refs`, `anti_specs`, `reopen_triggers`, `source_issues`, `source_prs` | `evidence_refs`, `reopen_triggers` |
| `capability` (`CAP-*`) | `source_issues`, `source_prs` | *(none)* |
| `hazard` (`HAZ-*`) | `reopen_triggers` | `reopen_triggers` |
| `contract` | *(none)* | *(none)* |
| `node` | *(none)* | *(none)* |

- `kind: no_spec_change` MUST NOT carry any structured append or removal fields.
- `kind: delta` MUST carry at least one structured append/removal field OR a non-empty Markdown body.
- `evidence_refs` on `delta` MUST start with one of `run:`, `pr:`, `issue:`, `commit:` (7–40 hex), `doc:`, `test:`, `audit:` (the last three must resolve to existing files inside `repo_root`), `datasheet:`, `estimate:`, or `assumption:`.

## Deterministic Git-Merge-Order `--defrag`

1. **Fragment Ordering:**
   - Primary: Git first-parent addition order via `git log -m --first-parent --reverse --diff-filter=A --format= --name-only -- <pending_dir>`.
   - Uncommitted / non-Git fragments sort strictly after Git-tracked fragments.
   - Tie-breaker: `source_pr` (numeric PR integer ascending, then non-numeric string, then missing) followed by repo-relative `path` ascending.
2. **`no_spec_change` Verification:**
   - If any `no_spec_change` fragment is present, `--base-ref <ref>` is mandatory.
   - Each fragment's `diff_sha256` MUST equal the canonical SHA-256 of `git -c core.quotepath=false diff --no-ext-diff --binary <merge-base> HEAD -- . :(exclude)<spec_dir> :(exclude)<pending_dir> :(exclude)<spec_dir>/.sdid_ack.json`.
   - Mismatched/stale hashes fail closed (`[SpecDefrag]`).
3. **Simulation & Application (Per Fragment, In Order):**
   - For each target file (deduplicated per fragment):
     1. Apply **removals** (`resolve_reopen_triggers`, `remove_anti_specs`, `remove_evidence_refs`). If a listed value is absent from the current merge-order state, fail closed.
     2. Apply **appends**, deduplicating while preserving merge order (normalizing `#N` -> `N` for `source_issues` / `source_prs`).
     3. Enforce **required non-empty fields** (`evidence_refs`, `reopen_triggers` on `DEC-*`; `reopen_triggers` on `HAZ-*`). Leaving any empty fails closed.
4. **Prose vs. Purely-Structured Classification:**
   - `delta` fragments with empty body are auto-folded into target frontmatter (preserving existing inline `[...]` vs 0/2-indented block list style) and deleted upon success.
   - `delta` fragments with non-empty body are reported in `manual_review_required` and NOT deleted; `--defrag` exits non-zero unless `--dry-run`.
   - Verified `no_spec_change` fragments are cleared and written into `<spec_dir>/.sdid_ack.json` (see `spec/schemas/sdid_ack.schema.json`), scoping `nodes` when every cleared fragment specifies `targets`.
5. **Atomic Write & Rollback:**
   - Every rewritten spec doc and `.sdid_ack.json` is backed up in memory and written atomically via temp file + `os.replace`.
   - Post-defrag `compile_index()` runs automatically (verifying ledgers when `spec.ledger_paths` is configured). If compilation or writing fails, all written files are rolled back from backups before returning failure.
   - Fragment files are unlinked **only** after `compile_index()` succeeds.

## `spec_first` Lifecycle Rules

When `spec.workflow_mode == "spec_first"`:
- `--base-ref <ref>` is mandatory (`[SpecFirstMissingSpec]`).
- For every non-deleted diff entry in `strict_src_dirs` matching `spec.source_extensions` (excluding `spec.module_coverage_ignore_globs`):
  - A **new module** (status `A`) OR an existing `.py` module adding a new top-level public function or class (not starting with `_`) triggers enforcement.
  - Files with no owning `system_graph.json` node fail closed.
  - For each owning node whose `tier` is in `spec.spec_first_tiers` (or all tiers when `spec_first_tiers` is empty):
    - The node MUST have at least one pre-existing `CAP-*`, `DEC-*`, or `CONTRACT-*` file present at `<merge-base>`.
    - The diff MUST NOT introduce a brand-new `CAP-*` file for that node in the same diff as the new module/symbol (spec must land first at `<merge-base>`).
- Transitioning a `CAP-*`/`DEC-*` from `provisional` to `accepted` or a `HAZ-*` from `open` to `mitigated` requires non-empty valid `verification_tests` (`[SpecVerificationTests]` / `[SpecMissingVerificationTest]`); `HAZ-*` `open -> mitigated` and `DEC-*` `provisional -> accepted` with non-empty `anti_specs` also require non-empty `negative_verification_tests` node IDs satisfying the negative-assertion predicate (`[SpecNegativeVerificationTest]`); `DEC-*` `provisional -> accepted` transitions also require non-empty `evidence_refs`.
- Amending an already-`accepted` `CAP-*` or `DEC-*` surfaces in `amended_accepted_specs` during promotion gates and fails closed with `[SpecAcceptedAmendment]` under `--fail-on-unacked-accepted-amendment` unless backed by added `run:<id>`, existing `test:<path>`, or `reopen_trigger` rationale.

## Compliance Snapshots & `spec_tree_sha256` (`DEC-007`)

- **`spec_tree_sha256` Pre-Image:** Collect all regular non-symlink files under `spec_dir` (from disk or via `git ls-tree -r -z` + `git cat-file --batch` under `--ref`), excluding top-level `SDID_SNAPSHOT.md`, `SDID_SNAPSHOT.json`, `SHA256SUMS.txt`, `snapshots.jsonl`, `SDID_SNAPSHOT(?:-[A-Za-z0-9_.-]+)?\.tar\.gz`, and any custom `--snapshot-ledger` file inside `spec_dir`. Sort ascending by POSIX `relpath` within `spec_dir` and hash the UTF-8 GNU `sha256sum` manifest: `SHA-256("".join(f"{sha256}  {relpath_within_spec_dir}\n" for ...).encode("utf-8"))`.
- **`SDID_SNAPSHOT.json` Fields:** `schema_version` (`"1.0"`), `certified` (`bool`), `dirty` (`bool`), `spec_dir`, `spec_tree_sha256` (64-hex), `spec_version` (`string | null`), `provenance` (`{git_commit_sha, git_tag, git_tags, rule0_version, schema_version, system_graph_schema_version, tag_type}`), `validation_receipt` (`{ok, check, check_index_fresh, check_graph_imports, check_module_coverage, verify_ledger, fail_on_pending_fragments, spec_version_check}`), `file_count` (`int`), and `files` (sorted `[{path, sha256, size_bytes}]`).
- **`snapshots.jsonl` Row Fields:** Required `schema_version` (`"1.0"`), `certified` (`bool`, must be `true` on append), `spec_tree_sha256` (64-hex), `git_commit_sha` (40-hex), `rule0_version` (non-empty string), plus emitted `spec_dir`, `spec_version`, `git_tag`, `file_count`, and `validation_ok` (deduplicated by `(git_commit_sha, spec_tree_sha256, spec_version, rule0_version)`; blank lines and non-finite JSON fail closed).
