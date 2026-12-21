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
- Duplicate top-level keys or duplicate keys inside a mapping list item fail closed.
- Indented lines outside a list block fail closed.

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
- **Repository-Root Confinement:** Every path resolved from frontmatter (`spec_dir`, `pending_dir`, schemas, contracts, `verification_tests`, `doc:`/`test:`/`audit:` evidence refs) MUST be non-empty, NUL-free, repo-relative, and satisfy `resolved.relative_to(repo_root.resolve())` after symlink resolution.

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
- `evidence_refs` on `delta` MUST start with one of `run:`, `pr:`, `issue:`, `commit:` (7–40 hex), `doc:`, `test:`, or `audit:` (the last three must resolve to existing files inside `repo_root`).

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
- Transitioning a `CAP-*`/`DEC-*` from `provisional` to `accepted` or a `HAZ-*` from `open` to `mitigated` requires non-empty `verification_tests` referencing existing files inside `repo_root` (`[SpecVerificationTests]`); `DEC-*` `provisional -> accepted` transitions also require non-empty `evidence_refs`.
- Amending an already-`accepted` `CAP-*` or `DEC-*` surfaces in `amended_accepted_specs` during promotion gates and fails closed with `[SpecAcceptedAmendment]` under `--fail-on-unacked-accepted-amendment`.
