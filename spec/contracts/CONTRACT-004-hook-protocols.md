# CONTRACT-004 — Agent Harness Hook Wire Protocols & Shell Guards

## Scope

Defines the exact `stdin`/`stdout` JSON wire protocols for `PreInvocation`, `PreToolUse`, and `Stop` lifecycle hooks across **Antigravity** (canonical camelCase) and **Claude Code** (snake_case), plus the deterministic shell tokenizer, PR integration gate, Dependabot consolidation gate, and cross-repo GitHub leak-guard rules. Any clean-room implementation MUST match these contracts without reading `rule0/*.py`.

## Wire Protocol: Invocation & General Rules

- Hooks receive one UTF-8 JSON object on `stdin` and write one UTF-8 JSON object followed by `\n` to `stdout`.
- Empty/whitespace-only `stdin` returns exit code `0` with no output.
- Non-object JSON input MUST fail closed (raise/exit non-zero).
- **Protocol Auto-Detection:** A payload is classified as **Claude Code** format if and only if it is a JSON object containing `"hook_event_name"` and NOT containing `"hookEventName"`. Otherwise it uses the canonical **Antigravity** format.

## Antigravity Wire Format (Canonical)

### Input Fields
- `hookEventName`: `"PreInvocation"` | `"PreToolUse"` | `"Stop"`.
- `cwd`: Optional working directory fallback for resolving `repo_root`.
- `conversationId`: Optional turn-baseline key (defaults to `"default"`).
- `rootConversationId`: Optional top-level parent conversation identifier (`PreInvocation` context/cold-reload advisories evaluate only when `rootConversationId` is absent/empty or `conversationId == rootConversationId`, suppressing child subagents and `/swarm` workers per `DEC-016`).
- `artifactDirectoryPath`: Optional directory where `<artifactDir>/scratch/rule0_turn_baseline.json`, `<artifactDir>/scratch/rule0_context_watermark.json`, and stamp files are stored (otherwise `<gitdir>/rule0_turn_baseline.json` and `<common_gitdir>/` conversation watermark fallback).
- `invocationNum`: Integer (`0` captures pre-turn watched-file diff SHA-256 and evaluates optional top-level context/cold-reload watermarks on `PreInvocation`).
- `modelName`: Optional active model identifier string supplied by Antigravity.
- `toolCall`: `{ "name": string, "args": { "CommandLine"?: string, "commandLine"?: string, "Cwd"?: string, "cwd"?: string } }` (`PreToolUse`).
- `fullyIdle`: Boolean (default `true`; when `false`, `Stop` returns `{"decision": "stop"}`).
- `terminationReason`: String (when non-empty and not `"NO_TOOL_CALL"`, `Stop` returns `{"decision": "stop"}`).
- `transcriptPath`: Optional path to JSONL transcript for read-only turn detection (`Stop`) and bounded `~64 KB` tail token/cold-reload inspection (`PreInvocation`, `DEC-016`).
- `continuationActive`: Boolean (when `true`, `Stop` returns `{"decision": "stop"}` to prevent infinite loops).
- `lastUserInput`: String checked against explicit workaround authorization phrase regex `\b(?:do the workaround|use the hack|approved workaround)\b` (case-insensitive).

### Output Schemas
- `PreInvocation`:
  - Default / no advisory: `{}`
  - Top-level watermarked context-ceiling or cold-reload advisory (`DEC-016`, `invocationNum == 0` only, at most once per crossed bucket `T, T + step, ...` with `step = max(1, T // 2)` and resetting when prompt tokens drop below `75%` of `rule0.context_compact_hint_tokens`, or once when recent `cache_read_tokens == 0` & `input_tokens > 50000` turns reach `rule0.context_cold_reload_hint_min_count`):
    ```json
    {
      "injectSteps": [
        {
          "systemMessage": {
            "systemMessage": "<concise operator rollover hint recommending ssc + fresh-tab handoff prompt first, or /compact mid-wave on an active /swarm>"
          }
        }
      ]
    }
    ```
- `PreToolUse`:
  - Allow: `{"decision": "allow"}` (or `{"decision": "allow", "additionalContext": "<advisory>"}` for opt-in non-blocking `rule0.pre_read_hook` plugin advisories)
  - Deny: `{"decision": "deny", "reason": "<diagnostic message>"}`
- `Stop`:
  - Allow stop: `{"decision": "stop"}`
  - Force continuation: `{"decision": "continue", "reason": "<diagnostic message>"}`

## Claude Code Wire Format (Translated Envelope)

### Input Normalization (`snake_case` -> canonical)
| Claude Code Field | Canonical Field | Notes |
| :--- | :--- | :--- |
| `hook_event_name` | `hookEventName` | Trimmed string |
| `stop_hook_active` | `continuationActive` | Strictly `payload.get("stop_hook_active") is True` |
| `cwd` | `cwd` | Also sets `toolCall.args.Cwd` when `tool_input.cwd` is absent |
| `session_id` | `conversationId` | Trimmed non-empty string |
| `transcript_path` | `transcriptPath` | Trimmed non-empty string |
| `tool_name` | `toolCall.name` | Trimmed string |
| `tool_input.command` | `toolCall.args.CommandLine` | Mapped when `tool_name` is empty or in `{"bash", "shell", "run_command"}` (case-insensitive) |
| `tool_input.file_path` / `path` / `notebook_path` / `edits[].file_path` | `toolCall.args.Path` (+ `TargetFiles`) | Preserved for file-editing `PreToolUse` context gating (`DEC-020`) |
| `tool_input.cwd` | `toolCall.args.Cwd` | Trimmed non-empty string |

### Output Translation (canonical -> Claude Code)
- `PreToolUse`:
  - Canonical `allow` or `""` -> `{}`
  - Canonical `deny` ->
    ```json
    {
      "hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": "<non-empty reason>"
      }
    }
    ```
  - Default fallback reason if empty: `"[Rule 0 Guard] Command denied by Rule 0 PreToolUse gate."`
- `Stop`:
  - Canonical `stop` or `""` -> `{}`
  - Canonical `continue` -> `{"decision": "block", "reason": "<non-empty reason>"}`
  - Default fallback reason if empty: `"[Rule 0 Guard] Fix Rule 0 violations before ending turn."`
- Any other event -> `{}`
- Unexpected canonical decision values MUST raise/fail closed.

## `PreToolUse` Evaluation Order

Evaluated in strict sequence; first violation denies immediately:
1. **PR Integration & Dependabot Consolidation Gate** (`enforce_pr_integration_guard`, `enforce_dependabot_gate`).
2. **Cross-Repo GitHub Leak Guard** (`enforce_cross_repo_leak_guard`).
3. **Public-Repo Issue Author Trust Guard** (`rule0.enforce_public_issue_author_guard`, default `true`, `issue:390`):
   - Triggered on `gh issue list` (including `ls`) and `gh search issues` targeting a `PUBLIC` GitHub repository.
   - Fails closed (`[PublicIssueAuthorGuard]`) unless an explicit trusted `--author` / `-A` or positive `author:<login>` search qualifier matches `@me`, the target repository owner, or an entry in `rule0.trusted_issue_authors` (and contains no shell command substitution). Private, internal, and unresolvable/local-only repos are unaffected.
4. **Public-Repo PR Author, Fork-Isolation & Head-SHA Trust Guard** (`rule0.enforce_public_pr_author_guard`, default `true`, `issue:405`):
   - Triggered on `gh pr list` / `ls`, `gh search prs`, `gh pr view` / `diff` / `checks` / `checkout` / `co` / `merge` / `review` / `edit` / `ready` / `update-branch`, `git fetch` / `pull` with `pull/...` / `refs/pull/...` / broad `refs/*` wildcard refspecs, `git -c remote.*.fetch=...`, `--refmap`, or `--stdin`, `gh api` targeting `/repos/{owner}/{repo}/pulls...` (excluding `POST .../pulls` PR creation), REST `search/issues` PR queries, or `graphql` PR queries/mutations (`pullRequest`, `pullRequests`, `issueOrPullRequest`, `mergePullRequest`, `enablePullRequestAutoMerge`, `enqueuePullRequest`, `addPullRequestReview`, `markPullRequestReadyForReview`, `updatePullRequestBranch`), including commands wrapped in `sh`/`bash`/`zsh` `-c`, `eval`, `xargs`, `env -S`, `timeout`, `nohup`, `exec`, `nice`, `command`, `time`, or embedded `$(...)`/`<(...)`/backtick substitutions, targeting a `PUBLIC` or visibility-unverifiable (`UNKNOWN`) repository (confirmed `PRIVATE` and `INTERNAL` repos are unaffected; `gh search prs` without `--repo` and `gh api graphql` never inherit local private repo exemptions).
   - Fails closed (`[PublicPrAuthorGuard]`) on malformed/unclosed shell quotes referencing PR commands, shell command substitutions or `$VAR` expansions in PR selectors/authors/repos/hostnames/SHAs, `--help=false` bypass attempts, boolean `OR`/`NOT` or quoted `"author:..."` phrase tricks in search queries, interactive selector-less `gh pr checkout`, wildcard `refs/pull/*` / `refs/*` / `--stdin` fetches, unparseable PR URLs, unreadable/stdin GraphQL input files, and PR metadata lookup failures or missing/malformed `author.login`, `isCrossRepository`, `headRepositoryOwner.login`, or `headRefOid`.
   - For `gh pr list` / `ls` and `gh search prs`, requires an explicit literal trusted `--author` / `-A` / `--app` or positive unquoted `author:<login>` qualifier matching `@me`, the repository owner, or `rule0.trusted_pr_authors` (default `[]`, with bidirectional `foo[bot]` ↔ `app/foo` matching).
   - For `gh pr view` / `diff` / `checks` / `checkout` / `co` / `merge` / `review` / `edit` / `ready` / `update-branch`, `git fetch`/`pull ... pull/<N>/...`, and `gh api .../pulls/<N>...`, verifies `author.login` ∈ repository owner ∪ `rule0.trusted_pr_authors`, `isCrossRepository == false`, and `headRepositoryOwner.login == repo_owner`.
   - For `gh pr merge` (except `--disable-auto`) and mutating REST `/pulls/<N>/merge`, additionally requires an exact 40-character hexadecimal `--match-head-commit <sha>` (or REST `sha` field) matching the PR's live `headRefOid` to eliminate TOCTOU force-push races.
5. **Opt-In Push Issue Claim Gate** (`queue.enforce_issue_claim_on_push`, default `false`):
   - Triggered on `git push` commands (skipping tag-only, delete, default-branch, and integration-train pushes).
   - Parses referenced `#<N>` issue numbers from the feature branch name (e.g. `feat/*-<N>`, `feat/issue-<N>-*`) and unpushed commit messages (`Refs|Part of|Closes|Fixes|Resolves #<N>`).
   - Queries issue state/labels/author via `gh` with a bounded timeout; fails closed (`[IssueClaimGate]`) when a referenced open issue is missing `in-progress:*` / `pr-open:*` or carries `blocked` / `needs-decision` (guiding the user to run `poweruser queue claim <N>`), and fails closed (`[PublicIssueAuthorGuard]`) on `PUBLIC` repos when `rule0.enforce_public_issue_author_guard` is enabled and the issue was authored by an untrusted external account. On air-gapped/offline hosts (`gh` unavailable, unauthenticated, or timed out), emits an explicit warning on `stderr` without hanging or corrupting hook `stdout` JSON.
6. **Pre-Edit & Pre-Issue-Create `--context-for` Gate** (`spec.enforce_pre_edit_context` when `true`, or `null` with `spec.workflow_mode == "spec_first"`, `DEC-020`):
   - Matches file-editing tools (`edit_file`, `write_file`, `write_to_file`, `replace_file_content`, `multi_replace_file_content`, `Edit`, `Write`, `MultiEdit`, `NotebookEdit`) targeting repo-confined files in `rule0.strict_src_dirs` or `system_graph.json` `module_globs` (excluding `skip_dirs`, `spec_dir`, `hazards_dir`, `pending_dir`, `test_audit.test_dirs`, `module_coverage_ignore_globs`, and pure `.md` docs outside `source_extensions`), plus `poweruser queue create` / legacy `rule0 queue create` / local `gh issue create` commands declaring target files.
   - Checks session receipts (`<artifactDirectoryPath>/scratch/rule0_context_receipts.json` or `<common_gitdir>/rule0_context_receipts_<digest>.json`) and CLI pre-warmed receipts (`<common_gitdir>/rule0_context_receipts_cli.json`) invalidated by `spec/` tree fingerprint changes.
   - Unmapped in-scope targets (`0` nodes in `system_graph.json`) fail closed with `[SpecUnmappedTarget]` without recording a receipt; uncached mapped targets surface owning node(s), `forbidden_deps`, `CAP-*`/`DEC-*`/`CONTRACT-*`/`HAZ-*`, `anti_specs`, and `reopen_triggers` via `[SpecPreEditContext]` and record the session receipt so retry succeeds.
7. **Mutating Release AST / Diff Gate** (when `classify_release_cmd()` marks the command mutating):
   - Configured `mutating_release_patterns` and `full_sweep_patterns` are evaluated per parsed shell segment via `matches_non_readonly_shell_patterns()`, skipping provably read-only inspection segments (`is_read_only_shell_segment()`: read-only search/view commands such as `rg` without `--pre`, `grep`, `cat`, `head`, `tail`, `wc`, `ls`, and read-only `git` subcommands such as `diff`, `log`, `status`, `show`, `grep` without `-c`/`--config-env`/`--ext-diff`/`--output`) when they contain no shell command substitutions and no non-`/dev/null` output redirections (including unspaced `file>/tmp/out`).
   - Runs structural `audit_repo_rule0_invariants()` (bypassing the mtime AST cache on `force_full_sweep`: `git push`, non-`--ff-only` `git merge`, `git rebase <default>`, `gh pr merge`, or configured `full_sweep_patterns`, while permitting fail-closed `HEAD^{tree}` cryptographic pass-cache hits on clean already-verified trees).
   - If structural checks pass and `classify_diff_guard_mode()` returns `"staged"` (standalone `git commit` without `-a` or preceding `git add`) or `"working_tree"` (`git commit -a`, `git add ... && git commit`, `git push`, non-`--ff-only` `git merge`, `gh pr create`/`merge`), runs diff-level Rule 0 checks.
   - Diff errors fail closed with `[Rule 0 Diff Fail-Closed]`.

## `Stop` Evaluation Order

1. Return `stop` if `not fullyIdle`, `terminationReason not in ("", "NO_TOOL_CALL")`, or `transcriptPath` exists and executed zero mutating tool calls.
   - Mutating transcript tools (case-insensitive): `write_file`, `edit_file`, `write_to_file`, `replace_file_content`, `multi_replace_file_content`, `write`, `edit`, `multiedit`, `multi_edit`, `notebookedit`, `notebook_edit`, `run_command`, `bash`, `shell`, `task`, `agent`, `invoke_subagent`, plus any tool starting with `mcp__`.
   - Corrupt/unreadable transcript JSONL returns `false` (fails closed, does **not** skip Stop audit).
2. Compute watched-file diff SHA-256; on error return `continue` (`[Rule 0 Diff Fail-Closed]`); if clean (`""`) return `stop`.
3. If `PreInvocation` saved a turn-start `diff_sha` matching the current `diff_sha`, return `stop`.
4. If `continuationActive` is `true`, return `stop`.
5. Run structural AST checks (`use_cache=true`); violations return `continue`.
6. If `lastUserInput` matches the explicit workaround phrase regex, return `stop`.
7. Run diff-level Rule 0 checks; errors or violations return `continue`.
8. Check single-bounce stamp file for current `diff_sha`: if already stamped, return `stop`; otherwise record `diff_sha` and return `continue` with `[Rule 0 Cold Diff Audit]`.

## Shell Tokenization & Guard Rules

### Shell Command Splitting
- Splits on unquoted `;`, `\n`, `|`, `||`, and `&&` while respecting single quotes, double quotes, and backslash escapes.
- Strips outer subshell parentheses `(...)`.
- Tracks per-segment environment assignments (`KEY=VAL`), `env` wrapper flags (`-i`/`--ignore-environment`, `-u`/`--unset`), leading shell keywords (`do`, `then`, `else`, `elif`, `command`, `env`, `{`), and trailing `}`.
- Records per-token command-substitution flags (`$(...)` or backticks outside single quotes).
- Tracks inline `cd` / `pushd`, `git -C <dir>`, `git worktree add -b <br> <dir>`, and `git checkout`/`switch` branch transitions across chained commands.
- Executable stem normalizes directory prefixes, quotes, lowercase, and trailing `.exe`.

### 1. PR Integration Gate (`[PR Integration Gate]`)
- Blocks `git merge --squash` / `--squash=...` when effective branch starts with `integrate/` or `batch/`.
- Blocks `gh pr merge --squash` / `-s` when target PR branch (or current branch if omitted) starts with `integrate/` or `batch/`.
- Blocks raw `git push` targeting the default branch (explicit refspec, `HEAD` on default branch, bare push with default upstream, or `--mirror`/`--all`/`--branches`) while integration-train mode is active (explicitly configured `train.base_branch` / `queue.integration_branch` != default branch, or existing local/`origin/` ref for the default `integrate/train`) or when pushing from an `integrate/*` or `batch/*` branch. Tag-only pushes (`--tags`, `refs/tags/*`) are allowed.

### 2. Dependabot Consolidation Gate (`[Dependabot Consolidation Gate]`)
- Blocks `gh pr close <target>` when effective branch matches `(?:^|/)(?:integrate|batch|consolidate|dependabot)` (case-insensitive), `<target> != <effective_branch>`, and the branch was created inline or `HEAD` is not yet an ancestor of the upstream default branch.

### 3. Cross-Repo GitHub Leak Guard (`[CrossRepoLeakGuard]`)
- Applies to `gh issue|pr create|edit|comment` and mutating (`POST`/`PATCH`/`PUT`) `gh api` calls targeting `/repos/{owner}/{repo}/(issues|pulls)` or `graphql` mutations (`createIssue`, `updateIssue`, `addComment`, `createPullRequest`, `updatePullRequest`).
- Resolves target repo from `-R`/`--repo`, issue/PR URL positional arg, `GH_REPO` env/segment override, or `git remote get-url origin`.
- Skips when `source_slug == target_slug` (case-insensitive), when `source_vis == "PUBLIC"`, or when `target_vis == "PRIVATE"`. Otherwise (including `"UNKNOWN"` visibility) fails closed:
  - Blocks `--fill`/`--fill-first`/`--fill-verbose`/`-f` on `gh pr create`.
  - Blocks tokens containing shell command substitution (`$(...)` or backticks) in title/body/fields.
  - Blocks unreadable, missing, empty, or stdin (`-`) body files (`-F`/`--body-file`/`--input`/`@file`).
  - Scans inline text and readable body files for: private repo URLs, source repo `owner/repo` slug, source repo name, configured `repo_name`, local paths under `strict_src_dirs` + `scan_dirs`, dotted local module references (excluding bare common file extensions like `.py`, `.md`, `.json`), concrete spec IDs matching `(?:DEC|CAP|CONTRACT|HAZ)-\d+(?:-[A-Za-z0-9]+)*`, and configured `rule0.private_repo_tokens`.
- Every deny message appends the edit-history caveat warning that editing public GitHub issues/PRs leaves prior revisions visible.

## Opt-In Local Friction Telemetry & Thrash Circuit-Breaker (`DEC-010`)

- **Activation & Zero-Overhead Default:** Disabled unless `rule0.friction_telemetry` is `true` or `RULE0_FRICTION_TELEMETRY == "1"`. Setting `RULE0_DISABLE_TELEMETRY == "1"` explicitly suppresses all telemetry writes (for hermetic tests and programmatic wrappers). When disabled, emits zero subprocess calls and zero disk writes.
- **Append-Only Log (`<common_gitdir>/rule0_friction.jsonl`):** Written with mode `0600` as compact ASCII JSONL outside the working tree (never tracked by Git). Each record is a closed JSON object with keys:
  - `ts`: ISO-8601 UTC timestamp (`...Z`).
  - `branch`: Git branch name (truncated to 128 chars; `"unknown"` fallback).
  - `source`: `"pre_tool_use"` | `"stop"` | `"pre_commit"` | `"pre_push"` | `"ci"` | `"manual"` | `"cold_audit"`.
  - `tool`: `"guard"` | `"spec"` | `"test_audit"` | `"review_pack"` | `"cold_audit"`.
  - `outcome`: `"pass"` | `"block"` | `"fail"`.
  - `codes`: mapping of sanitized `[RuleCode]` identifiers (`"unspecified"` fallback) to positive integer counts (never raw commands, paths, diffs, or secrets).
  - `model` *(optional)*: trimmed `RULE0_MODEL` tag (up to 128 chars; omitted when unset/blank).
- **Hook-Only `[Rule0ThrashAdvisory]` Suffix:** On `PreToolUse` (`deny`) and `Stop` (`continue` / Claude `block`) blocks only — **never** on `--check`, `--check-diff`, `pre-commit`, or CI (`DEC-003`) — after recording the `"block"` event, if same-branch `"block"` events within the sliding `rule0.friction_thrash_window_minutes` window (default `15`) reach `>= rule0.friction_thrash_threshold` (default `5`), appends:
  `\n[Rule0ThrashAdvisory] <N> blocks recorded on branch '<branch>' in the last <W>m (top: <top_3_codes>). Consider decomposing the task into smaller steps or escalating model tier instead of adding directive language.`
- **`rule0 stats --json` / `rule0 guard --friction-report --json` Top-Level Keys:** `log_path`, `log_exists`, `since_days`, `skipped_corrupt_lines`, `total_events`, `pass_events`, `block_events`, `fail_events`, `non_pass_events`, `total_branches`, `first_try_pass_rate`, `avg_retries_to_green`, `resolved_cycles`, `top_rules` (`[{code, count}]`), `thrash_repeat_threshold`, `thrash_window_minutes`, `thrash_loop_count`, `thrash_branches`, `thrash_loops` (`[{branch, kind, code, count, window_minutes}]`), `by_model` (`[{model, events, passes, blocks, fails, branches, blocks_per_branch, thrash_branches, thrash_rate}]`), and `note`.
