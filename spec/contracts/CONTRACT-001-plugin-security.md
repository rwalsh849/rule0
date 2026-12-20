# CONTRACT-001 — Plugin, Subprocess & Air-Gap Security Boundary

## Scope
Applies to every extension seam exposed to consumer repositories: `rule0.extra_checks_module`, `rule0.extra_check_commands`, `queue.local_queue_relpath`, `queue.tracker_module`, and production bundle air-gap verification.

## Mandatory Invariants
1. **Strict Repository-Root Confinement:** Every configured dynamic Python plugin path (`extra_checks_module`, `tracker_module`) and local queue path (`queue.local_queue_relpath`) MUST resolve via `.resolve()` and satisfy `target.relative_to(repo_root.resolve())`. Any `..`, absolute escape, or symlink escaping `repo_root` MUST fail closed before executing or reading the file.
2. **No Shell Interpolation (`shell=False`):** `rule0.extra_check_commands` MUST be validated as a list of non-empty lists of non-empty strings and executed directly via argv (`shell=False`). Missing executables (`OSError`) or non-zero exit codes fail closed with `[ExtraCheckCommand]`.
3. **Explicit Plugin Contracts:**
   - `extra_checks_module` MUST expose callable `audit_repo(repo_root, config) -> list[str]` (optionally accepting keyword `use_cache=<bool>`); returned items are converted to violation strings and fail closed on exception.
   - `tracker_module` MUST expose callable `create_tracker(repo_root, config)` returning an object with non-empty string `backend_name` and callable `ensure_labels(desired)`, `list_open_issues()`, `get_issue(issue_id)`, `create_issue(title=..., body=..., labels=..., blocked_by=...)`, `update_issue(issue_id, labels=..., state=..., title=..., body=..., blocked_by=...)`, and `add_comment(issue_id, body)`.
   - Missing files, execution errors, or missing contract methods fail closed immediately.
4. **Collision-Free Plugin Cache Isolation:** Plugins using an AST cache MUST obtain their path via `resolve_plugin_cache_path(repo_root, plugin_name)` so `<gitdir>/rule0_ast_cache.json` remains exclusively owned by `guard_engine`.
5. **Dev-Governance Air-Gap:** Production directories (`rule0.strict_src_dirs`) MUST NOT import `rule0` (unless explicitly annotated `# rule0-ok:`), and deploy artifacts checked via `--check-bundle` or `.dockerignore` MUST exclude `.rule0/`, `.agents/`, and `docs/agents/`.

## Non-Goals
- `rule0` does NOT sandbox arbitrary trusted Python code inside a consumer repository's own `scripts/` directory; repo-root confinement prevents accidental or configured path traversal outside the repo.
