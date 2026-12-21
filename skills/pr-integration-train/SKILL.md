---
name: pr-integration-train
description: Batch-integrate multiple open PRs onto an isolated `integrate/*` branch via `--no-ff`, validate the combined tree once, promote cleanly to `main` after human approval, and safely handle superseded Dependabot PRs.
---

# Batch PR Integration Train (`pr-integration-train`)

Use when integrating `>= 2` open PRs instead of merging PRs one-by-one directly into `main`.

## Non-Negotiable Invariants

1. **Preserve Constituent PR SHAs (`--no-ff` ONLY — NEVER `--squash`):** GitHub auto-marks constituent PRs `MERGED` only when their exact `head` commit SHA becomes an ancestor of the base branch.
2. **Consolidated Dependabot Ordering Gate:** Merge consolidated `chore(deps)` PRs **first** in the train; keep raw `dependabot/*` PRs **OPEN** until `origin/main` actually contains the consolidated commit, wait ~60s for Dependabot to auto-close them cleanly, and only close lingering stragglers after verifying `git merge-base --is-ancestor <consolidated_sha> origin/main`.
3. **Human Promotion Gate:** Assemble and validate locally, present the **Integration Train Manifest**, and **STOP for explicit user approval** before pushing/merging to `main`.

## 6-Step Playbook

1. **Inventory & Order by Subsystem (`area:*`):**
   ```bash
   gh pr list --state open --limit 30 --json number,title,labels,headRefName,mergeable,statusCheckRollup
   ```
   Order: **Slot 1** consolidated `chore(deps)` & CI/runtime foundation → **Slot 2** `priority:high` stability fixes & isolated `XS`/`S` PRs grouped by `area:*` → **Slot 3** higher-complexity cross-cutting PRs last.
2. **Create Clean Integration Worktree & Merge via `--no-ff`:**
   ```bash
   git fetch origin --prune
   git worktree add ../<repo>_worktrees/integrate -b integrate/YYYY-MM-DD origin/main
   ```
   For each PR in order:
   ```bash
   git fetch origin "pull/<pr>/head:pr-<pr>"
   git merge --no-ff "pr-<pr>" -m "Merge PR #<pr> into integration train"
   ```
   If a PR hits a semantic conflict or destabilizing failure, run `git merge --abort` (or `git reset --hard <sha-before-pr>`), defer that PR out of the train, and record the reason.
3. **Validate Combined Tree Once:**
   - Cold Rule 0 sweep: `python3 <rule0>/rule0/guard.py --repo-root . --check --no-cache`
   - Repo-configured unit, build, security/CVE, and integration suites.
4. **Minimal Cross-PR Fixups (If Needed):** Commit clean root-cause alignment directly on the train branch and run `rule0-diff-audit`.
5. **Present Manifest & Promote Atomically After Explicit Approval:**
   - Run `python3 <rule0>/rule0/train.py --promote-main --dry-run` to preview the promotion diff, SDID promotion-gate status, closing-keyword issues to auto-resolve, and skipped `Refs #N` references without mutating remote state.
   - Report merged PRs (`#N` + clickable URL + head SHA), deferred PRs, fixups, held Dependabot PRs, and validation results.
   - Upon explicit approval, promote atomically via `python3 <rule0>/rule0/train.py --promote-main` (add `--check-api-drift` when configured) — raw `git push origin HEAD:main` is blocked by `PreToolUse` in integration-train mode so promotions never skip `--check-promotion-gate` or leave `Closes #N` issues open with stale `integrated:train` labels. Never `--squash`. Wait for CI green.
6. **Post-`main` Reconciliation, Follow-Up Harvest & Teardown:**
   - Confirm `train.py --promote-main`'s JSON summary (`resolved_issues`, `skipped_ref_issues`) and verify constituent PRs transitioned to `MERGED` and transient queue lock labels (`in-progress:*`, `pr-open:*`, `integrated:train`) are cleared. For defense-in-depth on manual/Web UI merges, enable the idempotent GitHub Actions backstop template (`enforcement/github-actions/rule0-resolve-main.yml`) on `push` to the default branch.
   - Verify Dependabot auto-closed superseded PRs after `origin/main` advanced, run the **Micro-`ssc` Follow-Up Harvest** (`standards/WORK_QUEUE_AND_TRAIN.md` §5.7) to file every actionable worker/subagent/audit `Follow-ups / Unlogged Discoveries:` item as a tracked GitHub issue with clickable URLs (or explicitly report `None` — never leave substantive discoveries as prose-only bullets), and tear down the integration worktree cleanly via `close-the-worktree`.
