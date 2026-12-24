---
name: session-shutdown-check
description: Read-only-first, fail-closed pre-close audit (`ssc` / Session Shutdown Check) to catch unlogged ideas/issues, unconfirmed next steps, unresolved decisions, unlogged experiment runs, dirty/unpushed git state, open queue locks, stale checks, Antigravity quota/cache advisories, lingering background processes, and next-session handoff prompts.
---

# Session Shutdown Check (`ssc`)

Execute whenever the user types **`ssc`** or **`session shutdown check`** (case-insensitive).

## Core Execution Contract

1. **Strictly Read-Only First:** Run ONLY read-only inspection commands during the initial `ssc` pass. Never commit, push, stash, reset, create/close GitHub issues or PRs, or kill processes until the user explicitly confirms.
2. **Fail Closed on Inspection Errors:** If any `git`, `gh`, or repo inspection command fails (detached `HEAD`, corrupt repo, missing upstream, expired auth), mark that check **`UNVERIFIED / AT RISK`** with the exact error and emit **`Action needed before closing`**. Never output `Safe to close` while anything is unverified or at risk.

---

## Audit Checklist (All 3 Categories)

### 1. Conversation & Ephemeral Context (Lost Once Session Closes)
- **Unlogged ideas, bugs, or Rule 0 follow-ups:** Flag any prose-only `Follow-ups / Unlogged Discoveries:` bullet lacking a clickable GitHub issue URL or explicit waiver, and draft ready-to-file issue specs (`title`, `area:*`, T-shirt size `XS`–`XL`, target files, queue lane).
- **Defense-loop gaps (`LOOKING_FOR_TROUBLE.md` §5):** Flag any `P0`/`P1` or recurring bug class discovered this session that should be promoted to `scripts/rule0_repo_checks.py`, `docs/agents/DOMAIN_PROBES.md`, or as an optional upstream `rule0` PR/issue candidate (never edit `.rule0/` from a consumer repo; point to `.rule0/CONTRIBUTING.md`).
- **Unconfirmed next steps & promises:** Verify every agreed next step or check was actually executed with evidence.
- **Unresolved decisions / pending authorizations:** Flag open `needs-decision` trade-offs, `"do the workaround"` gates, or pending merge/release/deploy approvals.
- **Unlogged experiment runs:** Flag any benchmark, ablation, win, or `rejected_dead_end` discussed in chat not yet recorded in the repo's JSONL experiment ledger.
- **Ephemeral artifacts / scratch files:** Flag durable reports or scripts outside git that should be promoted or attached to an issue/PR.

### 2. Git, Branch, PR & Queue State (Read-Only)
```bash
git status --short --branch
git rev-parse --abbrev-ref HEAD
git stash list
git worktree list
git log --oneline origin/main..HEAD
```
- Check uncommitted/untracked files, commits ahead of `@{u}` or `origin/main`, active stashes, detached `HEAD`, or in-progress rebase/merge/cherry-pick.
- Check open PRs for the active branch (`gh pr list --head "$(git rev-parse --abbrev-ref HEAD)" --state open --json number,title,url,isDraft`) and any claimed `in-progress:*` queue issues.

### 3. Verification & Runtime State
- Confirm `rule0/guard.py --check --check-diff`, cold diff audit, relevant unit/integration tests, and any triggered CI run passed against the latest `HEAD` (flag stale checks after subsequent edits).
- If `rule0.ratchet_caps` is configured, optionally run `python3 <rule0>/rule0/guard.py --repo-root . --advise` to catch ratchet-tightening opportunities or newly applicable capabilities (read-only, zero noise when clean).
- When `spec` is configured (`.agents/rule0.json` defines `spec` or `spec/` exists) and companion [`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid) is installed, run:
  ```bash
  sdid spec --repo-root . --check --check-index-fresh --check-graph-imports --check-module-coverage --pending-decisions
  ```
  Surface any unresolved `pending_decision` ADRs or `open_questions` (active `default_in_code`, `blocking_for`, `options`, and `tracking_issue`) under `Unresolved decisions / pending approvals`, and flag any `strict_src_dirs` modules added since the last `spec/` commit (read-only: `git log -n 1 --format=%H -- <spec_dir>` followed by `git diff --name-only --diff-filter=A <last_spec_commit>..HEAD -- <strict_src_dirs>` plus untracked files).
- **Antigravity quota & cache efficiency (optional, Antigravity only):** Run:
  ```bash
  # Option A (pip / uv):
  rule0 quota-audit --hours 5
  # Option B (.rule0 Git submodule):
  python3 <rule0>/rule0/cli.py quota-audit --hours 5
  ```
  (and optionally `rule0 quota-audit --include-children` / `python3 <rule0>/rule0/cli.py quota-audit --include-children` after `/swarm` or subagent waves). Skips cleanly (`exit 0`, `skipped`) on non-Antigravity harnesses. Surface any current context rollover advisory (`>200k` tokens) or high `cache=0` cold-reload share (`>40%` of uncached input, flagging likely two-model Plan–Execute Orchestrator handoffs or short-TTL cache evictions), recommending a fresh-tab rollover with the `Next-Session Handoff Prompt` by default instead of `/compact` (reserve `/compact` strictly for an active mid-wave `/swarm`).
- Check lingering background tasks, dev servers, simulators, or temporary indices started during the session.

---

## Scannable Output Format

````markdown
## Session Shutdown Check (`ssc`)

**Verdict:** `Safe to close` | `Action needed before closing`

### 1. Chat & Ephemeral Context
- [ ] / [x] Unlogged ideas, bugs, or Rule 0 follow-ups: <summary or "None">
- [ ] / [x] Defense-loop gaps (new guard or `DOMAIN_PROBES.md` candidate): <summary or "None">
- [ ] / [x] Unconfirmed next steps / promises: <summary or "None">
- [ ] / [x] Unresolved decisions / pending approvals: <summary or "None">
- [ ] / [x] Unlogged experiment ledger runs: <summary or "None">
- [ ] / [x] Ephemeral artifacts to promote/attach: <summary or "None">

### 2. Git, Branch & Queue State
- [ ] / [x] Working tree (`git status`): <clean | details | UNVERIFIED / AT RISK: error>
- [ ] / [x] Commits, upstream, stashes & rebase/merge state: <summary | UNVERIFIED / AT RISK: error>
- [ ] / [x] Open PR / Draft PR & queue locks: <clickable GitHub links | UNVERIFIED / AT RISK: error>

### 3. Verification & Runtime
- [ ] / [x] Rule 0, tests & CI on latest HEAD: <summary + CI report URL if run>
- [ ] / [x] SDID spec, pending decisions & module coverage (if configured): <clean | pending_decisions/blocking_for/unmapped modules | N/A | UNVERIFIED / AT RISK: error>
- [ ] / [x] Antigravity quota & cache audit (if Antigravity): <context/cache summary + advisories | N/A (non-Antigravity)>
- [ ] / [x] Background tasks, servers & temp resources: <summary or "None">

### Next-Session Handoff Prompt (Include Whenever Work Continues Across Sessions)
```text
Continue work on <concise active goal>.

Repo & State:
- Repo / Working dir: <repo-name> (<branch> @ HEAD <short-sha>, working tree <clean | note>)
- Open PR(s): <PR #N — title (https://github.com/<org>/<repo>/pull/N) | None>
- Active / Queued Issue(s): <Issue #M — title (https://github.com/<org>/<repo>/issues/M)>

Settled Decisions & Verified Context:
- <Decision / invariant 1 already verified so the new session skips redundant discovery>
- <Decision / invariant 2 + latest verification/CI status on HEAD>

Exact Next Step:
1. <First concrete command or edit to execute immediately>
2. <Verification gate to run before opening/updating PR>

Recommended Model Mode: <Standalone single model (default for focused implementation/debugging to preserve prompt cache) | Orchestrator or /swarm (only when multi-worker parallel waves are required; avoid two-model Plan-Execute ping-pong)>
```

### Proposed Actions (Reply to Authorize)
1. <Concrete numbered action>
````

Keep the `### Next-Session Handoff Prompt` fenced block crisp (`15–25` lines, omit only when all work is merged/closed with zero continuation) so rolling over to a fresh tab at `~20k–30k` cold start stays cheaper and cleaner than a heavy `/compact` summarization pass. Format all GitHub references with topic context and clickable URLs, and end with `### ✅ Warnings & Audit Summary` or `### ⚠️ Warnings & Audit Summary`.
