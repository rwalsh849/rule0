---
name: session-shutdown-check
description: Read-only-first, fail-closed pre-close audit (`ssc` / Session Shutdown Check) to catch unlogged ideas/issues, unconfirmed next steps, unresolved decisions, unlogged experiment runs, dirty/unpushed git state, open queue locks, stale checks, Antigravity quota/cache advisories, lingering background processes, and next-session handoff prompts.
---

# Session Shutdown Check (`ssc`)

Execute whenever the user types **`ssc`** or **`session shutdown check`** (case-insensitive).

## Core Execution Contract

1. **Strictly Read-Only First:** Run ONLY read-only inspection commands during the initial `ssc` pass. Never commit, push, stash, reset, create/close GitHub issues or PRs, or kill processes until the user explicitly confirms.
2. **Fail Closed on Inspection Errors & Chat-Only Discoveries:** If any `git`, `gh`, or repo inspection command fails (detached `HEAD`, corrupt repo, missing upstream, expired auth), mark that check **`UNVERIFIED / AT RISK`** with the exact error and emit **`Action needed before closing`**. Likewise, even when git, PRs, queue locks, tests, and CI are 100% clean, ANY unlogged chat-only idea, bug, or defense-loop / upstream tool-bug candidate MUST continue to emit **`Action needed before closing`** until filed as an issue/doc or explicitly waived by the user. Never output `Safe to close` while anything is unverified, unpersisted, or at risk.

---

## Verdict Criteria

### MUST Emit `Action needed before closing` Whenever ANY of the Following Hold
- Any unlogged chat-only idea, bug, or defense-loop / upstream bug candidate not yet filed in GitHub Issues or persisted in repo docs (unless explicitly waived).
- Unconfirmed local steps or promises agreed in the session that were not executed with evidence.
- In-session unresolved decisions or authorization gates blocking landing or cleanup of current session work.
- Unlogged experiment runs (`experiment_ledger.jsonl`) or unpromoted durable scratch artifacts.
- Dirty/untracked git files or unpushed commits (`@{u}` / `origin/main`) in the primary checkout **or any linked Git worktree**, active stashes, detached `HEAD`, unmerged worktrees, open PRs from this session needing action, or claimed `in-progress:*` queue locks.
- Stale, failing, or unverified Rule 0 / test / CI / SDID checks on `HEAD`, unmapped new `strict_src_dirs` modules, or `blocking_for != "none"` SDID `pending_decision`s.
- Lingering session-spawned background tasks, dev servers, simulators, or temporary indices.
- Any `UNVERIFIED / AT RISK` read-only inspection error.

### Keep `Safe to close` ONLY When None of the Above Hold
When **zero** close blockers above remain, emit **`Safe to close`** even if the following informational items are present (surface them cleanly in `Next-Session Handoff Prompt` or informational `[x]` notes without marking them `[ ]`):
- Work already persisted in GitHub Issues (newly filed `greenlit:*` / `blocked` follow-ups or pre-existing backlog).
- Non-blocking SDID `open_questions` (`blocking_for: none`) already tracked in `spec/` and GitHub Issues.
- `poweruser quota-audit` advisories (`[ContextThreshold]`, `[ColdReloadShare]`) — which themselves recommend closing/rolling over to a fresh tab.
- Normal standing host services unrelated to ephemeral session state (e.g., persistent GHA runner daemon).

---

## Audit Checklist (All 3 Categories)

### 1. Conversation & Ephemeral Context (Lost Once Session Closes)
- **Unlogged ideas, bugs, or Rule 0 follow-ups:** Flag ONLY genuinely unpersisted chat-only items (any prose-only `Follow-ups / Unlogged Discoveries:` bullet lacking a clickable GitHub issue URL or explicit waiver) and draft ready-to-file issue specs (`title`, `area:*`, T-shirt size `XS`–`XL`, target files, queue lane). **NEVER** list already-filed GitHub issues here: if every repo follow-up already has a GitHub issue URL, write `[x] Unlogged ideas, bugs, or Rule 0 follow-ups: None` and keep queued issues strictly in `Next-Session Handoff Prompt` without duplicating them.
- **Code-Fallback Design/Spec Gaps (when `spec` is configured):** Audit whether the session had to inspect `strict_src_dirs` implementation files or informal non-SDID prose docs to answer design, architecture, hardware, or operational questions because SDID (`CAP-*`, `DEC-*`, `CONTRACT-*`, `HAZ-*`) did not cover the behavior. Flag any unbackfilled spec gaps before closing (or record them via `sdid spec --record-gap --topic "<topic>" --files <paths...>` / file a backfill issue).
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
git worktree list --porcelain
git log --oneline origin/main..HEAD
while IFS= read -r wt; do
  echo "=== WORKTREE: $wt ==="
  git -C "$wt" status --short --branch
  git -C "$wt" rev-list --count '@{u}..HEAD' 2>/dev/null || echo "NO_UPSTREAM (ahead of origin/main: $(git -C "$wt" rev-list --count origin/main..HEAD 2>/dev/null || echo UNVERIFIED))"
done < <(git worktree list --porcelain | awk '/^worktree /{sub(/^worktree /,""); print}')
```
- **Per-worktree dirty/unpushed audit:** Inspect every worktree returned by `git worktree list --porcelain` (primary checkout and all linked worktrees). Emit **`Action needed before closing`** if **any** linked worktree has uncommitted/untracked changes, unpushed commits (`@{u}..HEAD > 0` or a local-only branch ahead of `origin/main` with no upstream), active rebase/merge/cherry-pick, or inspection failure (`UNVERIFIED / AT RISK`).
- **Stale / merged linked-worktree cross-check:** Whenever `git worktree list` reports `> 1` worktree and companion [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (`poweruser`) is installed, run the strictly read-only audit:
  ```bash
  poweruser worktree --primary-repo .
  ```
  to flag merged or stale linked worktrees ready for cleanup (never invoke cleanup/prune mutations until the user explicitly authorizes them).
- **Non-`main` primary checkout hygiene:** Check whether the primary checkout is left on a pushed feature branch with no pending local edits — if so, surface switching back to `main` under `Proposed Actions` (or include `git checkout main && git pull` as Step 0 in `Next-Session Handoff Prompt`) so the next session cannot accidentally branch unrelated work off a feature branch.
- Check active stashes, detached `HEAD`, or in-progress rebase/merge/cherry-pick, plus open PRs for the active branch (`gh pr list --head "$(git rev-parse --abbrev-ref HEAD)" --state open --json number,title,url,isDraft`) and any claimed `in-progress:*` queue issues.

### 3. Verification & Runtime State
- Confirm `rule0/guard.py --check --check-diff`, cold diff audit, relevant unit/integration tests, and any triggered CI run passed against the latest `HEAD` (flag stale checks after subsequent edits).
- If `rule0.ratchet_caps` is configured, optionally run `python3 <rule0>/rule0/guard.py --repo-root . --advise` to catch ratchet-tightening opportunities or newly applicable capabilities (read-only, zero noise when clean).
- **Rolling Engineering Health Scorecard (optional, advisory only, `DEC-023`):** Periodically (e.g., weekly or when investigating elevated CI failures / rework), run `rule0 scorecard --repo-root . --window-days 30` (read-only) to inspect Fault Slippage (`S0–S5`), right-censored `3d/7d/14d` Code & Design Survival, job-level `app_CI` vs. `rule0_CI` pass rates + top failing jobs, and Governance ROI Bureaucracy Alarms — never mark scorecard metrics as a close blocker.
- When `spec` is configured (`.agents/rule0.json` defines `spec` or `spec/` exists) and companion [`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid) is installed, run:
  ```bash
  sdid spec --repo-root . --check --check-index-fresh --check-graph-imports --check-module-coverage --pending-decisions
  ```
  Surface any unresolved `pending_decision` ADRs or `open_questions` (active `default_in_code`, `blocking_for`, `options`, and `tracking_issue`) under `Unresolved decisions / pending approvals`, and flag any `strict_src_dirs` modules added since the last `spec/` commit (read-only: `git log -n 1 --format=%H -- <spec_dir>` followed by `git diff --name-only --diff-filter=A <last_spec_commit>..HEAD -- <strict_src_dirs>` plus untracked files).
- **Antigravity quota & cache efficiency (optional, advisory only via companion [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser)):** Run:
  ```bash
  poweruser quota-audit --hours 5
  ```
  (and optionally `poweruser quota-audit --include-children` after `/swarm` or subagent waves). Skips cleanly (`exit 0`, `skipped`) on non-Antigravity harnesses. **Never force a rollover** — instead, whenever context crosses `200k` tokens, `cache=0` cold-reload share exceeds `40%`, or a long ops/triage tab is about to pivot into a multi-PR SDLC burndown wave, **advise the user with concrete empirical evidence** (current context size, `>=5m` cold-wipe exposure, and observed coordinator BCU overhead on long tabs) and recommend a fresh-tab rollover with the `Next-Session Handoff Prompt` (reserving `/compact` strictly for an active mid-wave `/swarm`) so the user can choose.
- Check lingering background tasks, dev servers, simulators, or temporary indices started during the session.

---

## Scannable Output Format

Formatting rules:
- When the verdict is **`Action needed before closing`**, immediately place `### Close Blockers (Why Not Safe Yet)` directly beneath `**Verdict:**` listing **only** the exact items that would be lost, left dirty/locked, or remain unverified if the user closes the tab now. **Omit** `### Close Blockers (Why Not Safe Yet)` completely when the verdict is `Safe to close`.
- Reserve `[ ]` strictly for actual close blockers or `UNVERIFIED / AT RISK` checks — **never** use `[ ]` for already-filed backlog issues, `blocking_for: none` SDID open questions, or `poweruser quota-audit` advisories.
- Within each checklist section, order all `[ ]` items **before** `[x]` items so blockers are never buried.
- Map every close blocker **1-to-1** to the top numbered items under `### Proposed Actions (Reply to Authorize)`, clearly separated from any optional next-session actions.

````markdown
## Session Shutdown Check (`ssc`)

**Verdict:** `Safe to close` | `Action needed before closing`

### Close Blockers (Why Not Safe Yet)  <!-- Include ONLY when Verdict is `Action needed before closing`; omit when `Safe to close` -->
1. <Exact unlogged discovery, dirty/unpushed state, active lock, failing/unverified check, or lingering session resource>

### 1. Chat & Ephemeral Context  <!-- Order `[ ]` items before `[x]` items -->
- [ ] / [x] Unlogged ideas, bugs, or Rule 0 follow-ups: <chat-only unfiled items ONLY, or "None" — never list already-filed GitHub issues here>
- [ ] / [x] Code-fallback design/spec gaps (if `spec` configured): <unbackfilled SDID gaps discovered via code reads, or "None" / "N/A">
- [ ] / [x] Defense-loop gaps (new guard or `DOMAIN_PROBES.md` candidate): <unfiled candidates ONLY, or "None">
- [ ] / [x] Unconfirmed next steps / promises: <summary or "None">
- [ ] / [x] Unresolved decisions / pending approvals: <in-session blockers ONLY, or "None">
- [ ] / [x] Unlogged experiment ledger runs: <summary or "None">
- [ ] / [x] Ephemeral artifacts to promote/attach: <summary or "None">

### 2. Git, Branch & Queue State  <!-- Order `[ ]` items before `[x]` items -->
- [ ] / [x] Working tree (`git status`) & primary checkout branch: <clean on `main` | clean on pushed feature branch `<branch>` — return to `main` recommended | details | UNVERIFIED / AT RISK: error>
- [ ] / [x] Linked Git worktrees (`git worktree list --porcelain` + optional `poweruser worktree --primary-repo .`): <all clean & pushed (0 stale) | dirty/unpushed linked worktree blocker (`[ ]`) | merged/stale worktrees ready for cleanup | UNVERIFIED / AT RISK: error>
- [ ] / [x] Commits, upstream, stashes & rebase/merge state: <summary | UNVERIFIED / AT RISK: error>
- [ ] / [x] Open PR / Draft PR & queue locks: <clickable GitHub links | UNVERIFIED / AT RISK: error>

### 3. Verification & Runtime  <!-- Order `[ ]` items before `[x]` items -->
- [ ] / [x] Rule 0, tests & CI on latest HEAD: <summary + CI report URL if run>
- [ ] / [x] SDID spec, pending decisions & module coverage (if configured): <clean (note any `blocking_for: none` open_questions as informational `[x]`) | `blocking_for != "none"` pending_decisions / unmapped modules (`[ ]`) | N/A | UNVERIFIED / AT RISK: error>
- [x] Antigravity quota & cache audit (if Antigravity, advisory only): <context/cache summary + `[ContextThreshold]`/`[ColdReloadShare]` advisories | N/A (non-Antigravity)>
- [ ] / [x] Background tasks, servers & temp resources: <session-spawned lingering resources (`[ ]`) or "None" (`[x]`, noting standing host daemons if relevant)>

### Next-Session Handoff Prompt (Include Whenever Work Continues Across Sessions)
```text
Continue work on <concise active goal>.

Repo & State:
- Repo / Branch: <repo-name> (<branch> @ HEAD <short-sha>, working tree <clean | note>)
- Active Worktree Path: <exact worktree directory path> (primary checkout: <`main` | pushed feature branch `<branch>` — switch back to `main` before new work>)
- Open PR(s): <PR #N — title (https://github.com/<org>/<repo>/pull/N) | None>
- Active / Queued Issue(s): <Issue #M — title (https://github.com/<org>/<repo>/issues/M)>

Settled Decisions & Verified Context:
- <Decision / invariant 1 already verified so the new session skips redundant discovery>
- <Decision / invariant 2 + latest verification/CI status on HEAD>

Exact Next Step:
0. <Include ONLY when primary checkout is on a pushed feature branch with no pending local edits: `git checkout main && git pull`>
1. <First concrete command or edit to execute immediately>
2. <Verification gate to run before opening/updating PR>

Recommended Model Mode: <Standalone single model (default for focused implementation/debugging to preserve prompt cache) | Orchestrator or /swarm (only when multi-worker parallel waves are required; avoid two-model Plan-Execute ping-pong)>
```

### Proposed Actions (Reply to Authorize)
**Close Blockers (1-to-1 with `Close Blockers` above — omit subsection when `Safe to close`):**
1. <Concrete action resolving Close Blocker #1>

**Optional Next-Session Actions (non-blocking — omit if none):**
2. <Optional follow-up action>
````

Keep the `### Next-Session Handoff Prompt` fenced block crisp (`15–25` lines, omit only when all work is merged/closed with zero continuation) so rolling over to a fresh tab at `~20k–30k` cold start stays cheaper and cleaner than a heavy `/compact` summarization pass. Format all GitHub references with topic context and clickable URLs, and end with `### ✅ Warnings & Audit Summary` or `### ⚠️ Warnings & Audit Summary`.
