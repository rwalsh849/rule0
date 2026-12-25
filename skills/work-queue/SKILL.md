---
name: work-queue
description: Manage a GitHub Issues work queue with `area:*` + target-file overlap locking, Worktrain DAG ordering, remote sandbox Stop-and-Flag Draft PR handoffs, and local promotion.
---

# GitHub Issues Work Queue & Remote Handoff (`work-queue`)

Harness-agnostic workflow for coordinating local workstations and stateless remote cloud workers (Devin, Antigravity Cloud, Codex Cloud, CI workers) through `rule0/queue.py` and `.agents/rule0.json`. Defaults to GitHub Issues (`queue.tracker_backend: "github"`), and also supports an offline JSONL queue (`"local"`) or custom tracker plugins (`"custom"` + `queue.tracker_module` for Linear, Jira, GitLab, or Beads).

## 1. Local Triage & Queueing

1. Check active branches and open issues before filing so work never overlaps in-flight local edits.
2. Label every issue with:
   - **Lane:** `greenlit:cloud` (fully verifiable in remote sandbox), `greenlit:cloud-draft` (implement + unit tests remotely, hand off via Draft PR for local verification), `greenlit:local` (requires local datasets/GPU/sim), `needs-decision`, `needs-design-and-approval`, or `blocked`.
   - **Subsystem(s):** Canonical `area:*` labels from `.agents/rule0.json` (`queue.area_labels`).
   - **Effort:** T-shirt size (`XS`/`S`/`M`/`L`/`XL`).
   - **Scope:** Explicit `## Target Files` list + Rule 0 Pre-Edit Fail-Closed & Deletions Contract.

## 2. Claiming & Executing a Task

1. **Local Atomic Claim + Worktree:** Run `rule0 queue claim <N> --create-worktree [--branch <name>] [--base <ref>]` to validate locks, fail closed on closed/`blocked`/`needs-decision`/already-claimed issues, apply `in-progress:local` (stripping `needs-design-and-approval` if present), and create the isolated worktree/branch atomically.
2. **Remote Sandbox Execution:** Verify the claimed issue carries `greenlit:cloud` or `greenlit:cloud-draft`, is not `blocked`, and has zero target-file overlap with active `in-progress:*` / `pr-open:*` issues.
3. Run the minimal scoped bootstrap defined in `.agents/rule0.json` (`queue.bootstrap_commands`).
4. Implement cleanly following `standards/RULE0.md`, run unit tests + `rule0/guard.py --check --check-diff` + `rule0-diff-audit`.
5. Push the branch (with optional `"queue": {"enforce_issue_claim_on_push": true}` guarding `.git/hooks/pre-push` and `PreToolUse`) and open an `area:*`-labeled PR (`Closes #<N>` + clickable URL) — wire `enforcement/github-actions/rule0-issue-lifecycle.yml` for server-side `pr-open:*` sync and default-branch stale-label cleanup — stopping strictly before merging to `main` or deploying.

## 3. Mandatory Stop-and-Flag Handoff (Missing Local Context)

If a remote worker hits missing local datasets, hardware, GPUs, simulators, live services, or an unvetted design trade-off:
1. **STOP immediately** — never fabricate data, weaken assertions, or work around the gap.
2. Run all unit + Rule 0 checks that *can* run in the sandbox, commit & push the WIP branch.
3. Open a **Draft PR** (`Refs #<N>`), label the issue `needs-local-context`, and post the exact missing requirement plus a concrete local validation plan.

## 4. Local Validation & Promotion

After validating a Draft handoff PR against local hardware/data/integration tests, push any fixups, mark the PR ready for review, convert `Refs #<N>` → `Closes #<N>`, strip `needs-local-context`, and route the PR into `pr-integration-train`.
