# Parallel Work Queue & Rolling Integration Train Standard

> Harness-agnostic multi-worker SDLC workflow supporting both coordinated local workspaces and parallel remote cloud workers (Devin, Antigravity Cloud, Codex Cloud, CI workers).

---

## 1. Conflict-Free Parallelism (`area:*` & Target-File Locking)

1. **Declare `## Target Files` on Every Queue Issue:** Workers touching disjoint non-seam source files inside the same subsystem may run concurrently when **both** issues declare `## Target Files`.
2. **Fail-Closed Subsystem Fallback:** If either issue lacks declared target files, claiming fails closed to strict `area:*` mutex locking across active `in-progress:*` and `pr-open:*` work.
3. **Append-Only Seam Files:** Cross-cutting files listed in `.agents/rule0.json` (`queue.seam_files`) do not block cross-area parallelism on their own and are reconciled cleanly during integration.
4. **Two-Stage `spec_first` Intake Funnel (`needs_spec` -> `ready`, `DEC-015`):** When `spec.workflow_mode == "spec_first"`, open enhancement/feature issues targeting governed `system_graph.json` nodes or unmapped code paths (`spec.source_extensions` / `strict_src_dirs` / `scan_dirs`, excluding pure `.md` docs, `test_audit.test_dirs`, and `spec.module_coverage_ignore_globs`) without a landed `Spec-Ref` on `origin/<default_branch>` surface in `needs_spec` (`rule0/queue.py list`, `dispatch-plan`, `list-needs-spec`). Route `needs_spec` issues through Stage-1 spec authoring (`claim-spec <issue> --spec-ref DEC-XXX` / `claim --stage spec`, opening a `status: provisional` `spec/**`-only PR) first; once the provisional spec PR merges onto the base ref, `queue.py` verifies `DEC-XXX.md` via `git ls-tree` and automatically promotes the issue into `claimable_now` (`ready`) for Stage-2 implementation workers.
5. **Mechanical Issue Lifecycle Enforcement (Opt-In, Fail-Closed):**
   - **Atomic Claim + Worktree:** Use `rule0 queue claim <N> --create-worktree [--branch <name>] [--base <ref>]` to run `area:*` / `## Target Files` lock checking, fail closed on closed/`blocked`/`needs-decision`/already-claimed issues, apply `in-progress:local` (stripping `needs-design-and-approval` if present), and create the isolated worktree/branch atomically.
   - **Local Pre-Push & `PreToolUse` Claim Gate:** Opt in via `"queue": {"enforce_issue_claim_on_push": true}` in `.agents/rule0.json` so managed `.git/hooks/pre-push` (`rule0 guard --check-issue-claim`) and `PreToolUse` block pushing feature branches or commits referencing unclaimed, `blocked`, or `needs-decision` open issues (degrading with an explicit warning without hanging on offline/air-gapped hosts).
   - **Server-Side GitHub Actions Lifecycle Guard:** Copy or invoke [`enforcement/github-actions/rule0-issue-lifecycle.yml`](../enforcement/github-actions/rule0-issue-lifecycle.yml) so non-fork PRs fail closed on `blocked`/`needs-decision` issues and idempotently apply `pr-open:local` / `pr-open:remote` (stripping `in-progress:*` and `needs-design-and-approval`), while default-branch pushes idempotently strip stale queue labels (`pr-open:*`, `in-progress:*`, `integrated:train`) strictly for closing keywords (`Closes|Fixes|Resolves #<N>`).

---

## 2. Remote Sandbox Boundary & Representative Validation Gate

When executing inside a stateless remote sandbox that lacks local datasets, GPUs, simulators, or cloud credentials:

- **STOP immediately** — never fabricate data, weaken assertions, or sign off on toy fixtures when full-corpus/hardware validation is required.
- Run all available unit/static gates (including `rule0/guard.py --check --check-diff`), commit & push the WIP branch, open a **Draft PR**, label the issue `needs-local-context`, and provide an exact local validation plan (cohorts, commands, acceptance criteria).

---

## 3. Rolling Integration Branch (`integrate/train`) & `--no-ff` Provenance

1. **Preserve Constituent PR Commit SHAs (`--no-ff` ONLY — NEVER `--squash`):**
   - Merge PRs into `integrate/train` via `git merge --no-ff` and promote `integrate/train -> main` atomically via `python3 rule0/train.py --promote-main` (preview first with `--dry-run`) or `gh pr merge --merge`.
   - Never cherry-pick or squash integration trains — rewriting commit SHAs prevents GitHub from auto-marking constituent PRs as `MERGED`.
   - When integration-train mode is active (`enforce_pr_integration_guard: true` with a configured integration branch, or when pushing from `integrate/*` / `batch/*`), `PreToolUse` blocks raw `git push <remote> <ref>:<default_branch>` so promotions cannot bypass the SDID promotion gate or leave `Closes #N` issues open with stale `integrated:train` labels.
2. **Ordering Inside a Train Batch:**
   - **Slot 1:** Consolidated dependency bumps (`chore(deps)`) and runtime/CI config.
   - **Slot 2:** `priority:high` stability fixes and isolated `XS`/`S` PRs grouped by `area:*`.
   - **Slot 3:** Higher-complexity cross-cutting PRs last so a bad PR can be popped cleanly (`git reset --hard <sha-before-pr>`).
3. **Drift Cap, Human Promotion Gate & Atomic Issue Resolution:**
   - Pause auto-merging onto `integrate/train` once `>= drift_cap_prs` (default `15`) PRs or `>= 3` batches sit ahead of `origin/main`, or if `origin/main` advances out-of-band.
   - Preview with `python3 rule0/train.py --promote-main --dry-run`, present the **Integration Train Manifest**, and wait for explicit human approval before touching `origin/main`.
   - Upon explicit approval, run `python3 rule0/train.py --promote-main` (never auto-invoked during batch sweeps): it enforces fast-forward ancestry (directing diverged trains to `--merge-main`), executes `--check-promotion-gate` (and optional `--check-api-drift`), pushes `<base>:<default_branch>`, parses ONLY closing keywords (`Closes|Fixes|Resolves #N`, strictly skipping `Refs #N` / `Part of #N`), and idempotently invokes `rule0/queue.py resolve --verify-on-main`.
   - **Server-Side Defense-in-Depth Backstop:** Wire [`enforcement/github-actions/rule0-resolve-main.yml`](../enforcement/github-actions/rule0-resolve-main.yml) on `push` to the default branch so manual terminal pushes, Web UI merges, or hookless harnesses also close landed closing-keyword issues idempotently with zero duplicate comments.

---

## 4. Worker Prompt Deliverable Contract

Every prompt generated for a local or remote worker MUST end with an explicit **Expected Deliverable** block specifying:
- Exact verification commands to pass before committing,
- **Lane-specific end state:**
  - *Local worktree implementation:* commit, push, open a properly labeled PR targeting `--base <branch>` referencing the issue (`Closes #<N>` + clickable URL), and stop strictly before merging to `main`, tagging, or deploying.
  - *Remote sandbox implementation:* claim via queue tooling, run full pre-push unit/static checks, push and open a PR (or Draft PR `needs-local-context` handoff when local data/hardware/credentials are absent).
  - *Read-only investigation:* explicitly state zero file edits, zero commits, and zero PRs.
- **Zero silent `"pre-existing"` waivers:** Workers MUST NOT dismiss failing checks as `"pre-existing"` without citing (or flagging for creation) a tracking GitHub issue.
- **Wakeup-safe role references on shared message boards:** On harnesses where worker assignment briefs are posted to a shared board watched by sleeping peers (`mentions_only=True`), dispatch briefs and prompt examples MUST NEVER embed literal `@` + `<role>` tokens for roles that should remain asleep (write bare role names such as `merge-train` / `decision` or `` `@` + `merge-train` ``, reserving literal `@` prefixes strictly for messages intended to wake that role immediately).
- A mandatory `Follow-ups / Unlogged Discoveries:` block (or `None`) so discovered issues never evaporate between sessions.

---

## 5. Multi-Agent Swarm Efficiency & Context Hygiene

When executing queued work against a rolling integration train:

1. **Single-Agent Lean Mode Default & Quota-Threshold Boot Tiers:** Check remaining pooled model quota before spawning workers:
   - **`>= 50%` remaining quota (and `>= 5` independent file-disjoint issues, or explicit human `/swarm` request):** Eligible for parallel multi-worker fan-out.
   - **`25%–50%` remaining quota (or `<= 4` ready issues / `XS`–`S` queue / concurrent trains active):** Default to **Single-Agent Lean Mode (`1` warm-cache session, `0` spawned workers)** — executing issues sequentially in one warm-cache context instead of multiplying cold-start prompt loads across `6–13` worker conversations — or run a **1-worker sequential mode** with `0` idle persistent helpers woken prematurely.
   - **`< 25%` remaining quota (or explicit low-quota flag):** Drop to **read-only SDID / issue-triage mode** (`0` coding workers spawned unless explicitly overridden by the human operator). Always report the detected quota tier, planned execution mode, and worker count before spawning workers.
2. **Worker Rotation & Persistent-Role Context Ceilings (`~200k`):** When multi-worker fan-out is active, rotate/retire coding workers every `1–2` merged PRs (or immediately after any `M`/`L`/`XL`/ML task) with fresh unique session names to avoid context-age bloat. Auto-rotate long-lived triage and merge-train roles between waves every `10–15` merged PRs or whenever their context crosses `~200k` tokens. Trigger a coordinator session-handoff rollover or context-compaction checkpoint whenever coordinator context crosses `~200k` tokens (or every `2–3` waves / at `main` promotion checkpoints), and clean up any isolated local services, worktrees, or indices before permanently deleting a worker's workspace.
3. **Wave-Batched Notifications, Wakeup-Safe Briefs, Zero Chatter & Non-Blocking Coordination:** Ban `"standing by"` and acknowledgment-only messages; idle workers wait silently until explicitly addressed, and coordinators end user-facing turns cleanly without blocking the UI on wait calls. Never embed literal `@` + `<role>` tokens for sleeping roles (`merge-train`, `decision`, `coordinator`) inside worker dispatch briefs — use bare role names in instructions and reserve real `@` prefixes strictly for immediate wakeup messages. Route routine worker completion messages directly to the `merge-train` role (and to the `decision`/triage role only when `Follow-ups / Unlogged Discoveries:` is non-`None`) rather than waking the top-level coordinator on every PR. Have the `merge-train` role integrate a wave (`3–5` PRs, or the remaining active wave) and notify the coordinator **once per completed wave** (escalating immediately only on merge conflicts, validation failures, out-of-band `origin/main` drift, or reaching the Drift Cap), while the triage role batches routine follow-up issue creation silently and wakes the coordinator only when a human decision gate is required.
4. **Surgical Context Slices, Two-Tier `rule0 verify` & Wave Sweeps (`DEC-017`):** Every worker brief MUST mandate `sdid spec --repo-root . --context-for <target>` (when SDID is installed, instead of broad `spec/` or `standards/` reads; never read full `CHANGELOG.md`, using `rule0 upgrade-notes` instead) and 1-command `rule0 verify --repo-root . [--with-tests]` (`VERIFY [OK]: ...` 1-line summary replacing 4–6 separate verbose CLI invocations), paired with one deterministic merge-train wave sweep command (`rule0/train.py`) per `3–5` PR batch. Large test-suite repos can opt into `train.worker_verify_mode: "targeted"` (using AST reverse-import test selection `rule0 test-audit --affected-by-diff --base-ref <ref>` on worker feature branches so worker test runs stay inside prompt-cache TTLs while `rule0/train.py` always runs the full test suite and cold `--no-cache` check per batch), and optionally set `rule0.cold_audit_scope: "default_branch_and_train"` (and/or `rule0.cold_audit_min_changed_lines`) to batch `Stop` LLM cold-diff reviews at `integrate/train` / promotion boundaries while keeping deterministic AST/diff/`spec_first` checks on every turn.
5. **Complexity-Based Model Tiering & Multi-Train Concurrency Caps:** Run the coordinator on a cache-stable standalone single model rather than dual-model planner/executor modes whose short-TTL executor caches evict between wave wakeups. Route triage, merge-train sweeps, `XS` PRs, and routine doc/spec audits to lighter/faster model tiers; use mid-tier coding models for `S`–`M` implementation and tests; and reserve flagship reasoning tiers for `L`/`XL`, safety-critical, ML/research, and non-trivial conflict escalations (strictly respecting any user-configured model-family policy). When multiple rolling trains run simultaneously on the same workstation or shared quota window, default to Single-Agent Lean Mode or cap concurrent coding workers per train (`1–2`) to avoid local resource and quota exhaustion.
6. **Two-Phase Detached Long Jobs:** Launch long training/build/evaluation runs detached and wake on scheduled timers with explicit exit conditions ([`LONG_JOB_MONITORING.md`](LONG_JOB_MONITORING.md)) rather than polling in tight loops.
7. **Resource-Aware Mutexes & Selective 2-Deep Stacking:** Probe host CPU, RAM, accelerator, and shared-service availability fail-closed before scaling parallel workers (`<= 1` mutex for exclusive heavy resources such as GPUs or shared local services). Standard single-PR branching off `integrate/train` is the default; allow at most **2-deep** branch stacking strictly across file-disjoint frozen API-to-UI contracts (never hub files or binary ML checkpoints).
8. **Micro-`ssc` Follow-Up Harvest:** Whenever a worker reports non-`None` items under `Follow-ups / Unlogged Discoveries:` (and at every drift-cap checkpoint), triage and file actionable items as tracked GitHub issues so discoveries are never lost between sprints.
