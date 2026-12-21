---
name: start-sdlc-session
description: Antigravity Option A single-session `/swarm` Coordinator boot sequence for rolling-train SDLC sprints (Step 0 Orchestrator cold-cache guard & multi-train concurrency probe, wave-batched board routing, `~200k` context ceilings, and tiered model routing).
---

# Start an SDLC Session — Antigravity `/swarm` Adapter (`start-sdlc-session`)

Triggered when the user sends **`start an sdlc session`** (or `start sdlc`, `start the sdlc train`, `start sdlc swarm`). Coordinates the universal rolling-train standard (`standards/WORK_QUEUE_AND_TRAIN.md`) using Antigravity's native `swarm` tool.

## Fail-Closed Environment Guard

If running inside a stateless remote sandbox without local multi-worktree `/swarm` capacity, **refuse** to fake a local `/swarm` and offer a bounded Mode B remote queue worker pass (`skills/work-queue/SKILL.md`) instead.

## Six Hard Invariants

1. **Read-Only Standalone Coordinator & Non-Blocking UI:** `@coordinator` never edits repository code directly, runs strictly on a **standalone single model** (never Antigravity's two-model Plan–Execute **Orchestrator**), loads `swarm_pane`, and **never** calls `swarm_wait` after sending a user-facing reply (ending the turn cleanly keeps the chat UI responsive while board `@mentions` still wake it).
2. **User Model Policy & Explicit Complexity Tiering:** Strictly enforce any user-configured global or workspace model-family policy (e.g., Gemini-only / never-`claude-*` rules) on every `swarm(action="add")` and `swarm(action="model")` call, routing roles by the **Model-Tiering Matrix** below.
3. **Rolling `--no-ff` Train (`origin/integrate/train`):** Merge via `--no-ff` (never `--squash`), respect the Drift Cap (`queue.drift_cap_prs`, default `15` PRs or `3` batches), and hold `origin/main` promotions, Dependabot closures, tags, and deploys behind explicit user sign-off.
4. **Cross-Platform CLI Parity:** Detect OS in Step 0 and use the repository's POSIX vs. PowerShell commands consistently.
5. **Wave-Batched Routing, `~200k` Context Ceilings & Quota Hygiene:**
   - Zero `"standing by"`/ack-only board chatter; idle members sleep silently via `swarm_wait(mentions_only=True)`.
   - Routine worker `[done]` posts route strictly to `@merge-train` (and `@decision` **only** when `Follow-ups / Unlogged Discoveries:` is non-`None`) **without** `@mentioning` `@coordinator`.
   - Rotate `worker-<k>` coding sessions every `1–2` PRs (or immediately after any `M`/`L`/`XL`/ML task), and auto-rotate `@decision` and `@merge-train` every `10–15` PRs or when context crosses `~200k` tokens (always running the repo's worktree cleanup hook **before** `swarm(action="kill")` on `share` workspaces).
6. **Silent Micro-`ssc` Follow-Up Harvest:** Every worker's `[done]` post includes a `Follow-ups / Unlogged Discoveries:` block (or `None`); `@decision` batches routine issue creation silently and wakes `@coordinator` only when a human decision card is required.

## Antigravity Model-Tiering Matrix

Always call `swarm(action="models")` first and filter candidates through any active user/workspace model-family policy (highest precedence) before selecting a model:

| Role / Issue Complexity | Target Model Tier | Antigravity Tier Examples (Subject to User Policy) | Rationale |
| :--- | :--- | :--- | :--- |
| `@coordinator` | **Standalone single model** (mid or frontier; **never** `Orchestrator`) | Standalone `Gemini 4 Hydrogen (High)` or `Gemini 4 Carbon` | Preserves 5–10+ min prompt-cache hits across wave wakeups; avoids ~2 min executor cache eviction and Plan↔Execute `cache=0` cold reloads. |
| `@decision`, `@merge-train`, `XS` PRs, doc/spec audits | **Lighter / fast tier** | `Gemini 4 Hydrogen` (or `flash` tier) | Deterministic train sweeps, issue triage/filing, and mechanical diffs. |
| `S`–`M` features, bug fixes & unit/integration tests | **Mid / balanced coding tier** | `Gemini 4 Hydrogen (High)` or `Gemini 4 Carbon` | Single-subsystem implementation and test authoring without flagship quota burn. |
| `L` / `XL`, safety-critical, ML/research & conflict escalations | **Flagship reasoning tier** | `Gemini 4 Neon` (or highest user-permitted standalone tier) | Reserved for cross-cutting architecture, subtle invariants, and non-trivial merge conflicts. |

## Boot Sequence

### Step 0 — Pre-Flight Diagnostics, Orchestrator Guard & Multi-Train Probe

1. **Orchestrator Cold-Cache Guard (Mandatory First Check):**
   - **Detect:** Check whether `exit_plan_mode` appears in `@coordinator`'s tool declarations or `swarm(action="status")` reports `gemini-pro-orchestrator*` / two-model Plan–Execute **Orchestrator** mode for `coordinator`.
   - **Act:** In two-model Orchestrator mode, `exit_plan_mode` delegates to a short-TTL executor whose prompt cache evicts after ~2 minutes idle, and every Plan ↔ Execute bounce forces a full `cache=0` cold miss on `read_board` wakeups. Immediately switch `@coordinator` to a permitted standalone single model via `swarm(action="model", name="coordinator", model="<permitted-standalone-model>")` (strictly honoring user model-family rules). If `swarm` is not yet initialized or an in-place switch cannot exit Plan–Execute mode, **pause before spawning workers** and ask the user once to switch the tab off **Orchestrator** to a standalone single model.
2. **Multi-Train Concurrency Probe (`ConversationService/ListConversations`):**
   - When `$ANTIGRAVITY_LS_ADDRESS` is set in the environment, issue a read-only HTTP+JSON probe with an explicit finite timeout (e.g., `3s`) and graceful no-op fallback if unset, unreachable, or sandbox-blocked:
     ```bash
     curl -sS --max-time 3 -X POST \
       "http://$ANTIGRAVITY_LS_ADDRESS/product.v1.ConversationService/ListConversations" \
       -H "Content-Type: application/json" \
       -H "Connect-Protocol-Version: 1" \
       -H "x-antigravity-csrf-token: $ANTIGRAVITY_CSRF_TOKEN" \
       -d '{"pageSize": 50, "includeArchived": false}'
     ```
   - Count other top-level conversations (`id != $ANTIGRAVITY_CONVERSATION_ID`) with `state.runState == "RUN_STATE_RUNNING"`. When `>= 1` other sessions/trains are active simultaneously, warn the user once about concurrent rolling-quota load and **cap concurrent coding workers in this train to `1–2`** (`1` worker when `>= 2` other trains are active; `2` workers when `1` other train is active).
3. **Repo & Queue Pre-Flight:** Detect OS (POSIX vs. PowerShell), read `.agents/rule0.json`, run `git fetch origin --prune`, verify `origin/integrate/train` exists (creating/pushing from `origin/main` if absent), check drift vs. `origin/main`, and inspect open PRs + `rule0/queue.py dispatch-plan` (`claimable_now` ready lanes and `needs_spec` Stage-1 spec-intake lanes when `spec.workflow_mode == "spec_first"`).

### Step 1 — Title & Overview

Load `swarm_pane` and call `swarm(action="title", title="<repo_name> SDLC Rolling Train")`.

### Step 2 — Spawn Roster & Wave-Batched Routing (`swarm(action="status")` First)

- **`decision` (`workspace: "inherit"`, lighter tier; or `spec-wave<n>` on `workspace: "share"` for Stage-1 spec PRs):** Read-only triage of `needs-decision` / `needs-design-and-approval` and micro-`ssc` harvest. Under `spec.workflow_mode == "spec_first"`, route any `needs_spec` issues (`rule0/queue.py list-needs-spec`) through Stage-1 provisional spec authoring (`claim-spec <issue> --spec-ref DEC-XXX`, opening and landing a `status: provisional` `spec/**`-only PR onto `origin/integrate/train` / `origin/<default_branch>`) **before** dispatching Stage-2 coding workers (`claim` / `--stage impl`). **Batches routine follow-up issue creation silently** (never `@mentions` `@coordinator` just to report filed follow-up issues) and `@mentions` `@coordinator` **only** when a single human decision card requires user approval (updating labels once `@coordinator` relays the answer).
- **`merge-train` (`workspace: "share"`, lighter tier):** Persistent `integrate/train` `--no-ff` batch integrator enforcing consolidated Dependabot-first ordering, cold Rule 0 checks, and repo test gates. **Integrates in waves of `3–5` PRs** (or the full remaining active wave when `< 3` workers were dispatched) via `rule0/train.py` and `@mentions` `@coordinator` **once per completed wave** with merged PR URLs/SHAs, train drift count, and newly unlocked queue issues — escalating immediately only on merge conflict, validation gate failure, out-of-band `origin/main` drift, or hitting the Drift Cap.
- **`worker-1`..`worker-k` (`workspace: "share"`, tier matched to issue complexity, capped to `1–2` under multi-train concurrency):** Disjoint `area:*` / `## Target Files` workers branching from `origin/integrate/train`, running chained Rule 0 + unit/static checks, opening a PR targeting `--base integrate/train`, and detaching HEAD (`git checkout --detach`). Routine `[done]` posts MUST `@mention` **only** `@merge-train` (plus `@decision` **only** when `Follow-ups / Unlogged Discoveries:` is non-`None`) — **never `@coordinator`** — then park via `swarm_wait(mentions_only=True)`.

### Step 3 — Steady-State Wave Loop, `~200k` Rotations & Clean Shutdown

1. **Wave Milestones & Worker Refresh:** On `@merge-train`'s once-per-wave wakeup, relay at most one queued human decision card, report crisp wave milestones with clickable GitHub URLs + `[Open the Swarm UI](sidecar://swarm/swarm_board/?auto_open=false)`, clean up and `kill` completed coding workers (`1–2` PRs max, or immediately after `M`/`L`/`XL`/ML), and spawn fresh uniquely named workers for the next wave.
2. **Persistent-Role Auto-Rotation (`10–15` PRs or `~200k` Tokens):** Between waves, auto-rotate `@decision` and `@merge-train` every `10–15` merged PRs or whenever their context (`input_tokens + cache_read_tokens`, inspectable via `adapters/antigravity/quota_audit.py` when available) crosses `~200k` tokens: run worktree cleanup on `merge-train` (`workspace: "share"`), call `swarm(action="kill")`, and `swarm(action="add")` a fresh replacement briefed with current train state.
3. **Coordinator `~200k` Rollover / `/compact` Nudge:** Whenever `@coordinator` context crosses `~200k` tokens (or every `2–3` waves / at `main` promotion checkpoints), include a 1-line operator nudge before dispatching the next wave recommending `ssc` + fresh-tab handoff rollover at clean wave/promotion boundaries (or `/compact` before dispatching the next wave as an in-place fallback if staying attached to an active mid-wave `/swarm` board).
4. **Clean Teardown:** Hold `origin/main` promotion behind explicit human approval (`rule0/train.py --promote-main`), run `ssc`, execute worktree cleanup before killing remaining `share` agents, and shut down the swarm cleanly.
