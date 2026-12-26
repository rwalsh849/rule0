---
name: start-sdlc-session
description: Antigravity SDLC rolling-train boot sequence defaulting to Single-Agent Lean Mode (`1` warm-cache session, `0` spawned workers) with Step 0 `swarm(action="models")` quota-threshold boot tiers, wakeup-safe brief templates (never embedding literal `@` + `<role>` tokens for sleeping peers), Orchestrator cold-cache guard, multi-train concurrency probe, `sdid spec --context-for`, and 1-line `rule0 verify`.
---

# Start an SDLC Session — Antigravity Lean / `/swarm` Adapter (`start-sdlc-session`)

Triggered when the user sends **`start an sdlc session`** (or `start sdlc`, `start the sdlc train`, `start sdlc swarm`). Coordinates the universal rolling-train standard (`WORK_QUEUE_AND_TRAIN.md` in companion [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser)), defaulting to **Single-Agent Lean Mode** and scaling up to Antigravity's native `swarm` tool only when both remaining model quota and queue breadth justify multi-worker fan-out.

## Fail-Closed Environment Guard

If running inside a stateless remote sandbox without local multi-worktree `/swarm` capacity, **refuse** to fake a local `/swarm` and offer a bounded Mode B remote queue worker pass (`work-queue` skill in `rwalsh849/rule0-poweruser`) instead.

## Six Hard Invariants

1. **Read-Only Standalone Coordinator & Non-Blocking UI:** `coordinator` never edits repository code directly, runs strictly on a **standalone single model** (never Antigravity's two-model Plan–Execute **Orchestrator**), loads `swarm_pane`, and **never** calls `swarm_wait` after sending a user-facing reply (ending the turn cleanly keeps the chat UI responsive while board mentions still wake it).
2. **User Model Policy & Explicit Complexity Tiering:** Strictly enforce any user-configured global or workspace model-family policy (e.g., Gemini-only / never-`claude-*` rules) on every `swarm(action="add")` and `swarm(action="model")` call, routing roles by the **Model-Tiering Matrix** below.
3. **Rolling `--no-ff` Train (`origin/integrate/train`):** Merge via `--no-ff` (never `--squash`), respect the Drift Cap (`queue.drift_cap_prs`, default `15` PRs or `3` batches), and hold `origin/main` promotions, Dependabot closures, tags, and deploys behind explicit user sign-off.
4. **Cross-Platform CLI Parity:** Detect OS in Step 0 and use the repository's POSIX vs. PowerShell commands consistently.
5. **Wave-Batched Routing, Wakeup-Safe Briefs, `~200k` Context Ceilings & Quota Hygiene:**
   - Zero `"standing by"`/ack-only board chatter; idle members sleep silently via `swarm_wait(mentions_only=True)`.
   - **Never Embed Literal `@` + `<role>` Tokens in Dispatch Briefs:** Because `swarm(action="add", name, brief)` posts `brief` publicly to the board, any literal `@` prefix on `merge-train`, `decision`, or `coordinator` inside brief instructions triggers `mentions_only=True` and wakes sleeping roles immediately for zero work. Always write bare role names (`merge-train`, `decision`, `coordinator`) or `` `@` + `merge-train` `` inside dispatch briefs and status prose, reserving a real leading `@` prefix strictly for posts intended to wake that role right now.
   - Routine worker `[done]` posts tag **only** real `@` + `merge-train` (and real `@` + `decision` **only** when `Follow-ups / Unlogged Discoveries:` is non-`None`) **without** tagging `coordinator`.
   - Rotate `worker-<k>` coding sessions every `1–2` PRs (or immediately after any `M`/`L`/`XL`/ML task), and auto-rotate `decision` and `merge-train` every `10–15` PRs or when context crosses `~200k` tokens (always running the repo's worktree cleanup hook **before** `swarm(action="kill")` on `share` workspaces).
6. **Silent Micro-`ssc` Follow-Up Harvest:** Every worker's `[done]` post includes a `Follow-ups / Unlogged Discoveries:` block (or `None`); `decision` batches routine issue creation silently and wakes `coordinator` only when a human decision card is required.

## Antigravity Model-Tiering Matrix

Always call `swarm(action="models")` first, inspect remaining quota percentages, and filter candidates through any active user/workspace model-family policy (highest precedence) before selecting a model:

| Role / Issue Complexity | Target Model Tier | Antigravity Tier Examples (Subject to User Policy) | Rationale |
| :--- | :--- | :--- | :--- |
| `coordinator` | **Standalone single model** (mid or frontier; **never** `Orchestrator` or `Gemini Helium`) | Standalone `Gemini 4 Carbon`, `Gemini 4 Hydrogen (Medium)`, or `Gemini 4 Neon` | Retains `81%–100%` prompt-cache hits out to `10–20+ min` across wave wakeups; avoids ~2 min executor cache eviction and Plan↔Execute `cache=0` cold reloads. |
| `decision`, `merge-train`, `XS` PRs, doc/spec audits | **Lighter / fast tier** (non-`Helium` for sleeping roles) | `Gemini 4 Hydrogen (Medium)` (or `Gemini 4 Carbon`) | Deterministic train sweeps, issue triage/filing, and mechanical diffs with durable idle cache retention. |
| `S`–`M` features, bug fixes & unit/integration tests | **Mid / balanced coding tier** | `Gemini 4 Carbon` or `Gemini 4 Hydrogen (High)` | Single-subsystem implementation and test authoring without flagship quota burn. |
| `L` / `XL`, safety-critical, ML/research & conflict escalations | **Flagship reasoning tier** | `Gemini 4 Neon` (or highest user-permitted standalone tier) | Reserved for cross-cutting architecture, subtle invariants, and non-trivial merge conflicts. |

> **Prompt-Cache TTL Warning (`Gemini Helium`):** Avoid `Gemini Helium` (`gemini-helium-*`) — both standalone and as an Orchestrator executor — on any session or role with `> 2 min` idle pauses (`18.0%` cache hit at `2–5m`, `1.7%` at `5–10m`, `0.0%` above `10m`, vs. `81%–100%` out to `10–20+ min` on standalone `Gemini Carbon`, `Gemini Neon`, and `Gemini Hydrogen (Medium)`).

## Boot Sequence

### Step 0 — Pre-Flight Diagnostics, Orchestrator Guard, Multi-Train Probe & Quota-Threshold Tiers

1. **Orchestrator Cold-Cache Guard (Mandatory First Check):**
   - **Detect:** Check whether `exit_plan_mode` appears in `coordinator`'s tool declarations or `swarm(action="status")` reports `gemini-pro-orchestrator*` / two-model Plan–Execute **Orchestrator** mode for `coordinator`.
   - **Act:** In two-model Orchestrator mode, `exit_plan_mode` delegates to a short-TTL executor whose prompt cache evicts after ~2 minutes idle, and every Plan ↔ Execute bounce forces a full `cache=0` cold miss on `read_board` wakeups. Immediately switch `coordinator` to a permitted standalone single model via `swarm(action="model", name="coordinator", model="<permitted-standalone-model>")` (strictly honoring user model-family rules). If `swarm` is not yet initialized or an in-place switch cannot exit Plan–Execute mode, **pause before spawning workers** and ask the user once to switch the tab off **Orchestrator** to a standalone single model.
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
3. **Repo, Session-Budget & Queue Pre-Flight (`DEC-017`):** Detect OS (POSIX vs. PowerShell), read `.agents/rule0.json`, run `rule0 guard --repo-root . --check-session-budget --json` (when `status == "exceeded"`, pause before spawning a multi-worker `/swarm` and recommend `ssc` + fresh-tab rollover or `/compact` so coordinator wave wakeups do not pay `> 200k` uncached context tokens), run `git fetch origin --prune`, verify `origin/integrate/train` exists (creating/pushing from `origin/main` if absent), check drift vs. `origin/main`, and inspect open PRs + `poweruser queue dispatch-plan` (`claimable_now` ready lanes and `needs_spec` Stage-1 spec-intake lanes when `spec.workflow_mode == "spec_first"`).
4. **Quota-Threshold & Execution Mode Gate (`swarm(action="models")` Check):**
   Check remaining model quota via `swarm(action="models")` (or active session quota telemetry; when `/swarm` is not active, evaluate against reported quota state and queue breadth) and enforce three explicit boot tiers:
   - **`>= 50%` Remaining Quota (and `>= 5` Independent Disjoint Issues, or Explicit `/swarm` Request):** **Standard Parallel `/swarm` Roster** (`Steps 1–3` below: `decision`, `merge-train`, `worker-1`..`worker-k`, subject to multi-train concurrency caps). If `<= 4` ready issues exist or tasks are primarily `XS`/`S`, still prefer **Single-Agent Lean Mode** unless the user explicitly requested `/swarm`.
   - **`25%–50%` Remaining Quota (or `<= 4` Ready Issues / `XS`–`S` Queue):** **Single-Agent Lean Mode (`0` spawned workers, DEFAULT)** — execute sequentially in this single warm-cache session (branching off `origin/integrate/train`, pulling surgical context via `sdid spec --repo-root . --context-for <target>`, verifying with 1-line `rule0 verify --repo-root . --base-ref origin/integrate/train [--with-tests]`, opening PRs, and sweeping via `poweruser train`), avoiding `6–13x` worker cold-start context multiplication; or **1-Worker Sequential Mode** (`0` idle persistent helpers woken prematurely; spawn `merge-train` only at sweep time or sweep directly).
   - **`< 25%` Remaining Quota (or Explicit Low-Quota User Flag):** **Read-Only SDID / Issue-Triage Mode** — spawn **`0` coding workers** (unless explicitly overridden by the user), restricting the session to read-only queue triage, `sdid spec` audits, or filing crisp GitHub issues until quota replenishes.
   - Always report the detected quota tier, selected execution mode, and planned worker count in Step 0 first.

### Step 1 — Title & Overview *(`/swarm` Mode Only)*

Load `swarm_pane` and call `swarm(action="title", title="<repo_name> SDLC Rolling Train")`.

### Step 2 — Spawn Roster, Wakeup-Safe Briefs & Wave-Batched Routing (`swarm(action="status")` First)

- **Mandatory Wakeup-Safe Brief Hygiene:** Never write literal `@` + `merge-train`, `@` + `decision`, or `@` + `coordinator` inside any `swarm(action="add", ..., brief=...)` string! Write bare role names (`merge-train`, `decision`, `coordinator`) in the brief instructions and tell the worker to prepend the real `@` prefix **only** in its final wakeup post.
- **`decision` (`workspace: "inherit"`, lighter tier; or `spec-wave<n>` on `workspace: "share"` for Stage-1 spec PRs):** Read-only triage of `needs-decision` / `needs-design-and-approval` and micro-`ssc` harvest. Under `spec.workflow_mode == "spec_first"`, route any `needs_spec` issues (`poweruser queue list-needs-spec`) through Stage-1 provisional spec authoring (`claim-spec <issue> --spec-ref DEC-XXX`, opening and landing a `status: provisional` `spec/**`-only PR onto `origin/integrate/train` / `origin/<default_branch>`) **before** dispatching Stage-2 coding workers (`claim` / `--stage impl`). **Batches routine follow-up issue creation silently** (never tags `coordinator` just to report filed follow-up issues) and wakes `coordinator` (via real `@` + `coordinator`) **only** when a single human decision card requires user approval (updating labels once `coordinator` relays the answer).
- **`merge-train` (`workspace: "share"`, lighter tier):** Persistent `integrate/train` `--no-ff` batch integrator enforcing consolidated Dependabot-first ordering, cold Rule 0 checks, and repo test gates. **Integrates in waves of `3–5` PRs** (or the full remaining active wave when `< 3` workers were dispatched) via `poweruser train` and wakes `coordinator` (via real `@` + `coordinator`) **once per completed wave** with merged PR URLs/SHAs, train drift count, and newly unlocked queue issues — escalating immediately only on merge conflict, validation gate failure, out-of-band `origin/main` drift, or hitting the Drift Cap.
- **`worker-1`..`worker-k` (`workspace: "share"`, tier matched to issue complexity, capped to `1–2` under multi-train concurrency or `1` in `25%–50%` quota 1-worker mode):** Disjoint `area:*` / `## Target Files` workers branching from `origin/integrate/train`. Every worker brief MUST reference peer roles **without** raw `@` prefixes and mandate surgical context retrieval (`sdid spec --repo-root . --context-for <target>` instead of broad `spec/` or `standards/` reads; never read full `CHANGELOG.md`) and 1-command verification (`rule0 verify --repo-root . --base-ref origin/integrate/train [--with-tests]` instead of 4–6 separate verbose CLI calls), opening a PR targeting `--base integrate/train`, and detaching HEAD (`git checkout --detach`). On completion, the worker's `[done]` post tags **only** real `@` + `merge-train` (plus real `@` + `decision` **only** when `Follow-ups / Unlogged Discoveries:` is non-`None`) — **never tagging `coordinator`** — then parks via `swarm_wait(mentions_only=True)`.

### Step 3 — Steady-State Wave Loop, `~200k` Rotations & Clean Shutdown

1. **Wave Milestones & Worker Refresh:** On `merge-train`'s once-per-wave wakeup, relay at most one queued human decision card, report crisp wave milestones with clickable GitHub URLs + `[Open the Swarm UI](sidecar://swarm/swarm_board/?auto_open=false)`, clean up and `kill` completed coding workers (`1–2` PRs max, or immediately after `M`/`L`/`XL`/ML), and spawn fresh uniquely named workers for the next wave (re-checking remaining quota if a low-quota warning surfaces).
2. **Persistent-Role Auto-Rotation (`10–15` PRs or `~200k` Tokens):** Between waves, auto-rotate `decision` and `merge-train` every `10–15` merged PRs or whenever their context (`input_tokens + cache_read_tokens`, inspectable via `poweruser quota-audit` when companion `rule0-poweruser` is installed) crosses `~200k` tokens: run worktree cleanup on `merge-train` (`workspace: "share"`), call `swarm(action="kill")`, and `swarm(action="add")` a fresh replacement briefed with current train state (using bare role names in the brief).
3. **Coordinator `~200k` Rollover / `/compact` Nudge:** Whenever `coordinator` context crosses `~200k` tokens (or every `2–3` waves / at `main` promotion checkpoints), include a 1-line operator nudge before dispatching the next wave recommending `ssc` + fresh-tab handoff rollover at clean wave/promotion boundaries (or `/compact` before dispatching the next wave as an in-place fallback if staying attached to an active mid-wave `/swarm` board).
4. **Clean Teardown:** Hold `origin/main` promotion behind explicit human approval (`poweruser train --promote-main`), run `ssc`, execute worktree cleanup before killing remaining `share` agents, and shut down the swarm cleanly.
