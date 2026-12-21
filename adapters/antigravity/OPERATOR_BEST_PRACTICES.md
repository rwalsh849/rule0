# Antigravity Operator Best Practices: Quota, Prompt-Cache & Multi-Session Hygiene

> One-page human operator checklist for UI model selection, session rollover, tab lifecycle, and multi-train scheduling — complementing automated `rule0` hooks, `ssc` handoffs, and coordinator guards to prevent `2–5×` uncached token burn.

---

## Operator Checklist (6 High-Leverage Habits)

1. **Choose a standalone single model — not Orchestrator — for idle-wakeup (`> 2 min`) tabs**
   - **Rule:** Reserve **Orchestrator** (two-model Plan–Execute) for short, bursty single-shot coding tasks (`< 1 min` between tool calls). Switch the UI model selector to a **standalone single model** before launching any long-lived tab that sleeps `> 2 min` between wakeups (SDLC `/swarm` coordinators, Ops monitors, or multi-hour research/evaluation tabs).
   - **Why:** Two-model Plan ↔ Execute hand-offs and short executor prompt-cache TTLs turn idle wakeups into full-history `cache=0` cold reloads.

2. **Audit `Settings -> Models -> Orchestrator Settings` after harness updates**
   - **Rule:** After every Antigravity update, open `Settings -> Models -> Orchestrator Settings` and verify both the **Planner Model** and the **Executor Model** explicitly.
   - **Why:** The main chat model selector displays only the planner model next to `Orchestrator` while running a separate underlying executor model that can reset or drift across updates.

3. **Prefer `ssc` + fresh-tab handoff prompt over `/compact` (`~200k` context or wave/`main` checkpoints)**
   - **Rule:** When a session approaches `~200k` context tokens — or whenever a wave or `main` promotion checkpoint completes — run [`ssc`](../../skills/session-shutdown-check/SKILL.md) and paste its handoff prompt into a **fresh tab**. Reserve `/compact` strictly as an in-place fallback for active mid-wave `/swarm` boards.
   - **Why (`ssc` rollover vs. `/compact`):**

     | Path | When to Use | Token & Context Impact |
     | :--- | :--- | :--- |
     | **`ssc` + fresh-tab handoff** *(default)* | `~200k` context, wave boundaries, `main` promotions, or wrong model mode | Skips a `200k–500k` summarization turn, starts cleanly at `~20k–30k` tokens with zero context rot, and lets you switch model modes (e.g., off Orchestrator). |
     | **`/compact`** *(in-place fallback only)* | Active mid-wave `/swarm` coordinator that cannot detach from live workers/board | Pays an immediate full-context summarization pass in-place and cannot change the tab's root model mode, though it caps subsequent turn growth. |

4. **Stagger parallel SDLC `/swarm` trains & close finished trains promptly**
   - **Rule:** Prefer **1 active `/swarm` train** at a time (or cap concurrent trains tightly), and close/archive finished coordinator tabs immediately after shutdown verification so no background train keeps spawning waves.
   - **Why:** Running `3+` concurrent trains peaks at `35–40` active conversations/hour and can exhaust a rolling 5-hour quota window in `~3 hours` even with healthy prompt-cache hit rates.

5. **Isolate recurring Ops / long-job monitoring into a fresh lightweight single-model tab**
   - **Rule:** Never leave `10–15 min` recurring checks attached to an accumulated coding or research tab (`> 100k` context). Run sustained monitoring via a dedicated lightweight single-model watcher/tab (`< 20k` context) per [`standards/LONG_JOB_MONITORING.md`](../../standards/LONG_JOB_MONITORING.md), and cancel schedules as soon as the job or incident closes.
   - **Why:** A `10–15 min` timer inside a `200k–500k` tab reloads the entire history uncached (`0%` cache hit) just to evaluate a 2-line liveness check.

6. **Batch replies to active coordinator or Orchestrator tabs**
   - **Rule:** Combine `2–3` related decisions, approvals, or follow-ups into a single message rather than sending rapid back-to-back replies to an active coordinator or Orchestrator tab.
   - **Why:** Every separate mid-run user message interrupts execution and forces a Plan-mode hand-back — triggering an immediate full-context cold cache miss in two-model Orchestrator sessions.
