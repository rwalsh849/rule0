# Antigravity Operator Best Practices: Quota, Prompt-Cache & Multi-Session Hygiene

> One-page human operator checklist for UI model selection, session rollover, tab lifecycle, and multi-train scheduling — complementing automated `rule0` hooks, `ssc` handoffs, and coordinator guards to prevent `2–5×` uncached token burn.

---

## Operator Checklist (7 High-Leverage Habits)

1. **Choose a cache-durable standalone single model — `Gemini Neon` or `Gemini Carbon` — for idle-wakeup (`> 2 min` / `>= 5 min`) tabs**
   - **Rule:** Reserve **Orchestrator** (two-model Plan–Execute) and **`Gemini Helium` (`gemini-helium-*`)** strictly for short, bursty single-shot coding tasks (`< 1–2 min` between tool calls), and reserve **`Gemini Hydrogen` (`gemini-hydrogen-*`)** only for short **`< 3 min`** quota-forced bounded bursts. Switch the UI model selector to a cache-durable **standalone single model** (**`Gemini Neon`** or **`Gemini Carbon`**) before launching any long-lived tab that sleeps `> 2 min` / `>= 5 min` between wakeups (SDLC `/swarm` coordinators, persistent train roles, Ops monitors, or multi-hour research/evaluation tabs) — **avoid `Gemini Helium` (`gemini-helium-*`) both standalone and as an Orchestrator executor on any session with `> 2 min` idle pauses, and avoid `Gemini Hydrogen` on persistent or `>= 5 min` sleeping roles**.
   - **Why:** Two-model Plan ↔ Execute hand-offs and `Gemini Helium`'s ultra-short ~2-minute prompt-cache TTL (`18.0%` hit rate at `2–5 min`, `1.7%` at `5–10 min`, `0.0%` above `10 min`) turn idle wakeups into full-history `cache=0` cold reloads. Subsequent `1,915`-session production subagent telemetry also showed **`Gemini Hydrogen` suffers a `~32%` `>= 5 min` prompt-cache cold-wipe rate (`~3.3×` higher than `Gemini Neon` and `Gemini Carbon`)**, higher command/tool error rates, and significantly higher mean BCU on persistent/sleeping roles — whereas standalone **`Gemini Neon`** and **`Gemini Carbon`** stay cache-durable (`~9%` `>= 5 min` wipe rate, retaining `81%–100%` hits out to `10–20+ min`).

2. **Audit `Settings -> Agent -> Models -> Orchestrator Settings` after harness updates**
   - **Rule:** After every Antigravity update, open `Settings -> Agent -> Models -> Orchestrator Settings` and verify both the **Planner Model** and the **Executor Model** explicitly (ensuring the underlying executor has not defaulted to `Gemini Helium` on workflows with `> 2 min` pauses); check `Settings -> Agent -> Usage` to monitor live 5-second auto-refreshing plan and model quota.
   - **Why:** The main chat model selector displays only the planner model next to `Orchestrator` while running a separate underlying executor model that can reset or drift across updates.

   **Empirical Prompt-Cache Retention by Idle Gap (`7`-day telemetry, `46,865` turns across prompts `> 25k` tokens):**

   | Model | `< 2 min` idle | `2–5 min` idle | `5–10 min` idle | `10–20 min` idle | `> 20 min` idle |
   | :--- | :---: | :---: | :---: | :---: | :---: |
   | `gemini-4-carbon-high` | `98.8%` (`989/1001`) | `95.3%` (`41/43`) | `100.0%` (`9/9`) | `100.0%` (`6/6`) | `100.0%` (`3/3`) |
   | `gemini-4-carbon-medium` | `97.8%` (`1264/1292`) | `100.0%` (`47/47`) | `90.3%` (`28/31`) | `81.0%` (`17/21`) | `77.8%` (`14/18`) |
   | `gemini-4-neon-high` | `99.3%` (`30327/30539`) | `92.2%` (`857/930`) | `89.6%` (`448/500`) | `86.1%` (`223/259`) | `46.2%` (`67/145`) |
   | `gemini-4-hydrogen-medium` | `99.0%` (`1520/1535`) | `88.6%` (`78/88`) | `96.2%` (`101/105`) | `84.8%` (`28/33`) | `36.8%` (`21/57`) |
   | `gemini-4-hydrogen-high` | `99.3%` (`2920/2942`) | `83.3%` (`30/36`) | `59.3%` (`16/27`) | `60.0%` (`15/25`) | `66.7%` (`8/12`) |
   | `gemini-helium-high` | `98.8%` (`6527/6608`) | **`18.0%`** (`20/111`) | **`1.7%`** (`1/58`) | **`0.0%`** (`0/132`) | **`0.0%`** (`0/52`) |

3. **Verify Workspace Trust & Hook Liveness before relying on automated `rule0` guards (Antigravity `2.43.0+`)**
   - **Rule:** Before trusting mechanical `rule0` lifecycle hooks in a fresh checkout, new worktree, or after a desktop ↔ Remote Agents plugin sync:
     1. Confirm the workspace is **Trusted** (`Settings -> Projects`, with **no** **`This project is in Restricted Mode`** banner above the composer) so repository `.agents/hooks.json` / `adapters/antigravity/hooks.json` is not silently disabled.
     2. Check the Plugin Manager for any **`Needs review`** badge pausing `rule0` local shell hooks after desktop ↔ Remote Agents plugin syncs, and explicitly review/confirm the hook commands.
     3. Prefer registering `rule0` in your global `plugins.json` (or installing via Plugin Manager) alongside repository hooks + Git hooks (`.git/hooks/{pre-commit,pre-push}`) so `rule0/guard.py` remains active across newly created worktrees — including `<appDataDir>`-managed worktrees.
   - **Why:** Starting in Antigravity `2.43.0`, **Restricted Mode** continues loading inert Markdown (`AGENTS.md` rules and `SKILL.md` skills) while silently blocking repository `hooks.json` and repo-bundled executable hooks, creating a false sense of protection. Linked `git worktree add` folders inherit trust from a trusted main repo, but `<appDataDir>`-managed worktrees do **not** inherit trust from `~` or `<appDataDir>`, and newly synced hook-bearing plugins pause under **`Needs review`** until approved. Global `plugins.json` registration and Git hooks/CI stay active regardless.

4. **Prefer `ssc` + fresh-tab handoff prompt over `/compact` (`~200k` context or wave/`main` checkpoints)**
   - **Rule:** When a session approaches `~200k` context tokens — or whenever a wave or `main` promotion checkpoint completes — run [`ssc`](../../skills/session-shutdown-check/SKILL.md) and paste its handoff prompt into a **fresh tab**. Reserve `/compact` strictly as an in-place fallback for active mid-wave `/swarm` boards.
   - **Why (`ssc` rollover vs. `/compact`):**

     | Path | When to Use | Token & Context Impact |
     | :--- | :--- | :--- |
     | **`ssc` + fresh-tab handoff** *(default)* | `~200k` context, wave boundaries, `main` promotions, or wrong model mode | Skips a `200k–500k` summarization turn, starts cleanly at `~20k–30k` tokens with zero context rot, and lets you switch model modes (e.g., off Orchestrator). |
     | **`/compact`** *(in-place fallback only)* | Active mid-wave `/swarm` coordinator that cannot detach from live workers/board | Pays an immediate full-context summarization pass in-place and cannot change the tab's root model mode, though it caps subsequent turn growth. |

5. **Stagger parallel SDLC `/swarm` trains & close finished trains promptly**
   - **Rule:** Prefer **1 active `/swarm` train** at a time (or cap concurrent trains tightly), and close/archive finished coordinator tabs immediately after shutdown verification so no background train keeps spawning waves.
   - **Why:** Running `3+` concurrent trains peaks at `35–40` active conversations/hour and can exhaust a rolling 5-hour quota window in `~3 hours` even with healthy prompt-cache hit rates.

6. **Isolate recurring Ops / long-job monitoring into a fresh lightweight single-model tab**
   - **Rule:** Never leave `10–15 min` recurring checks attached to an accumulated coding or research tab (`> 100k` context). Run sustained monitoring via a dedicated lightweight single-model watcher/tab (`< 20k` context) per [`LONG_JOB_MONITORING.md`](https://github.com/rwalsh849/rule0-poweruser/blob/main/standards/LONG_JOB_MONITORING.md) in companion `rwalsh849/rule0-poweruser`, and cancel schedules as soon as the job or incident closes.
   - **Why:** A `10–15 min` timer inside a `200k–500k` tab reloads the entire history uncached (`0%` cache hit) just to evaluate a 2-line liveness check.

7. **Batch replies to active coordinator or Orchestrator tabs**
   - **Rule:** Combine `2–3` related decisions, approvals, or follow-ups into a single message rather than sending rapid back-to-back replies to an active coordinator or Orchestrator tab.
   - **Why:** Every separate mid-run user message interrupts execution and forces a Plan-mode hand-back — triggering an immediate full-context cold cache miss in two-model Orchestrator sessions.
