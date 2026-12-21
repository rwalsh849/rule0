# Active Monitoring Protocol for Long-Running Jobs

> Applies to launched local/cloud GPU training, distributed inference, Spot instances, or long simulation runs in any coding harness.

---

## 1. Core Rule

Whenever an agent launches a long-running local or cloud job (GPU training, cloud/Spot worker, large batch simulation), it **MUST actively monitor the job through completion or explicit failure diagnosis** — never leave a launched job unattended and never hand the user a manual `status` command to watch it themselves.

---

## 2. Detached Launch for Long Local Jobs

- **Threshold:** Launch **detached** any local job expected to run `> 30 min` or expensive to restart (multi-hour training, large local backfills, long simulations).
- **Why:** Harness-managed background commands typically remain attached to the coding harness or language-server PTY and process group. Restarting the IDE or harness (for example, to reclaim RAM or recover from a freeze) tears down those PTYs and process groups and terminates the job.
- **POSIX (macOS/Linux) launch:** Spawn the job in a new session (`setsid` or Python `subprocess.Popen(..., start_new_session=True, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)`) or inside a detached multiplexer (`tmux new-session -d -s <name> ...` or `screen -dmS <name> ...`). Redirect `stdin` from `/dev/null` and `stdout`/`stderr` to a persistent log file, and have the launcher exit immediately so the job is reparented to PID 1 (`init`/`launchd`, `tty=??`). On macOS Apple Silicon, launching this way from the user session preserves the `Aqua` session so Metal/MPS GPU access continues to work.
- **Windows launch:** Spawn detached via `Start-Process` or Python `subprocess.Popen(..., creationflags=subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)`.
- **Required launch artifacts & verification:** Write the child PID (for example, `<run_dir>/<job>.pid`), log file path, and exact launch command so any session — including after a harness restart — can check liveness, tail logs, or stop the job. Immediately verify that the spawned PID is alive and detached from the harness PTY.

---

## 3. Active Periodic Monitoring

1. **Immediate Post-Launch Health Check (`+3–5 min`):**
   - Use your harness's non-blocking timer/wakeup mechanism (never a blocking shell `sleep` loop where non-blocking scheduling exists) to verify:
     - The compute process/instance is still running,
     - A fresh heartbeat/telemetry artifact shows forward progress (`processed > 0` or active downloading/epoch progress),
     - Zero early exit tracebacks exist in logs.
2. **Sustained Monitoring via Lightweight Watcher Delegation (`10–15 min` Cadence):**
   - **No Recurring Timers on Heavy or Two-Model Main Sessions:** When subagent or background delegation is available, **NEVER** attach recurring `10–15 min` cron/timer wakeups directly to a heavy main session (`> 100k` context) or a two-model Plan–Execute session. Why: when a research, evaluation, or ops session accumulates `200k–500k` tokens (especially under short executor prompt-cache TTLs or Plan ↔ Execute model switches), every `10–15 min` scheduled wakeup triggers a `0%`-cache cold reload of the full conversation history just to run a 2-line liveness check — producing extreme uncached-input-to-output ratios (up to `~60:1`) and burning quota on idle polling.
   - **Delegate to a Lightweight Single-Model Watcher (`< 20k` Context):** Delegate sustained periodic monitoring of **cloud jobs and detached local jobs** to a dedicated, lightweight, single-model watcher (e.g., a small lightweight/flash-tier subagent or detached local watcher process initialized with `< 20k` context: PID/job ID, log/heartbeat paths, and stall thresholds). The watcher polls PID/cloud status and log/heartbeat progress every `10–15 min` and notifies the parent session **once** upon terminal completion (`completed`), failure (`failed`), Spot/preemption interruption, or stall/anomaly. (For shorter harness-managed local background tasks, rely on reactive completion wakeups rather than periodic timers; in harnesses without subagent delegation, run sustained `10–15 min` polling from a dedicated fresh lightweight single-model session rather than an accumulated coding/research tab.)
   - **Terminal Coverage:** Keep monitoring active until the job reaches a terminal state (`completed` or `failed`) and any ephemeral cloud instance terminates, or until the user explicitly tells you to stop monitoring.
3. **Fail-Closed Crash & Preemption Triage:**
   - Delegation never relaxes fail-closed triage: on early termination, stall, or Spot/preemption interruption, the watcher MUST capture and surface full logs, heartbeat state, and provider termination reason to the parent session so the agent diagnoses root cause and either fixes + re-validates or escalates with full evidence.
