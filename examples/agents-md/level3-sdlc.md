# Optional Level-3 SDLC Rules (Append to Consumer Root `AGENTS.md`)

Paste the rules you want from this snippet into your repository's root `AGENTS.md` when adopting Level 3 (`queue` / `train` / `worktree`) or running long GPU/simulation/batch jobs. None of these are forced by the lean 3-rule Antigravity plugin (`adapters/antigravity/rules/AGENTS.md`).

```markdown
## Opt-In Level-3 SDLC Rules

- **Clickable Issue/PR Links & T-Shirt Sizing:** Never cite issues or PRs by bare number alone; include topic context and a clickable URL (for GitHub or the configured tracker), and size effort strictly as `XS`/`S`/`M`/`L`/`XL` (`.rule0/standards/GITHUB_WORKFLOW.md`).
- **Session Shutdown Check (`ssc`) & Close The Worktree (`ctw`):** When the user types `ssc` / `session shutdown check` or `ctw` / `close the worktree`, load and execute the corresponding skill strictly read-only-first and fail-closed.
- **Active Long-Job Monitoring:** When launching local/cloud GPU, training, or long batch/simulation jobs, actively monitor them via `schedule` (`+3–5 min`, then `10–15 min`) until completion or failure diagnosis (`.rule0/standards/LONG_JOB_MONITORING.md`).
- **Micro-`ssc` Follow-Up Harvest:** Before presenting a final summary (or closing a PR integration train / multi-agent sprint), triage every actionable item from `Follow-ups / Unlogged Discoveries:` blocks into the project's configured issue tracker (`github`, `local`, or `custom`) with clickable links when available (or explicitly state `None`) — never leave substantive discoveries as prose-only bullets (`.rule0/standards/WORK_QUEUE_AND_TRAIN.md` §5.7).
```
