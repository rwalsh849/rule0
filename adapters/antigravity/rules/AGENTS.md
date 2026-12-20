# Rule 0 — Core Operational Rules

1. **Rule 0 (Zero Hacks, Fail-Closed Defaults, Zero Shims):** Follow [`standards/RULE0.md`](../../../standards/RULE0.md). State the two-line Pre-Edit Contract (fail-closed error + exact deletions) before coding; never invent silent `="auto"` downgrades or leave backwards-compatibility shims; classify diff audit findings cleanly as `FIX_NOW`, `LOG_ISSUE`, or `ASK_USER` (`"do the workaround"` verbal gate).
2. **Human Authorization Gate:** Never merge to `main`, cut a release tag, deploy, or *(when Dependabot is enabled)* close raw `dependabot/*` PRs before `origin/main` advances without explicit user authorization.
3. **End-of-Response Footer:** End implementation/audit responses with `### ✅ Warnings & Audit Summary` (`0` warnings) or `### ⚠️ Warnings & Audit Summary` (`> 0` warnings).

> **Opt-in Level-3 rules:** Teams using multi-worker queues, `ssc`/`ctw`, long-job monitoring, or Micro-`ssc` follow-up harvesting can append the snippet in [`examples/agents-md/level3-sdlc.md`](../../../examples/agents-md/level3-sdlc.md) to their repository's root `AGENTS.md`.
