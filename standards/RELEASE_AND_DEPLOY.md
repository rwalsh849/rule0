# Release, Pre-Prod & Production Deployment Standard

> Harness-agnostic, domain-neutral release and deployment discipline. Opt-in for repositories that ship releases or operate live production services. Pairs with [`GITHUB_WORKFLOW.md`](GITHUB_WORKFLOW.md) and companion [`rwalsh849/rule0-poweruser`](https://github.com/rwalsh849/rule0-poweruser) (`WORK_QUEUE_AND_TRAIN.md`).

---

## 1. Separate "Cut Release" From "Deploy"

1. **"Cut / Prep a Release" Stops Before Production:** Rebasing, running full CI/security audits, verifying pre-prod receipts, building artifacts, and pushing a release tag MUST stop strictly before mutating live production infrastructure or traffic pointers.
2. **Explicit Authorization Gate:** Never deploy to production unless the user explicitly authorizes **`"deploy"`** (or **`"release and deploy"`**).
3. **Read-Only Production Diagnostics:** Live production inspection MUST remain strictly read-only. Never hot-patch live hosts directly; ship every fix through CI and the normal release pipeline.

---

## 2. Fail-Closed Recovery Defaults (Production vs. Pre-Prod)

1. **Production Default — Roll Back:** Whenever post-deploy verification or live smoke probes fail in production, **roll back immediately** to the previous known-good release tag first to restore healthy service. Diagnose offline and re-ship through the normal release gate.
   - **Iterating forward in production** requires an explicit human override for that incident.
2. **Prod-Like Pre-Prod / Staging Default — Iterate Forward:** In a pre-prod or staging environment that closely mirrors production without serving live users, **iterating forward** (fix, re-deploy, re-verify) is a suitable default for rapid stabilization.

---

## 3. Pre-Agreed Post-Deploy Validation Plan

Before **every** deployment, write down and confirm:
1. **Rollback target:** The exact previous known-good release tag or artifact digest.
2. **Exact read-only probes:** Health endpoints, core user/API smoke probes for newly shipped features, log/error-rate checks, and resource headroom checks.
3. **Failure policy:** Defaulting to **roll back** in production (or **iterate forward** in prod-like pre-prod, or when explicitly overridden in prod).

Execute and report every agreed probe immediately after deployment completes.

---

## 4. Release & `main` Freeze During Production Recovery

Whenever production is degraded or an explicit human override activates **iterate forward** in production:
1. **Freeze `main` and unrelated releases:** Halt all integration-train promotions, non-hotfix merges into `main`, and new feature release cuts until production health checks return green. *(Feature workers on isolated integration branches may keep working without touching `main` or prod.)*
2. **Hotfix-only fast lane:** Branch the minimal fix directly off the currently deployed production tag, run targeted validation + CI, cut the follow-up tag, deploy, and confirm all post-deploy probes pass.
3. **Lift the freeze only after green verification:** Once production is healthy, merge the hotfix commit from `main` back into the rolling integration branch via `--no-ff` before resuming normal promotions.

---

## 5. Blast-Radius Ceiling & Two-Step Deploy Wave Splitting

1. **Keep Releases Compact:** Target shipping every `1–2` promotions (roughly `<= 15–20` PRs ahead of the live tag). Always inspect the undeployed commit list and diff stat before promoting or tagging.
2. **Split Pure-Code vs. State-Coupled Waves:** Scan diffs since the last deployed tag for state-coupled hazards (schema changes, required data backfills, new startup readiness gates, or environment/infra config changes). When a clean pure-code checkpoint is already green while newer changes are state-coupled, ship in two steps:
   - **Step A:** Tag and deploy the pure-code checkpoint first.
   - **Step B:** Promote, verify, and deploy the state-coupled wave next with sequenced migrations/backfills.

---

## 6. Declarative Migrations & Commit-Bound Pre-Prod Receipts

1. **Register One-Off Migrations as Code (Never Prose Comments):** Never leave a mandatory production backfill or migration as a prose PR note. Register it declaratively in code so pre-prod rehearsal, release validation, and post-deploy verification track it automatically.
2. **Commit-Bound Pre-Prod Receipts & OS Parity:** Run pre-prod rehearsal from a clean isolated worktree on target OS/architecture parity and emit a verification receipt bound to the exact release commit SHA (failing closed if `HEAD` diverges). Any emergency bypass requires an explicit, loudly logged reason.
3. **Throttled Post-Deploy Backfills:** Run heavy post-deploy backfills or index rebuilds with conservative throttling while monitoring live latency and resource headroom.

---

## 7. Tiered Zero-Context Cold Audits (Pre-Merge Tier 1 & Pre-Release Tier 2)

Maintainers and implementing agents share a single mental model across code and self-authored tests, causing edge-case defects to accumulate silently across incremental PRs. Use a **3-tier risk-calibrated cadence**:

- **Tier 0 — Routine PRs (~85% of PRs):** Docs, test-only changes, and small low-risk diffs below `rule0.cold_audit_min_prod_loc` with no boundary hotspots run `0` subagents (`rule0 verify` + `--mutate-diff`).
- **Tier 1 — Risk-Triggered Pre-Merge Diff-Scoped Cold Audit (`rule0.cold_audit_policy: "advise" | "enforce"`, `#289`):** When `rule0 review-pack` detects high-blast-radius signals (added prod LOC >= threshold, new prod module, `cold_audit_trigger_globs`, new `# rule0-ok:` exemption, security/CI/hazard hotspot, or plugin trigger), dispatch a fresh zero-context read-only subagent using **Mode B** in [`skills/looking-for-trouble/SKILL.md`](../skills/looking-for-trouble/SKILL.md) over **only** `git diff <base>...HEAD`, `docs/agents/DOMAIN_PROBES.md`, and `sdid spec --context-for`, fix `P0`/`P1` before merge, and seal a commit- and diff-SHA-256-bound attestation via `rule0 review-pack --record-cold-audit <path>`.
- **Tier 2 — Full Cross-Subsystem Pre-Release Cold Audit (Minor/Major Tags):** Before cutting any **minor or major release tag** (or any public release with behavioral/surface changes):
  1. **Dispatch a Fresh Cold-Context Audit Before Tagging:** Run a zero-backstory read-only subagent using [`skills/looking-for-trouble/SKILL.md`](../skills/looking-for-trouble/SKILL.md) and the repository's `docs/agents/DOMAIN_PROBES.md` against the release candidate branch — **before** tagging, not after — focusing on cross-PR interactions, systemic drift, and clean-room spec rebuildability.
  2. **Triage Every `P0`/`P1` Finding:** Fix release-blocking bugs or self-contradictions before cutting the tag, and file tracked issues for deferred items so nothing silently slips through.
  3. **Climb the 4-Rung Defense Ladder:** Promote every newly discovered static failure class (e.g. `str.lstrip("./")` path corruption -> `rule0.check_unsafe_path_strip`, schema drift, workflow script injection, missing CLI entrypoints, version parity) into deterministic 0-token checks (`rule0/guard.py`, `scripts/rule0_repo_checks.py`, `scripts/rule0_self_checks.py`) and every semantic class into `docs/agents/DOMAIN_PROBES.md` so the cold audit never has to rediscover the same class twice.

---

## 8. Process Drift & Exemption Harvest Cadence Gate (`DEC-023`)

Once per **minor/major release** (alongside Section 7) or on a scheduled governance cadence, run the read-only [`skills/process-drift-audit/SKILL.md`](../skills/process-drift-audit/SKILL.md) retro (`rule0 guard --repo-root . --advise --json`, `rule0 stats --repo-root . --since 30 --json`, and `sdid spec --repo-root . --reopen-triggers` when SDID is installed) to harvest clustered `# rule0-ok:` exemptions, disabled core guards, stagnant `ratchet_caps`, high-frequency friction rules, duplicated custom checks/probes, and crossed ADR `reopen_triggers` using metadata-only outputs.

---

## 9. Fail-Closed S5 Production-Escape & Rollback Instrumentation

Never treat **absence of production telemetry** as **`0` production escapes** (`100%` pre-prod catch rate). `rule0 scorecard` marks S5 as **`unmeasured`** (`s5_prod_release_escapes: null`) until at least one explicit S5 signal is instrumented:

1. **Canonical GitHub Label (`escape:prod`) + Custom Labels (`scorecard.prod_escape_labels`):**
   - Create the `escape:prod` label on every repository (or declare repository-specific prod-outage labels such as `["escape:prod", "priority:p0-prod"]` under `"scorecard": {"prod_escape_labels": [...]}` in `.agents/rule0.json`) and apply it to every issue triggered by a live production defect, deployment failure, or customer-facing degradation.
2. **Append-Only Incident & Rollback Log (`rule0 record-incident` → `.agents/prod_incidents.jsonl`):**
   - Wire deployment rollback helpers, canary abort paths, and post-incident closure checklists to append a structured record:
     ```bash
     rule0 record-incident --repo-root . \
       --kind deploy_rollback --severity p0 --cx-impact \
       --ref <release_or_deploy_tag> --summary "Concise rollback/incident summary"
     ```
   - Supported kinds: `deploy_rollback`, `prod_bug`, `cx_impact`, `canary_abort`, `hotfix`. Override the default `.agents/prod_incidents.jsonl` path via `"scorecard": {"incident_log_path": "..."}` in `.agents/rule0.json`.
3. **Custom Deployment Tag Regex (`scorecard.deploy_tag_pattern`):**
   - Repositories using timestamped or non-SemVer deployment tags (e.g., `^rel_\d{8}_\d{6}$`) should declare `"scorecard": {"deploy_tag_pattern": "..."}` so rapid fix/rollback follow-up deploys are distinguished from planned feature releases.
