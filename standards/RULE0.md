# Rule 0 — Zero Hacks, Fail-Closed Defaults & Fallback Policy

> Universal standard enforceable across any coding harness via `rule0/guard.py`, Git hooks, CI, and cold-context diff audits.

---

## 1. Forbidden Workaround Classes

1. **Safety / Pipeline / Engine Bypass:** Bypassing canonical safety supervisors, index/schema pipelines, or validation gates instead of fixing the upstream caller or geometry.
2. **Hardcoded Machine or Test Literals:** Embedding local machine paths (`C:\...`, `/Users/...`, `/home/...`), test-only inputs, or hardcoded IDs inside production source modules.
3. **Layered Fallbacks & Silent Swallowers:** Layering unrequested fallback ladders, `="auto"` mode/device/provider/profile downgrades, cross-module private (`_`) imports (`from pkg.mod import _helper`), or silent `except ...: pass` / unannotated broad `except Exception:` blocks over unaddressed root causes.
4. **Weakened Tests & Dishonest Harnesses:** Relaxing tolerances, skipping real integration assertions, mocking away failures, or silently clamping/auto-correcting violations inside simulators or test doubles so broken code passes.
5. **Silent Corrupt State on Destructive Paths:** Returning empty protection sets or silently skipping corrupt manifests, SQLite databases, or safety configs during destructive cleanup or release operations.
6. **Point-Fix Config Laundering:** Moving hand-typed point-fix lists into YAML/JSON to hide hardcoding instead of deriving data cleanly from canonical sources.
7. **Dev-Governance Runtime Leakage (Air-Gap):** Importing `rule0` inside production serving code (`strict_src_dirs`) or shipping `.rule0/`, `.agents/`, or `docs/agents/` inside production deploy bundles, container images, or release archives (`rule0/guard.py --check-bundle`).

---

## 2. Pre-Edit Contract, Fail-Closed Defaults & Zero Shims

1. **Two-Line Pre-Edit Contract:** Every implementation plan and issue spec MUST state:
   - **Fail-closed behavior:** The exact error raised or abort path when config, credentials, hardware, or upstream dependencies are missing or corrupt.
   - **Exact deletions:** Legacy flags, fallback branches, or cross-module private helpers being removed completely, plus every caller and test updated in the same PR.
2. **Fail Closed on New & Modified Code:** Missing config, unreadable inputs, corrupt state, or unavailable dependencies MUST raise or abort clearly — never invent silent `="auto"` downgrades unless explicitly approved in the spec.
3. **Zero Backwards-Compatibility Shims:** Promote shared helpers to public names cleanly and update every caller and test in the same PR. Do NOT leave `_old = new` aliases behind.
4. **Explicit `# rule0-ok: <reason>` Boundary Annotations:** True external/wire/hardware boundaries allowed by the spec may opt out of AST checks **only** with an inline `# rule0-ok: <reason>` comment — audited during cold-context diff review.

---

## 3. Default Adversarial QA Disposition (`FIX_NOW` / `LOG_ISSUE` / `ASK_USER`)

Classify every finding during pre-completion diff review without asking `"should I fix or log this?"`:

1. **`FIX_NOW` (Fix immediately — do NOT ask):**
   - Any diff-introduced Rule 0 violation, fallback ladder, `="auto"` downgrade, cross-module private import, backwards-compatibility shim, or unapproved `# rule0-ok:`, **OR**
   - Any unambiguous `XS` pre-existing silent swallower or shim inside files this task is already modifying.
2. **`LOG_ISSUE` (File a GitHub issue automatically):**
   - Out-of-scope pre-existing fallbacks (`S–M+` or backfill-gated) that cause material user, safety, data, security, or cost harm. Skip filing tickets for benign legacy defaults.
3. **`ASK_USER` (Rare — surface under `### 🚨 Rule 0 Mandatory Fallback Flagging`):**
   - Genuine product, safety, or UX trade-offs requiring human approval (`needs-decision` or explicit `"do the workaround"` authorization).

---

## 4. Verbal Gate & Four Mechanical Enforcement Layers

- **Explicit Verbal Gate (`"do the workaround"`):** If blocked without user authorization, STOP, label the option a workaround, explain why the clean fix is blocked and its downsides, and wait until the user explicitly writes **`"do the workaround"`**, **`"use the hack"`**, or **`"approved workaround"`**.
- **L1 (Deterministic CLI & Unit Tests):** `rule0/guard.py --check --check-diff` + repo-specific plugin (`rule0.extra_checks_module`).
- **L2 (Mechanical Pre-Commit / CI / Lifecycle Hooks):** Portable Git `pre-commit`/`pre-push` hooks + GitHub Actions CI + optional harness lifecycle hooks (e.g., Antigravity `PreToolUse` / `Stop`).
- **L3 (Cold-Context Diff Audit):** Zero-backstory diff review using [`skills/rule0-diff-audit/SKILL.md`](../skills/rule0-diff-audit/SKILL.md).
- **L4 (Instruction Token Budget & Thin-Router Pattern):** Every `AGENTS.md` file stays strictly `< 24,000` bytes so harnesses never truncate operational rules. Keep root `AGENTS.md` as 1-line always-on stop-rules plus 1-line `<trigger> → <pointer>` rows — move multi-step playbooks into `docs/agents/` or `.rule0/` (`rule0/guard.py --advise` flags bloated files > `8,000` bytes or with 3+ fenced blocks).

---

## 5. Brownfield Onboarding & One-Way Ratchets (Existing Repositories)

When attaching `rule0` to an existing codebase that already contains legacy Rule 0 violations, **never** plaster `# rule0-ok: legacy` across old code and **never** weaken `--check-diff` for new code. Instead, follow [`skills/adopt-rule0/SKILL.md`](../skills/adopt-rule0/SKILL.md):

1. **Run a Read-Only Baseline:** `python3 .rule0/rule0/guard.py --repo-root . --baseline-report --json`
2. **Block 100% of New Debt on Day 1:** Enforce `rule0/guard.py --check-diff` on every commit and PR from Day 1.
3. **Lock Clean Modules Permanently:** Add clean paths (`suggested_locked_clean_paths`) to `rule0.locked_clean_paths` in `.agents/rule0.json` — violations inside locked paths always fail immediately regardless of global caps.
4. **Apply Decreasing-Only `ratchet_caps`:** Set `rule0.ratchet_caps` (`broad_except`, `silent_swallower`, `auto_default`, `private_import`, `hardcoded_path`, `runtime_airgap`, `subprocess_timeout`) only for categories with legacy debt. Caps may only move **down** as burn-down PRs (`P0` → `P2`) land; delete each key once it reaches `0`.

---

## 6. Cascading Push-Down Logic Gravity (Lowest Authoritative Layer)

> **Minimal logic in any layer that should exist on a lower layer — with 100% repo-defined domain stacks.**

Push every invariant, normalization, authorization/tenant check, persistence constraint, and safety exclusion down to the lowest authoritative layer in its stack rather than duplicating or enforcing it ad-hoc in upper API or presentation layers:

- **Robotics / Embedded Stack:** `hardware_protocol` → `safety_kernel` → `mission_runtime` → `pod_api` → `gcs_projection` (keep raw protocol parsing and hard exclusions in `hardware_protocol`/`safety_kernel`; never couple flight safety kernels to UI or cloud DB stacks).
- **Read-Only Serving Web Stack:** `offline_build` → `parse_normalizer` → `domain_service` → `serving_api` → `frontend_ui` (keep markup/feed cleanup in `parse_normalizer` and embedded DB drivers in `offline_build`, never in `serving_api` or `frontend_ui`).
- **Multi-Tenant CRUD Web Stack:** `persistence_db` → `tenant_domain_service` → `api_routes` → `web_ui` (keep tenant isolation/RLS, RBAC checks, multi-table transactions, idempotency, and uniqueness/FK constraints in `tenant_domain_service` and `persistence_db` — never ad-hoc in `api_routes` or `web_ui`).

Enforce mechanically without bespoke repo scripts via opt-in `rule0.layer_gravity` in `.agents/rule0.json` (checked by `rule0 guard --check` and `--check-diff` across Python, JS/TS, and Rust; inline `# rule0-ok: <reason>` / `// rule0-ok: <reason>` exemptions supported):
1. **`stacks`:** Named, repo-defined layer lists ordered lowest (most authoritative) → highest (most presentational).
2. **`forbidden_imports_above_layer`:** Modules/packages restricted to `<stack>.<layer>` or lower automatically fail closed across every layer strictly above it (`[LayerGravityImport]`).
3. **`forbidden_patterns_above_layer`:** Comment- and docstring-aware regexes (`code_and_strings`, `code_only`, or `strings_only`) restricted to `<stack>.<layer>` or lower automatically cascade upward (`[LayerGravityPattern]`).
4. **`cross_stack_rules`:** Explicit forbidden import edges across distinct stacks (`[LayerGravityCrossStack]`).
5. **`layer_complexity_ratchet`:** One-way caps (`max_mutable_globals`, `max_handler_lines`, `max_handler_branches`, `max_file_lines`) keeping upper layers thin (`[LayerGravityComplexity]`).

---

## 7. Test-Until-Failure & Honest-Harness Principle

Nominal single-point unit tests routinely pass `100%` while real systems fail catastrophically under cumulative stress, physical/operational inertia, or fault injection — especially when simulators or test doubles silently mask contract violations. Enforce four behavioral invariants across safety-critical, control-loop, concurrency, rate-limiting, memory, and boundary-envelope surfaces:

1. **Test Until Failure (Characterize Thresholds, Not Just Happy Paths):** Sweep governing stress axes monotonically (cumulative inputs, speed/load/latency, finite actuator/physical inertia, adversarial fault or dropout modes) past nominal bounds until the system fails or reaches a proven physical/mathematical invariant, recording **BEFORE vs. AFTER** failure thresholds and failure rates.
2. **Honest-Harness Non-Masking & Calibration Litmus Test ("Prove the Harness Can Fail"):** Simulators, emulators, mocks, and stateful test doubles MUST NOT silently enforce invariants owned by the System Under Test (SUT) — no silent clamping/flooring, auto-healing, hidden retries, or zero-inertia/zero-latency shortcuts that swallow violations. Violations in a harness MUST trigger honest failure, collision, or halt events. Pair every simulator or stateful boundary harness with a **negative calibration test** that bypasses the SUT guard, feeds a known-illegal or physics-violating input directly into the harness, and asserts that the harness itself reports the violation.
3. **Zero-Effort Default Ledger Provenance:** Test-until-failure stress harnesses MUST persist BEFORE and AFTER baseline/candidate curves and thresholds to the append-only experiment ledger by default (never stranding baselines solely in ephemeral scratch files).
4. **Simultaneous 4-Rung Defense Escalation:** Whenever a stress sweep or audit uncovers a real failure mode or harness-masking flaw, climb all four rungs together ([`LOOKING_FOR_TROUBLE.md`](LOOKING_FOR_TROUBLE.md) §5): fix the production guard **and** the harness fidelity flaw, add a fast deterministic negative calibration/regression test, promote concrete repo-specific banned shortcuts into deterministic guards (`scripts/rule0_repo_checks.py` or `rule0.layer_gravity`), and register the behavioral failure class in `docs/agents/DOMAIN_PROBES.md` plus SDID `DEC-*` `anti_specs`.

---

## 8. Error-to-Error-Class Generalization (Anti-Whack-a-Mole Companion to §1–§2)

> **Never stop at patching one broken instance when the underlying error belongs to a repeatable class.**

Fixing a single bug cleanly without generalizing it prevents immediate hacks (§1–§2) yet still invites **whack-a-mole engineering**: the exact same structural defect recurs in sibling modules, adjacent schemas, future specs, or sibling repositories. Whenever a **design-time** error (spec contradiction, architecture/cold-audit P0/P1 finding) or a **development-time** error (bugfix, test/CI failure, packaging collision, runtime fault) surfaces beyond a trivial typo, apply the **4-Step Class-Expansion Protocol**:

1. **Name the Error Class:** State the violated structural invariant — not just the single failing line, file, or reproducer (e.g., *"un-prefixed private package colliding with a public registry name"* rather than *"rename package X"*).
2. **Sibling Sweep:** Search the current module, repository, and (where applicable) cross-repo contracts or sibling repositories for every other instance of the same error class before closing the task.
3. **Structural / Mechanical Elimination at the Lowest Authoritative Layer (§6):** Eliminate the entire class with the strongest durable defense, in priority order:
   - *(a) Make invalid states unrepresentable* via types, schemas, or protocol invariants.
   - *(b) Add a deterministic mechanical guard* (`rule0` built-in opt-in config such as `rule0.private_package_prefix` / `rule0.forbid_public_pypi_publish`, `rule0.layer_gravity`, `scripts/rule0_repo_checks.py`, or SDID contract/envelope checks).
   - *(c) Add parameterized or property-based negative tests* covering the class rather than only the single reproducer.
4. **Institutional Negative Memory:** When a mechanical check alone cannot capture the full semantic class, register the class in `docs/agents/DOMAIN_PROBES.md` and/or SDID `DEC-*` `anti_specs` / `HAZ-*`.

**Blast-Radius Calibrated Ceremony & Promotion ("Rule of Two Repos"):**
- Trivial mechanical typos (`XS` spelling/syntax slips) require zero extra ceremony.
- Bugfix PRs, P0/P1 cold-audit findings, and `looking-for-trouble` sweeps SHOULD include a concise 1–3 line note: `Error Class`, `Sibling Sweep`, and `Class Defense`.
- Once the same custom check in `scripts/rule0_repo_checks.py` or `DOMAIN_PROBES.md` prevents a defect across **two or more repositories** (or addresses a high-severity supply-chain/safety class), graduate it upstream into a pure-stdlib opt-in `rule0` or `rule0-sdid` guard so every repository inherits the defense automatically.
