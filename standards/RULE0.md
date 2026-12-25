# Rule 0 — Zero Hacks, Fail-Closed Defaults & Fallback Policy

> Universal standard enforceable across any coding harness via `rule0/guard.py`, Git hooks, CI, and cold-context diff audits.

---

## 1. Forbidden Workaround Classes

1. **Safety / Pipeline / Engine Bypass:** Bypassing canonical safety supervisors, index/schema pipelines, or validation gates instead of fixing the upstream caller or geometry.
2. **Hardcoded Machine or Test Literals:** Embedding local machine paths (`C:\...`, `/Users/...`, `/home/...`), test-only inputs, or hardcoded IDs inside production source modules.
3. **Layered Fallbacks & Silent Swallowers:** Layering unrequested fallback ladders, `="auto"` mode/device/provider/profile downgrades, cross-module private (`_`) imports (`from pkg.mod import _helper`), or silent `except ...: pass` / unannotated broad `except Exception:` blocks over unaddressed root causes.
4. **Weakened Tests:** Relaxing tolerances, skipping real integration assertions, or mocking away failures to make a broken check pass.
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
