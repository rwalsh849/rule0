---
name: upgrade-rule0
description: Token-lean guided upgrade workflow when bumping a consumer repository's `rule0` package or `.rule0` submodule tag: extracts ONLY `### Upgrade Notes` sections via `rule0 upgrade-notes`, forbids unsolicited `spec_first`/`DEC-009`/Cold-Subagent retrofits, prunes bloated `AGENTS.md` prose, and verifies in one line with `rule0 verify`.
---

# Upgrading `rule0` Safely (`upgrade-rule0`)

Run this token-lean 4-step workflow whenever bumping a consumer repository's `rule0` version from `<OLD_TAG>` to `<NEW_TAG>`.

> **Option A (`pip` / `uv` — No Submodule):** Upgrade the package, refresh materialized `.agents/rule0/` assets, managed Git hooks, and recorded harness adapters, and stream intermediate `### Upgrade Notes` in one step:
> ```bash
> pip install -U rule0 && rule0 sync --repo-root . --show-upgrade-notes
> # or with uv:
> uv tool upgrade rule0 && rule0 sync --repo-root . --show-upgrade-notes
> ```
> Then follow Steps 2–4 below (applying any required migrations, running `rule0 guard --repo-root . --advise --json`, and verifying in one line with `rule0 verify --repo-root . --no-cache`).

## Hard Zero-Bloat Guardrails (Mandatory)

1. **NEVER Read Full `CHANGELOG.md` (`>110 KB`):** Reading all of `CHANGELOG.md` dumps `>30k` historical tokens into context. Always extract **only** intermediate `## <ver>` + `### Upgrade Notes` sections via `rule0 upgrade-notes --from-version <OLD_VER>` (or `rule0 sync --show-upgrade-notes`).
2. **NEVER Auto-Enable Heavy Gates or Spawn Subagents During Routine Upgrades:** Do **not** auto-enable `spec.workflow_mode: "spec_first"`, do **not** backfill `DEC-009` AST `verification_tests` / `negative_verification_tests` across historical specs, and do **not** spawn Cold Clean-Room Rebuild subagents during a routine `rule0` bump unless the human operator explicitly asks for those migrations.

---

## Step 1 — Extract Intermediate `### Upgrade Notes` Only (`< 60` Lines)

Never jump across tags blindly, and **never** read the full `CHANGELOG.md` file:

1. Extract only the `### Upgrade Notes` subsections between `<OLD_VER>` and `<NEW_VER>`:
   ```bash
   # Option A (pip / uv):
   rule0 upgrade-notes --repo-root . --from-version <OLD_VER> --to-version <NEW_VER>
   # Option B (.rule0 Git submodule after checking out <NEW_TAG> in .rule0/):
   python3 .rule0/rule0/cli.py upgrade-notes --repo-root . --from-version <OLD_VER> --to-version <NEW_VER>
   ```
2. List any breaking renames, moved adapter rules (e.g., `v0.11.1`'s lean 3-rule `adapters/antigravity/rules/AGENTS.md` + optional `examples/agents-md/level3-sdlc.md`), or changed defaults before touching consumer files. <!-- rule0-version-exempt -->

---

## Step 2 — Apply Required Migrations & Thin-Router `AGENTS.md` Audit

1. Apply **only** the required migrations noted in `### Upgrade Notes` for the consumer repo's currently adopted Level (config keys, companion `rwalsh849/rule0-sdid` installation when upgrading across `v1.0.0` with `spec/` or experiment ledgers, adapter snippets). Do not escalate a Level-1 repo into Level-2/3 (`spec/`, `spec_first`, `DEC-009` test backfills) unprompted. <!-- rule0-version-exempt -->
2. Check root `AGENTS.md`: replace any duplicated prose summarizing `standards/*.md` with 1-line `<trigger> → <pointer>` rows so upgrading `rule0` **shrinks** always-on context instead of bloating it.

---

## Step 3 — Run the Non-Intrusive Capability Advisor (`--advise`)

```bash
rule0 guard --repo-root . --advise --json
# Optional (when online with `gh` auth): cross-check closed tracking issues & stale `blocked` governance issues:
rule0 guard --repo-root . --advise --check-tracker --json
# or with a .rule0 submodule:
python3 .rule0/rule0/guard.py --repo-root . --advise --json
```

Present **all** recommendations grouped clearly into two priority-ordered (`high` → `medium` → `low`) sections so concrete cleanup items never get buried in raw JSON:
1. **Actionable Burn-Down / Hygiene Follow-Ups (`category: "actionable_followup"`):** Tightenable/zeroed `ratchet_caps`, full per-cluster `# rule0-ok:` breakdowns with exact file counts/paths, closed-issue exemption orphans (`orphaned_closed_issue_exemptions`), stale `blocked` governance issues, SDID `numeric_audit_ratchet` burn-down counts / unmapped sibling modules / unmined ML FP gaps, and bloated `AGENTS.md` / `SPEC_INDEX.md` / leaf spec docs. Before proposing any new follow-up issue, check the repository's open issue tracker to deduplicate items that are already logged.
2. **Config Opt-Ins (`category: "config_opt_in"`):** Newly applicable capabilities from `--advise` and intermediate `### Upgrade Notes` or companion plugins (`rule0-sdid`, `rule0-poweruser`) with one-line rationale and enablement hints (e.g., `check_unsafe_path_strip`, `cold_audit_policy`, `check_dockerignore_airgap`, `test_audit.mutation_workers`, `extra_check_commands`, `plugins.poweruser` migration, or §7 `EVAL-*.md` gates). **Never** auto-enable new gates without explicit human sign-off.

---

## Step 4 — Verify in One Command & Stop for Review

Run the single token-lean verification command (auto-detecting `guard`, `diff`, `spec/` if present, and static `test-audit`):
```bash
rule0 verify --repo-root . --no-cache
# or with a .rule0 submodule:
python3 .rule0/rule0/cli.py verify --repo-root . --no-cache
```
Present the migration diff, all available opt-in `--advise` and `### Upgrade Notes` options in priority order, and the 1-line `VERIFY [OK]: ...` summary for human review before committing.
