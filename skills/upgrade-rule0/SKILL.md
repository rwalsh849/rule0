---
name: upgrade-rule0
description: Guided upgrade workflow when bumping a consumer repository's pinned `.rule0` submodule tag: reads `CHANGELOG.md` Upgrade Notes across every intermediate version, prunes bloated `AGENTS.md` prose into Thin-Router pointers, and surfaces opt-in `--advise` recommendations without auto-enabling new gates.
---

# Upgrading `.rule0` Safely (`upgrade-rule0`)

Run this 4-step workflow whenever bumping a consumer repository's `.rule0` submodule from an older pinned tag `<OLD_TAG>` to `<NEW_TAG>`.

> **Option A (`pip` / `uv` — No Submodule):** Upgrade the package and refresh materialized `.agents/rule0/` assets, managed Git hooks, and recorded harness adapters in place:
> ```bash
> pip install -U rule0 && rule0 sync --repo-root .
> # or with uv:
> uv tool upgrade rule0 && rule0 sync --repo-root .
> ```
> Then follow Steps 1–4 below (reviewing `CHANGELOG.md` `### Upgrade Notes`, running `rule0 guard --repo-root . --advise --json`, and verifying with `rule0 guard --repo-root . --check --no-cache`).

---

## Step 1 — Read Every Intermediate `### Upgrade Notes` Section

Never jump across tags blindly. After checking out `<NEW_TAG>` in `.rule0/`:

1. Read `.rule0/CHANGELOG.md` for **every** version between `<OLD_TAG>` and `<NEW_TAG>` (inclusive).
2. List any breaking renames, moved adapter rules (e.g., `v0.11.1`'s lean 3-rule `adapters/antigravity/rules/AGENTS.md` + optional `examples/agents-md/level3-sdlc.md`), or changed defaults before touching consumer files. <!-- rule0-version-exempt -->

---

## Step 2 — Apply Required Migrations & Thin-Router `AGENTS.md` Audit

1. Apply every required migration noted in `### Upgrade Notes` across the consumer repo (config keys, SDID strings, compiled indexes, adapter snippets).
2. Check root `AGENTS.md`: replace any duplicated prose summarizing `.rule0/standards/*.md` with 1-line `<trigger> → <pointer>` rows so upgrading `.rule0` **shrinks** always-on context instead of bloating it.

---

## Step 3 — Run the Non-Intrusive Capability Advisor (`--advise`)

```bash
python3 .rule0/rule0/guard.py --repo-root . --advise --json
```

Present at most **3 high-signal, repo-specific** opt-in recommendations (e.g., tightening burned-down `ratchet_caps`, enabling `check_dockerignore_airgap`, wiring `extra_check_commands` for non-Python code, or slimming a bloated `AGENTS.md`). **Never** auto-enable new gates without explicit human sign-off.

---

## Step 4 — Verify & Stop for Review

Run:
```bash
python3 .rule0/rule0/guard.py --repo-root . --check --no-cache
```
Plus `python3 .rule0/rule0/spec.py --repo-root . --check --check-index-fresh` if the repository uses SDID (`spec/`). Present the migration diff, any `--advise` options, and verification output for human review before committing.
