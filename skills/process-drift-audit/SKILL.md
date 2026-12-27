---
name: process-drift-audit
description: Cadence-triggered, read-only Process Drift & Exemption/Friction Harvest workflow (`DEC-023`) surfacing clustered `# rule0-ok:` exemptions, disabled core guards, stagnant `ratchet_caps`, missing governance config wiring, high-frequency `rule0 stats` rules, duplicated custom checks/probes, and stale ADR `reopen_triggers` using metadata-only outputs.
---

# Process Drift & Exemption/Friction Harvest (`process-drift-audit`)

Run this **strictly read-only** process-fitness retro once per minor release (per [`standards/RELEASE_AND_DEPLOY.md`](../../standards/RELEASE_AND_DEPLOY.md) §8) or on a scheduled governance cadence. Never emit these advisories on `--check`, `--check-diff`, Git hooks, or CI hot paths (`DEC-003`).

## Privacy & Air-Gap Invariant (`DEC-023`)

- Record and summarize **metadata only**: aggregate counts, rule codes, normalized `# rule0-ok:` reason labels, config key names, and ADR IDs (`DEC-*`).
- **Never** export or copy private consumer code snippets, absolute/private paths, credentials, or repository names when distilling upstream candidates.

## Step 1 — Run Metadata-Only Exemption, Config Drift & Friction Harvest

```bash
rule0 guard --repo-root . --advise --json
# Optional (interactive / online only, never in CI): cross-check closed `#<N>` exemption orphans & stale `blocked` issues:
rule0 guard --repo-root . --advise --check-tracker --json
rule0 stats --repo-root . --since 30 --json
```

Group the returned `--advise` output cleanly into **Actionable Burn-Down / Hygiene Follow-Ups** vs. **Config Opt-Ins** (including exact target file counts and deduplicating against open tracker issues before proposing new follow-up issues), and inspect `process_drift` and `high_frequency_rules` for:
1. **Clustered `# rule0-ok:` exemptions (`clustered_exemptions`) & closed-issue orphans (`orphaned_closed_issue_exemptions`):** Repeated normalized reasons spanning `>= 3` files (each listed with occurrence count, file count, target file paths, and extracted `referenced_issues`) indicate a noisy rule, a missing first-class `.agents/rule0.json` config seam, or an orphaned brownfield exemption whose cited `#<N>` issue is already closed.
2. **Disabled core guards (`actionable_disabled_core_guards`):** Default-on `check_*` / `enforce_*` flags set to `false` without narrow `# rule0-ok: <reason>` boundaries.
3. **Stagnant / zeroed `ratchet_caps` (`zero_ratchet_caps`, `tighten_ratchet_caps`) & SDID numeric ratchets (`sdid_numeric_ratchet_burndown`):** Zeroed caps ready for deletion and remaining brownfield allowlists ready to ratchet down (`RULE0.md` §5.4).
4. **Missing governance config wiring (`config_wiring_missing`) & unmapped sibling modules (`sdid_unmapped_sibling_modules`):** Governed source or `spec/` trees missing `.agents/rule0.json` or `system_graph.json` registrations.
5. **High-frequency `rule0 stats` block/thrash rules (`high_frequency_rules`, `thrash_loops`) & Spec-Gap telemetry (`spec_gap_telemetry`, `sdid_backfill_gap`):** Rules repeatedly tripping agents — candidates to refine, document more clearly, or scope to diff-only (`--check-diff`) — plus any repeated `sdid spec --search` misses or read-before-spec code-fallback hotspots signaling missing SDID coverage.

## Step 2 — Compare Escapes, Custom Checks & ADR Reopen Triggers

1. **Cold-audit & post-merge escapes:** Review recent pre-release cold audits (`looking-for-trouble`) and post-merge incident/fix PRs for recurring failure classes that escaped static checks → propose new deterministic checks or `DOMAIN_PROBES.md` entries.
2. **Custom check & probe graduation candidates:** Review repo-local `rule0.extra_checks_module` (`scripts/rule0_repo_checks.py`) and `docs/agents/DOMAIN_PROBES.md` entries for domain-neutral patterns duplicated across repositories → propose upstreaming into `rule0` or `rule0-sdid` (with metadata-only problem statements).
3. **Falsifiable ADR `reopen_triggers`:** When companion `rule0-sdid` is installed, inspect active decision triggers:
   ```bash
   sdid spec --repo-root . --reopen-triggers --json
   ```
   Check whether any concrete `reopen_trigger` threshold (false-positive rate, polyglot adoption, or schema need) has been crossed.

## Step 3 — Present Read-Only Retro Proposals (Human Gate)

Summarize findings in four concise buckets (`Refine/Narrow Noisy Rule`, `Add Config Seam / Graduate Upstream`, `Tighten Config / Ratchet`, `Reopen DEC-* ADR`). Wait for explicit human sign-off before editing `.agents/rule0.json`, removing `# rule0-ok:` annotations, or opening upstream issues.
