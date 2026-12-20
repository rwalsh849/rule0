# Agent Guide (`<repo-name>`)

Keep this file a **thin router** (`< 8 KB` target, `24 KB` hard cap): 1-line stop-rules + 1-line `<trigger> → <pointer>` rows. Move detailed playbooks into `docs/agents/` or `.rule0/`.

## Hard Stop-Rules (Always On)
1. **Rule 0:** Two-line Pre-Edit Contract, fail-closed defaults, zero shims → `.rule0/standards/RULE0.md`
2. **Human Gate:** Never merge to `main`, cut release tags, or deploy without explicit approval.
3. **Audit Footer:** End implementation/audit responses with `### ✅` or `### ⚠️ Warnings & Audit Summary`.

## Routing Table (Read On Demand)
| When doing… | Read |
| :--- | :--- |
| Pre-commit / diff review | `.rule0/skills/rule0-diff-audit/SKILL.md` |
| Proactive audit | `.rule0/skills/looking-for-trouble/SKILL.md` + `docs/agents/DOMAIN_PROBES.md` *(if present)* |
| Upgrading `.rule0` | `.rule0/skills/upgrade-rule0/SKILL.md` |

## Verify
- `python3 .rule0/rule0/guard.py --repo-root . --check --check-diff`
- `<your-test-command>`
